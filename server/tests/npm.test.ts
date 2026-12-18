import { afterEach, describe, expect, it, vi } from "vitest";

// ── Mocked certificate row (npm.ts only reads db.getCertificate) ───────────
interface MockCertRow {
  id: number;
  name: string;
  domain: string;
  wildcard: number;
  strategy: string;
  status: string;
  error: string | null;
  domains_json: string;
  certificate: string | null;
  key: string | null;
  expires_at: string | null;
  issued_at: string | null;
  auto_renew: number;
  created_at: string;
}

function defaultCert(): MockCertRow {
  return {
    id: 1,
    name: "cerulean.innotel.us",
    domain: "cerulean.innotel.us",
    wildcard: 0,
    strategy: "technitium",
    status: "issued",
    error: null,
    domains_json: JSON.stringify(["cerulean.innotel.us"]),
    certificate: "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----",
    key: "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----",
    expires_at: "2030-01-01T00:00:00.000Z",
    issued_at: "2026-01-01T00:00:00.000Z",
    auto_renew: 1,
    created_at: "2026-01-01T00:00:00.000Z",
  };
}

function wildcardCert(): MockCertRow {
  return {
    ...defaultCert(),
    name: "innotel.us",
    domain: "innotel.us",
    wildcard: 1,
    domains_json: JSON.stringify(["innotel.us", "*.innotel.us"]),
  };
}

let mockCert: MockCertRow = defaultCert();

vi.mock("../src/db", () => ({
  db: {
    getCertificate: () => mockCert,
  },
}));

import { config } from "../src/config";
import { applyMtlsConfig, npm } from "../src/services/npm";

// ── Stubbed NPM API ─────────────────────────────────────────────────────────
let mockHosts: Record<string, unknown>[] = [];

/** Force one route to answer 401/403 a set number of times (retry tests). */
let failPlan: { path: string; status: number; times: number } | null = null;
/** Force the next token logins to fail (login check tests). */
let tokenFailuresLeft = 0;
let tokenFailStatus = 403;
let mockCerts: Record<string, unknown>[] = [];
const requests: { method: string; path: string; body?: unknown }[] = [];

function jsonResponse(obj: unknown, status = 200): Response {
  return {
    ok: status < 400,
    status,
    json: async () => obj,
    text: async () => JSON.stringify(obj),
  } as unknown as Response;
}

function installMockFetch() {
  vi.stubGlobal("fetch", async (url: string | URL, init?: RequestInit) => {
    const method = init?.method ?? "GET";
    const path = new URL(String(url)).pathname;
    let body: unknown;
    if (init?.body instanceof FormData) {
      body = {
        multipart: true,
        fields: Array.from(init.body.keys()),
      };
    } else {
      body = init?.body ? JSON.parse(String(init.body)) : undefined;
    }
    requests.push({ method, path, body });

    if (path === "/api/tokens") {
      if (tokenFailuresLeft > 0) {
        tokenFailuresLeft -= 1;
        return jsonResponse(
          { error: { message: "Permission Denied" } },
          tokenFailStatus,
        );
      }
      return jsonResponse({ token: "test-token", expires: "2099-01-01" });
    }
    if (failPlan && path === failPlan.path && failPlan.times > 0) {
      failPlan.times -= 1;
      return jsonResponse(
        { error: { message: "Permission Denied" } },
        failPlan.status,
      );
    }
    if (path === "/api/nginx/proxy-hosts" && method === "GET") {
      return jsonResponse(mockHosts);
    }
    if (path === "/api/nginx/certificates" && method === "GET") {
      return jsonResponse(mockCerts);
    }
    if (path === "/api/nginx/certificates" && method === "POST") {
      const created = { id: 99, ...body };
      mockCerts.push(created);
      return jsonResponse(created, 201);
    }
    // Current NPM materializes custom-cert PEMs only via the multipart
    // /upload route; the JSON create alone leaves the cert without files.
    if (
      /^\/api\/nginx\/certificates\/\d+\/upload$/.test(path) &&
      method === "POST"
    ) {
      return jsonResponse({ certificate: true, certificate_key: true });
    }
    // Older NPM builds accept PUT /nginx/certificates/:id (falls back only
    // when /upload 404s — not exercised by default here).
    if (path.startsWith("/api/nginx/certificates/") && method === "PUT") {
      return jsonResponse({ id: Number(path.split("/").pop()), ...body });
    }
    if (path.startsWith("/api/nginx/proxy-hosts/") && method === "PUT") {
      const id = Number(path.split("/").pop());
      const updated = { id, ...body };
      mockHosts = mockHosts.map((h) => (h.id === id ? updated : h));
      return jsonResponse(updated);
    }
    if (path.startsWith("/api/nginx/proxy-hosts/") && method === "DELETE") {
      const id = Number(path.split("/").pop());
      const remaining = mockHosts.filter((h) => h.id !== id);
      if (remaining.length === mockHosts.length) {
        return jsonResponse({ error: { message: "Not found" } }, 404);
      }
      mockHosts = remaining;
      return jsonResponse(true);
    }
    throw new Error(`Unexpected request: ${method} ${path}`);
  });
}

function makeHost(overrides: Record<string, unknown> = {}) {
  return {
    id: 7,
    domain_names: ["cerulean.innotel.us"],
    forward_scheme: "http",
    forward_host: "10.0.0.5",
    forward_port: 3000,
    certificate_id: 0,
    ssl_forced: false,
    http2_support: true,
    enabled: true,
    meta: { letsencrypt_agree: false, dns_challenge: false },
    ...overrides,
  };
}

function callCount(pathPrefix: string, method: string): number {
  return requests.filter(
    (r) => r.path.startsWith(pathPrefix) && r.method === method,
  ).length;
}

/** Count requests whose path equals `path` exactly (e.g. the JSON create). */
function exactCount(path: string, method: string): number {
  return requests.filter((r) => r.path === path && r.method === method).length;
}

function bodyOf(path: string, method: string) {
  return requests.find((r) => r.path === path && r.method === method)?.body;
}

// ── Tests ───────────────────────────────────────────────────────────────────
describe("npm.syncCertificateToNpm", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    mockHosts = [];
    mockCerts = [];
    requests.length = 0;
    mockCert = defaultCert();
    config.npm.wildcardAttach = true;
  });

  it("is a no-op when no proxy host matches the certificate's domains", async () => {
    installMockFetch();
    mockHosts = [makeHost({ domain_names: ["other.innotel.us"] })];

    const result = await npm.syncCertificateToNpm(1);

    expect(result.attached).toEqual([]);
    expect(exactCount("/api/nginx/certificates", "POST")).toBe(0);
    expect(callCount("/api/nginx/proxy-hosts/", "PUT")).toBe(0);
  });

  it("imports the certificate (create then upload) and attaches it to the host", async () => {
    installMockFetch();
    mockHosts = [makeHost()];

    const result = await npm.syncCertificateToNpm(1);

    expect(result.attached).toEqual(["cerulean.innotel.us"]);
    // certificate imported as a custom ("other") cert
    const created = bodyOf("/api/nginx/certificates", "POST") as {
      provider: string;
      domain_names: string[];
      nice_name: string;
    };
    expect(created.provider).toBe("other");
    expect(created.domain_names).toEqual(["cerulean.innotel.us"]);
    expect(created.nice_name).toBe("cerulean-cerulean.innotel.us");
    // ...then the PEM files are pushed via the multipart upload route so they
    // land on NPM's disk (/data/custom_ssl/npm-99/) and nginx can serve them.
    const uploaded = bodyOf("/api/nginx/certificates/99/upload", "POST") as {
      multipart: boolean;
      fields: string[];
    };
    expect(uploaded.multipart).toBe(true);
    expect(uploaded.fields).toContain("certificate");
    expect(uploaded.fields).toContain("certificate_key");
    // proxy host updated with the new cert id + forced SSL
    const updated = bodyOf("/api/nginx/proxy-hosts/7", "PUT") as {
      certificate_id: number;
      ssl_forced: boolean;
      forward_host: string;
      forward_port: number;
    };
    expect(updated.certificate_id).toBe(99);
    expect(updated.ssl_forced).toBe(true);
    expect(updated.forward_host).toBe("10.0.0.5");
    expect(updated.forward_port).toBe(3000);
  });

  it("reuses and refreshes an existing custom certificate instead of duplicating", async () => {
    installMockFetch();
    mockHosts = [makeHost()];
    mockCerts = [
      {
        id: 3,
        nice_name: "cerulean-cerulean.innotel.us",
        provider: "other",
        domain_names: ["cerulean.innotel.us"],
        expires_on: null,
      },
    ];

    const result = await npm.syncCertificateToNpm(1);

    expect(result.attached).toEqual(["cerulean.innotel.us"]);
    // no new cert created — the existing one is refreshed in place
    expect(exactCount("/api/nginx/certificates", "POST")).toBe(0);
    // the material is pushed through the /upload route (rewrites the PEMs)
    const uploaded = bodyOf("/api/nginx/certificates/3/upload", "POST") as {
      multipart: boolean;
      fields: string[];
    };
    expect(uploaded.multipart).toBe(true);
    expect(uploaded.fields).toEqual(
      expect.arrayContaining(["certificate", "certificate_key"]),
    );
    // host points at the refreshed cert
    const updated = bodyOf("/api/nginx/proxy-hosts/7", "PUT") as {
      certificate_id: number;
    };
    expect(updated.certificate_id).toBe(3);
  });

  it("skips hosts that already have this certificate attached", async () => {
    installMockFetch();
    mockCerts = [
      {
        id: 3,
        nice_name: "cerulean-cerulean.innotel.us",
        provider: "other",
        domain_names: ["cerulean.innotel.us"],
        expires_on: null,
      },
    ];
    mockHosts = [makeHost({ certificate_id: 3, ssl_forced: true })];

    const result = await npm.syncCertificateToNpm(1);

    expect(result.attached).toEqual([]);
    expect(callCount("/api/nginx/proxy-hosts/", "PUT")).toBe(0);
    // material is still refreshed via /upload so NPM serves the renewed cert
    expect(callCount("/api/nginx/certificates/3/upload", "POST")).toBe(1);
  });

  it("is a no-op when the certificate has no material yet", async () => {
    installMockFetch();
    mockHosts = [makeHost()];
    mockCert = { ...defaultCert(), certificate: null, key: null };

    const result = await npm.syncCertificateToNpm(1);

    expect(result.attached).toEqual([]);
    expect(exactCount("/api/nginx/certificates", "POST")).toBe(0);
  });

  it("attaches a wildcard cert to a matching subdomain proxy host", async () => {
    installMockFetch();
    mockCert = wildcardCert();
    mockHosts = [makeHost()]; // cerulean.innotel.us, no certificate yet

    const result = await npm.syncCertificateToNpm(1);

    expect(result.attached).toEqual(["cerulean.innotel.us"]);
    const created = bodyOf("/api/nginx/certificates", "POST") as {
      domain_names: string[];
      nice_name: string;
    };
    expect(created.domain_names).toEqual(["innotel.us", "*.innotel.us"]);
    expect(created.nice_name).toBe("cerulean-innotel.us-wildcard");
    const updated = bodyOf("/api/nginx/proxy-hosts/7", "PUT") as {
      certificate_id: number;
      ssl_forced: boolean;
    };
    expect(updated.certificate_id).toBe(99);
    expect(updated.ssl_forced).toBe(true);
  });

  it("never replaces an existing certificate with a wildcard", async () => {
    installMockFetch();
    mockCert = wildcardCert();
    mockHosts = [makeHost({ certificate_id: 5, ssl_forced: true })];

    const result = await npm.syncCertificateToNpm(1);

    expect(result.attached).toEqual([]);
    expect(callCount("/api/nginx/proxy-hosts/", "PUT")).toBe(0);
    // the wildcard is still imported so future hosts without a cert can use it
    expect(exactCount("/api/nginx/certificates", "POST")).toBe(1);
  });

  it("does not wildcard-match deeper subdomains; the apex matches exactly", async () => {
    installMockFetch();
    mockCert = wildcardCert(); // SANs: innotel.us + *.innotel.us
    mockHosts = [
      makeHost({ id: 1, domain_names: ["a.b.innotel.us"] }),
      makeHost({ id: 2, domain_names: ["innotel.us"] }),
    ];

    const result = await npm.syncCertificateToNpm(1);

    // a.b.innotel.us is not covered by *.innotel.us (only one level deep);
    // the apex innotel.us matches the cert's exact SAN.
    expect(result.attached).toEqual(["innotel.us"]);
    expect(callCount("/api/nginx/proxy-hosts/1", "PUT")).toBe(0);
    expect(callCount("/api/nginx/proxy-hosts/2", "PUT")).toBe(1);
  });

  it("respects NPM_WILDCARD_ATTACH=0", async () => {
    installMockFetch();
    config.npm.wildcardAttach = false;
    mockCert = wildcardCert();
    mockHosts = [makeHost()];

    const result = await npm.syncCertificateToNpm(1);

    expect(result.attached).toEqual([]);
    expect(exactCount("/api/nginx/certificates", "POST")).toBe(0);
    expect(callCount("/api/nginx/proxy-hosts/", "PUT")).toBe(0);
  });
});

describe("device mTLS on proxy hosts", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    requests.length = 0;
  });

  it("wraps client-cert directives in a marker block and strips cleanly", () => {
    const once = applyMtlsConfig("client_max_body_size 10m;", "on");
    expect(once).toContain("# cerulean-mtls");
    expect(once).toContain(
      "ssl_client_certificate /data/cerulean-client-ca.pem;",
    );
    expect(once).toContain("ssl_verify_client on;");
    expect(once).toContain("client_max_body_size 10m;");

    // Re-applying never duplicates the block.
    const twice = applyMtlsConfig(once, "on");
    expect(twice.match(/ssl_verify_client on;/g)).toHaveLength(1);
    expect(twice.match(/# \/cerulean-mtls/g)).toHaveLength(1);

    // Turning off removes exactly the block, keeping unrelated config.
    const off = applyMtlsConfig(twice, "off");
    expect(off).not.toContain("cerulean-mtls");
    expect(off).not.toContain("ssl_client_certificate");
    expect(off).toContain("client_max_body_size 10m;");
  });

  it("enables mTLS on an SSL host via the API and preserves its certificate", async () => {
    installMockFetch();
    const host = makeHost({ id: 11, certificate_id: 3, ssl_forced: true });
    mockHosts = [host];

    const updated = await npm.setHostMtls(host, "on");

    expect(updated.advanced_config).toContain("ssl_verify_client on;");
    expect(updated.certificate_id).toBe(3);
    const putBody = bodyOf("/api/nginx/proxy-hosts/11", "PUT") as Record<
      string,
      unknown
    >;
    expect(String(putBody?.advanced_config)).toContain(
      "ssl_client_certificate /data/cerulean-client-ca.pem;",
    );
    expect(putBody?.ssl_forced).toBe(true);
  });

  it("refuses to gate a host that has no SSL certificate yet", async () => {
    const host = makeHost({ id: 12, certificate_id: 0 });
    await expect(npm.setHostMtls(host, "on")).rejects.toThrow(
      /no SSL certificate/,
    );
  });
});

describe("npm.deleteProxyHost", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    mockHosts = [];
    requests.length = 0;
  });

  it("deletes the host on NPM's own route", async () => {
    installMockFetch();
    mockHosts = [makeHost({ id: 42 })];

    await npm.deleteProxyHost(42);

    expect(exactCount("/api/nginx/proxy-hosts/42", "DELETE")).toBe(1);
    expect(mockHosts).toEqual([]);
  });

  it("reports what NPM said when there is no such host", async () => {
    installMockFetch();

    await expect(npm.deleteProxyHost(42)).rejects.toThrow(/HTTP 404/);
  });
});

describe("npm re-login on 401 and 403", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    mockHosts = [];
    requests.length = 0;
    failPlan = null;
    tokenFailuresLeft = 0;
    tokenFailStatus = 403;
  });

  it("logs in again after a 403, then repeats the call once", async () => {
    installMockFetch();
    mockHosts = [makeHost({ id: 5 })];
    // Warm the cached token first, so the counts below are exact.
    await npm.listProxyHosts();
    requests.length = 0;

    failPlan = { path: "/api/nginx/proxy-hosts", status: 403, times: 1 };
    const hosts = await npm.listProxyHosts();

    // The caller got the hosts: the 403 never reached it.
    expect(hosts).toEqual(mockHosts);
    expect(callCount("/api/tokens", "POST")).toBe(1);
    expect(exactCount("/api/nginx/proxy-hosts", "GET")).toBe(2);
  });

  it("logs in again after a 401 as well", async () => {
    installMockFetch();
    mockHosts = [makeHost({ id: 6 })];
    await npm.listProxyHosts();
    requests.length = 0;

    failPlan = { path: "/api/nginx/proxy-hosts", status: 401, times: 1 };
    const hosts = await npm.listProxyHosts();

    expect(hosts).toEqual(mockHosts);
    expect(callCount("/api/tokens", "POST")).toBe(1);
    expect(exactCount("/api/nginx/proxy-hosts", "GET")).toBe(2);
  });

  it("gives up after one retry when the refusal does not clear", async () => {
    installMockFetch();
    mockHosts = [makeHost({ id: 8 })];
    await npm.listProxyHosts();
    requests.length = 0;

    failPlan = { path: "/api/nginx/proxy-hosts", status: 403, times: 99 };
    await expect(npm.listProxyHosts()).rejects.toThrow(
      /NPM check failed: GET \/nginx\/proxy-hosts after a fresh login \(first attempt returned HTTP 403\) \(HTTP 403\)/,
    );

    // One fresh login and exactly two attempts: the retry never loops.
    expect(callCount("/api/tokens", "POST")).toBe(1);
    expect(exactCount("/api/nginx/proxy-hosts", "GET")).toBe(2);
  });

  it("reports the login check when the fresh login fails", async () => {
    installMockFetch();
    mockHosts = [makeHost({ id: 9 })];
    await npm.listProxyHosts();
    requests.length = 0;

    failPlan = { path: "/api/nginx/proxy-hosts", status: 403, times: 1 };
    tokenFailuresLeft = 1;
    await expect(npm.listProxyHosts()).rejects.toThrow(
      /NPM login check failed after HTTP 403 on GET \/nginx\/proxy-hosts/,
    );

    // It does not send the request again with no valid token.
    expect(callCount("/api/tokens", "POST")).toBe(1);
    expect(exactCount("/api/nginx/proxy-hosts", "GET")).toBe(1);
  });
});
