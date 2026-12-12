import { describe, expect, it } from "vitest";
import { expiryStamp, expiresWithin, toIsoExpiry } from "../src/dates";

describe("certificate expiry dates", () => {
  it("parses the ACME chain's RFC 1123 text", () => {
    expect(expiryStamp("Jan 22 00:22:59 2027 GMT")).toBe(Date.UTC(2027, 0, 22, 0, 22, 59));
  });

  it("parses our own ISO timestamps", () => {
    expect(expiryStamp("2026-12-14T06:53:03.000Z")).toBe(Date.UTC(2026, 11, 14, 6, 53, 3));
  });

  it("stores ISO so a text comparison in SQLite works again", () => {
    // The old failure: "Jan 22 …" sorts after "2027-…" as a string, so a
    // `expires_at < cutoff` filter never matched an ACME-issued row.
    expect(toIsoExpiry("Jan 22 00:22:59 2027 GMT")).toBe("2027-01-22T00:22:59.000Z");
    expect(toIsoExpiry("2026-12-14T06:53:03.000Z")).toBe("2026-12-14T06:53:03.000Z");
  });

  it("keeps unparseable values instead of inventing a date", () => {
    expect(toIsoExpiry("not a date")).toBe("not a date");
    expect(expiresWithin("not a date", 30)).toBe(false);
    expect(expiresWithin(null, 30)).toBe(false);
  });

  it("honours the renewal window", () => {
    const now = Date.UTC(2026, 9, 24);
    expect(expiresWithin("2026-11-10T00:00:00.000Z", 30, now)).toBe(true);
    expect(expiresWithin("2026-12-01T00:00:00.000Z", 30, now)).toBe(false);
    // An ACME-format date inside the same window must also be selected.
    expect(expiresWithin("Nov 10 00:00:00 2026 GMT", 30, now)).toBe(true);
  });
});
