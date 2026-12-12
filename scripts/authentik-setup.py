#!/usr/bin/env python3
"""authentik-setup.py — provision OIDC providers in Authentik.

Creates (or updates) an OIDC provider and application in Authentik so that an
app can sign users in via the authorization-code flow. Idempotent: run it any
time after .env changes.

Usage:
    python3 scripts/authentik-setup.py            # the Cerulean app (default)
    python3 scripts/authentik-setup.py <slug>     # any other app, e.g. dograh

Reads .env (repo root) when run standalone, or the environment when run from
setup.sh.

Required (in .env):
    AUTHENTIK_API_URL          Authentik instance, e.g. http://localhost:9000
                               (defaults to AUTHENTIK_ISSUER_URL)
    AUTHENTIK_BOOTSTRAP_TOKEN  Authentik bootstrap API token (Bearer auth; the
                               admin-login endpoint was removed in Authentik
                               2024.12, so provisioning uses the bootstrap
                               token instead of AUTHENTIK_ADMIN_PASSWORD)
    AUTHENTIK_ADMIN_USER       Authentik admin username (default: akadmin)
    AUTHENTIK_ADMIN_PASSWORD   Authentik admin password (kept for docs)
    AUTHENTIK_CLIENT_ID        desired OIDC client id (default: cerulean)
    AUTHENTIK_CLIENT_SECRET    OIDC client secret (generate one)
    AUTHENTIK_REDIRECT_URI     Cerulean's OIDC callback URL

Optional:
    AUTHENTIK_APP_SLUG         application slug (default: cerulean)
    TENANT_PLATFORM_GROUP      Authentik group whose members are platform
                               admins (default: cerulean-platform). Created if
                               it does not exist, so an administrator can
                               always reach the tenant bootstrap.

Other apps (given as the CLI slug, e.g. ``dograh``) read the same settings
from ``AUTHENTIK_<SLUG-UPPER>_*`` variables instead — per app:

    AUTHENTIK_<SLUG>_CLIENT_ID        desired OIDC client id (default: slug)
    AUTHENTIK_<SLUG>_CLIENT_SECRET    OIDC client secret (generate one)
    AUTHENTIK_<SLUG>_REDIRECT_URI     the app's OIDC callback URL (required)
    AUTHENTIK_<SLUG>_APP_NAME         display name (default: capitalized slug)
    AUTHENTIK_<SLUG>_GROUPS           group names the app authorizes on — e.g.
                                      OnTrak's `range-instructors` — created if
                                      they do not exist (space/comma separated)

Every provider shares the 'groups' scope mapping, so any app can authorize on
Authentik group membership the same way Cerulean does.
"""

import json
import os
import re
import sqlite3
import sys
import urllib.error
import urllib.parse
import urllib.request


# ── .env + environment helpers ──────────────────────────────────────────────
def env(key, default=""):
    return os.environ.get(key, default)


def load_env_file(path):
    if not os.path.isfile(path):
        return
    with open(path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith("["):
                continue
            if "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip().strip("\"'")
            if key and key not in os.environ:
                os.environ[key] = value


# ── Authentik API client ────────────────────────────────────────────────────
class Authentik:
    def __init__(self, base_url, token):
        self.base_url = base_url.rstrip("/")
        self.token = token

    def _request(self, method, path, body=None):
        url = f"{self.base_url}/api/v3{path}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if self.token:
            req.add_header("Authorization", f"Bearer {self.token}")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read().decode()
                return resp.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as err:
            detail = err.read().decode(errors="replace") if err.fp else ""
            return err.code, (json.loads(detail) if detail else {})

    def list(self, path):
        _, data = self._request("GET", path)
        if not data:
            return []
        return data.get("results", data if isinstance(data, list) else [])

    def create(self, path, body):
        status, data = self._request("POST", path, body)
        if status not in (200, 201):
            raise RuntimeError(f"Authentik POST {path} failed (HTTP {status}): {json.dumps(data)}")
        return data

    def update(self, path, body):
        status, data = self._request("PUT", path, body)
        if status not in (200, 204):
            raise RuntimeError(f"Authentik PUT {path} failed (HTTP {status}): {json.dumps(data)}")
        return data


def ensure_group(ak, name, *, label="group"):
    """Create a group if one of that name does not already exist.

    Idempotent, like the rest of this script. Authentik dropped group slugs in
    2025.x, so the name *is* the identity and the only thing to match on.
    Returns whether it created one.
    """
    name = (name or "").strip()
    if not name:
        return False
    if ak.list(f"/core/groups/?name={urllib.parse.quote(name)}"):
        print(f"  ✓ {label} '{name}' exists")
        return False
    ak.create("/core/groups/", {"name": name, "is_superuser": False})
    print(f"  ✓ created {label} '{name}'")
    return True


def known_tenant_slugs():
    """Tenant slugs from the local Cerulean database (read-only, best-effort).

    Every tenant needs a matching Authentik group: the tenant slug is matched
    against the caller's `groups` claim, so without the group nobody but a
    platform admin can sign in.
    """
    env_path = os.environ.get("CERULEAN_DB_PATH")
    here = os.path.dirname(os.path.abspath(__file__))
    db_path = env_path or os.path.join(here, "..", "data", "cerulean.db")
    if not os.path.isfile(db_path):
        return []
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            rows = con.execute("SELECT slug FROM tenants").fetchall()
        finally:
            con.close()
    except sqlite3.Error as err:
        print(f"  ! could not read tenants from {db_path}: {err}", file=sys.stderr)
        return []
    return sorted({str(row[0]).strip() for row in rows if row and row[0]})


def login(base_url, username, password):
    body = json.dumps({"username": username, "password": password}).encode()
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}/api/v3/core/auth/admin/",
        data=body,
        method="POST",
    )
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode())
    except urllib.error.HTTPError as err:
        detail = err.read().decode(errors="replace") if err.fp else ""
        raise RuntimeError(
            f"Authentik admin login failed (HTTP {err.code}): {detail} — "
            "check AUTHENTIK_ADMIN_USER/AUTHENTIK_ADMIN_PASSWORD"
        ) from err
    token = data.get("token")
    if not token:
        raise RuntimeError("Authentik returned no admin token")
    return token


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    for path in (os.path.join(here, "..", ".env"), ".env"):
        load_env_file(path)

    # First positional arg selects the app: none = cerulean (back-compat).
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    app_slug = (args[0] if args else env("AUTHENTIK_APP_SLUG", "cerulean")).strip().lower()

    # The Cerulean app keeps its unprefixed variable names; every other app
    # reads AUTHENTIK_<SLUG-UPPER>_* so several apps can coexist in one .env.
    prefix = "" if app_slug == "cerulean" else f"AUTHENTIK_{app_slug.upper()}_"
    env_for = lambda key, default="": env(f"{prefix}{key}", default)

    issuer = env("AUTHENTIK_ISSUER_URL")
    api_url = env("AUTHENTIK_API_URL", issuer).rstrip("/")
    admin_user = env("AUTHENTIK_ADMIN_USER", "akadmin")
    admin_password = env("AUTHENTIK_ADMIN_PASSWORD")
    bootstrap_token = env("AUTHENTIK_BOOTSTRAP_TOKEN")
    client_id = env_for("CLIENT_ID", app_slug)
    client_secret = env_for("CLIENT_SECRET")
    redirect_uri = env_for("REDIRECT_URI")
    # Comma-separated REDIRECT_URI registers several callbacks — apps served
    # from more than one origin (e.g. zeus's apex/app/api/portal) derive the
    # redirect from the request origin, so the provider must accept each.
    redirect_uris = [
        {"matching_mode": "strict", "url": u.strip()}
        for u in redirect_uri.split(",")
        if u.strip()
    ]

    missing = [k for k, v in [
        ("AUTHENTIK_ISSUER_URL", api_url),
        ("AUTHENTIK_BOOTSTRAP_TOKEN", bootstrap_token),
        (f"{prefix}CLIENT_SECRET", client_secret),
        (f"{prefix}REDIRECT_URI", redirect_uri),
    ] if not v]
    if missing:
        print(f"Authentik is not fully configured — missing: {', '.join(missing)}", file=sys.stderr)
        return 2

    print(f"Authentik: {api_url}")
    print(f"App: {app_slug}   Client: {client_id}   Redirect URI: {redirect_uri}")

    # Authentik 2024.12 removed the POST /api/v3/core/auth/admin/ endpoint, so
    # authenticate with the bootstrap API token instead of an admin password.
    ak = Authentik(api_url, bootstrap_token)

    # Authorization flow used by the provider (built-in "implicit consent" flow).
    flows = ak.list("/flows/instances/?ordering=-pk")
    auth_flow = next(
        (f for f in flows if f.get("slug") == "default-provider-authorization-implicit-consent"),
        flows[0] if flows else None,
    )
    if not auth_flow:
        print("No authorization flow found in Authentik — create one first.", file=sys.stderr)
        return 1
    auth_flow_pk = auth_flow["pk"]

    # Invalidation flow is required in Authentik 2024.12.
    invalidation_flow = next(
        (f for f in ak.list("/flows/instances/?slug=default-provider-invalidation-flow") if f.get("slug")),
        None,
    )
    if not invalidation_flow:
        print("No default-provider-invalidation-flow found in Authentik.", file=sys.stderr)
        return 1

    # Find the existing provider (by client_id) or create it.
    providers = ak.list(f"/providers/oauth2/?client_id={urllib.parse.quote(client_id)}")
    provider = providers[0] if providers else None

    # ── Scope mappings ──────────────────────────────────────────────────
    # Cerulean resolves the caller's tenant from the `groups` claim and treats
    # Authentik superusers as platform admins via `is_superuser`, so the
    # provider must include a mapping that emits both. PIN them explicitly:
    # tenant resolution must not depend on Authentik's default `profile`
    # mapping happening to include `groups`.
    platform_group = env("TENANT_PLATFORM_GROUP", "cerulean-platform")
    groups_mapping_name = "Innotel OAuth Mapping: OpenID 'groups'"
    groups_mapping_expr = (
        "return {\n"
        '    "groups": [g.name for g in user.ak_groups.all()],\n'
        '    "is_superuser": user.is_superuser,\n'
        "}"
    )
    scope_mappings = {
        m.get("name"): m
        for m in ak.list("/propertymappings/provider/scope/?page_size=100")
    }
    mapping_pks: set[str] = set()
    groups_mapping = scope_mappings.get(groups_mapping_name)
    groups_mapping_body = {
        "name": groups_mapping_name,
        "scope_name": "groups",
        "description": "Group names of the user, plus the Authentik superuser flag",
        "expression": groups_mapping_expr,
    }
    if groups_mapping:
        ak.update(
            f"/propertymappings/provider/scope/{groups_mapping['pk']}/",
            groups_mapping_body,
        )
        mapping_pks.add(groups_mapping["pk"])
        print(f"  ✓ updated scope mapping '{groups_mapping_name}'")
    else:
        mapping_pks.add(
            ak.create("/propertymappings/provider/scope/", groups_mapping_body)["pk"]
        )
        print(f"  ✓ created scope mapping '{groups_mapping_name}'")
    # ── Standard email mapping ──────────────────────────────────────────────
    # Authentik's DEFAULT email mapping emits `email_verified: False`, and every
    # OIDC relying party (oauth2-proxy, Vault, Grafana) rejects an unverified
    # email — the callback fails with HTTP 500. The platform standard is one
    # mapping that tells the truth: accounts here are created and verified in
    # Authentik, so the email is verified. Pin ours everywhere and never the
    # default, or a provider is left with two `email` mappings and one of them
    # is wrong. `scripts/authentik-conform-providers.py` repairs existing ones.
    email_mapping_name = "Innotel OAuth Mapping: OpenID 'email'"
    email_mapping_expr = (
        "return {\n"
        '    "email": request.user.email,\n'
        '    "email_verified": True,\n'
        "}"
    )
    email_mapping = scope_mappings.get(email_mapping_name)
    email_mapping_body = {
        "name": email_mapping_name,
        "scope_name": "email",
        "description": "Email plus email_verified: true (the default emits False)",
        "expression": email_mapping_expr,
    }
    if email_mapping:
        ak.update(
            f"/propertymappings/provider/scope/{email_mapping['pk']}/",
            email_mapping_body,
        )
        mapping_pks.add(email_mapping["pk"])
        print(f"  ✓ updated scope mapping '{email_mapping_name}'")
    else:
        mapping_pks.add(
            ak.create("/propertymappings/provider/scope/", email_mapping_body)["pk"]
        )
        print(f"  ✓ created scope mapping '{email_mapping_name}'")

    # Keep the standard OpenID scopes and any mapping the provider already had.
    # `email` is deliberately absent: the default is replaced by the mapping
    # above, and pinning both would leave the provider with two `email` claims.
    for default_name in (
        "authentik default OAuth Mapping: OpenID 'openid'",
        "authentik default OAuth Mapping: OpenID 'profile'",
    ):
        if default_name in scope_mappings:
            mapping_pks.add(scope_mappings[default_name]["pk"])
    if provider:
        mapping_pks.update(provider.get("property_mappings") or [])
    # ...but never the default `email` mapping. A provider provisioned before
    # this standard carries it, and carrying it forward is exactly how one scope
    # ended up with two mappings — the default reporting `email_verified: false`
    # beside ours reporting true. Dropping it here is what makes a re-run
    # converge instead of re-pinning the drift.
    default_email_mapping = scope_mappings.get(
        "authentik default OAuth Mapping: OpenID 'email'"
    )
    if default_email_mapping:
        mapping_pks.discard(default_email_mapping["pk"])

    # ── Signing key ────────────────────────────────────────────────────
    # An OAuth2 provider with no signing key emits HS256 id_tokens keyed on
    # the client secret — verifiable by anyone holding that very secret. New
    # providers get a dedicated RSA key pair so tokens are RS256 and can be
    # verified against the published JWKS. The Cerulean app predates this and
    # is left as-is unless AUTHENTIK_CERULEAN_SIGNING_KEY_NAME is set.
    signing_key_name = env_for(
        "SIGNING_KEY_NAME", "" if app_slug == "cerulean" else f"{app_slug}-signing-key"
    )
    signing_key_pk = None
    if signing_key_name:
        keys = ak.list("/crypto/certificatekeypairs/?page_size=100")
        key = next((k for k in keys if k.get("name") == signing_key_name), None)
        if key:
            signing_key_pk = key["pk"]
            print(f"  ✓ signing key '{signing_key_name}' exists")
        else:
            # The generate action names the resulting pair after common_name
            # and ignores `name`, so pass the desired name as common_name too
            # — otherwise the key can't be found again by name on re-runs.
            created_key = ak.create("/crypto/certificatekeypairs/generate/", {
                "name": signing_key_name,
                "common_name": signing_key_name,
                "key_type": "RSA",
                "key_size": 4096,
                "validity_days": 3650,
            })
            signing_key_pk = created_key["pk"]
            print(f"  ✓ generated RSA signing key '{signing_key_name}'")

    provider_body = {
        "name": env_for("APP_NAME", app_slug.capitalize()),
        "authorization_flow": auth_flow_pk,
        "invalidation_flow": invalidation_flow["pk"],
        "client_type": "confidential",
        "client_id": client_id,
        "client_secret": client_secret,
        # An empty grant_types list authorizes NO grant at all — the authorize
        # endpoint rejects every request with invalid_request.
        "grant_types": ["authorization_code", "refresh_token"],
        "redirect_uris": redirect_uris,
        "sub_mode": "hashed_user_id",
        # `per_provider`, always. Authentik's `global` mode publishes the bare
        # base as `iss`, and every relying party on this platform is configured
        # with the app-scoped issuer — so a provider on `global` refuses every
        # token it issues and the browser sees HTTP 500 at the callback. This
        # line being `global` is how ten providers drifted out of the standard
        # and took the estate's sign-in down on 2026-09-18; the reasoning is in
        # ips/docs/sign-in-posture.md, and
        # `scripts/authentik-conform-providers.py` repairs what it wrote.
        "issuer_mode": "per_provider",
        "include_claims_in_id_token": True,
        "property_mappings": sorted(mapping_pks),
    }
    # Never clear a key that exists only on the provider: if this run did not
    # select one, keep whatever the provider already has.
    if not signing_key_pk and provider:
        signing_key_pk = provider.get("signing_key")
    if signing_key_pk:
        provider_body["signing_key"] = signing_key_pk
    if provider:
        ak.update(f"/providers/oauth2/{provider['pk']}/", provider_body)
        provider_pk = provider["pk"]
        print(f"  ✓ updated OIDC provider (pk {provider_pk}) with {len(redirect_uris)} redirect(s)")
    else:
        created = ak.create("/providers/oauth2/", provider_body)
        provider_pk = created["pk"]
        print(f"  ✓ created OIDC provider (pk {provider_pk})")

    # Ensure the application is bound to the provider (URL key is the slug).
    #
    # NOTE: two Authentik behaviours bite here.
    #   1. /core/applications/ IGNORES a `slug=` filter, so filtering happens
    #      below. Treating a non-empty response as "this app exists" made
    #      provisioning a NEW app fail with 404 on PUT.
    #   2. Without superuser_full_list=true the list is filtered by the token
    #      user's policies, so the app being provisioned may simply be absent
    #      from it — and the script would try to create an existing app.
    apps = ak.list("/core/applications/?superuser_full_list=true")
    existing = next((a for a in apps if a.get("slug") == app_slug), None)
    app_body = {"name": env_for("APP_NAME", app_slug.capitalize()), "slug": app_slug, "provider": provider_pk}
    if existing:
        ak.update(f"/core/applications/{app_slug}/", app_body)
        print(f"  ✓ updated application '{app_slug}'")
    else:
        try:
            ak.create("/core/applications/", app_body)
            print(f"  ✓ created application '{app_slug}'")
        except RuntimeError as error:
            # A third Authentik behaviour, found while adding G0DM0D3: the list
            # above can still omit an app this token's policies filter out, so a
            # create that answers "already exists" means the app is real and
            # unlisted. Read it by slug and update it, instead of failing a
            # provision whose only remaining work was already done.
            if "already exists" not in str(error):
                raise
            ak.update(f"/core/applications/{app_slug}/", app_body)
            print(f"  ✓ updated application '{app_slug}' (absent from the filtered list)")

    # ── Platform-admin group ────────────────────────────────────────────
    # Tenant slugs are Authentik group names (Authentik dropped group slugs in
    # 2025.x) and platform admins are the members of this group; make sure it
    # exists so the tenant bootstrap is never locked out.
    ensure_group(ak, platform_group, label="platform group")

    # ── Tenant groups ───────────────────────────────────────────────────
    # One group per tenant; the group name is the tenant's stable identity.
    for slug in known_tenant_slugs():
        ensure_group(ak, slug, label="tenant group")

    # ── Paid-tier groups ────────────────────────────────────────────────
    # Revenue flow: Magnate's Stripe webhook adds members on checkout and
    # removes them on cancellation, so every consumer gate that checks the
    # `groups` claim (Distro entitlements, Olympus quotas, Jellyfin LDAP)
    # follows billing with no per-service wiring. Names come from
    # PAID_GROUPS (space/comma separated); the plain group is always made,
    # per-tier groups are only created when listed.
    paid_env = env("PAID_GROUPS", "paid_users paid_pro")
    paid_groups = [g for g in re.split(r"[\s,]+", paid_env) if g]
    for group_name in paid_groups:
        ensure_group(ak, group_name, label="paid group")

    # ── App groups ──────────────────────────────────────────────────────
    # An app does not only authenticate: it may decide *what* a signed-in
    # account may do from Authentik group membership, re-read on every sign-in.
    # OnTrak promotes the members of its instructor group and can gate a whole
    # range to one cohort, so the group has to exist before anyone can be put in
    # it — provisioning the provider and leaving the group for someone to make
    # by hand is how an app ends up with a role that cannot be granted.
    # `AUTHENTIK_<SLUG>_GROUPS` is a space/comma separated list of names.
    app_groups = [g for g in re.split(r"[\s,]+", env_for("GROUPS", "")) if g]
    for group_name in app_groups:
        ensure_group(ak, group_name, label="app group")

    app_name = env_for("APP_NAME", app_slug.capitalize())
    print()
    print("Done. Sign in to Authentik once as an admin, then open")
    print(f"  {redirect_uri}")
    if app_slug == "cerulean":
        print("— the Cerulean login page now offers 'Sign in with Authentik'.")
    print()
    print("Users/groups are managed in Authentik; the provider is "
          f"'{app_name}'.")
    print(f"Add tenant administrators to '{platform_group}' to make them platform admins.")
    print(f"Paid subscribers are managed by Magnate's billing webhook in: {' '.join(paid_groups)}.")
    if app_groups:
        print(f"{app_name} authorizes on the group(s): {' '.join(app_groups)} — add members there.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
