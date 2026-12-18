# NPM provisioning: a 403 "Permission Denied" is usually a token fault, not a permission fault

Date: 2026-12-11. Edge host: i4 (192.168.1.54), container `npm-edge` (`innotel/npm-edge:2.17.1`).

## What Cerulean does

`server/src/services/npm.ts` calls the NPM admin API at `NPM_API_URL` (`http://192.168.1.54:81`) with the service account `admin@innotel.us`.

1. `POST /api/tokens {identity, secret}` returns `{token, expires}`.
2. Every other call sends `Authorization: Bearer <token>`.

The token is an RS256 JWT and carries:

- `scope: ["user"]`
- `attrs: {id: 1}` (the user id)
- a lifetime of 86400 seconds (one day)

The password is in `.env` as `NPM_PASSWORD` and `NPM_ADMIN_PASSWORD`, and in Vault at `cerulean/estate/npm`.

## The trap

The NPM API answers `403 {"error":{"code":403,"message":"Permission Denied"}}` for three different faults. The answer and the log line look almost the same, so the message names no cause:

| Fault | Answer | Log line in `docker logs npm-edge` |
| --- | --- | --- |
| no `Authorization` header, or an empty `Bearer ` | 403 Permission Denied | `proxy_hosts:list undefined Permission Denied` |
| token `scope` has no `user`, for example `["admin"]` | 403 Permission Denied | `proxy_hosts:list undefined validation failed` |
| password grant refused (request came from the edge or from loopback) | 403 Permission Denied | none |

NPM never answers 401 for a missing token. A wrong password is `400 Invalid email or password`, not 403.

Why `["admin"]` fails: `lib/access/roles.json` defines the role `admin` as "scope contains `user`" plus "roles contains `admin`". A token made by hand with `Token.create({attrs:{id:1}, scope:["admin"]})` passes the signature check and then fails this test on every route. A login token always carries `["user"]`, so a real login never hits this. Only hand-made tokens do.

Why loopback fails: `lib/sso.js` refuses the password grant for a request that came from the edge. The image's own nginx reaches the API over loopback, and loopback counts as the edge. So `POST /api/tokens` from `127.0.0.1` gives 403. The login must come from another address, such as the Cerulean host. `AUTH_SERVICE_ACCOUNTS` on `npm-edge` lists the accounts that may use the password grant.

## What was NOT the cause on 2026-12-11

The account data was correct the whole day:

```
select id,email,roles,modified_on from user;
  -> 1  admin@innotel.us  ["admin"]  2026-09-15 01:14:00
select id,user_id,visibility,proxy_hosts from user_permission;
  -> 1  1  all  manage   2026-09-15 01:14:01
```

`modified_on` equals `created_on` on all three users, and the `user_permission` row is from September. No role and no permission row changed that day. Restoring roles or permissions fixes nothing, so do not start there.

The 403s in the log came from calls that carried no token, and from a token made with a wrong scope. They stopped when a fresh login with the correct password minted a valid token. Nothing in the database changed.

## Why it broke silently and stayed broken

`getToken()` keeps the token in memory for 20 hours and does not retry. When a call comes back 403, the client keeps the cached token, and every later call fails the same way. A restart of `cerulean` clears it and the next call logs in again. This hides the real fault: the operator reads `NPM GET /nginx/proxy-hosts failed (HTTP 403): Permission Denied` and cannot tell which of the three faults it was.

Fixed on 2026-12-18: `npm.ts` drops the cached token and logs in again on a 401 or 403. A failed login reports `NPM login check failed ...` with the request it blocked. A request that still answers 401/403 with a fresh token reports `NPM check failed: METHOD PATH ...` and names both HTTP statuses.

## How to get a token

Run this from a host that is not the edge, for example on .71:

```sh
TOKEN=$(curl -s -X POST http://192.168.1.54:81/api/tokens \
  -H 'Content-Type: application/json' \
  -d '{"identity":"admin@innotel.us","secret":"'"$NPM_PASSWORD"'"}' | jq -r .token)
echo "$TOKEN"
```

Then use it:

```sh
curl -s http://192.168.1.54:81/api/nginx/proxy-hosts \
  -H "Authorization: Bearer $TOKEN" \
  | jq -r '.[] | "\(.id) \(.domain_names[0]) -> \(.forward_host):\(.forward_port)"'
```

The token lasts one day and it is a full admin credential for the proxy. Keep it out of shell history, tickets and chat.

## Check order when provisioning fails

1. **Log in** with the command above. No token means a wrong address or a wrong password. Fix that first; nothing else matters.
2. **Read the scope.** Decode the middle part of the JWT. `scope` must contain `user`.
3. **Read the log.** `docker logs npm-edge --since 15m | grep Access`. The last word says it: `Permission Denied` means the call sent no token; `validation failed` means the token scope was wrong.
4. **Only then** look at `user.roles` and the `user_permission` row.

Vault path and `.env` must hold the same password. Change one, change the other, then restart `cerulean`.
