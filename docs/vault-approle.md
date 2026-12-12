# Cerulean Vault — AppRole per product, no root token at rest

The store at `192.168.1.71` (container `cerulean-vault`, KV v2 at `cerulean/`) used to keep its root
token in `/vault/init/init.json`, next to the unseal key, inside the one container that holds every
product's secrets. That file was the single most valuable thing on the host: read it and you owned
every product's data.

What replaced it:

- **One AppRole per product.** Each product logs in with its own `role_id` and `secret_id` and gets a
  one-hour token (four-hour maximum) scoped to `cerulean/data/<product>` and its metadata. It cannot
  read a sibling's secrets — verified: the `kairo` role reads `cerulean/kairo` and is denied on
  `cerulean/olympus`.
- **No root token exists.** It was revoked on 2026-11-30 and removed from `init.json`. The entrypoint
  boots without one: it unseals from the unseal key and skips provisioning, because on an existing
  store every provisioning step is already done.
- **Unseal key** stays in `init.json` (needed on every restart) with mode 600, and a copy is at
  `/root/.vault-unseal` on the proxy (mode 600).

## Credentials on disk

```
/usr/src/projects/complete/1-primary/cerulean/data/vault/approle/<product>.env   # 0600, root
```

Each file holds `VAULT_ADDR`, `VAULT_ROLE_ID` and `VAULT_SECRET_ID`. A product reads it and calls:

```sh
TOKEN=$(vault write -field=token auth/approle/login \
  role_id="$VAULT_ROLE_ID" secret_id="$VAULT_SECRET_ID")
```

## Re-provisioning an AppRole

```sh
A=/usr/src/projects/complete/1-primary/cerulean/data/vault/approle
# Requires an admin token: see "A root token for a change window" below.
docker run --rm --network cerulean_default \
  -v "$A:/vault/approle" -v /root/approle-setup.sh:/approle-setup.sh:ro \
  -e VAULT_ADDR=http://cerulean-vault:8200 -e VAULT_TOKEN=<admin-token> \
  --entrypoint sh hashicorp/vault:1.17 /approle-setup.sh
```

Idempotent: existing policies are left alone; each run writes a new `secret_id` and rewrites the
product's `.env`. The previous `secret_id` keeps working until it is destroyed — list it with
`vault list auth/approle/role/<product>/secret-id` and destroy it by accessor once the product has
picked up the new file.

Changing a product to AppRole is a two-step switch: issue the credentials (above), deploy the product
reading them, then destroy its old static token in `/vault/token/<product>.token`. `ontrak` and `onyx`
completed that switch on 2026-12-01 and now refresh from `vault-approle-token@<product>.timer` on their
guests.

The nine static tokens no product read (atlas, blueprint, capstone, monarch, oasis, olympus, openmaic,
regcache, zeus) were revoked and their files deleted the same day, and `VAULT_PRODUCT_TOKENS` no longer
names them, so a container recreation cannot mint them again. `signara`'s followed on the same day:
the app never read it (`VAULT_TOKEN_FILE` names a path the container does not mount) and the
AppRole credentials it will use already exist. Three product tokens remain - `distro`, `genesis`
and `magnate` - each still read by its product.

## A root token for a change window

None exists, by design. Generate one when a change actually needs it, use it, revoke it:

```sh
docker exec -it cerulean-vault sh -c 'VAULT_ADDR=http://127.0.0.1:8200 vault operator generate-root -init'
# note the nonce and OTP
docker exec -it cerulean-vault sh -c 'VAULT_ADDR=http://127.0.0.1:8200 vault operator generate-root \
  -nonce=<nonce>'
# enter the unseal key from /root/.vault-unseal when prompted
docker exec -it cerulean-vault sh -c 'VAULT_ADDR=http://127.0.0.1:8200 vault operator generate-root \
  -decode=<encoded-token> -otp=<otp>'
# use the token, then:
docker exec -e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN=<token> cerulean-vault vault token revoke -self
```

Do not write it back into `init.json`.

## If the vault will not start

The entrypoint logs `no admin token: unsealing and renewing only, provisioning steps are skipped` on a
normal start. That line is expected. A start that fails now needs an admin token only because
something is genuinely missing — a wiped mount, a deleted policy or token file — and says so; generate
one as above rather than restoring a root token to disk.
