# External development IdP

A Keycloak with one realm (`nemesis-dev`) to develop and test Nemesis' single sign-on against. It is a separate
Compose project: Nemesis starts and runs the same without it. Development only: plain HTTP, Keycloak's development
mode, and users whose password is in this file.

## Start it

Add `127.0.0.1 idp.nemesis.test` to the hosts file of the machine the browser runs on. From this directory:

```bash
read -rsp 'Development Keycloak admin password: ' KC_BOOTSTRAP_ADMIN_PASSWORD
export KC_BOOTSTRAP_ADMIN_PASSWORD
docker compose --env-file /dev/null up -d
```

Keycloak imports the realm on the first start (`nemesis-dev-realm.json`) and keeps it in the `data` volume, so a
change to the JSON only applies to a new volume (`docker compose --env-file /dev/null down -v`, then start again).
The admin console is at `http://idp.nemesis.test:8180` (user `admin`).

## What the realm has

- Issuer: `http://idp.nemesis.test:8180/realms/nemesis-dev`
- Client: `nemesis`, a public client (no secret) that must use PKCE (S256). Its redirect URI is
  `https://localhost:7443/api/auth/oidc/callback`, Nemesis' callback at the default `NEMESIS_URL`. Change it in the
  admin console (or the JSON) when Nemesis is served at another URL.
- The ID token carries a `groups` claim with the names of the user's groups.
- Users, all with the password `nemesis-dev-only`:

| User | Group | Role with `compose.dev-idp.yaml` |
|---|---|---|
| `dev-operator` | `nemesis-operators` | Operator |
| `dev-manager` | `nemesis-managers` | Manager |
| `dev-admin` | `nemesis-admins` | Admin |
| `dev-outsider` | none | none (signs in, but may do nothing) |

## Use it from Nemesis

Nemesis reaches an identity provider through its egress proxy, which refuses private addresses, and this one is a
container on the same host. `compose.dev-idp.yaml` (at the repository root) attaches web-api to this project's network
instead, and sets the `OIDC_*` settings for this realm. Add it to the development environment's Compose files, with
this IdP already running (its network must exist):

```bash
COMPOSE_FILE=compose.yaml:compose.override.yaml:compose.dev-idp.yaml nemesis start dev
```

Then open `https://localhost:7443/` and choose "Sign in with Keycloak (dev)". The same variable is needed for later
`start`, `stop` and `clean` commands while the file is in use.

## Check it

```bash
curl -fsS http://idp.nemesis.test:8180/realms/nemesis-dev/.well-known/openid-configuration
uv run --with requests python smoke_test.py
```

`smoke_test.py` checks discovery, that only the registered callback is accepted, and that a signed-in user's ID token
has the `groups` claim. Without the hosts entry, set `DEV_IDP_TEST_URL=http://127.0.0.1:8180/realms/nemesis-dev`.

## Stop it

`docker compose --env-file /dev/null down` (add `-v` to delete the realm and its users too).
