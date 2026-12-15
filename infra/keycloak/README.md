# External development IdP

A Keycloak with one realm (`nemesis-dev`) to develop and test Nemesis' single sign-on against. It is a separate
Compose project: Nemesis starts and runs the same without it. Development only: plain HTTP, Keycloak's development
mode, and users whose password is in this file.

## Start it

Add `127.0.0.1 idp.nemesis.test` to the hosts file of the machine the browser runs on. From this directory:

```bash
printf 'Development Keycloak admin password: '; read -rs KC_BOOTSTRAP_ADMIN_PASSWORD; echo  # bash and zsh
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
- Access tokens carry the audience `nemesis-api` (and not `nemesis`), so Nemesis can accept them as API credentials
  and tell them from ID tokens. They last five minutes, Keycloak's default.
- Users, all with the password `nemesis-dev-only`:

| User | Group |
|---|---|
| `dev-operator` | `nemesis-operators` |
| `dev-manager` | `nemesis-managers` |
| `dev-admin` | `nemesis-admins` |
| `dev-outsider` | none |

The provider gives no roles. With `compose.dev-idp.yaml` everyone it signs in is granted Operator at their first
sign-in (`OIDC_DEFAULT_ROLE`); more comes from grants in Nemesis, of system roles (Admin, Pm, ...) and of project
roles (Lead, Operator, ...), to the account or to a Nemesis group that follows one of the realm's groups.

## Use it from Nemesis

Nemesis reaches an identity provider through its egress proxy, which refuses private addresses, and this one is a
container on the same host. `compose.dev-idp.yaml` (at the repository root) attaches web-api to this project's network
instead, and sets the `OIDC_*` settings for this realm: the issuer and client, `OIDC_DEFAULT_ROLE=Operator`, and
`OIDC_ACCEPT_ACCESS_TOKENS=true`. Add it to the development environment's Compose files, with this IdP
already running (its network must exist):

```bash
COMPOSE_FILE=compose.yaml:compose.override.yaml:compose.dev-idp.yaml nemesis start dev
```

The same variable is needed for later `start`, `stop` and `clean` commands while the file is in use. Settings the
file does not set (`OIDC_REQUIRED_GROUP`, `OIDC_AUTO_PROVISION`, `OIDC_API_AUDIENCE`, ...) come from `.env` or
`nemesis.toml` as usual; restart web-api after changing one.

## Scenarios

Each one says what to do and what you should see. The first needs only this IdP; the others need Nemesis started as
above. `dev_token.py` signs a development user in without a browser and prints a token; without the hosts entry, set
`DEV_IDP_TEST_URL=http://127.0.0.1:8180/realms/nemesis-dev` for it and for `smoke_test.py`.

### 1. The realm alone

```bash
curl -fsS http://idp.nemesis.test:8180/realms/nemesis-dev/.well-known/openid-configuration
uv run --with requests python smoke_test.py
```

`smoke_test.py` checks discovery, that only the registered callback is accepted, that each user's ID token lists
their groups, and that access tokens are for `nemesis-api` while ID tokens are for `nemesis`. To look at a user's
tokens yourself: `uv run --with requests python dev_token.py dev-manager --claims`.

### Creating the accounts without a browser

Nemesis creates a user's account at their first single sign-on, so after a database reset none of the development
users has one. To create them all without a browser (development only, for the throwaway users above):

```bash
uv run --no-project --with requests python dev_signin.py            # or name users: dev_signin.py dev-admin
```

It walks the same redirects a browser does (Nemesis' sign-in start, Keycloak's login form, Nemesis' callback), then
checks each account with `/api/auth/me` and prints one line per user with their system roles and permission count,
or the step that failed. It exits non-zero if any user failed. Certificate
verification is off for `https://localhost:7443` only.

### 2. Signing in

1. Open `https://localhost:7443/`. The sign-in page offers "Sign in with Keycloak (dev)" next to the password form.
2. Choose it and sign in at Keycloak as `dev-manager` (password above). You come back signed in to Nemesis.
3. Open Settings > Profile: it shows the username, the role Operator, and "Signs in with: single
   sign-on". Under **Settings > Accounts**, an administrator sees the new account; it was created by this first sign-in.

Things to try:

- **Another browser finishes the sign-in.** Copy the Keycloak login URL into a different browser and sign in there:
  Nemesis answers "The sign-in took too long or was started in another browser", because the state cookie is missing.
- **A name that is taken.** Create a local account called `dev-admin` first (signed in as the bootstrap admin), then
  sign in through Keycloak as `dev-admin`: the local account is not linked. The single sign-on user gets another
  username, because users are matched by issuer and subject, never by name or email.
- **Signing out** ends the Nemesis session only. Keycloak still has its own session, so the next "Sign in with
  Keycloak (dev)" goes straight through; sign out at `http://idp.nemesis.test:8180/realms/nemesis-dev/account` to be
  asked for the password again.
- **Only single sign-on.** Set `NEMESIS_LOCAL_LOGIN=false` and restart: the password form is gone and
  `POST /api/auth/login` is refused. Set it back before you lose the admin session; the bootstrap admin signs in with
  a password.

### 3. Groups decide the roles

The realm's groups give roles once Nemesis groups follow them. As the bootstrap admin:

1. Under **Settings > Groups**, create `Admins` following the provider group `nemesis-admins`, and `Managers`
   following `nemesis-managers`.
2. Under **Settings > Global access grants > System**, grant `Admins` the system role Admin and `Managers` Pm.
3. Sign in as each of `dev-operator`, `dev-manager` and `dev-admin` (a private window per user keeps the Keycloak
   sessions apart). Each joins the groups that follow theirs; Settings > Profile shows Operator plus the group's
   role, and the navigation shows only what those roles may use. `dev-outsider` is an Operator only.
4. `dev-operator` is an Operator but sees no files: a system role reaches no project. Create a project under
   **Settings > Projects** and give `dev-operator` the project role Operator there. Grants are always given in
   Nemesis, never by the provider (a Nemesis group that follows a provider group can hold them).
5. Change a group at the provider: in the Keycloak admin console (`http://idp.nemesis.test:8180`, realm `nemesis-dev`,
   **Users > dev-operator > Groups**), leave `nemesis-operators` and join `nemesis-managers`. Nemesis moves the user to
   `Managers` at their next sign-in (or next request with a provider access token that lists the groups), not before.
6. Revoke a grant in Nemesis (**Settings > Global access grants > System**): it applies to the holder's next request. Grants to
   the group, and the group's members, follow at the next sign-in.

Who may sign in at all:

- Set `OIDC_REQUIRED_GROUP=nemesis-admins` and restart web-api. `dev-admin` signs in; the others are sent back to the
  sign-in page with "Your account is not allowed to sign in to Nemesis", and no account is created for them.
- Set `OIDC_AUTO_PROVISION=false` (and the required group back to empty). Users who signed in before still can; a
  development user who never did is refused the same way.
- Disable a single sign-on user under **Settings > Accounts**: their open session stops working at once, and signing
  in again is refused.

### 4. Access tokens from the provider as API credentials

With `OIDC_ACCEPT_ACCESS_TOKENS=true` (set by `compose.dev-idp.yaml`), Nemesis accepts an access token this realm
issued for `nemesis-api` as a bearer token. The user must already exist in Nemesis: sign in as `dev-operator` in a
browser once (scenario 2) before the first step.

```bash
TOKEN=$(uv run --with requests python dev_token.py dev-operator)
curl -ks -H "Authorization: Bearer $TOKEN" https://localhost:7443/api/auth/me
```

The answer names `dev-operator` with their system roles and permissions: who the token is comes from the provider.
The realm puts the `groups` claim in access tokens too, so the user's membership of groups that follow the provider's
is brought in line with it on every request, exactly as at sign-in. Keycloak leaves the claim out for a user in no
group, and a token without it lists no groups: a user removed from their last group leaves every Nemesis group that
follows one. Roles and projects come from Nemesis. The same header works on the other `/api` routes and on
`/hasura/v1/graphql`.

What must be refused, each with HTTP 401:

```bash
# An ID token: it is for the client "nemesis", not for the API
ID_TOKEN=$(uv run --with requests python dev_token.py dev-operator --id-token)
curl -ks -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $ID_TOKEN" https://localhost:7443/api/auth/me

# A user who never signed in to Nemesis (no account is created from an access token)
TOKEN=$(uv run --with requests python dev_token.py dev-outsider)
curl -ks -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $TOKEN" https://localhost:7443/api/auth/me
```

- **An expired token.** Wait more than five minutes (plus Nemesis' one minute of clock tolerance) and repeat the
  first request.
- **A disabled user.** Disable `dev-operator` under **Settings > Accounts** and repeat it with a fresh token.
- **The setting switched off.** Set `OIDC_ACCEPT_ACCESS_TOKENS=false` in `compose.dev-idp.yaml`, restart web-api, and
  repeat it: sign-in through the browser still works, the token no longer does.
- **Another audience.** Set `OIDC_API_AUDIENCE=some-other-api` and restart: the realm's tokens are for `nemesis-api`,
  so they are refused. Nemesis refuses to start with the audience set to the client ID (`nemesis`), which would make
  ID tokens acceptable.

A changed project assignment applies to the very next request made with a token already issued, since projects
are not read from the token. Group memberships follow the token's groups.

## Stop it

`docker compose --env-file /dev/null down` (add `-v` to delete the realm and its users too). In a new shell, set
`KC_BOOTSTRAP_ADMIN_PASSWORD` to any value first: Compose needs it to read the file, even to stop.
