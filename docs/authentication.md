# Users, Roles and Access

Every request to Nemesis is made as a user. A user signs in with a password or through single sign-on, has one role, and reaches the data of the projects they are assigned to. This page describes how that works and how to set it up.

- [Signing in](#signing-in)
- [Roles and permissions](#roles-and-permissions)
- [Projects](#projects)
- [API tokens and service accounts](#api-tokens-and-service-accounts)
- [Single sign-on](#single-sign-on)
- [Access tokens from the identity provider](#access-tokens-from-the-identity-provider)
- [Agents](#agents)
- [Connectors](#connectors)
- [The operations tools](#the-operations-tools)
- [What is not limited by project](#what-is-not-limited-by-project)

## Signing in

Open Nemesis (`NEMESIS_URL`, by default `https://localhost:7443/`) and sign in with a username and password, or with single sign-on when it is configured.

**The first administrator.** `NEMESIS_USER` (default `nemesis`) and `NEMESIS_PASSWORD` name the first account. The password is generated on the first start; read it from `.env` (or `nemesis config show --secrets`; with Helm, from the `nemesis-secrets` Secret, key `NEMESIS_PASSWORD`). Nemesis rewrites this account from the two settings at every start, as an enabled Admin with that password, so it is always a way back in. Create every other account under **Settings > Accounts**.

**Passwords** are at least 12 characters and stored as Argon2 hashes. After five wrong passwords from one client address, that address is locked out of the account for 30 seconds, and the lock doubles with each further failure up to 15 minutes. The lock applies to that address only, so someone who knows a username can't keep its owner from signing in. After 50 wrong passwords from all addresses together, the account is locked for everyone for 15 minutes, then the count starts again. An administrator who sets a new password clears every lock on the account; re-enabling it clears the account-wide one.

**Sessions.** A sign-in lasts `NEMESIS_SESSION_TTL_HOURS` (default 8). There is no renewal: the user signs in again afterwards. Signing out ends the session at once, and so does disabling the account. Changing your password signs out your other sessions.

**Password sign-in can be turned off.** With single sign-on configured, set `NEMESIS_LOCAL_LOGIN=false` and the server refuses every password sign-in.

A user's role, projects and disabled state are read from the database on every request. A change applies to requests already signed in, including open GraphQL subscriptions. Signing out, a password change or a revoked API token ends REST access at once; an open GraphQL subscription connection is checked only when it opens, and closes within 5 minutes (the web interface reconnects by itself with its current token).

## Roles and permissions

A user has one role. A role is a named set of permissions.

| Permission | Allows |
|---|---|
| `files:Read` | View and download files, their enrichments and transforms |
| `files:Upload` | Submit files and containers |
| `files:Annotate` | Tag files, leave feedback, dismiss a suggested collection |
| `findings:Read` | View findings |
| `findings:Triage` | Triage findings |
| `credentials:Read` | View browser logins and cookies, and DPAPI key material |
| `credentials:Submit` | Submit DPAPI credentials (passwords, hashes, keys) |
| `enrichments:Run` | Run an enrichment on a file again |
| `agents:Run` | Run the AI agents on a file (summaries, credential analysis, translation, ...) |
| `reports:Read` | View and generate reports |
| `chatbot:Use` | Use the chatbot, and connect to [connectors](#connectors) |
| `yara:Manage` | Add, change and delete YARA rules |
| `settings:Manage` | Alert settings, agent prompts, symbol stores |
| `system:Read` | Queues, workflows, storage and service status |
| `system:Cleanup` | Delete data |
| `system:Operate` | Open the [operations tools](#the-operations-tools) (Grafana, RabbitMQ, LiteLLM, Phoenix; Hasura's console in development). Requires `projects:AccessAll`: they show every project's data |
| `projects:Manage` | Create projects and assign people to them. Requires `projects:AccessAll` |
| `projects:AccessAll` | Reach every project without being assigned to it |
| `users:Manage` | Create, change, disable and delete accounts |
| `roles:Manage` | Create, change and delete roles |
| `tokens:Manage` | Create and revoke your own API tokens |
| `connectors:Manage` | Add, switch off and delete connectors |
| `mcp:RunSql` | Run read-only SQL through the [MCP server](mcp.md#the-sql-tool) |
| `findings:Create` | Raise a finding on a file through the MCP server's write tools |
| `transforms:Create` | Attach a document (a translation, a summary) to a file through the MCP server's write tools |
| `actions:Approve` | Approve or reject other users' queued [MCP writes](mcp.md#write-tools-and-approval), in the projects you can see (approving your own needs only the tool's permission) |

The last three are for the MCP server's write tools only: nothing uses them while `MCP_ENABLE_WRITE_TOOLS` is off, and no write tool exists yet.

Four roles are built in. They are written to the database at every start and can't be edited.

| Role | Permissions |
|---|---|
| **Operator** | `files:Read`, `files:Upload`, `files:Annotate`, `findings:Read`, `findings:Triage`, `credentials:Read`, `credentials:Submit`, `enrichments:Run`, `agents:Run`, `tokens:Manage`, `findings:Create`, `transforms:Create`. Only in the projects they are assigned to. |
| **Manager** | Everything an Operator has, plus `projects:AccessAll`, `projects:Manage`, `reports:Read`, `chatbot:Use`, `yara:Manage`, `system:Read`, `mcp:RunSql`, `actions:Approve`. |
| **Admin** | Every permission. |
| **Agent** | `files:Read`, `findings:Read`, `findings:Triage`, `files:Annotate`, `findings:Create`, `transforms:Create`, `projects:AccessAll`. For the automated agents' service account, `triage-agent` (see [Agents](#agents)); it can be given to other service accounts too. |

**Custom roles.** Holders of `roles:Manage` create further roles under **Settings > Roles** from the permissions above.

Three rules limit what a role can be and who can hand it out:

- A user can only hand out permissions they hold themselves, whether by assigning a role or by creating or editing one.
- A user can only change an account whose role is within their own permissions.
- Some permissions reach every project whatever the user's assignments, so a role can only hold them together with `projects:AccessAll`, and an API token limited to some projects can't use them: `chatbot:Use` and `system:Operate` (they read data without a project filter), `system:Cleanup` (it deletes data of every project), `users:Manage` (it sets passwords and issues service-account tokens for accounts in any project), `projects:Manage` (project names are unique across all projects, so creating one would reveal the names of projects the creator can't see) and `mcp:RunSql` (the [MCP server's SQL tool](mcp.md#the-sql-tool) reads every project).
- `chatbot:Use` also needs `files:Read`, `findings:Read` and `credentials:Read`: the chatbot's tools read files, findings and decrypted credentials.

A user without a role can sign in and do nothing.

## Projects

All collected data belongs to a project. A new deployment starts with one project, `default`. Further projects are created before data is sent to them, under **Settings > Projects** (`projects:Manage`), and people are assigned to it there.

- An upload names its project. It is refused when the project does not exist or the caller is not assigned to it.
- A user sees the files, findings, credentials and everything derived from them only for their projects. A request for an object in another project is answered as if the object did not exist.
- Users whose role has `projects:AccessAll` reach every project and need no assignment.
- A project that has received data can't be deleted. It is archived instead, and its data stays readable.

**The active project.** The web interface works in one project at a time, chosen on the Dashboard or under **Settings > Profile**. Every page shows only that project's data, and uploads and DPAPI credentials go to it. An archived project can be chosen to look at, but takes no new data. The choice is kept on the user's account (`PUT /api/auth/me/project`, returned as `active_project` by `GET /api/auth/me`), so every browser and every sign-in starts in it. Until a project is chosen, or when the chosen one is deleted or the user loses access to it, the pages ask the user to choose one of their projects, or say they need to be assigned to one; Settings and Help stay usable. The web interface checks the user's projects again when its tab regains focus and every five minutes, so a project lost during a session is noticed then (until then that project's requests return nothing).

The web interface names the active project in an `X-Nemesis-Project` header (URL-encoded) on each request. web-api narrows the request's database role to that project, and Hasura's auth hook names it in the `X-Hasura-Projects` session variable, which every row filter checks. The header only narrows: it never reaches a project the caller isn't assigned to. A client that doesn't send it (the CLI, the connectors, scripts) reaches all of the caller's projects. A browser session (the web interface's sign-in) must send it: web-api answers 400 to a session request that names no project, except on the routes that hold no project's data (accounts, projects, connectors, settings and system status, marked `any_project` in the code and listed in `projects/web_api/tests/test_auth_coverage.py`), and Hasura's auth hook gives such a session no projects, so GraphQL then answers only the tables of no project (settings). A forgotten header thus fails at once instead of showing every project's data together.

The chatbot answers from the active project too. Its database tools all take an `active_project` argument that the agents service sets on every call from the request web-api forwards; the model is never shown the argument and can't change it. (The chatbot reads the database as its own read-only user, and only holders of `projects:AccessAll` may use it: the active project keeps its answers to one project, it isn't what limits a user's access.)

A link to a file in another of the user's projects (from an alert, say) opens the file viewer in the active project, which doesn't have the file: the viewer then offers to switch to the file's project (`GET /api/files/{object_id}/project`).

The rule for who reaches which project is defined once, in the database (the views `auth.project_access` and `auth.user_permissions`). The REST API runs each request's queries as a database role that row-level security limits to the caller's projects, and Hasura's row filters use the same views. See [Hasura](hasura.md).

## API tokens and service accounts

The CLI, the C2 connectors and scripts authenticate with an API token, sent as `Authorization: Bearer nem_...`.

- **Your own tokens:** **Settings > API tokens** (`tokens:Manage`). The token is shown once. Nemesis stores only its hash.
- A token acts as its owner: it has the owner's current role and projects, and stops working when the owner is disabled or deleted.
- A token can be **limited to some projects**. It then reaches only those, and only while its owner does.
- A token can have an expiry date, and can be revoked at any time.

An API token can't do these things, which need a signed-in session:

- Manage accounts or roles, create API tokens, revoke another user's tokens, or change a password.
- Manage connectors, or connect its owner to one.

An API token can list its owner's tokens and revoke them, so automation can retire its own credentials. It can't create tokens or read any token back.

A token limited to some projects also can't use GraphQL, create projects, or use a permission that reaches every project (`chatbot:Use`, `system:Operate`, `system:Cleanup`, `users:Manage`).

**Service accounts** are for automation such as a C2 connector. An administrator creates one under **Settings > Accounts** with a role and project assignments. It has no password and can't sign in; the administrator creates its API tokens there.

See the [CLI documentation](cli.md) for passing a token to `submit`, `monitor` and the connectors.

## The command-line tool

`nemesis login` signs the CLI in through the browser, with OAuth's authorization code flow and PKCE as for native apps
(RFC 8252); the server side is `projects/web_api/web_api/auth/cli.py`.

1. The CLI opens `/cli-login` with a PKCE challenge and a redirect URI on the loopback interface
   (`http://127.0.0.1:PORT/callback`, where it listens), or without one (`--no-browser`, or no display).
2. The user signs in there as usual (password or single sign-on; the page is kept across the provider's round trip)
   and allows the CLI. That needs `tokens:Manage` and a browser session: an API token or a CLI sign-in can't allow
   another. `POST /api/auth/cli/authorize` returns a one-time code, valid for 5 minutes. The browser takes it to the
   loopback address (web-api refuses any other redirect URI, so no other site can receive a code), or the page shows
   it to paste. Each request is allowed once: reloaded, or opened again, the page says so, and web-api refuses a
   second code for the same challenge (it remembers challenges for 30 days).
3. The CLI exchanges the code with its PKCE verifier at `POST /api/auth/cli/token` (public: the code and verifier are
   the credential) for an access token (`nmc_`, one hour) and a refresh token (`nmr_`). It renews the pair at the same
   endpoint before the access token runs out.

The access token acts as the user, with their current role and all of their projects, like an API token without a
project limit: it needs no `X-Nemesis-Project` header and works for GraphQL. A refresh token works once. One presented
a second time was copied, so the sign-in is revoked and neither copy works any more; the CLI serializes renewals with a
lock on its credentials file so that it never does this itself. A sign-in ends when its refresh token goes unused for
30 days, when it is revoked (**Settings > API tokens**, "CLI sign-ins", `DELETE /api/auth/cli/logins/{id}`, or
`nemesis logout`), when the user changes their password or an administrator resets it, or when the account is
disabled; its access tokens stop working at once. The database keeps only SHA-256 hashes of codes and tokens
(`auth.cli_codes`, `auth.cli_logins`, `auth.cli_access_tokens`).

## Single sign-on

Nemesis signs users in through any OpenID Connect identity provider. It is off while `OIDC_ISSUER_URL` is empty.

1. Register Nemesis with the provider as a web application that uses the authorization code flow with PKCE (S256). The redirect URI is `<NEMESIS_URL>api/auth/oidc/callback`, by default `https://localhost:7443/api/auth/oidc/callback`.
2. Set `OIDC_ISSUER_URL` (the URL that serves `/.well-known/openid-configuration`) and `OIDC_CLIENT_ID`. Set `OIDC_CLIENT_SECRET` when the provider issued one; leave it empty for a public client.
3. List the provider's hosts in `EGRESS_PROXY_SSO_ALLOW`. Nemesis reaches the provider through the egress proxy's `sso` role. See [Network Isolation and Egress Proxy](network.md).

| Setting | Default | Meaning |
|---|---|---|
| `OIDC_DISPLAY_NAME` | `single sign-on` | The name on the sign-in button |
| `OIDC_SCOPES` | `openid profile email` | Scopes requested. Add the one that makes the provider send the groups claim, if it needs one |
| `OIDC_GROUPS_CLAIM` | `groups` | The ID token claim that lists the user's groups |
| `OIDC_GROUP_ROLE_MAP` | empty | JSON object of group to role name |
| `OIDC_REQUIRED_GROUP` | empty | Only members of this group may sign in |
| `OIDC_AUTO_PROVISION` | `true` | Create the Nemesis user at the first sign-in |

**Who a sign-in is.** A user is matched by the provider's issuer and subject, never by username or email. A provider account with the same name as an existing Nemesis account is not linked to it; it becomes a new user under another name.

**Removing someone at the provider.** Nemesis reads the provider's groups only at sign-in. Someone removed from the required group, moved to another group or disabled at the provider keeps their current Nemesis session (up to `NEMESIS_SESSION_TTL_HOURS`) and their API tokens until those run out, which can be never. When someone leaves, also disable their account in Nemesis: that ends their sessions and tokens at once.

**Plain HTTP is refused.** `OIDC_ISSUER_URL` must be `https://`: over HTTP, anyone on the network path could replace the provider's signing keys and sign in as anyone. `NEMESIS_ALLOW_HTTP_AUTH=true` allows `http://` for a development provider (and for connectors); `compose.dev-idp.yaml` sets it.

**Roles.** With `OIDC_GROUP_ROLE_MAP` empty, a new user has no role until an administrator assigns one in Nemesis. With it set, for example `{"nemesis-admins": "Admin", "nemesis-managers": "Manager", "nemesis-operators": "Operator"}`, the first entry with a group the user is in gives the role, so list the most privileged first. The provider then decides the role at every sign-in: a role changed in Nemesis is replaced at the next one, and a user in none of the groups has no role. Project assignments are always made in Nemesis.

**Who may sign in.** `OIDC_REQUIRED_GROUP` admits only members of that group. `OIDC_AUTO_PROVISION=false` admits only users who already have a Nemesis account linked to the provider.

If the provider can't be reached when Nemesis starts, Nemesis logs the error and starts anyway. Password sign-in keeps working, and single sign-on works once the provider is reachable.

### A development identity provider

`infra/keycloak/` holds a Keycloak with one realm for testing single sign-on. It is a separate Compose project, and Nemesis runs the same without it. Its README has the steps, and scenarios to walk through: signing in, group-to-role mapping, and provider access tokens as API credentials. In short: start it, then add `compose.dev-idp.yaml` to the development environment's Compose files:

```bash
COMPOSE_FILE=compose.yaml:compose.override.yaml:compose.dev-idp.yaml nemesis start dev
```

The realm's users are `dev-operator`, `dev-manager`, `dev-admin` and `dev-outsider` (in no group). The password is in the README. It is for development only: plain HTTP, and `compose.dev-idp.yaml` attaches web-api to the provider's network, outside the internal one.

## Access tokens from the identity provider

Other systems that act for a user, such as an agent platform, may hold tokens from the identity provider rather than from Nemesis. With `OIDC_ACCEPT_ACCESS_TOKENS=true`, Nemesis also accepts an access token the provider issued for this API as a bearer token. It is off by default.

- The token's audience must be `OIDC_API_AUDIENCE` (default `nemesis-api`). This must differ from `OIDC_CLIENT_ID`: an ID token's audience is the client ID. Tokens that are recognisably ID tokens (an `at_hash` or `c_hash` claim, or `typ` `ID`) are refused. A provider that adds `OIDC_API_AUDIENCE` to the ID tokens it issues to other applications, without those markers, would let those applications use them here, so give the API audience only to access tokens.
- The token says who is calling. The user is found by issuer and subject and must have signed in to Nemesis through the provider before. Their role and projects are read from Nemesis on every request.
- The group rules of sign-in apply to every request too, read from the token's `OIDC_GROUPS_CLAIM` (a token without it has no groups): without `OIDC_REQUIRED_GROUP` the token is refused, and with `OIDC_GROUP_ROLE_MAP` the user's role is set from the groups, as at sign-in.
- A disabled user is refused, as with any other credential.

To call Nemesis on behalf of a user, the other system exchanges the user's token at the identity provider for one with the Nemesis audience (OAuth token exchange, RFC 8693) and sends that. The exchange happens at the provider. Nemesis has no token-exchange endpoint.

## Agents

The AI agents act with the access of the user who started them.

- When a user starts an agent on a file, web-api gives the agents service a token for that user that lasts 2 minutes and is valid only at the agents service, with the project the user is working in. The agents service checks the user's permission for the route, and that the user can see the file, before queuing the run; the run acts as that user (within their token's project limit and that project), and the same check is made again before it reads the file.
- The chatbot is for users with `chatbot:Use`, which requires `projects:AccessAll`.
- **Automatic finding triage** has no user. It runs as the service account `triage-agent`, which nobody can sign in as, reads findings only of the projects that account can reach, and is named as the author of its triage decisions.

### The agents' service account

What the built-in agents do on their own (triggered runs, such as automatic triage) is done as the service account `triage-agent`. It has no password and starts with no API tokens, so nobody can sign in as it; only the agents service acts as it.

**It takes no API tokens.** A token for `triage-agent` would act with the account's role outside any agent: with the Agent role, it could read, triage and annotate every project. So Nemesis refuses one, for `triage-agent` and for any other account an agent definition names as its `service_account`:

- Creating an API token for such an account, under **Settings > Accounts** or through the API (`POST /api/users/{id}/tokens`, or `POST /api/tokens` by the account itself), is refused with 409. To give an external tool access, create a separate service account with a role of its own. The Agent role can be given to that account too: the rule is about the accounts agents act as, not the role.
- Saving an agent definition that names an account with active (unrevoked, unexpired) tokens is refused with 409: revoke its tokens first, or name another account.
- Every start of the agents service revokes the active tokens of these accounts (as **Revoke** under **Settings > Accounts** does) and logs each revocation with the account and the token's id, never the token. Tokens created before this rule, or while an account was not yet named, stop working then.

- **Its role.** The start that first creates the built-in **Agent** role gives that role to `triage-agent`, if the account has none, so the agents start with every project, as before. That happens once: from then on Nemesis never changes the account's role, and whatever an administrator sets under **Settings > Accounts** stays across restarts.
- **Confining the agents to some projects.** Give `triage-agent` a role without `projects:AccessAll` (a custom role with the Agent role's other permissions, for example) and assign the account to the projects the agents may work in, under **Settings > Projects**. Triggered runs then start only in those projects. This applies to every built-in agent, since they share the account.
- **Stopping them.** Disable an agent to stop that agent, or disable `triage-agent` or remove its role to stop every triggered run: an account that is disabled or has no role starts nothing. Runs a person starts act as that person and are not affected.
- **Narrowing what they may do.** Give the account a custom role with fewer permissions. A permission the role lacks makes the write that needs it fail; for example, without `findings:Triage` automatic triage records nothing.

External AI clients can use the [MCP server](mcp.md) at `/api/mcp`. It authenticates with the same tokens and applies the same roles and projects, and it is read-only for now. The chatbot does not use it yet: its own database tools still run inside the agents service.

## Connectors

A connector is an MCP server outside Nemesis that the chatbot can use as the user who is asking. The other system applies that user's own access. Nemesis has no shared credential for it.

### Adding a connector

Holders of `connectors:Manage` add connectors under **Settings > Connectors**: a name, the MCP server's URL and how users connect.

| Kind | How a user connects |
|---|---|
| `mcp_oauth` | The user approves access at the server (OAuth 2.1, as the MCP authorization specification describes it) |
| `static_bearer` | The user pastes a token of theirs for the server |

Also list the server's host in `EGRESS_PROXY_CONNECTORS_ALLOW`, and its authorization server's host when that differs, for example `mcp.example.com,auth.example.com`. Every request to a connector goes through the egress proxy's `connectors` role, and nothing is reachable while that list is empty. See [Network Isolation and Egress Proxy](network.md).

For an `mcp_oauth` connector, Nemesis finds the server's authorization server from the server's own metadata and registers itself there as a client the first time a user connects. For a server that does not register clients itself, register Nemesis there by hand with the redirect URI `<NEMESIS_URL>api/connectors/oauth/callback/<connector name>`, and enter the client ID (and the secret, if one was issued) and the issuer of the authorization server it is registered at when adding the connector. Connecting fails if the MCP server then names another authorization server, so its metadata can't send the client's secret or users' approvals elsewhere.

Each connector has its own redirect URI, and Nemesis checks the issuer an authorization server names in its redirect (RFC 9207): an approval given at one connector's server can't be redeemed through another connector. Connector URLs and issuers must be `https://` unless `NEMESIS_ALLOW_HTTP_AUTH=true` (development only).

A connector's URL and kind can't be changed afterwards. Delete it and add another. A connector can be switched off, which keeps users' connections but stops their use. Deleting a connector removes every user's stored credential for it.

### Connecting

Each user connects their own account under **Settings > Connections**. For `mcp_oauth` the browser goes to the server, the user approves, and the browser returns to Nemesis. **Disconnect** removes the stored credential. Access approved at the other server itself is revoked there.

While a user is connected, the chatbot gets that server's tools for that user's questions, named `<connector name>_<tool>`.

### How credentials are kept

- Credentials are stored encrypted with a key derived from `NEMESIS_SECRETS_KEY`, which only web-api has. Changing the key makes them unreadable, and every user connects again.
- Access tokens are renewed when they run out. If the server no longer accepts the stored grant, the connection is removed and the user connects again.
- A credential is only used for requests its owner started. The agents service receives a token for the duration of one chatbot request and stores nothing.
- Disabling or deleting a user removes their connections. Enabling the account again does not bring them back: the user connects again.

### What to consider before adding one

!!! warning
    What a connector's tools return is text from another system, read by a model that can also query all Nemesis data. A hostile or compromised connector can try to steer the model with that text (prompt injection), and its own tools are a way to send data out. Add only servers you trust as much as Nemesis itself.

- Tool results from a connector are not limited by Nemesis project. What a user sees there is decided by the other system.
- Only users with `chatbot:Use` use connectors, and they reach every Nemesis project already.

## The operations tools

Grafana, RabbitMQ's management UI, LiteLLM and Phoenix (and, in the development environment only, Hasura's console) are for the people who run the deployment. They know nothing of Nemesis users and show every project's data, so the proxy asks web-api about every request to them and lets through only users whose role holds `system:Operate` (Admin, or a custom role with it and `projects:AccessAll`):

- `/grafana`, `/phoenix`, `/llm`, `/rabbitmq`
- In development only: Hasura's console and its metadata and schema APIs, everything under `/hasura` except the GraphQL endpoint `/hasura/v1/graphql`. The console asks for the Hasura admin secret as well. Production has no route to them: the admin secret also works on the public GraphQL endpoint (where the proxy can't refuse it inside websocket messages) and never expires, so only the services hold it. See [Hasura](hasura.md).

**In a browser**, open them from **Help**. A browser can't send the Nemesis session token with a page load, so the link first asks web-api for a cookie (`nemesis_operations`): `HttpOnly`, `SameSite=Strict`, sent only to the paths above, and stored by web-api as a hash. It ends with the session it came from: signing out, a password change or a disabled account ends it, and so does losing `system:Operate`, which is checked on every request. A browser that arrives at a tool without the cookie is sent to the web interface, which signs in if needed, gets the cookie and returns to the tool.

**From a script**, send an API token of a user with `system:Operate` (not limited to projects) as `Authorization: Bearer nem_...`. This doesn't work for `/rabbitmq`: the `Authorization` header there carries RabbitMQ's own login, so the proxy checks only the cookie. Reach RabbitMQ's HTTP API from inside the deployment instead.

Prometheus and Tempo have no route: Grafana shows their metrics and traces.

The tools still have their own logins where they have one (Hasura's admin secret, the LiteLLM master key, the RabbitMQ account), and those apply after this check. Grafana and Phoenix have none, so `system:Operate` is the only thing in front of them. Grafana has no accounts at all (no admin user, login form or basic auth): everyone who gets past the check is its anonymous Editor. Grafana has no data source for the Nemesis database: an Editor can read a data source's stored credentials from Grafana's API.

**RabbitMQ** asks for its own account: `RABBITMQ_USER` and `RABBITMQ_PASSWORD` (`nemesis config show --secrets`, or `.env`; in Kubernetes, `credentials.rabbitmq` and the `nemesis-secrets` Secret). It is a single administrator account shared by everyone who opens the UI, and Nemesis' services use it as well, so changing the password means restarting them too. After the login, the UI keeps a token encrypted with `RABBITMQ_UI_TOKEN_KEY` in the browser rather than the password; it expires after 8 hours. The proxy holds no RabbitMQ credentials and doesn't send the UI's `Authorization` header to web-api.

## What is not limited by project

- **The chatbot's database tools** query every project. That is why `chatbot:Use` requires `projects:AccessAll`.
- **The [operations tools](#the-operations-tools)**, including the Hasura console in development. That is why `system:Operate` requires `projects:AccessAll`.
- **Automatic finding triage**, which reads findings of every project as `triage-agent` (unless an administrator [confines the account](#the-agents-service-account) to some projects).
- **Connector tool results**, which come from another system.
- **Global settings**: YARA rules, agent prompts, alert settings and symbol stores apply to all projects and are guarded by their permissions only.
