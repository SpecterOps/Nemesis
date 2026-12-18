# Users, Roles and Access

Every request to Nemesis is made as a user. A user signs in with a password or through single sign-on, holds system roles and project roles through grants, and reaches the data of projects through the project roles. This page describes how that works and how to set it up.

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

**Accounts an administrator creates** get a generated password (20 random characters in four groups), shown once for the administrator to copy and hand over; administrators never choose a person's password. Its user chooses their own at their first sign-in: until then the web interface shows only that form, and the server refuses every other request with `403 password_change_required` (any credential; the GraphQL hook answers 401). `GET /api/auth/me` (`password_must_change`), `PUT /api/auth/password` and `POST /api/auth/logout` still answer. The new password must differ from the generated one.

**Passwords** are at least 12 characters and stored as Argon2 hashes. After five wrong passwords from one client address, that address is locked out of the account for 30 seconds, and the lock doubles with each further failure up to 15 minutes. The lock applies to that address only, so someone who knows a username can't keep its owner from signing in. After 50 wrong passwords from all addresses together, the account is locked for everyone for 15 minutes, then the count starts again. An administrator who resets the password clears every lock on the account; re-enabling it clears the account-wide one.

**Sessions.** A sign-in lasts `NEMESIS_SESSION_TTL_HOURS` (default 8). There is no renewal: the user signs in again afterwards. Signing out ends the session at once, and so does disabling the account. Changing your password signs out your other sessions. An administrator who resets someone's password (**Reset password** in **Settings > Accounts**, `POST /api/users/{user_id}/password`, to take an account back) gets a new generated password to hand over, as for a new account, and the person must replace it at their next sign-in. The reset also ends that person's sessions, CLI sign-ins and API tokens: whoever knew the old password may have made tokens with it. Nobody resets their own password this way: they change it under **Settings > Profile**.

**Password sign-in can be turned off.** With single sign-on configured, set `NEMESIS_LOCAL_LOGIN=false` and the server refuses every password sign-in.

A user's roles, grants, groups and disabled state, and the tool switches, are read from the database on every request. A change applies to requests already signed in, including open GraphQL subscriptions. Signing out, a password change or a revoked API token ends REST access at once; an open GraphQL subscription connection is checked only when it opens, and closes within 5 minutes (the web interface reconnects by itself with its current token).

## Roles and permissions

Access has two levels.

- **System roles** are held through [system grants](#system-grants), to an account or a group, in no project. They hold Nemesis-wide permissions: managing accounts, roles, global access grants and tool switches, creating projects, settings, the operations tools. An account may hold several: their permissions add up.
- **Project roles** are held through [grants](#grants), each in one project (or, for a global access grant, in every project). They hold the permissions to work in a project and on its data. A person's grants add up: two roles in the same project give the permissions of both.

Every role is an explicit list of permissions; nothing is given by rule.

### System permissions

| Permission | Allows |
|---|---|
| `users:Manage` | Create, change, disable and delete accounts |
| `groups:Manage` | Create groups and set their members |
| `roles:Manage` | Create, change and delete roles |
| `projects:ManageGlobalAccess` | Give, change and revoke global access grants (every project) |
| `projects:Create` | Create projects |
| `projects:ViewAll` | See every project's description, dates, phase, members, tools and access history, read-only, without access to its data |
| `tools:ManageGlobal` | Switch a tool on or off for the whole deployment |
| `settings:Manage` | The deployment's alert destinations, the agents (their definitions, the chatbot's included), symbol stores, and setting up [connectors](#connectors) |
| `system:Read` | Queues, workflows, storage and service status, AI spend |
| `system:Operate` | Open the [operations tools](#the-operations-tools); run bulk enrichments over every project |
| `system:Reset` | Delete all data |
| `tokens:Manage` | Create and revoke your own API tokens |
| `connectors:Manage` | Connect your own account to connectors |

### Project permissions

| Permission | Allows |
|---|---|
| `project:View` | See the project's grants, tools and access history |
| `project:ManageMembers` | Give, change and revoke grants in the project |
| `project:ManageTools` | Switch tools on or off in the project |
| `project:ManageDates` | Change the project's description, start and end dates and retention, without bringing its data's deletion forward |
| `project:DeleteData` | Delete the project's data now (**Delete project data now**), or change its dates so that the data is deleted sooner: an earlier end or a shorter retention |

### Tool permissions

Tools are grouped in workspaces. The **File Triage** workspace has these tools and actions (the read actions are marked):

| Tool | Permissions |
|---|---|
| Files (`files`) | `files:List` (read), `files:View` (read), `files:Download` (read), `files:Upload`, `files:MarkViewed`, `files:Tag`, `files:RunEnrichment`, `files:Link`, `files:AddTransform` |
| Findings (`findings`) | `findings:List` (read), `findings:View` (read), `findings:Triage`, `findings:Create` |
| Credentials (`credentials`) | `credentials:ViewDpapi` (read), `credentials:SubmitDpapi`, `credentials:ViewChromium` (read) |
| Reports (`reports`) | `reports:View` (read), `reports:Generate` |
| AI assistants (`assistants`) | `assistants:Chat` (read), `assistants:RunAnalysis`, `assistants:RunTriage` |
| MCP server (`mcp`) | `mcp:ApproveActions` |
| YARA rules (`yara`) | `yara:View` (read), `yara:Manage` |

What each permission shows in the database: `files:List` the files, their workflows, listings, links, feedback and view history; `files:View` their content in the file viewer, enrichments, transforms and text content (and document search); `files:Download` saving a file out of Nemesis (`GET /api/files/{object_id}?download=true`; reading content without it needs only `files:View`); `findings:List` findings and their triage history; `credentials:ViewChromium` browser logins, cookies, history, downloads and keys; `credentials:ViewDpapi` DPAPI key material; `yara:View` the project's [YARA rules](yara.md) and whether they compile (`yara:Manage` adds, changes, enables and disables them). `GET /api/workspaces` lists the workspaces, tools and permissions; `GET /api/permissions` the whole catalogue.

The [MCP server](mcp.md) uses the same permissions: its read tools those of the data they read, its write tools those of the matching action (`findings:Triage`, `files:Tag`, `findings:Create`, `files:AddTransform`, `files:RunEnrichment`, `credentials:SubmitDpapi`). `findings:Create` and `files:AddTransform` are used only by the MCP server's write tools. `mcp:ApproveActions` allows approving or rejecting other users' queued [MCP writes](mcp.md#write-tools-and-approval) in the project (deciding your own needs only the tool's permission).

### The roles a deployment starts with

They are written at every start as Nemesis defines them, and can't be changed or deleted. For other permissions, create a role of your own (**Settings > Roles > Add role**).

Five names cover the usual jobs, and **Agent** is for the automated agents. Most are both a system role (what the person does in Nemesis) and a project role (what they do in a project they are granted), so a person is usually granted the system role and the project role of the same name. Role names are unique per kind.

| Name | Who | System role | Project role |
|---|---|---|---|
| **Operator** | People who work with a project's data | `tokens:Manage`, `connectors:Manage` | `project:View` and every tool permission, approving MCP actions (`mcp:ApproveActions`) included |
| **Manager** | Personnel managers: who is on each project and its dates, without its data | `projects:ViewAll`, `tokens:Manage`, `connectors:Manage` | `project:View`, `project:ManageMembers`, `project:ManageDates` |
| **Pm** | Project managers: create and run projects, without their data | `projects:Create`, `projects:ViewAll`, `tokens:Manage`, `connectors:Manage` | `project:View`, `project:ManageMembers`, `project:ManageDates` |
| **Support** | Keep Nemesis running, without sensitive or destructive actions | `system:Read`, `settings:Manage`, `projects:ViewAll`, `tokens:Manage`, `connectors:Manage` | `project:View`, `project:ManageTools`, `project:ManageDates` and the read permissions; its grants keep access through the project's retention by default |
| **Admin** | Full access, sensitive and destructive actions included | Every system permission | (none: an Admin who works with data is granted **Lead**) |
| **Lead** | Everything in one project | (none) | Every project and tool permission, deleting the data (`project:DeleteData`) included |
| **Agent** | The automated agents' service account, `triage-agent` (see [Agents](#agents)) | (none) | `files:List`, `files:View`, `findings:List`, `findings:View`, `findings:Triage`, `findings:Create`, `files:Tag`, `files:AddTransform`, `assistants:RunTriage` |

Only **Lead** deletes a project's data, now or by bringing its dates forward. Support's system role holds nothing that leads to more access (accounts, roles, groups, global access grants), nothing that reads every project's data (`system:Operate`), deletes it (`system:Reset`) or sends it out (`tools:ManageGlobal` switches the AI assistants on). The first administrator (`NEMESIS_USER`) is also given a global access grant of Lead the first time, so that a new deployment has someone who sees its data; other Admins see data only through grants.

For narrower access, such as reading files only, an administrator defines a project role in **Settings > Roles** with the permissions it needs.

The first administrator (`NEMESIS_USER`) holds Admin through a system grant (given again at a start that finds none of their own in force) and a global access grant of Lead that keeps access through retention, given once at the first start.

**Custom roles.** Holders of `roles:Manage` create further roles under **Settings > Roles**, of either kind. A system role can only hold system permissions, a project role only project and tool permissions. A user can only create, edit or grant a system role whose permissions they hold, and can only change an account whose system roles are within their own permissions. A project role gives nothing until a grant gives it, so `roles:Manage` is enough to define one. Clicking a project role's grant count there lists who holds it and in which project, or in every project: only the grants of projects whose access list the user may see (`project:View` there, or `projects:ViewAll`), and the global access grants; the rest are counted.

A user without a system role can sign in, and works in the projects their grants give them.

### System grants

A system grant gives an account or a group one system role, from its start (default: now) until its end (default: none). They are managed under **Settings > Global access grants > System** (`users:Manage`, `GET`/`POST /api/system-access`, `PATCH`/`DELETE /api/system-access/{grant_id}`, `GET /api/system-access/history`), and a role's holders are listed from **Settings > Roles**.

- **Only roles within your own permissions.** Giving, changing or revoking a system grant needs every permission of its role, and of the new role when it changes (403 otherwise). A project role is refused (422), and so is retention access: a system grant is in no project.
- **Not your own.** A grant to your own account can't be given, changed or revoked (409): another administrator does it. Grants to a group you are in are allowed within your permissions.
- **Groups.** Adding or removing a member, changing a group's `oidc_group` and deleting a group need the permissions of the system roles granted to the group (grants not revoked and not ended, scheduled ones included).
- **Accounts.** Changing, disabling, resetting or deleting an account needs the permissions of every system role it is granted, directly or through a group (scheduled grants and disabled accounts included). An account created with a role (`POST /api/users` `role`) gets a system grant of it from now on.
- Like project grants, system grants are **revoked, never deleted**, and every change is written to their own access history, apart from the global access grants'. A grant applies to the holder's next request.

## Projects

All collected data belongs to a project. A new deployment starts with one project, `default`. Further projects are created before data is sent to them, under **Settings > Projects** (`projects:Create`). Creating a project gives its creator no access to its data: the creator names its first **Lead**, and global access grants reach it at once. A Pm still sees it, as every project, through `projects:ViewAll`.

- A project is identified by its id (a random UUID, the `default` project's included: each deployment makes its own when first installed). Its name is a label, unique regardless of case, which `project:ManageDates` can change (`PATCH /api/projects/{project_id}` with `name`; a name already taken is refused with 409). Every API names projects by id; `GET /api/projects?name=<name>` finds the id of a project by its name.
- An upload names its project by id (`project_id`). It is refused when the project does not exist, or the caller has no `files:Upload` there.
- A user sees the files, findings, credentials and everything derived from them only in the projects where their grants give the permission for them, and only while the tool is switched on. A request for an object they can't see is answered as if the object did not exist.
- A project has an end date. After it the project takes no new data; its data stays until the project's retention ends, and is then deleted ([Housekeeping](housekeeping.md)). Only grants with **retention access** reach it during its retention.
- **Seeing every project.** Holders of `projects:ViewAll` (Admin, Support, Pm and Manager) see every project under **Settings > Projects**, marked **Details only** where they have no access: its description, dates, members, tools and access history, read-only. It gives none of the project's data, and the project is never offered as one to work in; changing it still needs a grant there (403 otherwise). A token limited to some projects can't use it.
- Projects are not deleted. Their data is deleted when the retention ends, or at once with **Delete project data now** (`project:DeleteData`); the project, its grants and their history stay. Once its data is being deleted nobody has access to the project any more, so only holders of `projects:ViewAll` still see it (`GET /api/projects?include_closed=true`), with its grants, tools and access history, read-only: a change is refused with 409.

### Grants

A grant gives an account or a group one project role in one project, from its start (default: now) until its end (default: when the project ends; a grant never outlasts the project, or its retention with retention access: a later end date is stored as that one, and a grant that would start after it is refused). It is managed under the project's **Access grants** section (`project:ManageMembers`).

- **Any project role can be given**, including roles the granter doesn't hold: a Pm or a Manager gives access to data without having it.
- **Your own access** (or a group's you belong to) only changes if you already hold a tool permission in the project: a Lead can, a Pm or a Manager can't give themselves access to the data. The same goes for naming yourself a new project's first Lead: only a creator whom a global access grant already gives the project's data can.
- **Global access grants** have no project: they reach every project, projects created later included (`projects:ManageGlobalAccess`, **Settings > Global access grants > Project**). A project's access list shows them on request (**Show global project access**), marked Global.
- The accounts and groups a grant can be given to (`GET /api/people`, `GET /api/people/groups`: names and system roles only) are listed for holders of `project:ManageMembers`, `projects:ManageGlobalAccess`, `projects:Create` (who names a new project's first Lead), `users:Manage` (who gives system roles) or `groups:Manage` (who chooses groups' members).
- Grants are **revoked, never deleted** (removing an account or group removes its grants). Every grant given, changed, revoked or removed is written to the project's **access history** (`project:View`), with the names as they were then. The history is append-only and is kept after the project's data is deleted.
- A grant, a revocation, a date change on the project and a tool switch apply to the holder's next request, open GraphQL subscriptions included. A web interface working in a project the user no longer reaches gets `403 project_access_ended` and asks them to choose another.

**Groups** (`groups:Manage`, **Settings > Groups**) let one grant reach many accounts. A group can follow an identity provider group (`oidc_group`): its members are then set from the provider's groups claim at each single sign-on, and are not edited in Nemesis.

### Tool switches

A tool is usable in a project only while it is switched on at both levels, and only by people whose roles hold its permissions:

1. **For the deployment** (`tools:ManageGlobal`, **Settings > Tools**). Off, its data is hidden from everyone.
2. **In the project** (`project:ManageTools`, the project's **Tools** page). Off, its data is hidden from everyone in that project. A new project has every tool on, except tools that send data out of Nemesis (the AI assistants), which start off.

Switching a tool off hides its data through every API at once; the data is kept and processing goes on, except for YARA rules: while that tool is off in a project, none of its rules runs on its files. Nothing of a project is sent to the language model unless the AI assistants are on, for the deployment and in the project: automatic finding triage runs only there, and AI report synthesis (`reports:Generate`) is refused with `409 assistants_off` when they are off in a project the report reads.

The same two switches govern the **external integrations**, listed after the tools: alert notifications (`alerts`), secret validation against outside services (`secret_validation`) and the chatbot's connectors to outside MCP servers (`mcp_connectors`). They hold no permissions of their own, start off in every new project, and send nothing of a project out unless they are on for the deployment and in the project. What each sends, and where it is checked, is in [Data Lifecycle](data_lifecycle.md#what-leaves-nemesis).

### Working in several projects

The web interface works in one project at a time, chosen on the Dashboard or under **Settings > Profile**. Every page shows only that project's data, and uploads and DPAPI credentials go to it. A project in retention can be chosen to look at (with retention access), but takes no new data. The choice is kept on the user's account (`PUT /api/auth/me/project` with `project_id`, returned as `active_project_id` by `GET /api/auth/me`). `GET /api/auth/me` also lists the user's projects, each with its phase, when the user's access ends (`access_ends_at`) and the project and tool permissions they hold there.

The web interface names the active project's id in an `X-Nemesis-Project` header on each request (a value that isn't a project id is refused with 400). web-api narrows the request's database role to that project, and Hasura's auth hook names it in the `X-Hasura-Projects` session variable. The header only narrows: it never reaches a project the caller has no grant in. A browser session must send it: web-api answers 400 to a session request that names no project, except on the routes that hold no project's data (accounts, projects, grants, groups, tools, connectors, settings and system status, marked `any_project` in the code and listed in `projects/web_api/tests/test_auth_coverage.py`). Those routes ignore the header: `/api/projects/{project_id}` acts on the project it names, whichever project is active.

A client that doesn't send the header (the CLI, the connectors, scripts) reads across all of its projects at once: each row is shown only where the caller holds that table's permission in the row's own project. A route that needs a permission accepts the caller when they hold it in at least one project, and a write or a request about one object checks the object's own project.

A link to a file in another of the user's projects opens the file viewer in the active project, which doesn't have the file: the viewer then offers to switch to the file's project (`GET /api/files/{object_id}/project`).

The rule for who reaches what is defined once, in the database: the views `auth.effective_grants` (grants in force, groups expanded, global access grants spread over every project), `auth.project_access` (each user's project and tool permissions per project, tools switched on only) and `auth.user_permissions` (system permissions). The REST API runs each request's queries as a database role that row-level security limits per table and permission, and Hasura's row filters use the same views. See [Hasura](hasura.md).

**Content can overlap between projects.** The same file (or the same host's credentials) can be submitted to several projects. Each project holds its own copy of the rows, and a user sees only the copies of projects they can reach: removing someone's access to one project doesn't hide the same content they still reach through another.

**Permissions within a project are kept apart, counts included.** A file's number of findings is a finding detail: GraphQL's `files_enriched.findings_count` is `null` unless the caller holds `findings:List` in the file's project (Hasura's auth hook names those projects in `X-Hasura-Findings-Projects`), so a Files Viewer can't tell which files have findings. The stored count itself (`findings_total`) is not in the API.

## API tokens and service accounts

The CLI, the C2 connectors and scripts authenticate with an API token, sent as `Authorization: Bearer nem_...`.

- **Your own tokens:** **Settings > API tokens** (`tokens:Manage`). The token is shown once. Nemesis stores only its hash.
- A token acts as its owner: it has the owner's current roles and grants, and stops working when the owner is disabled or deleted.
- A token can be **limited to some projects** (`project_ids` when it is created; listed with `project_ids` and their current `project_names`). It then reaches only those, and only while its owner does.
- A token can have an expiry date, and can be revoked at any time.

An API token can't do these things, which need a signed-in session:

- Manage accounts or roles, create API tokens, revoke another user's tokens, or change a password.
- Manage connectors, or connect its owner to one.

An API token can list its owner's tokens and revoke them, so automation can retire its own credentials. It can't create tokens or read any token back.

A token limited to some projects also can't use GraphQL, or a system permission that reaches every project (`system:Operate`, `system:Reset`, `users:Manage`, `groups:Manage`, `roles:Manage`, `projects:ManageGlobalAccess`, `projects:Create`, `projects:ViewAll`, `tools:ManageGlobal`).

**Service accounts** are for automation such as a C2 connector. An administrator creates one under **Settings > Accounts** with a system role (granted to it), and gives it grants in projects. It has no password and can't sign in; the administrator creates its API tokens there, limited to some of the projects the account reaches (`GET /api/users/{user_id}/projects`, `users:Manage`: as far as the administrator reaches them too). A token for an account that reaches data its creator can't is refused.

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

The access token acts as the user, with their current roles and all of their projects, like an API token without a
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
| `OIDC_REQUIRED_GROUP` | empty | Only members of this group may sign in |
| `OIDC_AUTO_PROVISION` | `true` | Create the Nemesis user at the first sign-in |
| `OIDC_DEFAULT_ROLE` | empty | The system role granted to a user created at their first sign-in. Everyone the provider signs in gets it, so it may hold only `tokens:Manage`, `connectors:Manage` and `projects:Create`: a role with more is refused: Operator fits; Pm, Manager and Support also see every project (`projects:ViewAll`), so grant those to a group that follows a provider group |

**Who a sign-in is.** A user is matched by the provider's issuer and subject, never by username or email. A provider account with the same name as an existing Nemesis account is not linked to it; it becomes a new user under another name.

**Removing someone at the provider.** Nemesis reads the provider's groups only at sign-in. Someone removed from the required group, moved to another group or disabled at the provider keeps their current Nemesis session (up to `NEMESIS_SESSION_TTL_HOURS`) and their API tokens until those run out, which can be never. When someone leaves, also disable their account in Nemesis: that ends their sessions and tokens at once.

**Plain HTTP is refused.** `OIDC_ISSUER_URL` must be `https://`: over HTTP, anyone on the network path could replace the provider's signing keys and sign in as anyone. `NEMESIS_ALLOW_HTTP_AUTH=true` allows `http://` for a development provider (and for connectors); `compose.dev-idp.yaml` sets it.

**Roles.** A new user is granted the system role `OIDC_DEFAULT_ROLE` names at their first sign-in, or none if it is empty; web-api logs an error at start for a default role it would refuse (one that doesn't exist, a project role, or one with more permissions). Every other role is granted in Nemesis, to the account or to a group. To let the provider decide who is an administrator, create a group that follows a provider group (for example `nemesis-admins`) and grant it Admin under **Settings > Global access grants > System**; the first administrator, the local `NEMESIS_USER`, sets this up.

**Groups.** A Nemesis [group](#grants) with `oidc_group` set follows that provider group: at each sign-in the user joins the groups whose provider group is in their groups claim and leaves the others that follow one. Grants, system and project, are given to groups in Nemesis, so a provider group can give system roles and access to projects. A token without the groups claim counts as listing no groups, since providers leave the claim out for a user in none: a user removed from their last provider group leaves every group that follows one. If the provider sends no groups claim at all (a scope missing from `OIDC_SCOPES`, or a claim setting), every sign-in therefore takes the user out of those groups. `oidc_group` must be the exact value the provider sends (Entra ID sends group ids, not names). At each sign-in web-api logs the provider groups that no Nemesis group follows (`Single sign-on groups that no Nemesis group follows`, at info), and the groups it took the user out of (`Single sign-on took the user out of groups that follow the provider`: info, or a warning when the token had no groups claim).

**Who may sign in.** `OIDC_REQUIRED_GROUP` admits only members of that group. `OIDC_AUTO_PROVISION=false` admits only users who already have a Nemesis account linked to the provider, or one made for them beforehand.

**Accounts made beforehand.** To give someone access before their first sign-in, an administrator creates their account in **Settings > Accounts** with **Signs in with** set to the provider, and their email address. The account has no password and can't be signed in to until the person's first single sign-on, which takes it when the provider's token carries that address with `email_verified: true`. After that the account is tied to the provider's identity like any other, and the address no longer matters. Two limits keep this from handing an account to the wrong person:

- Only an account made this way is ever matched by address, and only by a sign-in through the provider it was made for (a provider configured later takes nothing). A local account, or one already linked to the provider, is never taken by a sign-in that carries its address.
- The provider must vouch for the address. A token without `email_verified`, or with it false, takes nothing: that person gets an account of their own (or is refused with `OIDC_AUTO_PROVISION=false`). Use this only with a provider where users can't set an address they don't own.

Resetting the password of such an account makes it a local account, and disabling it refuses that person's sign-in. The address must be plain ASCII.

**Moving a local account to single sign-on.** **Use <provider>** on a person's local account in **Settings > Accounts** turns it into an account that waits for their first single sign-on with its email address. The account keeps its grants and history; its password, sessions, CLI sign-ins, API tokens and connections are removed, so nothing that worked before still reaches it.

If the provider can't be reached when Nemesis starts, Nemesis logs the error and starts anyway. Password sign-in keeps working, and single sign-on works once the provider is reachable.

### A development identity provider

`infra/keycloak/` holds a Keycloak with one realm for testing single sign-on. It is a separate Compose project, and Nemesis runs the same without it. Its README has the steps, and scenarios to walk through: signing in, groups that follow the provider's, and provider access tokens as API credentials. In short: start it, then add `compose.dev-idp.yaml` to the development environment's Compose files:

```bash
COMPOSE_FILE=compose.yaml:compose.override.yaml:compose.dev-idp.yaml nemesis start dev
```

The realm's users are `dev-operator`, `dev-manager`, `dev-admin` and `dev-outsider` (in no group). The password is in the README. It is for development only: plain HTTP, and `compose.dev-idp.yaml` attaches web-api to the provider's network, outside the internal one.

## Access tokens from the identity provider

Other systems that act for a user, such as an agent platform, may hold tokens from the identity provider rather than from Nemesis. With `OIDC_ACCEPT_ACCESS_TOKENS=true`, Nemesis also accepts an access token the provider issued for this API as a bearer token. It is off by default.

- The token's audience must be `OIDC_API_AUDIENCE` (default `nemesis-api`). This must differ from `OIDC_CLIENT_ID`: an ID token's audience is the client ID. Tokens that are recognisably ID tokens (an `at_hash` or `c_hash` claim, or `typ` `ID`) are refused. A provider that adds `OIDC_API_AUDIENCE` to the ID tokens it issues to other applications, without those markers, would let those applications use them here, so give the API audience only to access tokens.
- The token says who is calling. The user is found by issuer and subject and must have signed in to Nemesis through the provider before. Their roles and projects are read from Nemesis on every request.
- The group rules of sign-in apply to every request too, read from the token's `OIDC_GROUPS_CLAIM`: without `OIDC_REQUIRED_GROUP` in it the token is refused, and the user's membership of the groups that follow the provider's is set from it, as at sign-in. A token without the claim lists no groups, so configure the provider to put it in access tokens too, or each request takes the user out of those groups.
- A disabled user is refused, as with any other credential.

To call Nemesis on behalf of a user, the other system exchanges the user's token at the identity provider for one with the Nemesis audience (OAuth token exchange, RFC 8693) and sends that. The exchange happens at the provider. Nemesis has no token-exchange endpoint.

## Agents

The AI agents act with the access of the user who started them.

- When a user starts an agent on a file, web-api gives the agents service a token for that user that lasts 2 minutes and is valid only at the agents service, with the project the user is working in. The agents service checks the user's permission for the agent in the file's project, and that the user can see the file, before queuing the run; the run acts as that user (within their token's project limit and that project), and the same check is made again before it reads the file.
- The AI assistants read as the user and follow the user's tools: an analysis needs `assistants:RunAnalysis` and `files:View` in the file's project. The chatbot (`assistants:Chat`) runs its database tools as the user under row-level security, so it answers only from what the user may read, within the active project (without one, such as through an API token: only the projects where the user holds `assistants:Chat`, so where the AI assistants are on); `GET /api/auth/me` lists per project the read permissions the user lacks (`assistants_missing`), whose data the chatbot can't see either.
- **Automatic finding triage** has no user. It runs as the service account `triage-agent`, which nobody can sign in as, reads findings only of the projects where that account holds `assistants:RunTriage` (so where the AI assistants are switched on), and is named as the author of its triage decisions.

### The agents' service account

What the built-in agents do on their own (triggered runs, such as automatic triage) is done as the service account `triage-agent`. It has no password and starts with no API tokens, so nobody can sign in as it; only the agents service acts as it.

**It takes no API tokens.** A token for `triage-agent` would act with the account's grants outside any agent: with the Agent role in every project, it could read, triage and annotate all of them. So Nemesis refuses one, for `triage-agent` and for any other account an agent definition names as its `service_account`:

- Creating an API token for such an account, under **Settings > Accounts** or through the API (`POST /api/users/{id}/tokens`, or `POST /api/tokens` by the account itself), is refused with 409. To give an external tool access, create a separate service account with grants of its own. The Agent role can be granted to that account too: the rule is about the accounts agents act as, not the role.
- Saving an agent definition that names an account with active (unrevoked, unexpired) tokens is refused with 409: revoke its tokens first, or name another account.
- Every start of the agents service revokes the active tokens of these accounts (as **Revoke** under **Settings > Accounts** does) and logs each revocation with the token's id, never the token. Tokens created before this rule, or while an account was not yet named, stop working then. Only service accounts' tokens are revoked: a person's account named as a `service_account` keeps its tokens (no run acts as a person's account: its agent starts nothing). The agents service's database role can't change a token itself; it calls one database function that does only this ([database access](agents.md#database-access)).

- **Its access.** The first start gives `triage-agent` a global access grant of the project role **Agent** (see [the roles a deployment starts with](#the-roles-a-deployment-starts-with)), so the agents can work in every project. That happens once: from then on Nemesis never changes the account's grants, and whatever an administrator sets stays across restarts. The grant gives nothing in a project while the AI assistants are switched off there (they start off in every new project): triggered runs start only where the account holds `assistants:RunTriage`.
- **Confining the agents to some projects.** Revoke the global access grant (**Settings > Global access**) and grant `triage-agent` the Agent role in the projects the agents may work in. Triggered runs then start only in those projects. This applies to every built-in agent, since they share the account.
- **Stopping them.** Disable an agent to stop that agent; switch the AI assistants off in a project to stop them there; or disable `triage-agent` or revoke its grants to stop every triggered run. Runs a person starts act as that person and are not affected by the account.
- **Narrowing what they may do.** Grant the account a custom project role with fewer permissions instead of Agent. A triggered agent starts runs only in the projects where the account holds everything its runs need (its `run_permission`, the permissions its writes need and `findings:View`); for example, without `findings:Triage` automatic triage starts nothing, and Settings > Agents says why.

External AI clients can use the [MCP server](mcp.md) at `/api/mcp`. It authenticates with the same tokens and applies the same grants, permissions and tool switches: it reads across the projects where the caller holds each permission, and each write acts in one project and needs the tool's permission there. The chatbot does not use it: its own database tools run inside the agents service.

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
    What a connector's tools return is text from another system, read by a model that can also query the Nemesis data the user may read. A hostile or compromised connector can try to steer the model with that text (prompt injection), and its own tools are a way to send data out. Add only servers you trust as much as Nemesis itself.

- Tool results from a connector are not limited by Nemesis project. What a user sees there is decided by the other system.
- Connectors are used through the chatbot, so only where the user holds `assistants:Chat` and the AI assistants are switched on. A connector can send out whatever the chatbot read in that conversation.

## The operations tools

Grafana, RabbitMQ's management UI, LiteLLM and Phoenix (and, in the development environment only, Hasura's console) are for the people who run the deployment. They know nothing of Nemesis users and show every project's data, so the proxy asks web-api about every request to them and lets through only users whose system roles hold `system:Operate` (Admin, or a custom system role with it):

- `/grafana`, `/phoenix`, `/llm`, `/rabbitmq`
- In development only: Hasura's console and its metadata and schema APIs, everything under `/hasura` except the GraphQL endpoint `/hasura/v1/graphql`. The console asks for the Hasura admin secret as well. Production has no route to them: the admin secret also works on the public GraphQL endpoint (where the proxy can't refuse it inside websocket messages) and never expires, so only the services hold it. See [Hasura](hasura.md).

**In a browser**, open them from **Help**. A browser can't send the Nemesis session token with a page load, so the link first asks web-api for a cookie (`nemesis_operations`): `HttpOnly`, `SameSite=Strict`, sent only to the paths above, and stored by web-api as a hash. It ends with the session it came from: signing out, a password change or a disabled account ends it, and so does losing `system:Operate`, which is checked on every request. A browser that arrives at a tool without the cookie is sent to the web interface, which signs in if needed, gets the cookie and returns to the tool.

**From a script**, send an API token of a user with `system:Operate` (not limited to projects) as `Authorization: Bearer nem_...`. This doesn't work for `/rabbitmq`: the `Authorization` header there carries RabbitMQ's own login, so the proxy checks only the cookie. Reach RabbitMQ's HTTP API from inside the deployment instead.

Prometheus and Tempo have no route: Grafana shows their metrics and traces.

The tools still have their own logins where they have one (Hasura's admin secret, the LiteLLM master key, the RabbitMQ account), and those apply after this check. Grafana and Phoenix have none, so `system:Operate` is the only thing in front of them. Grafana has no accounts at all (no admin user, login form or basic auth): everyone who gets past the check is its anonymous Editor. Grafana has no data source for the Nemesis database: an Editor can read a data source's stored credentials from Grafana's API.

**RabbitMQ** asks for its own account: `RABBITMQ_USER` and `RABBITMQ_PASSWORD` (`nemesis config show --secrets`, or `.env`; in Kubernetes, `credentials.rabbitmq` and the `nemesis-secrets` Secret). It is a single administrator account shared by everyone who opens the UI, and Nemesis' services use it as well, so changing the password means restarting them too. After the login, the UI keeps a token encrypted with `RABBITMQ_UI_TOKEN_KEY` in the browser rather than the password; it expires after 8 hours. The proxy holds no RabbitMQ credentials and doesn't send the UI's `Authorization` header to web-api.

## What is not limited by project

- **The [operations tools](#the-operations-tools)**, including the Hasura console in development (`system:Operate`).
- **Automatic finding triage**, which reads findings of every active project where the AI assistants are on, as `triage-agent` (unless an administrator [confines the account](#the-agents-service-account) to some projects).
- **Bulk enrichment runs** (`system:Operate`) and **deleting all data** (`system:Reset`).
- **Password resets**: a holder of `users:Manage` can reset the password of an account whose system roles are within theirs and sign in with the generated one, and so act as someone who has grants in projects they don't reach (after choosing a new password for it). The reset ends the account's sessions, CLI sign-ins and API tokens, so the person notices.
- **Connector tool results**, which come from another system.
- **Global settings**: the agents' definitions, the deployment's alert destinations and symbol stores apply to all projects and are guarded by their permissions only.
