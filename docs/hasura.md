# Hasura

Nemesis uses Hasura to wrap the PostgreSQL backend to easily build a GraphQL and REST API for the structure Nemesis data model.

**The Hasura console is in the development environment only** (`nemesis start dev`). There, **Help > Hasura Interface** opens it at `/hasura/console/` for users whose system roles hold `system:Operate`, and it then asks for the value of `HASURA_ADMIN_SECRET` (in `.env`). Production, with Docker Compose or Helm, has no console and no route to Hasura's metadata and schema APIs. The admin secret also works on the public GraphQL endpoint, including inside a websocket's first message where the proxy can't refuse it, and it never expires: anyone who once held it would keep full access to every project after losing theirs. So no Nemesis service holds it: only Hasura itself has it, and the services read and write the database directly. Hasura logs in to the database as its own role, `nemesis_hasura` (both its data and its metadata connection), not as the owner: see [Database roles](database_roles.md).

## Access model

- **Users** (the web UI and [scripts](scripting.md)) call Hasura at `/hasura` with the same token they use for the REST API, in an `Authorization: Bearer` header: a session token from signing in, or an API token. For every request and every new subscription connection Hasura asks web-api who the caller is (`HASURA_GRAPHQL_AUTH_HOOK`, `GET /auth/hasura`) and refuses the request without a valid token. An API token limited to some projects is refused: use the REST API with it.
- Every user has the one Hasura role, `user`, defined in `infra/hasura/metadata/tables.yaml` (mirrored in `k8s/helm/nemesis/files/tables.yaml`). Each of its permissions is the same two tests, evaluated on every query:
    - the row's project (its `project_id` column) is one the request may see (`X-Hasura-Projects`, a Postgres array of project ids such as `{3f2c...,9a1b...}`: the caller's projects, narrowed to the active one), and
    - the caller holds the permission the table needs in that project, such as `files:List` or `credentials:ViewDpapi` (the view `auth.project_access`, which applies grants, groups, global access grants, project dates and tool switches). Tables that belong to no project need a system permission (the view `auth.user_permissions`), or a tool permission in any project.

    A revoked or ended grant, a tool switched off, a changed role or a disabled account therefore also applies to subscriptions that are already open.

    Rows name their project by id. Every table of project data has an object relationship `project` to `projects`, whose only readable columns are `id` and `name`, for the projects the request may see: query `project { name }` to show a project's name. The rest of a project (dates, retention, phase) comes from the REST API.

    One column is filtered on its own: a file's number of findings. `files_enriched.findings_count` is a computed field (the function `files_enriched_findings_count`) that is `null` unless the file's project is in `X-Hasura-Findings-Projects` (an array of project ids, like `X-Hasura-Projects`), the projects where the caller holds `findings:List`. That list is fixed for an open subscription's connection, which ends within minutes. The stored count, `findings_total`, is left out of the role's columns, so `files_enriched` lists its columns instead of `*`: a column added to the table must be added there too. The role can make only the writes the UI itself makes (triage entries, file views, feedback, file tags, a project's Yara rules, agent prompts, symbol stores, and deleting file links), each with its own permission, and triage, view and feedback entries are recorded under the caller's own username. It has no access to the SQL (`run_sql`) or metadata APIs.
- **The admin secret** (`HASURA_ADMIN_SECRET`) bypasses these filters. Only the Hasura console uses it, in development; no Nemesis service holds it. Never give it to a person in production: it works on the public GraphQL endpoint and never expires.

If you track a new table or add a UI feature that writes one through GraphQL, add its entry to the table in `projects/web_api/tests/test_hasura_metadata.py` (how the table's rows reach their project, and the permission each operation needs) and write the matching permissions for the `user` role in both metadata files. That test fails for a tracked table without an entry and for a permission that differs from it; `projects/web_api/tests/test_hasura_integration.py` runs the same checks against a live Hasura when pointed at one.

## Console

In the development environment, the Hasura console lets you explore the schema and query data:

![Hasura's Console](images/hasura-console.png)

***Note:*** There is a [quickstart to Hasura queries here](https://hasura.io/docs/latest/queries/quickstart/).

The "Data" tab on top allows you to query the database in a more traditional manner:

![Hasura Data](images/hasura-data.png)

## Scripting

To query Nemesis from your own scripts with an API token, see [Scripting](scripting.md).
