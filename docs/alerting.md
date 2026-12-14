# Alerting

Nemesis sends alerts when findings matching specific criteria are created, and when users report feedback on a file, to Slack, Discord, Pushover, Matrix, Mattermost, Signal, Telegram, Gotify or WhatsApp (through [Apprise](https://github.com/caronc/apprise/)).

## Enabling Alerting

Choose where alerts go on the **Settings** page, under **Alerts > Alert destinations** (`settings:Manage`):

- **Finding alerts**: alerts on "interesting" files (e.g., parsed credentials, Nosey Parker hits, DPAPI data discovery, etc.), for projects that don't send their alerts to a [destination of their own](#project-alert-destinations). These messages contain the alert name, alert category, any additional details, a sanitized file path and a link to the [file details](usage_guide.md#file-details) and finding details in the dashboard.
- **File feedback**: what users report from the [File Details viewer](usage_guide.md#file-details) (a missing parser or viewer, sensitive data that was missed). Without a destination of its own, feedback goes with the finding alerts.

![Nemesis Slack Alerting](images/nemesis-finding-slack-alert.png)

Pick a provider and a configuration method: the form says what to enter in each field, with an example (see also the [examples below](#examples-for-supported-providers)). Any provider may be used here; a self-hosted one (Matrix, Mattermost, Signal, Gotify) is offered once a server is named for it in `PROJECT_ALERT_SERVERS` (see [Project alert destinations](#project-alert-destinations)). A destination is write-only: Nemesis stores it in PostgreSQL, where no API role can read it, and shows only its provider (holders of `system:Read` see it too); it can be replaced or removed, never read back. Without a finding alert destination, no finding alert is sent for a project without one of its own. API: `GET /api/system/alert-destinations`, and `PUT` or `DELETE` on `/api/system/alert-destinations/alerts` or `/feedback`.

Alerts carry project data out of Nemesis, so they are sent only for projects whose **Alert notifications** switch is on (the project's **Tools** tab; it starts off in a new project: choose a destination under **Send finding alerts to** when creating one, or tick it) and while it is on for the deployment (**Settings > Tools**). Findings and feedback of other projects are not alerted on. See [Data Lifecycle](data_lifecycle.md#what-leaves-nemesis).

Notifications go out through the [egress proxy](network.md#the-egress-proxy), which allows no destination for alerting by default: add the host each destination calls to `EGRESS_PROXY_ALERTING_ALLOW` in `.env` (`[egress] alerting` in `nemesis.toml`; the **Proxy hostname** column of the [examples](#examples-for-supported-providers), e.g. `hooks.slack.com` for Slack webhooks; see [Allowing destinations](network.md#allowing-destinations)). Each delivery may reach only its destination's host, without redirects.

## Alerting Configuration

False positives are a fact of life, and types of files on your operation may create a large number of false positives. Each project chooses which of its findings are alerted on, in its **Tools** tab, under **Filters** in the **Alerts** card, shown while its alerts are on (seen by everyone in the project, changed with `project:ManageTools`; API: `GET`/`PUT /api/projects/{project_id}/alert-filters`):

- **Minimum severity** (0-10, default 4): findings less severe are not alerted on.
- **Included categories** and **Excluded categories**: comma-separated finding categories, like `credential, pii`. Empty included categories allow every category; excluded ones are never alerted on.
- **Included file paths** and **Excluded file paths**: regular expressions, one per line, matched against the file's path. Empty included paths allow every path.

Whether a project sends alerts at all is its **Alert notifications** switch; choosing **No alerts** in the **Alerts** card switches it off and hides the filters. File feedback is not filtered.

If [LLM Agents](./agents.md) are enabled, the **LLM triage values to alert on** will allow you to filter on whether findings were true positives or not. A finding's alert then waits for its LLM triage (except the categories triage skips, which alert at once). If someone cancels that triage run, the finding stays untriaged and its alert is sent at once as an untriaged finding, with the note "LLM triage was cancelled", so a cancel never swallows an alert ([Finding Validator](./agents.md#finding-validator)). That alert is sent once per finding, even if alerting restarts or runs as several replicas: a later cancelled triage run of the same finding sends no second one.

## Project alert destinations

Deployment administrators choose the providers project managers can configure. The default provider list is empty.

```toml
[alerts]
project_providers = ["slack", "discord"]
```

For the environment-file deployment, set `PROJECT_ALERT_PROVIDERS="slack,discord"`. For Helm, set `alerting.env.projectProviders` to the list. Supported values are `slack`, `discord`, `pushover`, `matrix`, `mattermost`, `signal`, `telegram`, `gotify`, and `whatsapp`. Set the alerting proxy's destination allowlist for the enabled providers. Slack webhooks use `hooks.slack.com`, Slack OAuth uses `slack.com`, and Discord uses `discord.com`.

Matrix, Mattermost, Signal API, and Gotify also need a named server. In TOML, set `project_servers = { matrix = { work = "https://matrix.example.org" } }` within `[alerts]`. For the environment-file deployment, set `PROJECT_ALERT_SERVERS='{"matrix":{"work":"https://matrix.example.org"}}'`. In Helm, set `alerting.env.projectServers` to the same map. Include each server host in the alerting proxy allowlist. Configure a public HTTPS endpoint. Matrix uses the supplied homeserver directly and supports unencrypted rooms for this feature.

Under **Settings > Projects**, choose where a new project's finding alerts go under **Send finding alerts to**: **No alerts** (the default), the deployment's destination, or a provider. **No alerts** leaves the project's **Alert notifications** switch off; any other choice switches it on. Change it later in a project's **Tools** tab under **Alerts** (`project:ManageTools`; API: `PUT /api/projects/{project_id}/alert-destination`). Slack accepts the exact incoming webhook URL from Slack, its three component tokens, or an OAuth token and a channel. Nemesis stores the destination in PostgreSQL, where no API role can read it, and only shows whether one is set. **The deployment's alert destination** removes it (`DELETE` on the same path).

Immediate and LLM-triaged finding alerts, and the alerts a cancelled triage run releases, use the project destination, while the project's alert notifications are on. If a configured provider or server is disabled, delivery stops for that project until it is re-enabled, replaced, or removed. Projects without a destination use the deployment's finding alert destination. File feedback always goes to the deployment's destinations. A project's destination is deleted when its data starts being deleted.

Deliveries, the deployment's and the projects', use only the configured HTTPS hostname and port for that destination. Nemesis disables redirects and sends every request through the authenticated alerting proxy, which checks the hostname allowlist and the resolved address at connection time. Matrix uses the approved homeserver directly with discovery disabled.

### Examples for supported providers

The deployment provider list controls which providers the **Projects** page offers. The proxy uses a separate hostname allowlist. For example, enable Slack webhooks and Discord with the following TOML. Add `slack.com` if a project will use Slack OAuth.

```toml
[alerts]
project_providers = ["slack", "discord"]

[egress]
alerting = ["hooks.slack.com", "discord.com"]
```

For an environment-file deployment, the equivalent settings are `PROJECT_ALERT_PROVIDERS="slack,discord"` and `EGRESS_PROXY_ALERTING_ALLOW="hooks.slack.com,discord.com"`. In Helm, set `alerting.env.projectProviders` to the provider list and `egressProxy.allow.alerting` to the comma-separated hostnames. Include hosts used by shared alerts and feedback in the same proxy allowlist.

Use the following examples when filling out a destination, the deployment's or a project's. Replace the example tokens, IDs, phone numbers, and server addresses with your own values.

| Provider setting | Example fields | Proxy hostname |
|---|---|---|
| `slack` | **Paste incoming webhook** with `https://hooks.slack.com/services/T12345678/B12345678/ExampleWebhookToken123`, or **Enter webhook tokens** with those three path segments as Token A, Token B, and Token C. Slack sends alerts to the channel selected when the webhook was created. | `hooks.slack.com` |
| `slack` | **Legacy incoming webhook** with the URL from an existing [Slack legacy custom integration](https://docs.slack.dev/legacy/legacy-custom-integrations/legacy-custom-integrations-incoming-webhooks/). Enter a channel such as `#security-alerts` or channel ID `C12345678` to change the destination, or leave it blank to use the webhook's default channel. | `hooks.slack.com` |
| `slack` | **OAuth token** with `xoxb-12345-example` and channel `#security-alerts` or channel ID `C12345678` | `slack.com` |
| `discord` | **Webhook** with ID `123456789012345678` and token `ExampleDiscordWebhookToken123`. These are the two segments after `/api/webhooks/` in the Discord webhook URL. | `discord.com` |
| `pushover` | **Application** with a Pushover user or group key, your application's API token, and optionally a device such as `work-phone` | `api.pushover.net` |
| `matrix` | **Access token** with server `work`, your Matrix access token, and room alias `#alerts:matrix.example.org`. You can also choose **Username and password** and use a room ID such as `!exampleRoom:matrix.example.org`. | `matrix.example.org` |
| `mattermost` | **Webhook** with server `work` and the token after `/hooks/` in the Mattermost webhook URL. For **Bot token**, supply the bot's token and a channel ID such as `abcdefghijklmnopqrstuvwxyz`. | `mattermost.example.org` |
| `signal` | **Relay** with server `work`, sender `+12025550120`, and recipient `+12025550121`. If the relay requires HTTP Basic authentication, supply its username and password. | `signal.example.org` |
| `telegram` | **Bot** with a BotFather token such as `123456789:ExampleTelegramBotToken123` and chat ID `-1001234567890` | `api.telegram.org` |
| `gotify` | **Application** with server `work` and your Gotify application token | `gotify.example.org` |
| `whatsapp` | **WhatsApp Cloud** with your access token, sender phone-number ID `123456789012345`, and recipient `+12025550121`. If your setup uses a WhatsApp message template, enter its name and language, such as `finding_alert` and `en_US`. | `graph.facebook.com` |

This TOML example registers the named servers used in the table. Merge the entries into your existing configuration, keeping the hostnames needed by all active alert destinations.

```toml
[alerts]
project_providers = ["matrix", "mattermost", "signal", "gotify"]
project_servers = { matrix = { work = "https://matrix.example.org" }, mattermost = { work = "https://mattermost.example.org" }, signal = { work = "https://signal.example.org" }, gotify = { work = "https://gotify.example.org" } }

[egress]
alerting = ["matrix.example.org", "mattermost.example.org", "signal.example.org", "gotify.example.org"]
```
