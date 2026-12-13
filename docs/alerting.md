# Alerting

Nemesis has the ability to send alerts to a variety of services when findings matchig specific criteria are created.

Nemesis uses a project called [Apprise](https://github.com/caronc/apprise/) for its alerting engine. See the [Apprise Wiki](https://github.com/caronc/apprise/wiki) for the string format needed for each alerting service.

## Enabling Alerting

In order to enable alerting, set one or more Apprise compatible URLs to the `APPRISE_URLS` ENV variable (comma-separated for multiple URLs) before launching Nemesis. Once set, alerts on "interesting" files (e.g., parsed credentials, Nosey Parker hits, DPAPI data discovery, etc.) will be pushed to the configuered Slack webhook/channel with **Nemesis** as the bot user. These messages will contain the alert name, alert category, any additional details, a sanitized file path and a link to the [file details](usage_guide.md#file-details) and finding details in the dashboard:

Alerts carry project data out of Nemesis, so they are sent only for projects whose **Alert notifications** switch is on (the project's **Tools** tab; it starts off in a new project: choose a destination under **Send finding alerts to** when creating one, or tick it) and while it is on for the deployment (**Settings > Tools**). Findings and feedback of other projects are not alerted on. See [Data Lifecycle](data_lifecycle.md#what-leaves-nemesis).

Notifications go out through the [egress proxy](network.md#the-egress-proxy), which allows no destination for alerting by default: add the host each Apprise URL calls to `EGRESS_PROXY_ALERTING_ALLOW` in `.env` (for Slack webhooks, `hooks.slack.com`; see [Allowing destinations](network.md#allowing-destinations)). Apprise services that don't use HTTP(S), such as email (`mailto://`), are not supported.

![Nemesis Slack Alerting](images/nemesis-finding-slack-alert.png)

### User Feedback

Apprise allows you to route different messages to different services via a tagging system. If you want user feedback from the [File Details viewer](usage_guide.md#file-details) to be routed for alerting, use an Apprise link with a `feedback` tag (e.g., `slack://Nemesis@T...k/#nemesis-feedback?tag=feedback`) - this will route user feedback actions to that specified channel, with regular alerts going to any configured channel without the feedback tag.

You can configure multiple Apprise URLs for alerting and user feedback (i.e., alerting to multiple services).

## Alerting Configuration

False positives are a fact of life, and types of files on your operation may create a large number of false positives. In order to help with this, Nemesis' alerting system can be dynamically configured after Nemesis is deployed via the **Settings** page on the left navigation bar:

![Nemesis Slack Alerting Settings](images/nemesis_alert_settings.png)

Here alerting can be enabled/disabled, and specific filters can be used to only allow alerts with specific criteria to be delivered.

If [LLM Agents](./agents.md) are enabled, the **LLM Triage Values to Alert On** will allow you to filter on whether findings were true positives or not. A finding's alert then waits for its LLM triage (except the categories triage skips, which alert at once). If someone cancels that triage run, the finding stays untriaged and its alert is sent at once as an untriaged finding, with the note "LLM triage was cancelled", so a cancel never swallows an alert ([Finding Validator](./agents.md#finding-validator)).

MCP `triage_finding` uses the same alert filters as automated agent triage, including when no agent service is running. A successful finding alert consumes the delivery for that finding, including when a later run changes its verdict. A filtered triage entry leaves the finding eligible for a later alert.

Alerting records its delivery claims in PostgreSQL. A failed finding or file-feedback delivery returns to the queue for retry. After a worker crashes, another worker can retry once the claim expires. If a destination accepts an alert just before the worker loses its connection or crashes, the destination can receive a duplicate on retry.

## Project alert destinations

Deployment administrators choose the providers project managers can configure. The default provider list is empty.

```toml
[alerts]
project_providers = ["slack", "discord"]
```

For the environment-file deployment, set `PROJECT_ALERT_PROVIDERS="slack,discord"`. For Helm, set `alerting.env.projectProviders` to the list. Supported values are `slack`, `discord`, `pushover`, `matrix`, `mattermost`, `signal`, `telegram`, `gotify`, and `whatsapp`. Set the alerting proxy's destination allowlist for the enabled providers. Slack webhooks use `hooks.slack.com`, Slack OAuth uses `slack.com`, and Discord uses `discord.com`.

Matrix, Mattermost, Signal API, and Gotify also need a named server. In TOML, set `project_servers = { matrix = { work = "https://matrix.example.org" } }` within `[alerts]`. For the environment-file deployment, set `PROJECT_ALERT_SERVERS='{"matrix":{"work":"https://matrix.example.org"}}'`. In Helm, set `alerting.env.projectServers` to the same map. Include each server host in the alerting proxy allowlist. Configure a public HTTPS endpoint. Matrix uses the supplied homeserver directly and supports unencrypted rooms for this feature.

Under **Settings > Projects**, choose where a new project's finding alerts go under **Send finding alerts to**: **No alerts** (the default), the deployment's channels, or a provider. **No alerts** leaves the project's **Alert notifications** switch off; any other choice switches it on. Change it later in a project's **Tools** tab under **Alert destination** (`project:ManageTools`; API: `PUT /api/projects/{project_id}/alert-destination`). Slack accepts the exact incoming webhook URL from Slack, its three component tokens, or an OAuth token and a channel. Nemesis stores the destination in PostgreSQL, where no API role can read it, and only shows whether one is set. **Use the deployment's channels** removes it (`DELETE` on the same path).

Immediate and LLM-triaged finding alerts, and the alerts a cancelled triage run releases, use the project destination, while the project's alert notifications are on. If a configured provider or server is disabled, delivery stops for that project until it is re-enabled, replaced, or removed. Projects without a destination use the deployment's channels. User feedback keeps its own routing. A project's destination is deleted when its data starts being deleted.

Project deliveries use only the configured HTTPS hostname and port for that destination. Nemesis disables redirects and sends every request through the authenticated alerting proxy, which checks the hostname allowlist and the resolved address at connection time. Matrix uses the approved homeserver directly with discovery disabled.

### Examples for supported providers

The deployment provider list controls which providers the **Projects** page offers. The proxy uses a separate hostname allowlist. For example, enable Slack webhooks and Discord with the following TOML. Add `slack.com` if a project will use Slack OAuth.

```toml
[alerts]
project_providers = ["slack", "discord"]

[egress]
alerting = ["hooks.slack.com", "discord.com"]
```

For an environment-file deployment, the equivalent settings are `PROJECT_ALERT_PROVIDERS="slack,discord"` and `EGRESS_PROXY_ALERTING_ALLOW="hooks.slack.com,discord.com"`. In Helm, set `alerting.env.projectProviders` to the provider list and `egressProxy.allow.alerting` to the comma-separated hostnames. Include hosts used by shared alerts and feedback in the same proxy allowlist.

Use the following examples when filling out a project's destination. Replace the example tokens, IDs, phone numbers, and server addresses with your own values.

| Provider setting | Example project fields | Proxy hostname |
|---|---|---|
| `slack` | **Paste incoming webhook** with `https://hooks.slack.com/services/T12345678/B12345678/ExampleWebhookToken123`, or **Enter webhook tokens** with those three path segments as Token A, Token B, and Token C | `hooks.slack.com` |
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
