# Alerting Service

A microservice for the Nemesis platform that handles alert notifications through various channels using the [Apprise](https://github.com/caronc/apprise) library.

## Purpose

This service processes alert events from the Nemesis platform and delivers notifications to the destinations set in the web interface: the deployment's (Settings > Alerts: finding alerts and file feedback) and each project's own. Supported providers: Slack, Discord, Pushover, Matrix, Mattermost, Signal, Telegram, Gotify and WhatsApp (`libs/common/common/project_alerts.py`).

## Features

- Notifications via Apprise, each in a one-shot worker that may reach only its destination's host, through the egress proxy
- Rate limiting with configurable concurrent alert processing
- Automatic retry logic with exponential backoff
- File feedback and LLM triage results read from the database every few seconds
- File feedback to its own destination, or with the finding alerts
- Health monitoring endpoint

## Configuration

The service is configured using environment variables:

- `PROJECT_ALERT_PROVIDERS`, `PROJECT_ALERT_SERVERS`: the providers projects may use, and the named servers of
  self-hosted providers (for the deployment's destinations too)
- `MAX_CONCURRENT_ALERTS`: Maximum number of concurrent alert processing (default: 10)
- `MAX_ALERT_RETRIES`: Number of retry attempts for failed alerts (default: 5)
- `RETRY_DELAY_SECONDS`: Delay between retry attempts (default: 30)
- `NEMESIS_URL`: Base URL of the Nemesis installation (default: http://localhost/)
- `POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_DB`, `NEMESIS_ALERTING_DB_PASSWORD`: the database, logged in to as
  `nemesis_alerting`

## Database access

The service holds no Dapr secret, no Hasura admin secret and not the database owner's password. It logs in as
`nemesis_alerting`, a role granted no table: it may only call the functions of the `alerting` schema
(`infra/postgres/01-schema.sql`, "THE ALERTING SERVICE"), which hand it what an alert says (a project's alert filters, file
feedback, LLM triage results, a project's name and alert destination, the deployment's alert destinations) of the
projects whose alerts are on.

## Alert Sources

1. **Direct alerts**: Published to the `alert` topic via Dapr pub/sub
2. **Finding alerts**: New findings, published by file enrichment
3. **LLM triage alerts**: Findings LLM triage has decided on (with `--llm`), each alerted once
   - A finding whose triage run was cancelled is alerted as untriaged, once (`alerting.claim_untriaged_finding` claims it in the database, `findings.triage_release_alerted_at`)
4. **Feedback alerts**: Automatically generated from user feedback in the files_feedback table

## Endpoints

- `GET /healthz`: Health check endpoint for Docker healthcheck
