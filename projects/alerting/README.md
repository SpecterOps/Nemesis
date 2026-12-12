# Alerting Service

A microservice for the Nemesis platform that handles alert notifications through various channels using the [Apprise](https://github.com/caronc/apprise) library.

## Purpose

This service processes alert events from the Nemesis platform and delivers notifications to configured external services like Slack, Discord, email, webhooks, and other notification platforms supported by Apprise.

## Features

- Multi-channel notification support via Apprise
- Rate limiting with configurable concurrent alert processing
- Automatic retry logic with exponential backoff
- File feedback and LLM triage results read from the database every few seconds
- Support for tagged notifications to specific channels
- Health monitoring and test endpoints

## Configuration

The service is configured using environment variables:

- `APPRISE_URLS`: Comma-separated list of Apprise notification URLs with optional tags
- `MAX_CONCURRENT_ALERTS`: Maximum number of concurrent alert processing (default: 10)
- `MAX_ALERT_RETRIES`: Number of retry attempts for failed alerts (default: 5)
- `RETRY_DELAY_SECONDS`: Delay between retry attempts (default: 30)
- `NEMESIS_URL`: Base URL of the Nemesis installation (default: http://localhost/)
- `POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_DB`, `NEMESIS_ALERTING_DB_PASSWORD`: the database, logged in to as
  `nemesis_alerting`

## Database access

The service holds no Dapr secret, no Hasura admin secret and not the database owner's password. It logs in as
`nemesis_alerting`, a role granted no table: it may only call the functions of the `alerting` schema
(`infra/postgres/01-schema.sql`, "THE ALERTING SERVICE"), which hand it what an alert says (the alert settings, file
feedback, LLM triage results, a project's name and alert destination) of the projects whose alerts are on.

## Alert Sources

1. **Direct alerts**: Published to the `alert` topic via Dapr pub/sub
2. **Finding alerts**: New findings, published by file enrichment
3. **LLM triage alerts**: Findings LLM triage has decided on (with `--llm`), each alerted once
4. **Feedback alerts**: Automatically generated from user feedback in the files_feedback table

## Endpoints

- `GET /healthz`: Health check endpoint for Docker healthcheck
- `POST /test/alert`: Test endpoint for sending sample alerts

## Notification Channels

Supports all Apprise-compatible services including:
- Slack
- Discord
- Microsoft Teams
- Email (SMTP)
- Webhooks
- And many more...
