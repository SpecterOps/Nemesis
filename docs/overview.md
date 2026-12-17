# Overview

The goal of Nemesis is to create an extensible file-processing system for
Adversary Simulation operations which takes files collected from C2 agents and
provides automated analysis and assists with triage.

## Project Structure

- **./docs/** - Documentation that's published to the GitHub page
- **./infra/** - Infrastructure files (Dapr, Postgres, etc.)
- **./libs/** - Shared libraries between projects and the file_enrichment_modules
- **./projects/** - Applications that comprise the various Nemesis services
- **./tools/** - Miscellaneous helper scripts

## Design Choices

Many of the decisions made with Nemesis 1.X resulted in an over-engineered system that was less flexible and difficult to expand/maintain. Nemesis 2.0 aims to take lessons learned and simplifies the entire architecture:

- Docker/Docker-Compose is used instead of k8s for speed of development
and general ease of use, especially as we didn't experiment with scaling in the
previous version (we may move back to k8s at some point).
- Dapr is now used to increase reliability and to offload infrastructure plumbing concerns
- Strict protobuf schemas were dropped in favor of a flexible schema
- Overall project code/approaches were greatly simplified
- Dropped Elasticsearch (the largest resource hog) in favor of consolidating with PostgreSQL
- Containers are isolated by network and nothing reaches the internet except through an authenticating egress proxy
with per-service destination allowlists (see [Network Isolation and the Egress Proxy](network.md))

### HTTP Endpoint

Easy for people to create consumers without needing to structure their messages
with protobuf.

### RabbitMQ

We still use RabbitMQ as the main queuing system for Nemesis. While
RabbitMQ does not have some of the features of Kafka such as persistent storage
and replay, it is significantly lighter weight and can still scale well.

With Dapr pub/sub integration, this can easily be swapped out.


# Dapr

Nemesis 2.0 makes heavy use of [Dapr](https://dapr.io/), the Distributed Application Runtime. The Dapr components that Nemesis utilizes are detailed in the following sections. Images in this page were pulled from the appropriate locations from the [Dapr Documentation](https://docs.dapr.io/).

## Pubsub

Nemesis utilizes the [Dapr Publish & subscribe](https://docs.dapr.io/developing-applications/building-blocks/pubsub/) building block for its internal queueing system. Currently, Nemesis utilizes RabbitMQ for the queue, but this can easily be easily swapped for [alternative systems](https://docs.dapr.io/reference/components-reference/supported-pubsub/) like Kafka or Redis Streams by ensuring the provider is stood up in the [docker-compose.yml](https://github.com/SpecterOps/Nemesis/tree/main/docker-compose.yml), modifying the [pubsub.yaml](https://github.com/SpecterOps/Nemesis/tree/main/infra/dapr/components/pubsub.yaml) file with an alternative provider, and ensuring the connection string is passed through via an environment variable as in the current pubsub.yaml example.

![Dapr Pubsub](images/dapr-pubsub-overview-components.png)

## Workflows

[Dapr Workflows](https://docs.dapr.io/developing-applications/building-blocks/workflow/workflow-overview/) enable developers to build reliable, long-running business processes as code. They provide a way to orchestrate microservices with built-in state management, error handling, and retry logic for complex distributed applications.

![Dapr Workflow Overview](images/dapr-workflow-overview.png)

Nemesis uses in two specific places/services. First, in the [file_enrichment](https://github.com/SpecterOps/Nemesis/tree/main/projects/file_enrichment/file_enrichment/workflow.py) project, Dapr workflows are used to control the main file enrichment processing logic. The **enrichment_workflow()** function controls the main enrichment workflow, with the **enrichment_module_workflow()** function invoked as a child workflow.

The [document_conversion](https://github.com/SpecterOps/Nemesis/tree/main/projects/document_conversion/document_conversion/main.py) project also implements a Dapr workflow in the **document_conversion_workflow()** function to handle converting documents and extracting text. This is broken out into a separate project as it's a time-consuming task.

## Secrets

Nemesis uses the [Dapr Secrets management](https://docs.dapr.io/developing-applications/building-blocks/secrets/secrets-overview/) building block to protect secrets internally (like PostgreSQL connection parameters). Currently the [Local environment variables](https://docs.dapr.io/reference/components-reference/supported-secret-stores/envvar-secret-store/) component is used. These secrets are also referenced within some Dapr files such as [pubsub.yaml](https://github.com/SpecterOps/Nemesis/tree/main/infra/dapr/components/pubsub.yaml).

This reason for using this abstraction is so alternative secret management systems like [Vault or Kubernetes secrets](https://docs.dapr.io/reference/components-reference/supported-secret-stores/) can be used in the future:

![Dapr Secrets](images/dapr-secrets-overview-cloud-stores.png)

Each service can read only the secrets it needs: every app's Dapr configuration (`infra/dapr/configuration/`, and the `Configuration` objects of the Helm chart) sets [secret scopes](https://docs.dapr.io/developing-applications/building-blocks/secrets/secrets-scopes/) that deny every secret except the ones that app reads (components such as the pub/sub and state store still resolve their own). The agents service reads no owner's credential at all: it logs in to Postgres as its own role, and its sidecar holds no owner's login and loads no state store; the pub/sub components limit it to the topics it uses ([Database access](agents.md#database-access)). The Dapr sidecars only accept calls that carry the Dapr API token (`DAPR_API_TOKEN`, generated like the other secrets), and their API listens on the loopback interface only, so other containers can't reach it. The Dapr SDKs send the token from the `DAPR_API_TOKEN` environment variable; code that calls a sidecar's HTTP API directly adds the `dapr-api-token` header with `common.dapr_auth.dapr_api_headers()`. The sidecars call each other over mTLS, each with a certificate for its own app ID only (see [Network Isolation and the Egress Proxy](network.md#dapr-sidecar-identities)).

An example of retrieving secrets is in [libs/common/common/db.py](https://github.com/SpecterOps/Nemesis/blob/main/libs/common/common/db.py) which retrieves individual PostgreSQL connection parameters (`POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_DB`, `POSTGRES_PARAMETERS`) and constructs the connection string.

## Service Invocation

In a few places in Nemesis, Dapr's [Service Invocation](https://docs.dapr.io/developing-applications/building-blocks/service-invocation/service-invocation-overview/) building block is used to ease the complexity of some API invocations. This building block is specifically used when calling the Gotenberg API and when calling some of the internal file enrichment APIs by the web API. In Docker Compose, the sidecars find each other through Docker DNS (`<app-id>:50050`) rather than mDNS, which doesn't work on the internal networks (see [Network Isolation and the Egress Proxy](network.md)).
