{{/*
Expand the name of the chart.
*/}}
{{- define "nemesis.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "nemesis.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "nemesis.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "nemesis.labels" -}}
helm.sh/chart: {{ include "nemesis.chart" . }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: nemesis
{{- end }}

{{/*
Selector labels for a given component
Usage: {{ include "nemesis.selectorLabels" (dict "name" "web-api" "context" .) }}
*/}}
{{- define "nemesis.selectorLabels" -}}
app.kubernetes.io/name: {{ .name }}
app.kubernetes.io/instance: {{ .context.Release.Name }}
{{- end }}

{{/*
Image reference helper
Usage: {{ include "nemesis.image" (dict "image" .Values.webApi.image "context" .) }}
*/}}
{{- define "nemesis.image" -}}
{{- if .image.registry -}}
{{ .image.registry }}/{{ .image.repository }}:{{ .image.tag | default "latest" }}
{{- else if .context.Values.global.imageRegistry -}}
{{ .context.Values.global.imageRegistry }}/{{ .image.repository }}:{{ .image.tag | default "latest" }}
{{- else -}}
{{ .image.repository }}:{{ .image.tag | default "latest" }}
{{- end -}}
{{- end }}

{{/*
Namespace
*/}}
{{- define "nemesis.namespace" -}}
{{- default .Release.Namespace .Values.namespace }}
{{- end }}

{{/*
PostgreSQL connection string
*/}}
{{- define "nemesis.postgresConnectionString" -}}
{{ include "nemesis.postgresUrl" (dict "context" . "host" "pgbouncer" "database" .Values.postgres.database "parameters" true) }}
{{- end }}

{{/*
Percent-encode a value for the user or password part of a URL ("p@ss word" -> "p%40ss%20word").
urlquery writes a space as "+", which libpq and amqp clients would read as a literal plus.
*/}}
{{- define "nemesis.urlEncode" -}}
{{ toString . | urlquery | replace "+" "%20" }}
{{- end }}

{{/*
postgresql:// URL with encoded credentials. dict: context, host, database, parameters (bool)
*/}}
{{- define "nemesis.postgresUrl" -}}
{{- $v := .context.Values -}}
postgresql://{{ include "nemesis.urlEncode" $v.credentials.postgres.user }}:{{ include "nemesis.urlEncode" (include "nemesis.postgresPassword" .context) }}@{{ .host }}:{{ $v.postgres.port }}/{{ .database }}{{ if .parameters }}?{{ $v.postgres.parameters }}{{ end }}
{{- end }}

{{/*
RabbitMQ connection string
*/}}
{{- define "nemesis.rabbitmqConnectionString" -}}
amqp://{{ include "nemesis.urlEncode" .Values.credentials.rabbitmq.user }}:{{ include "nemesis.urlEncode" (include "nemesis.rabbitmqPassword" .) }}@rabbitmq:5672
{{- end }}

{{/*
Common Dapr annotations for a service
Usage: {{ include "nemesis.daprAnnotations" (dict "appId" "web-api" "appPort" "8000" "config" "dapr-config" "maxRequestSize" "1Gi") }}
Pass "mountSecrets" false to keep the Dapr secrets file out of the sidecar, and "appTokenSecret" the Secret whose
token the sidecar presents to its app (web-api and agents check one, each its own).
*/}}
{{- define "nemesis.daprAnnotations" -}}
dapr.io/enabled: "true"
dapr.io/app-id: {{ .appId | quote }}
dapr.io/app-port: {{ .appPort | quote }}
dapr.io/config: {{ .config | default "dapr-config" | quote }}
dapr.io/sidecar-image: {{ .sidecarImage | quote }}
dapr.io/http-max-request-size: {{ .maxRequestSizeMB | default "300" | quote }}
dapr.io/enable-metrics: "true"
dapr.io/metrics-port: {{ .metricsPort | default "9090" | quote }}
dapr.io/graceful-shutdown-seconds: "5"
dapr.io/log-level: {{ .logLevel | default "info" | quote }}
# Every call to the sidecar's API needs the token (apps get it as DAPR_API_TOKEN, see nemesis.daprApiTokenEnv),
# and the API listens on loopback only
dapr.io/api-token-secret: "nemesis-dapr-api-token"
{{- if .appTokenSecret }}
# The sidecar presents this token on the calls it makes to the app (pub/sub deliveries, invocations), so the app can
# tell its sidecar from anything else that reaches its port. Its own Secret: the other apps hold the API token
dapr.io/app-token-secret: {{ .appTokenSecret | quote }}
{{- end }}
dapr.io/sidecar-listen-addresses: "[::1],127.0.0.1"
# Secrets come from the local-file store; the built-in Kubernetes store would need an API token and RBAC
dapr.io/disable-builtin-k8s-secret-store: "true"
{{- if ne (toString .mountSecrets) "false" }}
dapr.io/volume-mounts: "dapr-secrets:/dapr/secrets"
{{- end }}
dapr.io/sidecar-cpu-request: {{ .sidecarCpuRequest | default "50m" | quote }}
dapr.io/sidecar-memory-request: {{ .sidecarMemoryRequest | default "64Mi" | quote }}
dapr.io/sidecar-cpu-limit: {{ .sidecarCpuLimit | default "300m" | quote }}
dapr.io/sidecar-memory-limit: {{ .sidecarMemoryLimit | default "256Mi" | quote }}
{{- if .maxConcurrency }}
dapr.io/app-max-concurrency: {{ .maxConcurrency | quote }}
{{- end }}
{{- end }}

{{/*
Common environment variables for services that need DB access
*/}}
{{- define "nemesis.postgresEnv" -}}
- name: POSTGRES_USER
  valueFrom:
    secretKeyRef:
      name: nemesis-secrets
      key: POSTGRES_USER
- name: POSTGRES_PASSWORD
  valueFrom:
    secretKeyRef:
      name: nemesis-secrets
      key: POSTGRES_PASSWORD
- name: POSTGRES_HOST
  value: "pgbouncer"
- name: POSTGRES_PORT
  value: {{ .Values.postgres.port | quote }}
- name: POSTGRES_DB
  value: {{ .Values.postgres.database | quote }}
- name: POSTGRES_PARAMETERS
  value: {{ .Values.postgres.parameters | quote }}
{{- end }}

{{/*
The services with their own identity in the bundled SeaweedFS (files/seaweedfs-entrypoint.sh, which gives each only
the actions it needs), as JSON
*/}}
{{- define "nemesis.s3Services" -}}
{{- list "web-api" "file-enrichment" "document-conversion" "agents" "decompiler" "dotnet" "titus" "housekeeping" "archive-worker" | toJson -}}
{{- end }}

{{/*
nemesis-secrets' entries for each service's S3 keys, S3_ACCESS_KEY_<NAME> and S3_SECRET_KEY_<NAME>. The bundled
SeaweedFS: the service's own identity, access key "<accessKey>-<service>" and secret key the SHA-256 (hex) of
"<service>:<secretKey>" (the entrypoint derives the same), so no service holds the admin key or another service's.
An external store: its own keys, the same for every service.
*/}}
{{- define "nemesis.s3ServiceKeys" -}}
{{- $access := .Values.credentials.s3.accessKey -}}
{{- $secret := include "nemesis.s3SecretKey" . -}}
{{- range include "nemesis.s3Services" . | fromJsonArray }}
{{- $suffix := . | upper | replace "-" "_" }}
{{- if eq $.Values.storage.backend "seaweedfs" }}
S3_ACCESS_KEY_{{ $suffix }}: {{ printf "%s-%s" $access . | quote }}
S3_SECRET_KEY_{{ $suffix }}: {{ printf "%s:%s" . $secret | sha256sum | quote }}
{{- else }}
S3_ACCESS_KEY_{{ $suffix }}: {{ $access | quote }}
S3_SECRET_KEY_{{ $suffix }}: {{ $secret | quote }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Environment variables for a service that uses the object store: its own S3 keys (the service's name in
nemesis.s3Services). dict: context, service
*/}}
{{- define "nemesis.s3Env" -}}
{{- $suffix := .service | upper | replace "-" "_" -}}
{{- if not (has .service (include "nemesis.s3Services" .context | fromJsonArray)) -}}
{{- fail (printf "nemesis.s3Env: %q is not in nemesis.s3Services" .service) -}}
{{- end -}}
{{- with .context -}}
- name: S3_ACCESS_KEY
  valueFrom:
    secretKeyRef:
      name: nemesis-secrets
      key: S3_ACCESS_KEY_{{ $suffix }}
- name: S3_SECRET_KEY
  valueFrom:
    secretKeyRef:
      name: nemesis-secrets
      key: S3_SECRET_KEY_{{ $suffix }}
- name: STORAGE_BACKEND
  value: {{ .Values.storage.backend | quote }}
- name: S3_ENDPOINT
  value: {{ include "nemesis.storageEndpoint" . | quote }}
- name: S3_REGION
  value: {{ .Values.storage.s3.region | quote }}
- name: S3_BUCKET
  value: {{ .Values.storage.s3.bucket | quote }}
{{- if eq .Values.storage.backend "s3" }}
# The egress proxy's storage listener, as the storage user
- name: S3_PROXY_URL
  valueFrom:
    secretKeyRef:
      name: nemesis-egress-proxy
      key: storage-url
{{- end }}
{{- end }}
{{- end }}

{{/*
The object store's S3 endpoint URL (S3_ENDPOINT): storage.s3.endpoint for an external store (storage.backend "s3"),
else the bundled SeaweedFS. Fails on a bad backend or endpoint (an http:// or https:// URL with a host and optional
port), or on "s3" without an external endpoint or the store's secret key.
*/}}
{{- define "nemesis.storageEndpoint" -}}
{{- $backend := .Values.storage.backend -}}
{{- if eq $backend "seaweedfs" -}}
http://seaweedfs:8333
{{- else if eq $backend "s3" -}}
{{- $endpoint := required "storage.s3.endpoint is required for storage.backend=s3 (the store's URL, e.g. https://s3.us-east-1.amazonaws.com)" .Values.storage.s3.endpoint -}}
{{- if not (regexMatch "^https?://[A-Za-z0-9._-]+(:[0-9]{1,5})?/?$" $endpoint) -}}
{{- fail (printf "storage.s3.endpoint must be an http:// or https:// URL with a host and optional port, got %q" $endpoint) -}}
{{- end -}}
{{- if eq (include "nemesis.storageHost" (dict "endpoint" $endpoint)) "seaweedfs" -}}
{{- fail "storage.backend=s3 is an external store: set storage.s3.endpoint to its URL" -}}
{{- end -}}
{{- if not .Values.credentials.s3.secretKey -}}
{{- fail "credentials.s3.secretKey (the external store's secret key) is required for storage.backend=s3" -}}
{{- end -}}
{{- trimSuffix "/" $endpoint -}}
{{- else -}}
{{- fail (printf "storage.backend must be seaweedfs or s3, got %q" $backend) -}}
{{- end -}}
{{- end }}

{{/* The host (lower case) of an S3 endpoint URL. dict: endpoint */}}
{{- define "nemesis.storageHost" -}}
{{- regexReplaceAll "^https?://([A-Za-z0-9._-]+)(:[0-9]+)?/?$" .endpoint "${1}" | lower -}}
{{- end }}

{{/* The port of an S3 endpoint URL (its own, else 443 for https and 80 for http). dict: endpoint */}}
{{- define "nemesis.storagePort" -}}
{{- $port := regexReplaceAll "^https?://[A-Za-z0-9._-]+(:([0-9]+))?/?$" .endpoint "${2}" -}}
{{- if $port }}{{ $port }}{{ else if hasPrefix "https://" .endpoint }}443{{ else }}80{{ end -}}
{{- end }}

{{/* The storage role's destinations (egressProxy.allow.storage, else the endpoint's host); empty for the bundled store */}}
{{- define "nemesis.storageAllow" -}}
{{- if eq .Values.storage.backend "s3" -}}
{{- .Values.egressProxy.allow.storage | default (include "nemesis.storageHost" (dict "endpoint" (include "nemesis.storageEndpoint" .))) -}}
{{- end -}}
{{- end }}

{{/* The storage role's destination ports (egressProxy.storagePorts, else the endpoint's port), comma-separated */}}
{{- define "nemesis.storagePorts" -}}
{{- $ports := list -}}
{{- range .Values.egressProxy.storagePorts }}{{ $ports = append $ports (toString (int .)) }}{{ end -}}
{{- if not $ports }}{{ $ports = list (include "nemesis.storagePort" (dict "endpoint" (include "nemesis.storageEndpoint" .))) }}{{ end -}}
{{- join "," $ports -}}
{{- end }}

{{/*
Common environment variables for services that need RabbitMQ access
*/}}
{{- define "nemesis.rabbitmqEnv" -}}
- name: RABBITMQ_USER
  valueFrom:
    secretKeyRef:
      name: nemesis-secrets
      key: RABBITMQ_USER
- name: RABBITMQ_PASSWORD
  valueFrom:
    secretKeyRef:
      name: nemesis-secrets
      key: RABBITMQ_PASSWORD
- name: RABBITMQ_CONNECTION_STRING
  valueFrom:
    secretKeyRef:
      name: nemesis-secrets
      key: RABBITMQ_CONNECTION_STRING
{{- end }}

{{/*
Init container that waits for PostgreSQL to be ready.
Usage: {{ include "nemesis.waitForPostgres" . | nindent 8 }}
*/}}
{{- define "nemesis.waitForPostgres" -}}
- name: wait-for-postgres
  image: busybox:1.38.0@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4
  command: ['sh', '-c', 'until nc -z postgres 5432; do echo "Waiting for PostgreSQL..."; sleep 2; done']
{{- end }}

{{/*
Init container that waits for RabbitMQ to be ready.
Usage: {{ include "nemesis.waitForRabbitmq" . | nindent 8 }}
*/}}
{{- define "nemesis.waitForRabbitmq" -}}
- name: wait-for-rabbitmq
  image: busybox:1.38.0@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4
  command: ['sh', '-c', 'until nc -z rabbitmq 5672; do echo "Waiting for RabbitMQ..."; sleep 2; done']
{{- end }}

{{/*
Init container that waits for PgBouncer to be ready.
Usage: {{ include "nemesis.waitForPgbouncer" . | nindent 8 }}
*/}}
{{- define "nemesis.waitForPgbouncer" -}}
- name: wait-for-pgbouncer
  image: busybox:1.38.0@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4
  command: ['sh', '-c', 'until nc -z pgbouncer 5432; do echo "Waiting for PgBouncer..."; sleep 2; done']
{{- end }}

{{/*
Init containers that wait for PgBouncer and RabbitMQ.
Usage: include in pod spec under initContainers
*/}}
{{- define "nemesis.waitForInfra" -}}
{{- include "nemesis.waitForPgbouncer" . }}
{{ include "nemesis.waitForRabbitmq" . }}
{{- end }}

{{/*
Volume definition for Dapr secrets file.
Usage: include in pod spec under volumes
*/}}
{{- define "nemesis.daprSecretsVolume" -}}
- name: dapr-secrets
  secret:
    secretName: nemesis-dapr-secrets
{{- end }}

{{/*
Volume mount for Dapr secrets file.
Usage: include in container spec under volumeMounts
*/}}
{{- define "nemesis.daprSecretsVolumeMount" -}}
- name: dapr-secrets
  mountPath: /dapr/secrets
  readOnly: true
{{- end }}

{{/*
Hasura admin secret. Uses credentials.hasura.adminSecret when set to something other than the old
public default; otherwise keeps the value already stored in the nemesis-secrets Secret (so upgrades
don't rotate it), or generates a random one on first install. Resolved once per render so every
template gets the same value.
*/}}
{{- define "nemesis.hasuraAdminSecret" -}}
{{- if not (hasKey .Values.credentials.hasura "_resolvedAdminSecret") -}}
{{- $secret := .Values.credentials.hasura.adminSecret | default "" -}}
{{- if or (eq $secret "") (eq $secret "pass456") -}}
{{- $secret = "" -}}
{{- $existing := lookup "v1" "Secret" (include "nemesis.namespace" .) "nemesis-secrets" -}}
{{- if and $existing $existing.data (hasKey $existing.data "HASURA_ADMIN_SECRET") -}}
{{- $stored := index $existing.data "HASURA_ADMIN_SECRET" | b64dec -}}
{{- if and (ne $stored "") (ne $stored "pass456") -}}
{{- $secret = $stored -}}
{{- end -}}
{{- end -}}
{{- if eq $secret "" -}}
{{- $secret = randAlphaNum 48 -}}
{{- end -}}
{{- end -}}
{{- $_ := set .Values.credentials.hasura "_resolvedAdminSecret" $secret -}}
{{- end -}}
{{- index .Values.credentials.hasura "_resolvedAdminSecret" -}}
{{- end }}

{{/*
Legacy LiteLLM password from llm.litellm.env.litellmAdminPassword (pre-credentials.litellm values), or "admin123",
the value older releases used for both the LiteLLM master key and salt.
*/}}
{{- define "nemesis.litellmLegacyPassword" -}}
{{- $llm := .Values.llm | default dict -}}
{{- $litellm := $llm.litellm | default dict -}}
{{- $env := $litellm.env | default dict -}}
{{- $env.litellmAdminPassword | default "admin123" -}}
{{- end }}

{{/*
LiteLLM master key ("sk-" + credentials.litellm.adminPassword). When unset or the old public default
("admin123"), keeps the value already stored in nemesis-secrets or generates a random one.
*/}}
{{- define "nemesis.litellmMasterKey" -}}
{{- if not (hasKey .Values.credentials.litellm "_resolvedMasterKey") -}}
{{- $password := .Values.credentials.litellm.adminPassword | default (include "nemesis.litellmLegacyPassword" .) -}}
{{- $key := "" -}}
{{- if and (ne $password "") (ne $password "admin123") -}}
{{- $key = printf "sk-%s" $password -}}
{{- else -}}
{{- $existing := lookup "v1" "Secret" (include "nemesis.namespace" .) "nemesis-secrets" -}}
{{- if and $existing $existing.data (hasKey $existing.data "LITELLM_MASTER_KEY") -}}
{{- $stored := index $existing.data "LITELLM_MASTER_KEY" | b64dec -}}
{{- if and (ne $stored "") (ne $stored "sk-admin123") -}}
{{- $key = $stored -}}
{{- end -}}
{{- end -}}
{{- if eq $key "" -}}
{{- $key = printf "sk-%s" (randAlphaNum 48) -}}
{{- end -}}
{{- end -}}
{{- $_ := set .Values.credentials.litellm "_resolvedMasterKey" $key -}}
{{- end -}}
{{- index .Values.credentials.litellm "_resolvedMasterKey" -}}
{{- end }}

{{/*
LiteLLM salt key. Uses credentials.litellm.saltKey when set; otherwise keeps the stored value. An
existing release without a stored salt used its old master key (normally "sk-admin123") as its salt, and keeps
it so credentials LiteLLM already encrypted stay readable; a fresh install gets a random salt.
*/}}
{{- define "nemesis.litellmSaltKey" -}}
{{- if not (hasKey .Values.credentials.litellm "_resolvedSaltKey") -}}
{{- $salt := .Values.credentials.litellm.saltKey | default "" -}}
{{- if eq $salt "" -}}
{{- $existing := lookup "v1" "Secret" (include "nemesis.namespace" .) "nemesis-secrets" -}}
{{- if and $existing $existing.data -}}
{{- if hasKey $existing.data "LITELLM_SALT_KEY" -}}
{{- $salt = index $existing.data "LITELLM_SALT_KEY" | b64dec -}}
{{- else -}}
{{- $salt = printf "sk-%s" (include "nemesis.litellmLegacyPassword" .) -}}
{{- end -}}
{{- end -}}
{{- if eq $salt "" -}}
{{- $salt = printf "sk-%s" (randAlphaNum 48) -}}
{{- end -}}
{{- end -}}
{{- $_ := set .Values.credentials.litellm "_resolvedSaltKey" $salt -}}
{{- end -}}
{{- index .Values.credentials.litellm "_resolvedSaltKey" -}}
{{- end }}

{{/*
Dapr app IDs allowed to load the secret store and the components that read from it (state store).
Every Dapr app except gotenberg, which renders attacker-influenced HTML and must not reach secrets. archive-worker
loads them for its workflow state store only: its pod mounts its own secrets file (nemesis-archive-worker-dapr-secrets,
the state store's connection alone) and its secrets API serves nothing.
*/}}
{{- define "nemesis.daprSecretScopes" -}}
- {{ .Values.webApi.dapr.appId }}
- {{ .Values.fileEnrichment.dapr.appId }}
- {{ .Values.documentConversion.dapr.appId }}
- {{ .Values.titusScanner.dapr.appId }}
- {{ .Values.dotnetService.dapr.appId }}
- {{ .Values.decompilerService.dapr.appId }}
- {{ .Values.alerting.dapr.appId }}
- {{ .Values.housekeeping.dapr.appId }}
- {{ .Values.llm.agents.dapr.appId }}
- {{ .Values.archiveWorker.dapr.appId }}
{{- end }}


{{/*
A generated credential. dict: context, name (the key in the "secret" Secret, default nemesis-secrets), value (the
value from values.yaml), length (default 48), publicDefaults (refused values).
A set value is used as-is (a public default fails the render); otherwise the value already stored in the Secret is
kept (so upgrades don't rotate it), or a random one is generated on first install. Resolved once per render so
every template gets the same value.
*/}}
{{- define "nemesis.generatedSecret" -}}
{{- $ctx := .context -}}
{{- if not (hasKey $ctx.Values.credentials "_generated") -}}
{{- $_ := set $ctx.Values.credentials "_generated" dict -}}
{{- end -}}
{{- $cache := index $ctx.Values.credentials "_generated" -}}
{{- $secretName := .secret | default "nemesis-secrets" -}}
{{- $cacheKey := printf "%s/%s" $secretName .name -}}
{{- if not (hasKey $cache $cacheKey) -}}
{{- $value := .value | default "" | toString -}}
{{- if has $value (.publicDefaults | default list) -}}
{{- fail (printf "%s is set to a public default value; leave it empty to generate a random one" .path) -}}
{{- end -}}
{{- if eq $value "" -}}
{{- $existing := lookup "v1" "Secret" (include "nemesis.namespace" $ctx) $secretName -}}
{{- if and $existing $existing.data (hasKey $existing.data .name) -}}
{{- $value = index $existing.data .name | b64dec -}}
{{- end -}}
{{- end -}}
{{- if eq $value "" -}}
{{- $value = randAlphaNum (int (.length | default 48)) -}}
{{- end -}}
{{- $_ := set $cache $cacheKey $value -}}
{{- end -}}
{{- index $cache $cacheKey -}}
{{- end }}

{{/* PostgreSQL password (credentials.postgres.password; generated when empty) */}}
{{- define "nemesis.postgresPassword" -}}
{{- include "nemesis.generatedSecret" (dict "context" . "name" "POSTGRES_PASSWORD" "value" .Values.credentials.postgres.password "path" "credentials.postgres.password" "publicDefaults" (list "Qwerty12345")) -}}
{{- end }}

{{/* RabbitMQ password (credentials.rabbitmq.password; generated when empty) */}}
{{- define "nemesis.rabbitmqPassword" -}}
{{- include "nemesis.generatedSecret" (dict "context" . "name" "RABBITMQ_PASSWORD" "value" .Values.credentials.rabbitmq.password "path" "credentials.rabbitmq.password" "publicDefaults" (list "Qwerty12345")) -}}
{{- end }}

{{/* Key RabbitMQ encrypts its management UI's login token with (credentials.rabbitmq.uiTokenKey; generated when empty) */}}
{{- define "nemesis.rabbitmqUiTokenKey" -}}
{{- include "nemesis.generatedSecret" (dict "context" . "name" "RABBITMQ_UI_TOKEN_KEY" "value" .Values.credentials.rabbitmq.uiTokenKey "path" "credentials.rabbitmq.uiTokenKey") -}}
{{- end }}

{{/* SeaweedFS (S3) secret key (credentials.s3.secretKey; generated when empty) */}}
{{- define "nemesis.s3SecretKey" -}}
{{- include "nemesis.generatedSecret" (dict "context" . "name" "S3_SECRET_KEY" "value" .Values.credentials.s3.secretKey "path" "credentials.s3.secretKey" "publicDefaults" (list "Qwerty12345")) -}}
{{- end }}

{{/* Password of nemesis_api, the Postgres role web-api runs a request's queries as (credentials.apiDbPassword) */}}
{{- define "nemesis.apiDbPassword" -}}
{{- include "nemesis.generatedSecret" (dict "context" . "name" "NEMESIS_API_DB_PASSWORD" "value" .Values.credentials.apiDbPassword "path" "credentials.apiDbPassword") -}}
{{- end }}

{{/* Password of nemesis_alerting, the Postgres role the alerting service logs in as (credentials.alertingDbPassword) */}}
{{- define "nemesis.alertingDbPassword" -}}
{{- include "nemesis.generatedSecret" (dict "context" . "name" "NEMESIS_ALERTING_DB_PASSWORD" "value" .Values.credentials.alertingDbPassword "path" "credentials.alertingDbPassword") -}}
{{- end }}

{{/* Key web-api encrypts the connectors' stored credentials with (credentials.secretsKey; generated when empty) */}}
{{- define "nemesis.secretsKey" -}}
{{- include "nemesis.generatedSecret" (dict "context" . "name" "NEMESIS_SECRETS_KEY" "value" .Values.credentials.secretsKey "path" "credentials.secretsKey") -}}
{{- end }}

{{/* Password of the bootstrap admin account (credentials.admin.password; generated when empty) */}}
{{- define "nemesis.adminPassword" -}}
{{- include "nemesis.generatedSecret" (dict "context" . "name" "NEMESIS_PASSWORD" "value" .Values.credentials.admin.password "path" "credentials.admin.password" "length" 32) -}}
{{- end }}

{{/* Token the apps send to their Dapr sidecars (credentials.daprApiToken), in the nemesis-dapr-api-token Secret */}}
{{- define "nemesis.daprApiToken" -}}
{{- include "nemesis.generatedSecret" (dict "context" . "secret" "nemesis-dapr-api-token" "name" "token" "value" .Values.credentials.daprApiToken "path" "credentials.daprApiToken") -}}
{{- end }}

{{/* Token web-api's sidecar presents to web-api (credentials.daprAppApiToken), in the nemesis-dapr-app-token Secret */}}
{{- define "nemesis.daprAppApiToken" -}}
{{- include "nemesis.generatedSecret" (dict "context" . "secret" "nemesis-dapr-app-token" "name" "token" "value" .Values.credentials.daprAppApiToken "path" "credentials.daprAppApiToken") -}}
{{- end }}

{{/* Token agents' sidecar presents to agents (credentials.agentsAppApiToken), in the nemesis-agents-app-token Secret */}}
{{- define "nemesis.agentsAppApiToken" -}}
{{- include "nemesis.generatedSecret" (dict "context" . "secret" "nemesis-agents-app-token" "name" "token" "value" .Values.credentials.agentsAppApiToken "path" "credentials.agentsAppApiToken") -}}
{{- end }}

{{/* Token file-enrichment's sidecar presents to file-enrichment (credentials.fileEnrichmentAppApiToken), in the nemesis-file-enrichment-app-token Secret */}}
{{- define "nemesis.fileEnrichmentAppApiToken" -}}
{{- include "nemesis.generatedSecret" (dict "context" . "secret" "nemesis-file-enrichment-app-token" "name" "token" "value" .Values.credentials.fileEnrichmentAppApiToken "path" "credentials.fileEnrichmentAppApiToken") -}}
{{- end }}

{{/* Token document-conversion's sidecar presents to document-conversion (credentials.documentConversionAppApiToken), in the nemesis-document-conversion-app-token Secret */}}
{{- define "nemesis.documentConversionAppApiToken" -}}
{{- include "nemesis.generatedSecret" (dict "context" . "secret" "nemesis-document-conversion-app-token" "name" "token" "value" .Values.credentials.documentConversionAppApiToken "path" "credentials.documentConversionAppApiToken") -}}
{{- end }}

{{/* Token decompiler-service's sidecar presents to decompiler-service (credentials.decompilerAppApiToken), in the nemesis-decompiler-app-token Secret */}}
{{- define "nemesis.decompilerAppApiToken" -}}
{{- include "nemesis.generatedSecret" (dict "context" . "secret" "nemesis-decompiler-app-token" "name" "token" "value" .Values.credentials.decompilerAppApiToken "path" "credentials.decompilerAppApiToken") -}}
{{- end }}

{{/* Token archive-worker's sidecar presents to archive-worker (credentials.archiveWorkerAppApiToken), in the nemesis-archive-worker-app-token Secret */}}
{{- define "nemesis.archiveWorkerAppApiToken" -}}
{{- include "nemesis.generatedSecret" (dict "context" . "secret" "nemesis-archive-worker-app-token" "name" "token" "value" .Values.credentials.archiveWorkerAppApiToken "path" "credentials.archiveWorkerAppApiToken") -}}
{{- end }}

{{/* Password of nemesis_keda, the Postgres role KEDA scales archive-worker with (credentials.kedaDbPassword) */}}
{{- define "nemesis.kedaDbPassword" -}}
{{- include "nemesis.generatedSecret" (dict "context" . "name" "NEMESIS_KEDA_DB_PASSWORD" "value" .Values.credentials.kedaDbPassword "path" "credentials.kedaDbPassword") -}}
{{- end }}

{{/* Whether KEDA scales archive-worker (and so needs nemesis_keda and its access to Postgres) */}}
{{- define "nemesis.archiveWorkerAutoscaled" -}}
{{- if and .Values.autoscaling.enabled .Values.autoscaling.archiveWorker.enabled }}true{{ end -}}
{{- end }}

{{/* Token folder-watcher's sidecar presents to folder-watcher (credentials.folderWatcherAppApiToken), in the nemesis-folder-watcher-app-token Secret */}}
{{- define "nemesis.folderWatcherAppApiToken" -}}
{{- include "nemesis.generatedSecret" (dict "context" . "secret" "nemesis-folder-watcher-app-token" "name" "token" "value" .Values.credentials.folderWatcherAppApiToken "path" "credentials.folderWatcherAppApiToken") -}}
{{- end }}

{{/* Token housekeeping's sidecar presents to housekeeping (credentials.housekeepingAppApiToken), in the nemesis-housekeeping-app-token Secret */}}
{{- define "nemesis.housekeepingAppApiToken" -}}
{{- include "nemesis.generatedSecret" (dict "context" . "secret" "nemesis-housekeeping-app-token" "name" "token" "value" .Values.credentials.housekeepingAppApiToken "path" "credentials.housekeepingAppApiToken") -}}
{{- end }}

{{/*
DAPR_API_TOKEN for an app container: the Dapr SDKs send it to the sidecar, which refuses calls without it
(dapr.io/api-token-secret in nemesis.daprAnnotations). Usage: under a container's env
*/}}
{{- define "nemesis.daprApiTokenEnv" -}}
- name: DAPR_API_TOKEN
  valueFrom:
    secretKeyRef:
      name: nemesis-dapr-api-token
      key: token
{{- end }}

{{/*
Dapr Configuration secret scopes: the secrets API (what the app reads through its sidecar) refuses every secret
but the listed ones. Components still resolve their own secretKeyRefs. Usage: under a Configuration's spec,
  {{- include "nemesis.daprSecretsApiScopes" (list "POSTGRES_USER" ...) | nindent 2 }}   (an empty list allows none)
*/}}
{{- define "nemesis.daprSecretsApiScopes" -}}
secrets:
  scopes:
    - storeName: nemesis-secret-store
      defaultAccess: deny
      {{- if . }}
      allowedSecrets:
        {{- range . }}
        - {{ . }}
        {{- end }}
      {{- end }}
    - storeName: kubernetes
      defaultAccess: deny
{{- end }}

{{/*
Dapr service invocation: callee -> the apps that may call it, as JSON (grep /v1.0/invoke/ in projects/), by component
name (the pods' name label). Each callee's Configuration denies every other caller (nemesis.daprAccessControl, by
their app IDs: nemesis.daprAppIds), and its sidecar's NetworkPolicy admits only these on the internal gRPC port.
Compose's infra/dapr/configuration/ files list the same.
*/}}
{{- define "nemesis.daprInvokeCallers" -}}
{{- dict
  "web-api" (list "file-enrichment" "document-conversion" "titus-scanner" "dotnet-service" "decompiler-service" "agents" "housekeeping" "archive-worker")
  "file-enrichment" (list "web-api" "housekeeping" "folder-watcher")
  "document-conversion" (list "housekeeping")
  "titus-scanner" (list)
  "dotnet-service" (list)
  "decompiler-service" (list "web-api" "housekeeping")
  "alerting" (list)
  "housekeeping" (list "web-api")
  "gotenberg" (list "web-api" "file-enrichment" "document-conversion")
  "agents" (list "web-api" "alerting" "housekeeping")
  "archive-worker" (list "web-api")
  "folder-watcher" (list "housekeeping") | toJson -}}
{{- end }}

{{/*
Workflow activity calls across apps: callee -> the apps whose workflows schedule its activities, as JSON. Their
sidecars reach the callee's on the internal gRPC port, and the callee's sidecar sends the results back to theirs
(templates/security/networkpolicies.yaml); the callee's WorkflowAccessPolicy names the activities
(templates/dapr/workflow-access-policy.yaml).
*/}}
{{- define "nemesis.daprActivityCallers" -}}
{{- dict "archive-worker" (list "file-enrichment") | toJson -}}
{{- end }}

{{/*
Callers that may invoke only some routes of a callee: callee -> caller -> the route or routes, as JSON. Every other
caller in nemesis.daprInvokeCallers may call any route. The services fetch their projects' object keys from web-api
(common/object_keys.py); housekeeping asks each service to drop an expunged project's data (common/project_expunge.py);
web-api asks archive-worker for interactive ZIP reads (MCP); folder-watcher submits and follows its imports on
file-enrichment. Compose's infra/dapr/configuration/ files list the same.
*/}}
{{- define "nemesis.daprInvokeOperations" -}}
{{- $keys := "/internal/object-keys" -}}
{{- $expunge := "/internal/projects/expunge" -}}
{{- $imports := "/imports" -}}
{{- $zip := list "/internal/zip/list" "/internal/zip/read" -}}
{{- dict
  "web-api" (dict "file-enrichment" $keys "document-conversion" $keys "titus-scanner" $keys "dotnet-service" $keys "decompiler-service" $keys "agents" $keys "housekeeping" $expunge "archive-worker" $keys)
  "archive-worker" (dict "web-api" $zip)
  "folder-watcher" (dict "housekeeping" $expunge)
  "file-enrichment" (dict "housekeeping" $expunge "folder-watcher" $imports)
  "document-conversion" (dict "housekeeping" $expunge)
  "decompiler-service" (dict "housekeeping" $expunge)
  "agents" (dict "housekeeping" $expunge) | toJson -}}
{{- end }}

{{/*
The HTTP verbs a limited route of nemesis.daprInvokeOperations admits, as JSON; every other route admits POST alone.
Dapr matches an operation's name as a path prefix, and the first rule on a path ends the search: /imports covers
POST /imports, GET /imports/{id} and GET /imports/project-state/{id} (a separate /imports/* rule would never be
reached).
*/}}
{{- define "nemesis.daprInvokeVerbs" -}}
{{- dict "/imports" (list "GET" "POST") | toJson -}}
{{- end }}

{{/* Each Dapr app's component name -> its Dapr app ID (the values' dapr.appId; gotenberg's is fixed), as JSON */}}
{{- define "nemesis.daprAppIds" -}}
{{- dict
  "web-api" .Values.webApi.dapr.appId
  "file-enrichment" .Values.fileEnrichment.dapr.appId
  "document-conversion" .Values.documentConversion.dapr.appId
  "titus-scanner" .Values.titusScanner.dapr.appId
  "dotnet-service" .Values.dotnetService.dapr.appId
  "decompiler-service" .Values.decompilerService.dapr.appId
  "alerting" .Values.alerting.dapr.appId
  "housekeeping" .Values.housekeeping.dapr.appId
  "gotenberg" "gotenberg"
  "agents" .Values.llm.agents.dapr.appId
  "archive-worker" .Values.archiveWorker.dapr.appId
  "folder-watcher" .Values.folderWatcher.dapr.appId | toJson -}}
{{- end }}

{{/*
A Dapr Configuration's access control: service invocation of the app is refused unless the caller's certificate
(Sentry, mTLS) names the app ID of one in nemesis.daprInvokeCallers. Workflow and actor calls are not affected. A
Configuration shared by several apps (dapr-config: titus-scanner, dotnet-service) takes the callers of all of them.
Usage: under a Configuration's spec, {{- include "nemesis.daprAccessControl" (dict "context" . "apps" (list "web-api")) | nindent 2 }}
*/}}
{{- define "nemesis.daprAccessControl" -}}
{{- $callers := include "nemesis.daprInvokeCallers" .context | fromJson -}}
{{- $operations := include "nemesis.daprInvokeOperations" .context | fromJson -}}
{{- $appIds := include "nemesis.daprAppIds" .context | fromJson -}}
{{- $verbs := include "nemesis.daprInvokeVerbs" .context | fromJson -}}
{{- /* caller app ID -> the routes it may call ("*": any) */ -}}
{{- $allowed := dict -}}
{{- range $app := .apps }}
{{- $limited := index $operations $app | default dict -}}
{{- range $caller := (index $callers $app) }}
{{- $id := index $appIds $caller -}}
{{- $routes := get $allowed $id | default list -}}
{{- $route := get $limited $caller | default "*" -}}
{{- $more := ternary $route (list $route) (kindIs "slice" $route) -}}
{{- $_ := set $allowed $id (concat $routes $more | uniq | sortAlpha) -}}
{{- end }}
{{- end -}}
accessControl:
  defaultAction: deny
  trustDomain: public
  {{- if $allowed }}
  policies:
    {{- range $id := keys $allowed | sortAlpha }}
    {{- $routes := get $allowed $id }}
    - appId: {{ $id }}
      trustDomain: public
      namespace: {{ include "nemesis.namespace" $.context }}
      {{- if has "*" $routes }}
      defaultAction: allow
      {{- else }}
      defaultAction: deny
      operations:
        {{- range $routes }}
        - name: {{ . }}
          httpVerb: {{ get $verbs . | default (list "POST") | toJson }}
          action: allow
        {{- end }}
      {{- end }}
    {{- end }}
  {{- end }}
{{- end }}

{{/* Secrets the shared libraries read through Dapr: Postgres (common.db). The S3 keys are in each app's environment */}}
{{- define "nemesis.daprDbSecrets" -}}
{{- list "POSTGRES_USER" "POSTGRES_PASSWORD" "POSTGRES_HOST" "POSTGRES_PORT" "POSTGRES_DB" "POSTGRES_PARAMETERS" | toJson -}}
{{- end }}

{{/*
Password of an egress proxy role (credentials.egressProxy.<role>Password; generated when empty), in the
nemesis-egress-proxy Secret. dict: context, role (llm, alerting, titus, symbols, sso,
connectors)
*/}}
{{- define "nemesis.egressProxyPassword" -}}
{{- $creds := .context.Values.credentials.egressProxy | default dict -}}
{{- $key := printf "%sPassword" .role -}}
{{- include "nemesis.generatedSecret" (dict "context" .context "secret" "nemesis-egress-proxy" "name" (printf "EGRESS_PROXY_%s_PASSWORD" (upper .role)) "value" (index $creds $key | default "") "path" (printf "credentials.egressProxy.%s" $key)) -}}
{{- end }}

{{/* The proxy URL of an egress proxy role, with its credentials. dict: context, role */}}
{{- define "nemesis.egressProxyUrl" -}}
{{- $port := ternary .context.Values.egressProxy.storagePort .context.Values.egressProxy.port (eq .role "storage") -}}
http://{{ .role }}:{{ include "nemesis.urlEncode" (include "nemesis.egressProxyPassword" .) }}@egress-proxy:{{ $port }}
{{- end }}

{{/*
Hosts never sent through the egress proxy: loopback (each app's Dapr sidecar, gRPC included), cluster DNS names and
every Nemesis service
*/}}
{{- define "nemesis.noProxy" -}}
{{- $names := list "localhost" "127.0.0.1" "::1" ".svc" ".cluster.local" "egress-proxy" "web-api" "file-enrichment" "archive-worker" "folder-watcher" "document-conversion" "titus-scanner" "dotnet-service" "decompiler-service" "alerting" "housekeeping" "gotenberg" "frontend" "agents" "litellm" "phoenix" "hasura" "postgres" "pgbouncer" "rabbitmq" "seaweedfs" "otel-collector" "tempo" "loki" "alloy" "grafana" "prometheus" "postgres-exporter" -}}
{{- join "," $names -}}
{{- end }}

{{/*
HTTP(S)_PROXY and NO_PROXY for a container that reaches the internet through the egress proxy (nothing when
egressProxy.enabled is false). dict: context, role. Usage: under a container's env
*/}}
{{- define "nemesis.egressProxyEnv" -}}
{{- if .context.Values.egressProxy.enabled }}
{{- range list "HTTPS_PROXY" "HTTP_PROXY" "https_proxy" "http_proxy" }}
- name: {{ . }}
  valueFrom:
    secretKeyRef:
      name: nemesis-egress-proxy
      key: {{ $.role }}-url
{{- end }}
- name: NO_PROXY
  value: {{ include "nemesis.noProxy" .context | quote }}
- name: no_proxy
  value: {{ include "nemesis.noProxy" .context | quote }}
{{- end }}
{{- end }}

{{/*
Address of the internal DNS resolver (templates/infra/internal-dns.yaml), its Service's fixed ClusterIP:
internalDns.clusterIP when set; else the address the installed Service already has (a ClusterIP can't change);
else the kube-dns Service's address with its last octet replaced by 53 (same service CIDR: k3s/k3d 10.43.0.10 ->
10.43.0.53, EKS 172.20.0.10 -> 172.20.0.53 or 10.100.0.10 -> 10.100.0.53); else, without access to the cluster
(helm template), internalDns.fallbackClusterIP. Resolved once per render.
*/}}
{{- define "nemesis.internalDnsIP" -}}
{{- $dns := .Values.internalDns -}}
{{- if not (hasKey $dns "_resolvedClusterIP") -}}
{{- $ip := $dns.clusterIP | default "" -}}
{{- if eq $ip "" -}}
{{- $own := lookup "v1" "Service" (include "nemesis.namespace" .) "nemesis-dns" -}}
{{- if and $own $own.spec $own.spec.clusterIP (ne $own.spec.clusterIP "None") -}}
{{- $ip = $own.spec.clusterIP -}}
{{- end -}}
{{- end -}}
{{- if eq $ip "" -}}
{{- $kubeDns := lookup "v1" "Service" "kube-system" "kube-dns" -}}
{{- if and $kubeDns $kubeDns.spec $kubeDns.spec.clusterIP -}}
{{- $octets := splitList "." $kubeDns.spec.clusterIP -}}
{{- if ne (len $octets) 4 -}}
{{- fail (printf "internalDns: kube-dns has the address %s; set internalDns.clusterIP to a free address in the cluster's service CIDR" $kubeDns.spec.clusterIP) -}}
{{- end -}}
{{- $ip = printf "%s.53" (join "." (initial $octets)) -}}
{{- end -}}
{{- end -}}
{{- if eq $ip "" -}}
{{- $ip = $dns.fallbackClusterIP -}}
{{- end -}}
{{- $_ := set $dns "_resolvedClusterIP" $ip -}}
{{- end -}}
{{- index $dns "_resolvedClusterIP" -}}
{{- end }}

{{/*
Pod DNS: with internalDns.enabled, the pod resolves through the internal resolver, which answers only cluster names
(no external names, so no DNS tunneling out). Every pod but the egress proxy's and the resolver's own.
Usage, under a pod spec: {{- include "nemesis.podDns" $ | nindent 6 }}
*/}}
{{- define "nemesis.podDns" -}}
{{- if .Values.internalDns.enabled }}
dnsPolicy: None
dnsConfig:
  nameservers:
    - {{ include "nemesis.internalDnsIP" . }}
  searches:
    - {{ include "nemesis.namespace" . }}.svc.{{ .Values.internalDns.clusterDomain }}
    - svc.{{ .Values.internalDns.clusterDomain }}
    - {{ .Values.internalDns.clusterDomain }}
  options:
    - name: ndots
      value: "5"
{{- end }}
{{- end }}

{{/*
NetworkPolicy egress rule for DNS: to the internal resolver's pods (on their port, 1053) with internalDns.enabled,
else to the cluster DNS (networkPolicies.dns). Usage, under a NetworkPolicy's egress: {{- include "nemesis.dnsEgressRule" $ | nindent 4 }}
*/}}
{{- define "nemesis.dnsEgressRule" -}}
{{- if .Values.internalDns.enabled -}}
# DNS: the internal resolver only (cluster names; nothing is forwarded upstream)
- to:
    - podSelector:
        matchLabels:
          {{- include "nemesis.selectorLabels" (dict "name" "nemesis-dns" "context" .) | nindent 10 }}
  ports:
    - protocol: UDP
      port: 1053
    - protocol: TCP
      port: 1053
{{- else -}}
# DNS
- to:
    - namespaceSelector:
        {{- toYaml .Values.networkPolicies.dns.namespaceSelector | nindent 8 }}
      podSelector:
        {{- toYaml .Values.networkPolicies.dns.podSelector | nindent 8 }}
  ports:
    - protocol: UDP
      port: 53
    - protocol: TCP
      port: 53
{{- end -}}
{{- end }}
