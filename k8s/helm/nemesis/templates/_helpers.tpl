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
Percent-encode a value for the user or password part of a URL ("p@ss word" -> "p%40ss%20word").
urlquery writes a space as "+", which libpq and amqp clients would read as a literal plus.
*/}}
{{- define "nemesis.urlEncode" -}}
{{ toString . | urlquery | replace "+" "%20" }}
{{- end }}

{{/*
The database roles the components log in as, by the NAME of their password setting (NEMESIS_<NAME>_DB_PASSWORD), as
JSON. The owner (credentials.postgres.user) is the bundled PostgreSQL's bootstrap user only: no other component logs
in as it (docs/database_roles.md).
*/}}
{{- define "nemesis.dbRoles" -}}
{{- dict
  "WEB" "nemesis_web"
  "API" "nemesis_api"
  "ENRICHMENT" "nemesis_enrichment"
  "CONVERSION" "nemesis_conversion"
  "DECOMPILER" "nemesis_decompiler"
  "HOUSEKEEPING" "nemesis_housekeeping"
  "AGENTS" "nemesis_agents"
  "ALERTING" "nemesis_alerting"
  "HASURA" "nemesis_hasura"
  "LITELLM" "nemesis_litellm"
  "PHOENIX" "nemesis_phoenix"
  "DAPR" "nemesis_dapr"
  "EXPORTER" "nemesis_exporter"
  "PGBOUNCER" "nemesis_pgbouncer" | toJson -}}
{{- end }}

{{/* The database role of a NAME in nemesis.dbRoles (fails on any other). dict: context, name */}}
{{- define "nemesis.dbRole" -}}
{{- $roles := include "nemesis.dbRoles" .context | fromJson -}}
{{- if not (hasKey $roles .name) }}{{ fail (printf "nemesis.dbRole: unknown database role %q" .name) }}{{ end -}}
{{- index $roles .name -}}
{{- end }}

{{/*
The password of a database role (bundled PostgreSQL only), NEMESIS_<NAME>_DB_PASSWORD in nemesis-secrets: credentials.<name>DbPassword
(name in lower case), generated when empty. dict: context, name (a NAME in nemesis.dbRoles)
*/}}
{{- define "nemesis.dbPassword" -}}
{{- $role := include "nemesis.dbRole" . -}}
{{- $key := printf "%sDbPassword" (lower .name) -}}
{{- include "nemesis.generatedSecret" (dict "context" .context "name" (printf "NEMESIS_%s_DB_PASSWORD" .name) "value" (index .context.Values.credentials $key | default "") "path" (printf "credentials.%s" $key)) -}}
{{- end }}

{{/*
postgresql:// URL of the bundled PostgreSQL, as a component's own role, with encoded credentials. dict: context, name
(its NAME in nemesis.dbRoles), host, database, parameters (bool)
*/}}
{{- define "nemesis.postgresUrl" -}}
{{- $v := .context.Values -}}
postgresql://{{ include "nemesis.dbRole" . }}:{{ include "nemesis.urlEncode" (include "nemesis.dbPassword" .) }}@{{ .host }}:{{ $v.postgres.port }}/{{ .database }}{{ if .parameters }}?{{ $v.postgres.parameters }}{{ end }}
{{- end }}

{{/*
A passwordless postgresql:// URL of the RDS instance (postgres.mode "rds"), as a component's own role, with TLS verified
against the RDS CAs: the client adds an IAM token. dict: context, name (its NAME in nemesis.dbRoles), database
*/}}
{{- define "nemesis.rdsUrl" -}}
{{- $v := .context.Values -}}
postgresql://{{ include "nemesis.dbRole" . }}@{{ $v.postgres.rds.host }}:{{ $v.postgres.rds.port }}/{{ .database }}?{{ include "nemesis.rdsParameters" .context }}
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
Pass "mountSecrets" false to keep the Dapr secrets file out of the sidecar, "appTokenSecret" the Secret whose
token the sidecar presents to its app (web-api and agents check one, each its own), and "rdsCa" (include
"nemesis.rds" .) for an app whose sidecar loads the state store (it mounts the RDS CAs then).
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
{{- $mounts := list }}
{{- if ne (toString .mountSecrets) "false" }}{{ $mounts = append $mounts "dapr-secrets:/dapr/secrets" }}{{ end }}
{{- /* postgres.mode "rds": the state store verifies the database's certificate against the RDS CAs */}}
{{- if .rdsCa }}{{ $mounts = append $mounts (printf "rds-ca:%s" (include "nemesis.rdsCaDir" .)) }}{{ end }}
{{- if $mounts }}
dapr.io/volume-mounts: {{ join "," $mounts | quote }}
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
Environment variables for a service that logs in to the database, as its own role. dict: context, name (its NAME in
nemesis.dbRoles), direct (optional: the bundled PostgreSQL itself, not PgBouncer: an app in
nemesis.postgresDirectApps)
*/}}
{{- define "nemesis.postgresEnv" -}}
{{- $role := include "nemesis.dbRole" . -}}
{{- $name := .name -}}
{{- $direct := .direct -}}
{{- with .context -}}
{{- if include "nemesis.rds" . -}}
# RDS (postgres.mode "rds"): no password; the service logs in as {{ $role }} with an IAM token its IAM role may mint
# for that database user only (common.db)
- name: POSTGRES_AUTH
  value: "rds-iam"
- name: POSTGRES_USER
  value: {{ $role | quote }}
- name: POSTGRES_HOST
  value: {{ .Values.postgres.rds.host | quote }}
- name: POSTGRES_PORT
  value: {{ .Values.postgres.rds.port | quote }}
- name: POSTGRES_DB
  value: {{ .Values.postgres.database | quote }}
- name: POSTGRES_PARAMETERS
  value: {{ include "nemesis.rdsParameters" . | quote }}
{{- else -}}
# Its own role and password (never the owner's)
- name: POSTGRES_USER
  value: {{ $role | quote }}
- name: POSTGRES_PASSWORD
  valueFrom:
    secretKeyRef:
      name: nemesis-secrets
      key: NEMESIS_{{ $name }}_DB_PASSWORD
- name: POSTGRES_HOST
  value: {{ ternary "postgres" "pgbouncer" (eq (toString $direct) "true") | quote }}
- name: POSTGRES_PORT
  value: {{ ternary "5432" (toString .Values.postgres.port) (eq (toString $direct) "true") | quote }}
- name: POSTGRES_DB
  value: {{ .Values.postgres.database | quote }}
- name: POSTGRES_PARAMETERS
  value: {{ .Values.postgres.parameters | quote }}
{{- end }}
{{- end }}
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
An external store: its own keys, the same for every service. With storage.s3.auth "iam": none (IAM roles).
*/}}
{{- define "nemesis.s3ServiceKeys" -}}
{{- if not (include "nemesis.s3Iam" .) -}}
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
{{- if include "nemesis.s3Iam" . -}}
# No keys: the service signs its requests with its IAM role (aws.roleArns)
- name: S3_AUTH
  value: "iam"
{{- else -}}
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
{{- end }}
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
{{- with include "nemesis.awsEnv" . }}
{{ . }}
{{- end }}
{{- end }}
{{- end }}

{{/*
"true" when the services authenticate to the object store with IAM roles (storage.s3.auth "iam"), else empty
*/}}
{{- define "nemesis.s3Iam" -}}
{{- if eq (toString (.Values.storage.s3.auth | default "static")) "iam" }}true{{ end -}}
{{- end }}

{{/* "true" with postgres.mode "rds" (Amazon RDS, IAM authentication), else empty */}}
{{- define "nemesis.rds" -}}
{{- if eq (toString (.Values.postgres.mode | default "bundled")) "rds" }}true{{ end -}}
{{- end }}

{{/* "true" when any workload assumes an IAM role (storage.s3.auth "iam" or postgres.mode "rds"), else empty */}}
{{- define "nemesis.awsMode" -}}
{{- if or (include "nemesis.s3Iam" .) (include "nemesis.rds" .) }}true{{ end -}}
{{- end }}

{{/* Where the database clients find the RDS certificate authorities (the rds-ca ConfigMap) */}}
{{- define "nemesis.rdsCaDir" -}}/etc/nemesis/rds-ca{{- end }}

{{/* POSTGRES_PARAMETERS on RDS: TLS, verifying the server's certificate and name against the RDS CAs */}}
{{- define "nemesis.rdsParameters" -}}
sslmode=verify-full&sslrootcert={{ include "nemesis.rdsCaDir" . }}/bundle.pem
{{- end }}

{{/*
The workloads that log in to the database, by component name, as a JSON list: as their own role (nemesis.dbRoles) or,
for the sidecars that load the Dapr state store (nemesis.daprStateStoreApps), as nemesis_dapr. Not the bundled
database's own PgBouncer and postgres-exporter.
*/}}
{{- define "nemesis.dbClients" -}}
{{- $names := list "web-api" "file-enrichment" "document-conversion" "decompiler-service" "alerting" "housekeeping" "hasura" "archive-worker" -}}
{{- if .Values.llm.enabled }}{{ $names = concat $names (list "agents" "litellm" "phoenix") }}{{ end -}}
{{- $names | toJson -}}
{{- end }}

{{/*
The apps that log in to the bundled PostgreSQL directly, not through PgBouncer, as JSON: housekeeping, whose cleanup
locks are session advisory locks that transaction pooling would take and release on different server connections. Its
Dapr secrets file (secrets.yaml), its env (nemesis.postgresEnv "direct") and the network policies follow this list.
*/}}
{{- define "nemesis.postgresDirectApps" -}}
{{- list "housekeeping" | toJson -}}
{{- end }}

{{/*
The Dapr apps whose sidecars load the state store (component statestore, as nemesis_dapr), by component name, as JSON:
the apps that run workflows or their activities (archive-worker runs file-enrichment's), and agents, which keeps its
LiteLLM keys there. Compose mounts it into the same sidecars.
*/}}
{{- define "nemesis.daprStateStoreApps" -}}
{{- $names := list "file-enrichment" "document-conversion" "archive-worker" -}}
{{- if .Values.llm.enabled }}{{ $names = append $names "agents" }}{{ end -}}
{{- $names | toJson -}}
{{- end }}

{{/*
The workloads that assume an IAM role, by ServiceAccount name, as a JSON list: the object store's clients with
storage.s3.auth "iam"; the database's clients (nemesis.dbClients) and the bootstrap Job with postgres.mode "rds".
Gotenberg and folder-watcher (no object store, no database) never have one.
*/}}
{{- define "nemesis.awsWorkloads" -}}
{{- $llm := .Values.llm.enabled -}}
{{- $names := list -}}
{{- if include "nemesis.s3Iam" . -}}
{{- $names = concat $names (list "web-api" "file-enrichment" "document-conversion" "titus-scanner" "dotnet-service" "decompiler-service" "housekeeping" "archive-worker") -}}
{{- if $llm }}{{ $names = append $names "agents" }}{{ end -}}
{{- end -}}
{{- if include "nemesis.rds" . -}}
{{- $names = concat $names (include "nemesis.dbClients" . | fromJsonArray) (list "db-init") -}}
{{- end -}}
{{- $names | uniq | sortAlpha | toJson -}}
{{- end }}

{{/* "true" when the workload (dict: context, name) assumes an IAM role, else empty */}}
{{- define "nemesis.awsWorkload" -}}
{{- if has .name (include "nemesis.awsWorkloads" .context | fromJsonArray) }}true{{ end -}}
{{- end }}

{{/*
AWS_REGION and regional STS for a container whose pod assumes an IAM role (nothing otherwise). The IRSA webhook adds
AWS_ROLE_ARN and AWS_WEB_IDENTITY_TOKEN_FILE. Usage: under a container's env, {{- include "nemesis.awsEnv" . | nindent 12 }}
(where it is never empty; nemesis.s3Env includes it)
*/}}
{{- define "nemesis.awsEnv" -}}
{{- if include "nemesis.awsMode" . -}}
- name: AWS_REGION
  value: {{ .Values.aws.region | quote }}
- name: AWS_STS_REGIONAL_ENDPOINTS
  value: "regional"
{{- end -}}
{{- end }}

{{/*
Pod securityContext of a pod that assumes an IAM role: the group that may read the projected web identity token
(every container runs with it, the app, its Dapr sidecar and init containers). Nothing otherwise.
Usage: {{- with include "nemesis.awsPodSecurityContext" (dict "context" $ "name" "web-api") }}{{ . | nindent 6 }}{{ end }}
*/}}
{{- define "nemesis.awsPodSecurityContext" -}}
{{- if include "nemesis.awsWorkload" . -}}
securityContext:
  fsGroup: 1000
  fsGroupChangePolicy: OnRootMismatch
{{- end -}}
{{- end }}

{{/* The rds-ca volume (postgres.mode "rds"; nothing otherwise). Usage: {{- with include "nemesis.rdsCaVolume" . }}{{ . | nindent 8 }}{{ end }} */}}
{{- define "nemesis.rdsCaVolume" -}}
{{- if include "nemesis.rds" . -}}
- name: rds-ca
  configMap:
    name: rds-ca
{{- end -}}
{{- end }}

{{/* Its mount, for a database client's container. Usage: as nemesis.rdsCaVolume, under volumeMounts */}}
{{- define "nemesis.rdsCaVolumeMount" -}}
{{- if include "nemesis.rds" . -}}
- name: rds-ca
  mountPath: {{ include "nemesis.rdsCaDir" . }}
  readOnly: true
{{- end -}}
{{- end }}

{{/*
Fails the render when the AWS modes (storage.s3.auth "iam", postgres.mode "rds") lack a value they need. Included
once, by templates/secrets.yaml.
*/}}
{{- define "nemesis.validateAws" -}}
{{- $auth := toString (.Values.storage.s3.auth | default "static") -}}
{{- if not (has $auth (list "static" "iam")) -}}
{{- fail (printf "storage.s3.auth must be static or iam, got %q" $auth) -}}
{{- end -}}
{{- $mode := toString (.Values.postgres.mode | default "bundled") -}}
{{- if not (has $mode (list "bundled" "rds")) -}}
{{- fail (printf "postgres.mode must be bundled or rds, got %q" $mode) -}}
{{- end -}}
{{- if and (eq $auth "iam") (ne .Values.storage.backend "s3") -}}
{{- fail "storage.s3.auth=iam needs storage.backend=s3 (Amazon S3)" -}}
{{- end -}}
{{- if include "nemesis.awsMode" . -}}
{{- $what := ternary "storage.s3.auth=iam" "postgres.mode=rds" (eq $auth "iam") -}}
{{- if not (regexMatch "^[a-z]{2}(-[a-z]+)+-[0-9]+$" (toString .Values.aws.region)) -}}
{{- fail (printf "aws.region (e.g. us-east-1) is required for %s, got %q" $what (toString .Values.aws.region)) -}}
{{- end -}}
{{- range $name := include "nemesis.awsWorkloads" . | fromJsonArray -}}
{{- $arn := index ($.Values.aws.roleArns | default dict) $name | default "" | toString -}}
{{- if not (regexMatch "^arn:aws[a-z-]*:iam::[0-9]{12}:role/.+" $arn) -}}
{{- fail (printf "aws.roleArns.%s (the IAM role of the %s ServiceAccount) is required for %s, got %q" $name $name $what $arn) -}}
{{- end -}}
{{- end -}}
{{- if and .Values.networkPolicies.enabled (not .Values.aws.stsEndpointCidrs) -}}
{{- fail "aws.stsEndpointCidrs (the STS VPC endpoint's addresses) is required with networkPolicies.enabled" -}}
{{- end -}}
{{- if and .Values.internalDns.enabled (not .Values.internalDns.upstreamServers) -}}
{{- fail "internalDns.upstreamServers (the resolver for the STS and RDS names, e.g. the VPC's) is required with internalDns.enabled" -}}
{{- end -}}
{{- range .Values.internalDns.upstreamServers -}}
{{- if not (regexMatch "^[0-9]{1,3}([.][0-9]{1,3}){3}$" (toString .)) -}}
{{- fail (printf "internalDns.upstreamServers: %q is not an IPv4 address" (toString .)) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if include "nemesis.rds" . -}}
{{- if include "nemesis.archiveWorkerAutoscaled" . -}}
{{- fail "autoscaling.archiveWorker.enabled is not supported with postgres.mode=rds (KEDA's PostgreSQL scaler logs in with a password): set it to false and run archive-worker with archiveWorker.replicas" -}}
{{- end -}}
{{- $rds := .Values.postgres.rds -}}
{{- if not (regexMatch "^[A-Za-z0-9.-]+$" (toString $rds.host)) -}}
{{- fail (printf "postgres.rds.host (the instance's endpoint) is required for postgres.mode=rds, got %q" (toString $rds.host)) -}}
{{- end -}}
{{- if not (contains "BEGIN CERTIFICATE" (toString $rds.caBundle)) -}}
{{- fail "postgres.rds.caBundle (the RDS certificate authorities, PEM) is required for postgres.mode=rds" -}}
{{- end -}}
{{- if and .Values.networkPolicies.enabled (not $rds.cidrs) -}}
{{- fail "postgres.rds.cidrs (the DB subnet group's CIDRs) is required for postgres.mode=rds with networkPolicies.enabled" -}}
{{- end -}}
{{- $refresh := toString $rds.tokenRefreshSeconds -}}
{{- if or (not (regexMatch "^[0-9]+$" $refresh)) (lt (atoi $refresh) 30) (gt (atoi $refresh) 840) -}}
{{- fail (printf "postgres.rds.tokenRefreshSeconds must be 30 to 840 (tokens last 15 minutes), got %q" $refresh) -}}
{{- end -}}
{{- if not $rds.bootstrap.user -}}
{{- fail "postgres.rds.bootstrap.user (the instance's master user) is required for postgres.mode=rds" -}}
{{- end -}}
{{- end -}}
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
{{- if and (not .Values.credentials.s3.secretKey) (not (include "nemesis.s3Iam" .)) -}}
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

{{/*
The storage role's destinations (egressProxy.allow.storage, else the endpoint's host); empty for the bundled store. An
Amazon S3 endpoint (s3.<region>.amazonaws.com) also gets the bucket's virtual host, <bucket>.s3.<region>.amazonaws.com,
which the clients address
*/}}
{{- define "nemesis.storageAllow" -}}
{{- if eq .Values.storage.backend "s3" -}}
{{- $host := include "nemesis.storageHost" (dict "endpoint" (include "nemesis.storageEndpoint" .)) -}}
{{- $default := $host -}}
{{- if regexMatch "^s3[.-]([a-z0-9-]+[.])?amazonaws[.]com$" $host -}}
{{- $default = printf "%s,%s.%s" $host (lower .Values.storage.s3.bucket) $host -}}
{{- end -}}
{{- .Values.egressProxy.allow.storage | default $default -}}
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
{{- if include "nemesis.rds" . -}}
{{- include "nemesis.waitForRds" . -}}
{{- else -}}
- name: wait-for-postgres
  image: busybox:1.38.0@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4
  command: ['sh', '-c', 'until nc -z postgres 5432; do echo "Waiting for PostgreSQL..."; sleep 2; done']
{{- end -}}
{{- end }}

{{/*
Init container that waits for the RDS instance (postgres.mode "rds"). Its schema exists already: the db-init hook Job
creates it before the release's workloads.
*/}}
{{- define "nemesis.waitForRds" -}}
- name: wait-for-postgres
  image: busybox:1.38.0@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4
  command: ['sh', '-c', {{ printf `until nc -z %s %s; do echo "Waiting for PostgreSQL (RDS)..."; sleep 2; done` .Values.postgres.rds.host (toString .Values.postgres.rds.port) | squote }}]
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
{{- if include "nemesis.rds" . -}}
{{- include "nemesis.waitForRds" . -}}
{{- else -}}
- name: wait-for-pgbouncer
  image: busybox:1.38.0@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4
  command: ['sh', '-c', 'until nc -z pgbouncer 5432; do echo "Waiting for PgBouncer..."; sleep 2; done']
{{- end -}}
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
Volume of an app's own Dapr secrets file (nemesis-dapr-secrets-<app>: templates/secrets.yaml), which its sidecar's
secret store reads: no app's sidecar holds another app's database password. dict: context, app (component name)
Usage: include in pod spec under volumes
*/}}
{{- define "nemesis.daprSecretsVolume" -}}
{{- if not (has .app (include "nemesis.daprSecretApps" .context | fromJsonArray)) -}}
{{- fail (printf "nemesis.daprSecretsVolume: %q is not in nemesis.daprSecretApps" .app) -}}
{{- end -}}
- name: dapr-secrets
  secret:
    secretName: nemesis-dapr-secrets-{{ .app }}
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
The Dapr apps with a secrets file of their own (nemesis-dapr-secrets-<app>), by component name, as JSON: every Dapr app
but gotenberg and folder-watcher (which loads no component). archive-worker's holds the state store's connection alone
*/}}
{{- define "nemesis.daprSecretApps" -}}
{{- $names := list "web-api" "file-enrichment" "document-conversion" "titus-scanner" "dotnet-service" "decompiler-service" "alerting" "housekeeping" "archive-worker" -}}
{{- if .Values.llm.enabled }}{{ $names = append $names "agents" }}{{ end -}}
{{- $names | toJson -}}
{{- end }}

{{/*
The database role (its NAME in nemesis.dbRoles) an app's own code logs in as through the secrets its sidecar serves
(common.db), by component name, as JSON. Apps not listed read no database credentials through Dapr.
*/}}
{{- define "nemesis.daprDbRoles" -}}
{{- dict "web-api" "WEB" "file-enrichment" "ENRICHMENT" "document-conversion" "CONVERSION" "decompiler-service" "DECOMPILER" "housekeeping" "HOUSEKEEPING" "agents" "AGENTS" | toJson -}}
{{- end }}

{{/*
Dapr app IDs allowed to load the secret store. Every Dapr app except gotenberg, which renders attacker-influenced HTML
and must not reach secrets. archive-worker loads it for its workflow state store only: its pod mounts its own secrets
file (the state store's connection alone) and its secrets API serves nothing.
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

{{/*
Secrets the shared libraries read through Dapr: Postgres (common.db), the app's own role (nemesis.daprDbRoles). The S3
keys are in each app's environment. None with postgres.mode "rds": the services read the database's coordinates from
their environment and log in with IAM tokens
*/}}
{{- define "nemesis.daprDbSecrets" -}}
{{- if include "nemesis.rds" . -}}
{{- list | toJson -}}
{{- else -}}
{{- list "POSTGRES_USER" "POSTGRES_PASSWORD" "POSTGRES_HOST" "POSTGRES_PORT" "POSTGRES_DB" "POSTGRES_PARAMETERS" | toJson -}}
{{- end -}}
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
{{- /* IAM roles: STS is reached directly, through its VPC endpoint (never the egress proxy) */ -}}
{{- if include "nemesis.awsMode" . }}{{ $names = append $names (printf "sts.%s.amazonaws.com" .Values.aws.region) }}{{ end -}}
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

{{/*
Annotations of the db-init hook's objects (postgres.mode "rds"): created before every install and upgrade, ahead of the
release's other objects, by weight (dict: weight), and removed once the Job succeeded
*/}}
{{- define "nemesis.dbInitHookAnnotations" -}}
helm.sh/hook: pre-install,pre-upgrade
helm.sh/hook-weight: {{ .weight | quote }}
helm.sh/hook-delete-policy: before-hook-creation,hook-succeeded
{{- end }}

{{/*
Hasura's RDS token writer (postgres.mode "rds"): python -m common.rds_token_writer in the first-party image
postgres.rds.image writes a postgresql:// URL (as nemesis_hasura, a fresh IAM token, TLS verified against the RDS CAs) to a file
Hasura reads; "once" for the init container, else it rewrites it every postgres.rds.tokenRefreshSeconds.
dict: context, name, once (bool), dir (the shared volume's mount path), file (the URL file)
*/}}
{{- define "nemesis.rdsTokenWriter" -}}
{{- $c := .context -}}
- name: {{ .name }}
  image: {{ include "nemesis.image" (dict "image" $c.Values.postgres.rds.image "context" $c) }}
  imagePullPolicy: {{ $c.Values.global.imagePullPolicy }}
  command: ["python", "-m", "common.rds_token_writer"{{ if .once }}, "--once"{{ end }}]
  env:
    - name: RDS_TOKEN_URL_FILE
      value: {{ .file | quote }}
    - name: RDS_TOKEN_REFRESH_SECONDS
      value: {{ $c.Values.postgres.rds.tokenRefreshSeconds | quote }}
    {{- include "nemesis.postgresEnv" (dict "context" $c "name" "HASURA") | nindent 4 }}
    {{- include "nemesis.awsEnv" $c | nindent 4 }}
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 1000
    readOnlyRootFilesystem: true
    allowPrivilegeEscalation: false
    capabilities:
      drop: ["ALL"]
    seccompProfile:
      type: RuntimeDefault
  volumeMounts:
    - name: database-url
      mountPath: {{ .dir }}
    {{- include "nemesis.rdsCaVolumeMount" $c | nindent 4 }}
  resources:
    requests:
      cpu: 10m
      memory: 64Mi
    limits:
      cpu: 200m
      memory: 256Mi
{{- end }}
