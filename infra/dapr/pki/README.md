# Dapr sidecar identities (Docker Compose)

`tools/nemesis-ctl.sh start` (or `nemesis start`) creates these files for each deployment, and makes them all again when
one is missing or the certificates expire within 30 days. Nothing in this directory except this README is committed.

- `ca.crt`: the root certificate the sidecars, the Scheduler and Sentry trust (passed to daprd as `DAPR_TRUST_ANCHORS`)
- `issuer.crt`, `issuer.key`: Sentry's issuer certificate and key, which sign the sidecars' certificates
- `jwks.json`: the public key Sentry checks the tokens with (its private key is used once and never saved)
- `<app-id>.token`, `dapr-scheduler.token`: each sidecar's (and the Scheduler's) token; Sentry signs a certificate only
  for the app ID a token names, and each sidecar mounts only its own

The directory is readable by its owner only. To start over with new identities, delete everything but this README.
