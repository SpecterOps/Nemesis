# Housekeeping Service

Deletes the data of projects whose retention has ended, from the object store and the database. Data has no
expiration of its own: it lives as long as its project (end date plus retention).

See [docs/housekeeping.md](../../docs/housekeeping.md) for the project phases, settings and endpoints.
