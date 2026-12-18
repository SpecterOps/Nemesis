"""The contracts between the coordinator (file-enrichment) and the workers that parse files.

The coordinator owns every workflow and alone writes results to PostgreSQL. It calls the workers' activities across
apps (``ctx.call_activity(name, input=..., app_id=...)``, identity.py). A worker is assumed compromised by any file it
parses: it has no database, pub/sub, secrets or DPAPI keys, gets everything it needs in the activity input, and reads
and writes object storage only in the job's project. It returns a bounded manifest and stages the rest; the
coordinator validates both before it commits anything. Keys, credentials, file bytes and decrypted content never go
through workflow inputs or outputs (they hold IDs, counts, short errors and the file metadata they hold today).

Everything here is pure: models, constants and functions, no I/O.

- identity.py: app IDs, activity names, and the deterministic IDs (job, staged objects, submission IDs).
- limits.py: every bound on worker output.
- base.py: the strict base model and ContractViolation, whose message is safe to log.
- jobs.py: the job envelope.
- analysis.py: basic analysis and plaintext preparation.
- module_run.py: running enrichment modules, the staged result manifest, retries and poison files, cleanup.
- effects.py: what modules write beyond their result, as data the coordinator applies.
- archive.py: archive import batches, child references, interactive ZIP reads.

**Staged objects are ordinary project objects with IDs the coordinator assigns** (derived from the job ID, so neither
side has to send them): the coordinator knows before dispatch every object a job may write, refuses a reference to
any other, commits output objects as transforms and child files without copying them, and deletes all of a
discarded job's objects without listing the store. Worker-chosen IDs would need a listing, or the worker's word, to
clean up after a crash.

**Module tiers**, by what each module needs beyond the file's bytes. Paths are
libs/file_enrichment_modules/file_enrichment_modules/<dir>/analyzer.py; the module's name follows in brackets.

1. Reads only the file and its FileEnriched (served by ModuleRunInput.file; transforms go to output slots):
   ccache [ccache_analyzer], certificate [certificate_analyzer], exif_metadata [exif_metadata],
   filename [filename_scanner], filezilla [filezilla_parser], gitcredentials [git_credentials_parser],
   group_policy_preferences [group_policy_preferences_parser], kdbx [kdbx_analyzer], keytab [keytab_analyzer],
   kubeconfig [kubeconfig_parser], lnk [lnk_parser], mcafee_sitelist [mcafee_sitelist_parser],
   mremoteng [mremoteng_parser], office_doc [office_analyzer], parquet [parquet_file_parser], pdf [pdf_analyzer],
   pii [pii_analyzer], prefetch [prefetch_analyzer], putty_reg [putty_parser], shadow [shadow_parser],
   slack [slack_root_state_parser], sqlite [sqlite_parser], sysprep [sysprep_parser], unattend_xml [unattend_parser],
   vnc_ini [vnc_parser].
2. Reads project settings: yara [yara_scanner], the project's rule set and whether the YARA tool is on
   (ModuleRunInput.yara_rules).
3. Needs an earlier module's result for the same file: none. dotnet [dotnet_analyzer] declares pe [pe_analyzer] as a
   dependency for ordering only (the order of ModuleRunInput.modules).
4. Reads other files' rows (ModuleRunInput.related_files, chosen by the coordinator): registry_hive [registry_hive]
   finds the SYSTEM, SAM and SECURITY hives of the same source and reads their bytes; dpapi_masterkey
   [dpapi_masterkey] finds the SYSTEM and SECURITY hives' paths.
5. Writes rows or publishes (effects.py, EFFECTS_BY_MODULE): pe [pe_analyzer] and evtx [evtx_analyzer] submit derived
   files to new_file; dotnet [dotnet_analyzer] publishes dotnet_input; registry_hive adds file linkings and the
   DPAPI_SYSTEM credential; dpapi_masterkey adds file linkings and its masterkey; lsass_dump [lsass_dump] adds
   masterkeys.
6. Not yet supported on a worker (effects.NOT_SUPPORTED_UNDER_BOUNDARY): chromium_cookies [chrome_cookies_parser],
   chromium_logins [chrome_logins_parser], chromium_localstate [chrome_local_state_parser], cng_file [cng_analyzer]
   and dpapi_blob [dpapi_analyzer] decrypt with the project's DPAPI keys (and the chromium ones write chromium.*
   rows); chromium_history [chrome_history_parser] writes chromium.history and chromium.downloads rows.
7. Archives run on the archive worker: container [container_analyzer] lists (WorkerActivity.LIST_ARCHIVE);
   container_contents [container_contents_analyzer] extracts, replaced by the import batches of archive.py.
"""
