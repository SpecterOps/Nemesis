# Containers

Nemesis has the ability to process the files extracted/carved from various container formats _without_ saving the container itself to the internal datalake. This is useful the the following situations:

- When you want to process a large number of files without doubling the storage (storing .zip + extracted files)
- When you want to process large "containers" like forensic disk images

## Turning Container Uploads Off

A container can be submitted two ways: dropped into the mounted folder, or uploaded to the API's `POST /containers` (what `nemesis-cli --container` does). Each has its own switch: the mounted folder is off by default, API uploads are on:

| Way | `nemesis.toml` `[processing]` | `.env` | Helm |
|-----|-------------------------------|--------|------|
| Mounted folder | `mounted_containers` | `ENABLE_MOUNTED_CONTAINERS` | `mountedContainers.enabled` |
| API upload | `container_upload_api` | `ENABLE_CONTAINER_UPLOAD_API` | `webApi.env.enableContainerUploadApi` |

- With the mounted folder off, the containers dropped into it are not processed (the folder is left alone).
- With API uploads off, `POST /containers` (and so `nemesis-cli --container`) answers 404.
- With both off, **File Upload** has no **Container Upload** tab, and a file's originating container is shown without a link to it.

Uploading a .zip as a regular file, and **Extract/Process Container Contents** on its file page, still work.

## Paths of Extracted Files

A file extracted from a container keeps the container's path, then `!/`, then its path inside the container. The members of `C:\collect.zip` are `/C:/collect.zip!/Users/bob/notes.txt` and so on, not `/C:/Users/bob/notes.txt`; a container inside another one repeats it (`/C:/outer.zip!/inner.7z!/file.txt`). This holds however the container got in: `POST /containers` (and `nemesis-cli --container`), the mounted folder (its path relative to the folder, e.g. `/windows/windows_disk.dd!/Windows/System32/config/SAM`), and **Extract/Process Container Contents** on a stored file. A disk image with more than one filesystem puts the partition first (`/disk.dd!/partition2/Windows/...`). A container submitted without a path is named by its file name (`collect.zip!/...`).

- The files of two archives in the same folder stay apart, even when their members have the same paths.
- A file or folder name may itself end in `!`, so the path does not prove where a file came from: a file's originating container (shown on its page) does.
- File filters still match the member's path inside the container (`Windows/System32/...`), not the full path.
- Searching by path (`*collect.zip!/*`) finds a container's files.

### What Changes for Files Inside a Container

Enrichment modules that only look at a file's name or content work as before. Those that read the Windows drive, user or profile from the start of the path, or look for a related file at a fixed path on the host, no longer find them for a file inside a container:

- **Chromium** (History, Cookies, Login Data, Local State): the Windows user and browser are not read from a path inside a container, so the records show no user and the browser `unknown`. Their decryption still works: the state keys and DPAPI masterkeys of the source are tried. A Local State without a user keeps its own state keys, by its path: processing it again updates them, and two such profiles are never merged.
- **Registry hives**: SAM, SECURITY and SYSTEM are paired with a hive at the host path first (`C:/Windows/System32/Config/SYSTEM`), then with one of the same folder, so hives in one container still pair, but one collected from the host would be preferred.
- **File linking**: links to files at host paths (a Local State's masterkey for browsers other than Chrome, a system masterkey's SYSTEM and SECURITY hives, the hives' pairs) point outside the container, so they stay **Needs Collection** in the file browser even when the file is in the container. Links relative to the file (the Chromium rules' Local State, Login Data and Cookies) stay inside it and resolve against the container's files; Chrome's user masterkey link also points inside it, by a placeholder (`<WINDOWS_SECURITY_IDENTIFIER>`) that resolves to the masterkey once it is listed. A file collected inside a container is marked collected at its own path, so it does not satisfy a link to the host path.

## Browsing a Container's Files

In the **File Browser**, a container's extracted files sit under the container:

- An archive that is itself a stored file (an upload, or a file extracted from another archive) is its own row: click it to open the file, or **Browse contents** to go into its extracted files.
- A container that was not stored (uploaded to `POST /containers` or dropped into the mounted folder) is listed as an archive, marked "archive · extracted contents": click it to go in.
- Inside, the breadcrumbs show the archive by name with an archive icon (nested containers each get one), and a notice says which archive the files were extracted from, with a link to its file when it was stored. Click a breadcrumb to go back out.
- Only containers Nemesis extracted are shown this way: a folder that merely ends in `!` is a folder.
- **File Upload > Container Upload** shows each container's path and, once files were extracted, a **Browse extracted files** link to them.
- The browser's address keeps the source and folder shown (`/file-browser?project=…&source=…&path=…`), so a folder can be linked to or reloaded.

## Submitting Containers

### "Regular" Containers

To process a regular container, you have two options. First, you can submit the .zip/etc. as normal, and then click "Extract/Process Container Contents" on the file viewer page:

![Extract/Process Container Contents](images/extract_process_container_contents.png)

The extracted files are submitted as children of the container's file. Once the extraction ends, the file gets a **container_contents** enrichment and an `extraction_summary` report (`container_contents.md`, shown by default): the number and size of the extracted files, the ones not extracted by reason (encrypted, damaged, excluded by the file filters, empty, ...), the file types and the extracted paths (the first 500; the first 100 that failed). The button is then hidden. Clicking it again while an extraction runs doesn't start another one. After an extraction that failed or ran out of time (shown on the Containers page) there is no report, and the button extracts the file again. `POST /api/enrichments/container_contents` extracts it again whenever no extraction of it is running, replacing the report.

Alternatively, you can configure and drop containers into the mounted folder as described in the **"Large" Containers** section below.

You can also submit the container with the `nemesis-cli` (and `./tools/submit.sh` script) with something like (note the --container flag):

```bash
% ./tools/submit.sh --project PROJECT-123 --source DEV --container zip_test.zip
Uploading (✓:1 ✗:0 | 1.59 KB): 100%|██████████| 1/1 [00:00<00:00]
INFO
Upload Summary:
INFO     ────────────────────────────────────────
INFO     Total Files:     1
INFO     Successful:      1
INFO     Failed:          0
INFO     Success Rate:    100.0%
INFO     Total Uploaded:  1.59 KB
```

### "Large" Containers

For large things like disk images, a straight REST API doesn't cut it - lots of things mess up. Getting a multi-gigabyte file into Nemesis can be a challenge, so Nemesis can watch a folder: the `folder-watcher` service imports the archives and disk images copied into it.

In order to process really large containers, first create a folder on your host, set `mounted_container_path` in `nemesis.toml`'s `[processing]` table (or `MOUNTED_CONTAINER_PATH` in `.env` with `tools/nemesis-ctl.sh`) to that path, and turn the folder on with `mounted_containers = true` (`ENABLE_MOUNTED_CONTAINERS=true`; on Kubernetes, Helm `mountedContainers.enabled=true`): it is off by default. This folder is mounted into `folder-watcher` (and read-only into the archive worker). Then just start Nemesis and copy containers into that folder, it's that easy!

- Every file in the folder or its subfolders is picked up, whatever its name: a ZIP renamed `.dat` is still extracted, because the archive worker decides by the file's content. A file that is no archive or disk image it can read ends as **not an archive** on the Containers page and is moved to `failed/<project id>/`, so drop only containers (and their configs) here.
- Left alone, by name: the config files (`config.yaml`, `config.yml`, `settings.yaml`, `settings.yml`), hidden files and folders (starting with `.`), files still being downloaded or copied (ending in `.part`, `.partial`, `.crdownload`, `.download`, `.filepart`, `.tmp`, `.temp`, `.swp` or `~`), `Thumbs.db` and `desktop.ini`.
- A file is picked up once its size and modification time have not changed for `mounted_container_settle_seconds` (`MOUNTED_CONTAINER_SETTLE_SECONDS`, 60 by default), so it isn't read while it is still being copied.
- It is then moved into the folder's `.claims/` subfolder while it is extracted; afterwards it is deleted (`cleanup_mounted_containers`, `CLEANUP_CONTAINERS_AFTER_PROCESSING`, on by default) or moved to `completed/<project id>/`. One that was not fully extracted goes to `failed/<project id>/`.
- The container's path in Nemesis is its path relative to the folder, e.g. `/windows/windows_disk.dd`, and its files' paths start with it (`/windows/windows_disk.dd!/Windows/...`).
- `folder-watcher` runs as UID 1000 and moves or removes each container, so the folder must be writable by that user (for example `sudo chown 1000:1000 <folder>`), and `.claims/` must be on the same filesystem.
- With the folder off (the default: `mounted_containers = false`, `ENABLE_MOUNTED_CONTAINERS=false`, Helm `mountedContainers.enabled=false`) `folder-watcher` doesn't run.

Wait, but what about metadata?

#### Large Container Configs/Metadata

Since we're changing the normal way we submit files, we need a new way to pass metadata into Nemesis for a disk image/large container. In order to accomplish this, we support a YAML-based metadata file format that can be placed in the parent folder, or any sub folders. This file can be named config.[yaml|yml] or settings.[yaml|yml] and takes the form:

```yaml
metadata:
  project: project123
  agent_id: collector
  source: BLAH
file_filters:
  pattern_type: regex
  include:
    - "^(?:[A-Za-z]://|/)?[Ww]indows/[Ss]ystem32/config/"
  exclude:
    - "^(?:[A-Za-z]://|/)?[Ww]indows/"
```

`project` names the Nemesis project, by name (case-insensitive) or id, and is looked up when the container is picked up. A container whose project doesn't exist, or that names none, or whose config can't be read, isn't processed: it is moved to `failed/unknown/`. One whose project takes no new data (it is closed) is moved to `failed/<project id>/`, which is deleted with the project.

The metadata will be passed through for every file carved from the container. The optional `file_filters` allow you specify which extracted/carved files to include, or not include, for processing.

The logic for inclusion varies based on which patterns are provided:

1. No filters: Include everything
2. Only include patterns: Only include files matching include patterns (allowlist mode)
3. Only exclude patterns: Include everything except files matching exclude patterns (blocklist mode)
4. Both include and exclude: Include everything, apply excludes, then re-include matches from include patterns (exception mode)

This creates a natural hierarchy where include patterns act as exceptions to exclusions when both are present.

You can also create sub-directories in the submission folder, for example:

```
MOUNTED_CONTAINER_PATH  /   settings.yaml
                        /   disk1.dd
                        /   windows /
                                    / settings.yaml
                                    / windows_disk.dd
```

In this case, the `settings.yaml` closest to the hierarchy of the file takes precedence - the "windows_disk.dd" will use the settings.yaml in its current folder, but would use the MOUNTED_CONTAINER_PATH/settings.yaml file if one wasn't present lower down. This lets you create a nested structure with multiple config options depending on where you drop your disk image.


### Limits

Extraction is bounded so a crafted archive can't fill the disk or recurse forever:

- **Extract/Process Container Contents** extracts an archive only when its contents add up to at most 1 GiB (`[archive] stored_max_extracted_bytes`, `STORED_ARCHIVE_MAX_EXTRACTED_BYTES`), and extraction stops as soon as the bytes actually written pass that, whatever sizes the archive declares.
- Empty members are skipped, and so are symbolic links in a ZIP.
- An import that runs longer than `[archive] import_max_seconds` (`ARCHIVE_IMPORT_MAX_SECONDS`, 6 hours) ends as failed.
- Files extracted from an archive carry a nesting level (the archive's level plus one). An archive at `MAX_EXTRACTION_NESTING_LEVEL` (default 8) or deeper is not extracted, and an extracted file identical to the archive it came from is skipped. See [Nested Archives](enrichment_configuration.md#nested-archives).

## Tracking Containers

Whether a container is submitted via the cli or the mounted folder option, it will appear under **File Upload > Container Upload** in the left navigation. While any container is still being processed, **File Upload** shows a badge with their count.

![Containers Dashboard](images/containers_dashboard.png)

This page will show the status of the container file extraction, and lets you filter by various fields.
