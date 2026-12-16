# ownCloud Smart Sync

A lightweight, containerized sync daemon designed to replace **Synology Cloud Sync's generic WebDAV connector** when syncing with an off-site **ownCloud 10, ownCloud Infinite Scale (oCIS), or Nextcloud** server using standard user credentials (`username` + `password` / App Password).

Supports **two-way sync** (`two_way`), **one-way mirror from server** (`download_only` / `one_way`), and **one-way backup to server** (`upload_only`) via `.env` configuration.

---

## Why Use This Instead of Generic WebDAV Sync?

Generic WebDAV clients (including Synology Cloud Sync's built-in WebDAV provider) treat ownCloud like a plain WebDAV server and repeatedly run `PROPFIND` (`Depth: 1`) on **every single folder** every polling cycle:

- **5,000 folders = 5,000 HTTP `PROPFIND` requests + 5,000 NAS directory reads per cycle**—even when nothing changed.
- NAS drives struggle to spin down, WAN connections see unnecessary traffic, and updates can take minutes to notice.

`owncloud-smart-sync` uses ownCloud's native **upward hierarchical `ETag` propagation**:

1. **Single-Request Root `ETag` Check (`Depth: 0`)**: Each idle check sends **one ~300-byte `PROPFIND` on `/`**. If the root `ETag` matches `state.db`, **0 subdirectories are queried and 0 NAS folders are touched**.
2. **Pruned `ETag`-Tree Diffing**: When the root `ETag` *does* change, only modified directory branches are walked (`pruned_unchanged_dirs` skips every unchanged folder).
3. **Real-Time Local `inotify` Watcher & Rename Optimization**: Pushes local additions, edits, renames (via WebDAV `MOVE`), and deletions immediately after a short write-settle debounce (`SYNC_LOCAL_DEBOUNCE_SEC=2.0`) and refreshes ancestor ETags up to `/` so your own upload never triggers a remote crawl. Remote renames with matching `oc:id` are also renamed locally without re-downloading.
4. **Server Push (`notify_push` WebSocket / Manual SSE Override)**: Automatically discovers and subscribes to `notify_push` WebSocket endpoints advertised via OCS capabilities, or connects to an explicit WebSocket (`ws://`/`wss://`) or Server-Sent Events (`http://`/`https://`) endpoint configured via `SYNC_PUSH_ENDPOINT_OVERRIDE`.
5. **Chunked Uploads & Data-Loss Guardrails**: Supports large-file uploads via oCIS TUS or ownCloud/Nextcloud DAV chunking v2 (`SYNC_UPLOAD_CHUNK_SIZE_MB`), protects concurrent edits with WebDAV `If-Match`/`If-None-Match` conditional headers, verifies download checksums/sizes, and includes a mass-deletion circuit breaker (`SYNC_MAX_REMOTE_DELETE_RATIO`).
6. **Safe Reconnect to Existing Folders**: Uses remote `oc:checksums` (`SHA256` / `SHA1` / `MD5` / `ADLER32`) to link matching local files without re-downloading or overwriting your existing data.
7. **Synology & Graceful Error Handling**: Ignores `@eaDir`, `#recycle`, `@tmp`, `.SynologyWorkingDirectory`, and `.space`, skips symlinks safely, isolates per-file errors so healthy siblings continue syncing, and recovers cleanly from transient network or HTTP `5xx` outages with exponential backoff.

---

## Quick Start & Initial Setup

### Prerequisites
- **Docker & Docker Compose** (or **Synology Container Manager** on DSM 7.2+)
- An ownCloud 10, ownCloud Infinite Scale (oCIS), or Nextcloud account
  *(If your account uses 2FA or OIDC/SSO, generate an **App Password** in your ownCloud/Nextcloud Security settings for `OWNCLOUD_PASSWORD`.)*

### Step 1: Pause Any Existing Sync Task
If you already have **Synology Cloud Sync** syncing the target folder:
1. Open **Cloud Sync** in Synology DSM.
2. **Pause or unlink** that WebDAV task so two tools do not write to the same directory at the same time.
3. You do **not** need to delete existing local files—`owncloud-smart-sync` will verify checksums (`oc:checksums`) on first startup and link identical files without re-downloading them.

### Step 2: Get the Project onto Your Host / NAS
Clone the repository (via SSH or terminal) or copy the project files into your Docker directory, for example `/volume1/docker/owncloud-sync`:

```bash
git clone https://github.com/jcorpac/owncloud-sync.git owncloud-sync
cd owncloud-sync
```

### Step 3: Create and Configure `.env`
Copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

Edit `.env` with your server URL, credentials, NAS paths, and desired sync direction.

#### Example A — Standard ownCloud / Nextcloud (Two-Way Sync)
```ini
OWNCLOUD_URL='https://cloud.example.com'
OWNCLOUD_USERNAME='your_username'
OWNCLOUD_PASSWORD='your_password_or_app_token'
OWNCLOUD_REMOTE_PATH=/

NAS_SYNC_PATH=/volume1/owncloud
NAS_STATE_PATH=./state
PUID=1026
PGID=100
TZ=America/Chicago

SYNC_DIRECTION=two_way
SYNC_CONFLICT_POLICY=keep_both
```

#### Example B — ownCloud Infinite Scale (oCIS) Space URL
Paste your direct Space WebDAV URL inside **single quotes (`'...'`)**. Single quotes prevent Docker Compose from expanding `$` inside Space IDs or passwords:
```ini
OWNCLOUD_URL='https://ocis.example.com/dav/spaces/11111111-2222-3333-4444-555555555555$a1b2c3d4-e5f6-7890-abcd-ef1234567890'
OWNCLOUD_USERNAME='your_username'
OWNCLOUD_PASSWORD='your_app_password'
```
*(If Docker strips a `$` segment before Python sees it, `owncloud-smart-sync` can also auto-recover the Space WebDAV URL via `/graph/v1.0/me/drives`.)*

#### Choosing Your `PUID` and `PGID` (Synology DSM)
Run `id` over SSH on your Synology NAS to confirm your DSM user's UID/GID. The first DSM administrator account is typically `uid=1026` and `gid=100` (`users`). Setting `PUID` and `PGID` ensures files written by the container match your NAS shared folder permissions.

### Step 4: Increase Linux `inotify` Watch Limit (Recommended for Large Trees)
If your synced folder has more than ~8,000 subdirectories, increase `fs.inotify.max_user_watches` on your Linux host or Synology NAS so kernel `inotify` watches do not overflow:

- **Synology DSM**: Open **Control Panel** → **Task Scheduler** → **Create** → **Triggered Task** → **User-defined script**:
  - **User**: `root`
  - **Event**: `Boot-up`
  - **Command**:
    ```bash
    sysctl -w fs.inotify.max_user_watches=524288
    ```
  Click **Run** once in Task Scheduler to apply immediately without rebooting.
- **Standard Linux**: Run `sudo sysctl -w fs.inotify.max_user_watches=524288` (and persist in `/etc/sysctl.conf`).

### Step 5: Build and Start the Container

#### Option A: Using Docker Compose (SSH / Terminal)
```bash
docker compose up -d --build
```

#### Option B: Using Synology Container Manager (GUI)
1. Open **Container Manager** → **Project** → **Create**.
2. Set **Project Name** to `owncloud-smart-sync`.
3. Set **Path** to your project folder (e.g. `/volume1/docker/owncloud-sync`).
4. Choose **Use existing `docker-compose.yml`**.
5. Complete the wizard to build the image and start the container.

---

## Sync Direction Modes (`SYNC_DIRECTION`)

Control two-way or one-way behavior in `.env` using `SYNC_DIRECTION` (an alias `SYNC_MODE` is also accepted if `SYNC_DIRECTION` is unset):

| Setting | Accepted Aliases | Behavior |
|---|---|---|
| `two_way` *(default)* | `bidirectional`, `two-way`, `2way`, `both` | Syncs additions, edits, and deletions in both directions (`ownCloud <-> NAS`). |
| `download_only` | `one_way`, `one-way`, `remote_to_local`, `pull`, `download` | One-way mirror from ownCloud to NAS (`ownCloud -> NAS`). Downloads remote changes and applies remote deletions locally; local additions, edits, deletions, and conflict copies stay on the NAS and are never uploaded. Disables the local `inotify` watcher. |
| `upload_only` | `local_to_remote`, `push`, `upload`, `one_way_upload` | One-way backup from NAS to ownCloud (`NAS -> ownCloud`). Pushes local NAS additions, edits, and deletions to ownCloud; never scans remote subdirectories, never downloads remote files, and never deletes local files if removed remotely. Disables the remote push listener. |

> **Tip:** To switch `SYNC_DIRECTION` later, edit `.env` and recreate the container (`docker compose up -d --force-recreate`).

---

## Configuration Reference (`.env`)

All settings in `.env` have sensible defaults except the three required `OWNCLOUD_*` connection values:

| Variable | Default | Description |
|---|---|---|
| `OWNCLOUD_URL` | *(required)* | Base server URL (`https://cloud.example.com`) or direct WebDAV/oCIS Space URL. Wrap in `'...'` if it contains `$`. |
| `OWNCLOUD_USERNAME` | *(required)* | ownCloud / oCIS / Nextcloud username. |
| `OWNCLOUD_PASSWORD` | *(required)* | Password or App Password. Wrap in `'...'` if it contains `$` or special characters. |
| `OWNCLOUD_REMOTE_PATH` | `/` | Optional subfolder inside the remote drive/space to sync. |
| `OWNCLOUD_VERIFY_TLS` | `true` | Set to `false` only for self-signed LAN certificates. |
| `OWNCLOUD_TIMEOUT_SEC` | `60` | HTTP request timeout in seconds. |
| `NAS_SYNC_PATH` | `/volume1/owncloud` | Host directory to sync (mounted to `/data/sync` inside the container). |
| `NAS_STATE_PATH` | `./state` | Host directory persisting `state.db` (mounted to `/data/state` inside the container). |
| `PUID` | `1026` | Container user ID for file ownership (`id -u`). |
| `PGID` | `100` | Container group ID for file ownership (`id -g`). |
| `TZ` | `America/Chicago` | Container timezone for logs and timestamps. |
| `SYNC_DIRECTION` | `two_way` | Sync mode: `two_way`, `download_only` (`one_way`), or `upload_only`. |
| `SYNC_CONFLICT_POLICY` | `keep_both` | When both sides edit a file simultaneously: `keep_both` (saves conflict copy), `remote_wins`, or `local_wins`. |
| `SYNC_MAX_REMOTE_DELETE_RATIO` | `0.5` | Mass-deletion circuit breaker: abort remote deletions if a single pass tries to delete `>= ratio` of tracked files (`0` disables). |
| `SYNC_MIN_FILES_FOR_DELETE_GUARD` | `20` | Minimum tracked file count before `SYNC_MAX_REMOTE_DELETE_RATIO` activates. |
| `SYNC_UPLOAD_CHUNK_SIZE_MB` | `50` | Chunk size in MB for large-file uploads (oCIS TUS or DAV chunking v2; `0` disables chunked uploads). |
| `SYNC_ROOT_CHECK_INTERVAL_SEC` | `30` | Seconds between single-request `Depth: 0` Root `ETag` checks. |
| `SYNC_LOCAL_DEBOUNCE_SEC` | `2.0` | Seconds to wait after local file writes before uploading. |
| `SYNC_LOCAL_RECONCILE_INTERVAL_SEC` | `0` | Optional periodic full local reconciliation interval in seconds (`0` disables; e.g., `3600` on large Linux trees as an `inotify` safety net). |
| `SYNC_ENABLE_SERVER_PUSH` | `true` | Auto-discover `notify_push` WebSocket endpoints via OCS capabilities when advertised by the server. |
| `SYNC_PUSH_ENDPOINT_OVERRIDE` | *(empty)* | Explicit WebSocket (`ws://`/`wss://`) or Server-Sent Events (`http://`/`https://`) push URL override. |
| `SYNC_IGNORE_PATTERNS` | *(empty)* | Comma-separated extra glob patterns to ignore in addition to built-in rules (`@eaDir`, `#recycle`, `@tmp`, `.SynologyWorkingDirectory`, `.space`, `.DS_Store`, `Thumbs.db`, Office locks, etc.). |
| `SYNC_WEBHOOK_PORT` | `18080` | Port for `/health`, `/stats`, and `/notify` (changed from `8080` to avoid Synology DSM conflicts). |
| `SYNC_WEBHOOK_SECRET` | *(empty)* | Optional shared secret required for `POST /notify` (`X-Webhook-Secret` or `Authorization: Bearer ...`). |
| `LOG_LEVEL` | `INFO` | Logging verbosity: `DEBUG`, `INFO`, `WARNING`, `ERROR`. |

---

## Managing the Container

### Common Docker Compose Commands
Run these from the project directory containing `docker-compose.yml`:

```bash
# Start the container (builds image if needed)
docker compose up -d

# Rebuild and restart after pulling updates
git pull && docker compose up -d --build

# Stop and remove the container (your synced files and state.db are preserved)
docker compose down

# Restart the container without rebuilding
docker compose restart

# View live logs (Ctrl+C to exit)
docker compose logs -f owncloud-smart-sync

# View the last 100 log lines
docker compose logs --tail=100 owncloud-smart-sync

# Check container status and Docker HEALTHCHECK state
docker compose ps
```

### Applying `.env` Changes
Docker Compose reads `.env` when creating the container, and the container also mounts `.env` at `/app/.env:ro`. Whenever you edit `.env`, recreate the container so all environment variables and port mappings update:

```bash
docker compose up -d --force-recreate
```

*(In Synology **Container Manager**, go to **Project** → select `owncloud-smart-sync` → **Action** → **Clean** / **Build** or **Stop** then **Start** after editing `.env`.)*

### Health & Telemetry Endpoints (`/health` & `/stats`)

Check that the daemon is healthy (returns HTTP `200` when `state.db`, coordinator, and watcher are healthy, or HTTP `503` if unhealthy):
```bash
curl http://localhost:18080/health
```

Inspect live zero-churn and runtime metrics:
```bash
curl http://localhost:18080/stats
```

Example `/stats` response:
```json
{
  "status": "ok",
  "sync_direction": "two_way",
  "tracked_directories": 1420,
  "tracked_files": 18940,
  "root_etag_checks_depth0": 120,
  "skipped_unchanged_roots": 119,
  "selective_folder_scans_depth1": 4,
  "pruned_unchanged_dirs": 38,
  "files_downloaded": 1,
  "files_uploaded": 2,
  "files_linked_existing": 0,
  "files_moved_locally": 0,
  "files_moved_remotely": 0,
  "chunked_uploads": 0,
  "remote_deletes_applied_locally": 0,
  "local_deletes_pushed_remotely": 0,
  "conflicts_resolved": 0,
  "file_errors": 0,
  "active_file_errors": 0,
  "failing_files": [],
  "push_events_received": 3,
  "inotify_overflow_recoveries": 0,
  "last_root_etag": "672e9f10a8b42",
  "last_check_timestamp": 1763240000.0,
  "last_sync_timestamp": 1763239910.0,
  "remote_connected": true,
  "last_error": null,
  "watcher_alive": true,
  "push_listener_active": true,
  "pending_local_events": 0,
  "deferred_retry_paths": []
}
```
Notice `skipped_unchanged_roots: 119` out of `120` checks—119 polling intervals finished with a single `Depth: 0` request on `/` without scanning any of the 1,420 folders.

### Troubleshooting Failing Files (`/errors`)
When any file or folder fails to sync, inspect the exact failing paths, server error details, troubleshooting hints, and pending per-path retry timers:
```bash
curl http://localhost:18080/errors
```
`GET /errors` returns `active_error_count`, `active_errors` (currently failing paths with `operation`, `direction`, `status_code`, `error`, `hint`, `count`, and timestamps — automatically cleared once a path succeeds), `recent_errors` (rolling history of recent failures), and `deferred_local_retries` (paths currently in per-path exponential backoff). The top 20 active failures and deferred retries are also summarized directly in `GET /stats` (`failing_files` and `deferred_retry_paths`).

### Triggering an Immediate Remote Sync (`/notify`)
Force an immediate Root `ETag` check outside the normal interval (alias: `/trigger-sync`):

```bash
curl -X POST http://localhost:18080/notify
```

If `SYNC_WEBHOOK_SECRET` is set in `.env`, pass it via header:
```bash
curl -X POST http://localhost:18080/notify -H "X-Webhook-Secret: your_secret_here"
# or:
curl -X POST http://localhost:18080/notify -H "Authorization: Bearer your_secret_here"
```

### Resetting the State Database (If Needed)
If you ever point the container at a different remote folder or want a clean re-index without deleting local files:
```bash
docker compose down
rm -f ./state/state.db ./state/state.db-wal ./state/state.db-shm
docker compose up -d
```
On the next start, existing identical local files are linked automatically via `oc:checksums` without re-downloading.

---

## Troubleshooting

- **HTTP 401 / 403 authentication errors**: If your ownCloud/Nextcloud account uses 2FA or OIDC/SSO, standard account passwords are rejected over WebDAV. Create an **App Password** in your account's Security settings and put it in `OWNCLOUD_PASSWORD`.
- **oCIS `/dav/spaces/...` URL returning 404 or missing `$`**: Wrap `OWNCLOUD_URL='...'` in single quotes in `.env`. Without quotes, Docker Compose treats `$...` as an empty shell variable.
- **Port `18080` already in use**: Change `SYNC_WEBHOOK_PORT` in `.env` (for example `18081`) and run `docker compose up -d --force-recreate`.
- **Logs show `Inotify queue overflowed`**: This is handled automatically by falling back to a local reconciliation scan, and you can eliminate future overflows by increasing `fs.inotify.max_user_watches` (see Step 4).
- **Files created on NAS aren't readable by DSM users**: Verify `PUID` and `PGID` in `.env` match `id` output on the host, then recreate the container.
- **Temporarily enabling verbose logs**: Set `LOG_LEVEL=DEBUG` in `.env` and recreate the container (`docker compose up -d --force-recreate`).

---

## Running Tests Locally (Development)

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```
*(In Windows PowerShell: `$env:PYTHONPATH = "src"; python -m unittest discover -s tests -v`)*

Tests are grouped by component under `tests/` (`config`, `state`, `webdav`, `engine`, `watcher`, `push_listener`, `daemon`, `integration`). To run a single component package, pass `-t .` so shared test modules under `tests/` remain importable:

```bash
PYTHONPATH=src python -m unittest discover -s tests/engine -t . -v
```
*(In Windows PowerShell: `$env:PYTHONPATH = "src"; python -m unittest discover -s tests/engine -t . -v`)*
