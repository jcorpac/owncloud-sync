# ownCloud Zero-Churn Sync for Synology NAS

A lightweight, containerized two-way sync service built specifically to replace **Synology Cloud Sync's generic WebDAV connector** when syncing with an off-site **ownCloud / oCIS / Nextcloud** server where you only have standard user credentials (`username` + `password`).

---

## Why Generic WebDAV On Synology Causes Massive Churn

Synology Cloud Sync's built-in **WebDAV** provider treats ownCloud as a dumb RFC 4918 WebDAV server. Because standard WebDAV has no change-notification mechanism, Synology Cloud Sync must repeatedly execute `PROPFIND` (`Depth: 1`) across **every single folder in your directory tree** on every polling cycle:

- **5,000 folders = 5,000 HTTP `PROPFIND` requests + 5,000 local NAS directory reads per cycle**—even when **zero files have changed**.
- This prevents Synology HDDs from spinning down, saturates WAN/WebDAV worker threads on the remote ownCloud server, and causes long delays before actual file changes are noticed.

## How `owncloud-smart-sync` Eliminates Churn (Zero Server Admin Required)

Even without admin access to the off-site ownCloud server, ownCloud has a built-in protocol feature used by its native clients: **Upward Hierarchical ETag Propagation**. Whenever any file or folder changes deep inside `/Projects/2026/Q4/Design/spec.pdf`, ownCloud automatically generates a new `d:getetag` and propagates a new `ETag` to `/Projects/2026/Q4/Design`, `/Projects/2026/Q4`, `/Projects/2026`, `/Projects`, and `/`.

This service combines **four mechanisms** to drop idle churn to virtually zero:

1. **Auto-Discovered Server Push (`notify_push` WebSocket / SSE)**:
   - On startup, probes `/ocs/v2.php/cloud/capabilities?format=json`. If the remote server advertises a push endpoint (`notify_push` WebSocket or SSE), the daemon opens a persistent push stream and wakes immediately when files change remotely.
2. **Single-Request Root `ETag` Heartbeat (`PROPFIND Depth: 0`)**:
   - Instead of crawling the folder tree, an idle check sends **one single ~300-byte `PROPFIND` (`Depth: 0`) request** on the root sync folder (`/`).
   - If the root `ETag` matches the local SQLite database (`state.db`), **0 subdirectories are queried and 0 local folders are scanned**.
3. **Pruned `ETag`-Tree Diffing (When a Remote Change Occurs)**:
   - When the root `ETag` *does* change, the sync engine walks **only** the directory branches whose `ETag` changed.
   - Any branch whose `ETag` matches `state.db` is completely skipped (`pruned_unchanged_dirs`), turning a 5,000-folder crawl into 3–4 targeted requests.
4. **Real-Time Local `inotify` Push + Ancestor `ETag` Chain Refresh**:
   - Uses Linux kernel `inotify` (`watchdog`) on your Synology shared folder with a write-settle debounce window (`SYNC_LOCAL_DEBOUNCE_SEC=2.0`).
   - When you add, edit, or delete a file on the NAS, it pushes **only that path** via WebDAV (`PUT` with `X-OC-MTime`, `MKCOL`, `DELETE`) and immediately refreshes the ancestor folder `ETag` chain up to `/` so your own upload never triggers a redundant remote tree scan.
   - Automatically ignores Synology DSM system folders (`@eaDir`, `#recycle`, `@tmp`, `.SynologyWorkingDirectory`).

---

## Deploying on Synology NAS (Container Manager / DSM 7.2+)

### Step 1: Pause/Remove the Old Synology Cloud Sync WebDAV Task
1. Open **Cloud Sync** in Synology DSM.
2. Pause or unlink the existing WebDAV connection to your ownCloud server so both tools do not sync the same folder simultaneously.

### Step 2: Copy Project & Create `.env`
1. Copy this folder to your Synology NAS, e.g. `/volume1/docker/owncloud-sync`.
2. Copy `.env.example` to `.env` and fill in your credentials and NAS path:
   ```bash
   cp .env.example .env
   ```
   Edit `.env`:
   ```ini
   OWNCLOUD_URL=https://your-owncloud-server.com
   OWNCLOUD_USERNAME=your_username
   OWNCLOUD_PASSWORD=your_password_or_app_password
   OWNCLOUD_REMOTE_PATH=/
   NAS_SYNC_PATH=/volume1/owncloud
   NAS_STATE_PATH=/volume1/docker/owncloud-sync/state
   SYNC_DIRECTION=two_way
   PUID=1026
   PGID=100
   ```
   *(Set `SYNC_DIRECTION` to `two_way` for bidirectional sync, `download_only` / `one_way` for remote → local mirror, or `upload_only` for local → remote backup. Tip: To check your DSM user's `PUID` and `PGID`, run `id` over SSH on your Synology NAS. The first DSM admin user is almost always `uid=1026` and `gid=100`.)*

### Step 3: Increase Synology `inotify` Watch Limit (Recommended for Large Trees)
Synology DSM defaults `fs.inotify.max_user_watches` to `8192`. If your ownCloud folder tree has more than a few thousand folders, add a boot-up task in **DSM Control Panel -> Task Scheduler -> Create -> Triggered Task -> User-defined script**:
- **User**: `root`
- **Event**: `Boot-up`
- **Run command**:
  ```bash
  sysctl -w fs.inotify.max_user_watches=524288
  ```
  *(Click **Run** once in Task Scheduler to apply it immediately without rebooting.)*

### Step 4: Start the Container in Synology Container Manager
1. Open **Container Manager** -> **Project** -> **Create**.
2. Set:
   - **Project Name**: `owncloud-smart-sync`
   - **Path**: `/volume1/docker/owncloud-sync`
   - Choose **Use existing docker-compose.yml** and build/start the project.
   *(Or via SSH: `docker compose up -d --build`)*

---

## Verifying Zero-Churn Operation (`/stats` & `/notify`)

Once running, inspect live churn-reduction metrics from your Synology NAS or LAN:

```bash
curl http://localhost:18080/stats
```

Example response:
```json
{
  "status": "ok",
  "tracked_directories": 1420,
  "tracked_files": 18940,
  "root_etag_checks_depth0": 120,
  "skipped_unchanged_roots": 119,
  "selective_folder_scans_depth1": 4,
  "pruned_unchanged_dirs": 38,
  "files_downloaded": 1,
  "files_uploaded": 2,
  "remote_deletes_applied_locally": 0,
  "local_deletes_pushed_remotely": 0,
  "conflicts_resolved": 0,
  "push_events_received": 3,
  "last_root_etag": "672e9f10a8b42"
}
```
Notice `skipped_unchanged_roots: 119` out of `120` checks—meaning 119 checks completed in a single `Depth: 0` request on `/` without touching any of the 1,420 directories!

To trigger an immediate remote check from any external script or webhook:
```bash
curl -X POST http://localhost:18080/notify
```
