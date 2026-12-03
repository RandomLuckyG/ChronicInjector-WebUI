<p align="center">
  <img src="assets/icon0.png" alt="ChronicInjector-WebUI Logo" width="220" />
</p>

<h1 align="center">ChronicInjector-WebUI</h1>

<p align="center">
  <strong>Standalone PS5 SPRX Injector &amp; Embedded Web UI Plugin Manager</strong><br/>
  No OnionHEN &middot; No <code>ps5debug-ng</code> &middot; No External CDNs &middot; Verified Live on PS5 FW 13.60
</p>

---

**ChronicInjector-WebUI** is a standalone PlayStation 5 (FreeBSD/Orbis) SPRX injector payload derived from **ChronicInjector** (`StonedModder/ChronicInjector`) and **sprxinj** (`BlackBearReloaded`), extended with a self-hosted, single-page **Web UI Plugin Manager** embedded directly inside the payload ELF on TCP port `9189` (`/web`).

It runs **100% standalone** — requiring only `kstuff` (plus `ShadowMountPlus` if using mounted games) on a jailbroken PS5.

---

## Screenshots

| Game Library & `RUNNING NOW` Breathing Glow | Per-Game SPRX Profile Manager |
| :---: | :---: |
| ![Game Library](media/screenshots/home_library.png) | ![Game Config Modal](media/screenshots/game_config.png) |
| **Unified Settings (Min 3s Boot Delay & Controls)** | **Live Millisecond Session Logs & Toast Audit** |
| ![Settings General](media/screenshots/settings_general.png) | ![Settings Logs](media/screenshots/settings_logs.png) |

---

## Key Features

### 1. Embedded Single-Page Web UI (`http://<PS5_IP>:9189`)
- **Zero External Dependencies:** Full HTML5, CSS3, Vanilla JavaScript, and the project logo (`assets/icon0.png`, served at `/web/logo.png` and `/favicon.ico`) are embedded directly inside the ELF binary.
- **Smooth, Zero-Lag PS5 Dark Obsidian & Mint-Teal UI:** Compositor-friendly rendering (`contain: layout style paint`, lazy/async cover art decoding, and zero unnecessary DOM rebuilds during background polling) for smooth scrolling on PS5 WebKit, phones, and desktop browsers.
- **Native PS5 Cursor, Keyboard & Touch/Mouse Controls:**
  - **PS5 Browser Cursor / Touch / Mouse:** Click any game card, switch, or modal action directly without focus conflicts.
  - **Circle (`○`) / `Esc` / `Backspace`:** Go back (closes dialogs/modals, clears search, or returns to `All`).
  - **Triangle (`△`) / `R`:** Refresh the current view (titles, profile file checks, browser folder, settings, or logs).
  - **Keyboard `[` / `]`:** Switch filter pills.
- **Home Screen (Game Library):**
  - Instant search by game title or Title ID (`PPSA*` / `CUSA*`).
  - Filter pills: **All**, **PS5 (PPSA)**, **PS4 (CUSA)**, and **Configured**.
  - **Crisp Full-Color Library Cards:** Every game displays full-color cover art and bright readable titles on TV, with mint-accented borders and `Active` badges highlighting configured titles pinned to the top.
  - **Card-Level Master Flip Switch:** Shown on configured games and synchronized with the game configuration modal.
  - **Pinned Running Game Card (`RUNNING NOW`):** The currently running title is pinned to the top with a **living emerald breathing glow animation** and 3 quick-action buttons underneath:
    - **Kill Game** (Red): Cleanly closes the running title via `sceSystemServiceKillApp` (with `SIGKILL` / `ptrace` fallback).
    - **Restart** (Blue): Closes and relaunches the title via `sceSystemServiceLaunchApp` with normal `.sprx` auto-injection.
    - **Safe Mode** (Amber): Sets a volatile in-memory `skip_once_title` flag (never modifies `.ini`), relaunches the game clean with zero `.sprx` injection, and clears the flag automatically once booted.
- **Game Configuration Modal:**
  - Header with game icon, human-readable title, Title ID, running PID status, and synchronized Master switch.
  - **Browse PS5:** Multi-storage file browser that dynamically probes `/data`, `/mnt/usb0`–`/mnt/usb7`, `/mnt/ext0` (USB extended), and `/mnt/ext1` (M.2 NVMe), supporting spaces in folder and file names.
  - **Upload File:** Direct upload from phone or PC — saves `.sprx` to `/data/sprx-inject/uploads/` with `0755` permissions and appends it to the game's profile.
  - **Ordered `.sprx` Plugin Rows:**
    - Individual enable/disable flip switch (locked when `File not found`).
    - Up/Down order arrows (`▲` / `▼`) for strict top-to-bottom load order.
    - Post-load `DELAY_SECONDS` clock button.
    - Rename button & separate **Remove (`✕`)** (`.ini` only) vs **Permanent Delete (Trash)** (disk + `.ini`) — both locked (`HTTP 409`) while actively injected.
    - **Live Inject / Eject button** with automatic foreground detection and a **Queued** badge when triggered from the Home Screen or ChronicInjector WebApp while the game runs in the background.
- **Unified Settings & Logs Modal (`Settings` button in header):**
  - **General Tab** (persisted to `/data/sprx-inject/settings.ini`):
    - **Game Boot Injection Delay (sec):** Default `5s`, with a **hard minimum of `3s` enforced** on both server and UI (and only starts after `game_loader_ready` confirms the game's loader is initialized) so plugins are never injected unsafely at `t=0`.
    - **PS5 Injection Notifications:** Toggle on-screen PS5 injection toasts ON/OFF.
    - **Toast Visible (ms) & Gap After Toast (ms):** Fine-tune notification pacing (`5000ms + 1000ms` default).
    - **Wait for Game Foreground:** Queue live injections triggered from Home Screen / WebApp until you return to the game (`sceSystemServiceGetAppFocusedAppStatus`).
    - **Auto-Watch on Game Launch:** Enable or pause automatic injection on boot.
    - **Stop Sequence on Plugin Error:** OFF = Smart Skip to the next plugin; ON = stop remaining plugins immediately if one fails.
    - **Payload Control (Terminate Payload):** Gracefully stop `chronicinjector.elf` directly from the UI.
  - **Logs Tab:** Live color-coded `/data/sprx-inject/session.log` viewer with millisecond timestamps, toast delta audit (`[+XXXXms, waited=XXXXms]`), **Refresh**, **Clear**, and **Download**.

### 2. Standalone Injection Engine & Firmware 13.60+ Compatibility
- **Native Game Detection (`sceKernelGetAppInfo`):** Works reliably on FW 13.60+ even when `KERN_PROC_PATHNAME` returns empty, with sandbox path fallback.
- **Automatic Manual-Map Fallback:** Stages uploaded `.sprx` files cleanly into the target's sandbox (`0755`), elevates target credentials transiently during load, and automatically falls back to an in-memory PS5/PS4 FSELF/ELF manual mapper (`DT_RELA` + `DT_JMPREL` `R_X86_64_JMP_SLOT` + Sony `DT_SCE_*` tags + `module_start` / `DT_INIT_ARRAY`) whenever `sceKernelLoadStartModule` rejects custom FSELFs (`0x80020008` / `ENOEXEC`) — requiring **no OnionHEN and no `ps5debug-ng`**.
- **Foreground-Aware Live Injection:** Queries `sceSystemServiceGetAppFocusedAppStatus` to distinguish whether you are actively inside the game (inject immediately from phone/PC) or on the PS5 Home Screen / WebApp (queue cleanly and auto-inject 1s after returning to the game).

### 3. Modular Per-Game Profiles (`/data/sprx-inject/profiles/<TITLE_ID>.ini`)
```ini
MASTER=1
1|3|/data/sprx-inject/uploads/base_menu.sprx
0|0|/mnt/usb0/mods/cheats.sprx
```
- **Line 1:** `MASTER=1` (enabled) or `MASTER=0` (disabled).
- **Subsequent lines:** `<ENABLED_BIT>|<DELAY_SECONDS>|<FULL_SPRX_PATH>` in exact load order.
- **Live & Boot Integrity Checks (`access(path, F_OK)`):** Missing files (e.g., an unplugged USB drive) are marked **File not found** and safely skipped without wiping them from `.ini`, automatically restoring when the drive returns.

### 4. Unified Game Discovery (`app.db` + Multi-Storage Fallback)
- Reads a strict read-only SQLite3 snapshot of `/system_data/priv/mms/app.db` (`tbl_contentinfo`, zero ghost folders, covering internal SSD, M.2 NVMe `/mnt/ext1`, USB extended `/mnt/ext0`, PKG/fPKG, disc, PSN, and ShadowMountPlus titles) with automatic filesystem fallback across `/user/appmeta/`, `/mnt/ext1/`, and `/mnt/ext0/`.
- Extracts human-readable `titleName` from PS5 `param.json` and PS4 binary `param.sfo`, and serves `icon0.png` / WebP / JPEG cover art with magic-byte `Content-Type` detection.

### 5. Single-Port Multiplexing (`0.0.0.0:9189`), Process Naming & Paced PS5 Toasts
- **Multiplexed Port `9189`:** Serves both HTTP (`GET`/`POST`/`HEAD`/`OPTIONS`) and 100% of ChronicInjector's original raw TCP protocol on port `9189` (plus loopback `127.0.0.1:9188` on PS5).
- **Explicit PS5 Process Name (`chronicinjector.elf`):** Registered via `SYS_thr_set_name` so it displays cleanly in Payload Manager / Prospero Manager Active Processes.
- **Paced PS5 Notifications** (native `sceKernelSendNotificationRequest` with `target_id = -1`, non-overlapping ~6s cadence):
  ```text
  # Server Boot
  ChronicInjector WebUI
  WebUI Active • http://<PS5_IP>:9189

  # Background Queue (Home Screen / WebApp)
  Queued • Return to Game
  <SPRX_FILENAME>

  # Auto-Watch Sequence (numbered)
  Injecting (1/3)
  <SPRX_FILENAME>
  ->
  Injected Successfully (1/3)   (or Injection Failed (1/3))
  <SPRX_FILENAME>
  ->
  SPRX Injection Done
  <GAME_TITLE_NAME>

  # Single Live Manual Inject (unnumbered)
  Injecting
  <SPRX_FILENAME>
  ->
  Injected Successfully
  <SPRX_FILENAME>
  ```
- **Automatic PS5 Home Screen Shortcut (`ChronicInjector`, Title ID `CHRN00001`):** Installs/updates a native WebApp tile pointing to `http://127.0.0.1:9189/` via runtime-loaded `libSceIpmi` + `libSceAppInstUtil`. Replacing `assets/icon0.png` and rebuilding updates both the PS5 Home Screen tile and the Web UI logo automatically.

---

## Project Layout

```text
.
├── Makefile                 # Builds dist/chronicInjector-webui.elf via ps5-payload-sdk
├── build.py                 # Cross-platform build script (30 tests -> MSYS2/WSL/Linux SDK build)
├── build.bat                # Windows one-click build wrapper
├── BUILD.md                 # Detailed build & deployment guide
├── assets/
│   ├── param.json           # PS5 Home Screen WebApp shortcut metadata (CHRN00001 -> http://127.0.0.1:9189/)
│   └── icon0.png            # 512x512 logo used for both the PS5 Home Screen tile and Web UI header/favicon
├── media/
│   └── screenshots/         # Web UI screenshots displayed in README.md
├── injector/
│   ├── main.cpp             # Startup naming, settings.ini, session.log, 9189 multiplexer, auto-watch, foreground queue, toasts, TCP protocol
│   ├── app_installer.h / .c # Embedded icon0.png/param.json + PS5 Home Screen shortcut installer (libSceAppInstUtil)
│   ├── appdb.h / .c         # Read-only SQLite3 snapshot reader for /system_data/priv/mms/app.db
│   ├── profiles.h / .c      # Modular per-game .ini profile parser, atomic writer & integrity scanner
│   ├── webui.h              # Embedded single-page HTML5/CSS3/Vanilla JS Web UI (Settings & Logs modal, breathing glow)
│   ├── webui_server.h / .c  # Lightweight C HTTP server, app.db + multi-storage scanner, file browser & REST APIs
│   ├── ps5_platform.h       # PS5 / host / MOCK_PS5 filesystem, socket & LAN IP abstraction
│   ├── hijack.hpp / .cpp    # Libhijacker ptrace/NID loader, sceKernelGetAppInfo & FSELF manual-map fallback
│   └── ...                  # protocol.hpp, load_transaction.hpp, ownership.hpp, plugin_file.hpp, remote_frame.hpp
├── third_party/
│   └── sqlite3.h / .c       # Official SQLite 3.46.1 amalgamation (Public Domain)
└── tests/
    ├── mock_ps5.h           # Mock PS5 syscalls, virtual FS remapping & foreground/runtime state
    └── test_suite.py        # 30 end-to-end automated HTTP, TCP, app.db, Settings, foreground queue, security & stress tests
```

---

## Building & Automated Tests

### One-Click Build (Windows / Linux)
`build.bat` (Windows) and `python build.py` (Linux/macOS/Windows) automatically:
1. Compile the real C/C++ server natively with `-DMOCK_PS5` and run all **30 end-to-end automated tests** in `tests/test_suite.py`.
2. Cross-compile and link `dist/chronicInjector-webui.elf` using `ps5-payload-sdk` (auto-detecting MSYS2 `C:\msys64\opt\ps5-payload-sdk`, WSL, or native Linux `$PS5_PAYLOAD_SDK`).

```bat
:: Windows (runs all 30 tests, then compiles dist/chronicInjector-webui.elf)
build.bat --clean
```

```sh
# Linux / WSL
export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
python3 build.py --clean
```

Useful flags:
- `build.bat --test-only` — run all 30 automated tests without building the ELF
- `build.bat --skip-tests` — compile the ELF directly
- `build.bat --sdk /path/to/ps5-payload-sdk` — specify a custom SDK path

### Direct `make` (Linux / WSL / MSYS2)
```sh
export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
make
```
Output: `dist/chronicInjector-webui.elf` (strict minimal `DT_NEEDED`: `libkernel_web.sprx`, `libSceLibcInternal.sprx`, `libSceNet.sprx`). See [BUILD.md](BUILD.md) for full toolchain setup instructions.

---

## Deploying to PS5

Send the payload via **Prospero Manager** (`http://<PS5_IP>:7070`), **PS5 Payload Manager (`pldmgr`)**, or standard `elfldr` (port `9021`):

```sh
# Standard elfldr (port 9021):
nc -q0 <PS5_IP> 9021 < dist/chronicInjector-webui.elf
```

Once loaded, a PS5 notification toast displays the Web UI address:
```text
ChronicInjector WebUI
WebUI Active • http://<PS5_IP>:9189
```

Open `http://<PS5_IP>:9189` (or `/web`) from any phone, PC, or PS5 browser — or tap the **ChronicInjector** tile directly on your PS5 Home Screen.

---

## HTTP REST API Reference (Port `9189`)

| Method & Route | Description |
|---|---|
| `GET /` (and `GET /web`) | Serves the embedded single-page Web UI (`200 OK`, `text/html`) |
| `GET /web/logo.png` & `GET /favicon.ico` | Serves the embedded `assets/icon0.png` logo (`image/png`) |
| `GET /web/api/status` | Live status snapshot (`version`, `build`, `fw`, `watching`, `game`, `game_pid`, `in_foreground`, `loaded_count`, `pending_count`, settings) |
| `GET /web/api/settings` | Returns current persisted settings (`boot_delay_sec`, `min_boot_delay_sec`, `toasts_enabled`, `toast_visible_ms`, `toast_gap_ms`, `wait_for_foreground`, `stop_on_error`, `watching`) |
| `POST /web/api/settings` | Updates and persists settings to `/data/sprx-inject/settings.ini` (enforces `boot_delay_sec >= 3`) |
| `GET` / `POST /web/api/toast-config` | Reads or tunes notification pacing (`visible_ms`, `gap_ms`) |
| `GET /web/api/games` | Reads `/system_data/priv/mms/app.db` read-only (with internal + NVMe `/mnt/ext1` + USB `/mnt/ext0` fallback), returning `PPSA*`/`CUSA*` metadata, profile states, LAN IP, watch/foreground state, and active running title |
| `GET /web/api/icon?id=<TITLE_ID>` | Streams game cover art (`image/png`, `image/webp`, or `image/jpeg`) from `app.db` or storage metadata |
| `GET /web/api/profile?id=<TITLE_ID>` | Loads profile with live `exists`, `injected`, `queued`, `handle`, and `in_foreground` states |
| `POST /web/api/profile` | Saves full profile (`id`, `master`, `plugins`) or toggles `master` only |
| `GET /web/api/browse?dir=<PATH>` | Lists subdirectories and `.sprx`/`.prx` files with dynamic `/data`, NVMe, and USB shortcuts |
| `POST /web/api/upload?id=<TITLE_ID>&filename=<NAME>` | Uploads `.sprx` (raw binary or `multipart/form-data`) to `/data/sprx-inject/uploads/` (`0755`) and appends to profile |
| `POST /web/api/rename` | Renames physical `.sprx` on disk and updates `.ini` profiles (`409` if actively injected) |
| `POST /web/api/delete` | Removes entry from `.ini` (`disk: false`) or permanently deletes from disk + `.ini` (`disk: true`; `409` if injected) |
| `POST /web/api/inject` | Live-injects a single `.sprx` (or queues until foreground if game is in background & `wait_for_foreground` is enabled) |
| `POST /web/api/inject-profile` | Runs a title's configured profile injection sequence (`dry: true` supported) |
| `POST /web/api/eject` | Invokes `EJECT <TITLE_ID> <handle>` on the running game |
| `POST /web/api/launch` | Launches an installed title cleanly via `sceSystemServiceLaunchApp` |
| `POST /web/api/kill` | Terminates the currently running game (`sceSystemServiceKillApp` + fallback) |
| `POST /web/api/restart` | Closes and relaunches a title with normal auto-injection |
| `POST /web/api/safemode` | Arms volatile `skip_once_title`, closes & relaunches clean without modifying `.ini` |
| `POST /web/api/watch` | Toggles Auto-Watch ON/OFF (`{"enabled": true}` / `{"enabled": false}`) |
| `GET /web/api/logs` | Serves `/data/sprx-inject/session.log` (`?download=1` triggers file download) |
| `POST /web/api/logs/clear` | Clears `/data/sprx-inject/session.log` |
| `POST /web/api/terminate` | Gracefully shuts down `chronicinjector.elf` on the PS5 |

---

## Raw TCP Control Protocol (Port `9189` & Loopback `9188`)

One text command per TCP connection (100% compatible with original ChronicInjector):

```text
PING                          pong sprxinj <version> <build>
STATUS                        key=value status block (watching, game, game_pid, counts, loaded modules)
CATALOG                       configured titles and their plugin paths
PLUGINS                       .sprx files in /data/sprx-inject/plugins and /data/sprx-inject/uploads
ADD <TITLE> <path_or_file>    add plugin to <TITLE>.ini
REMOVE <TITLE> [<file>]       remove one plugin or delete <TITLE>.ini
ENABLE <TITLE> on|off         set MASTER=1 or MASTER=0 in <TITLE>.ini
INJECT <TITLE>|now [dry]      inject enabled & existing plugins now ("dry" stages without executing)
LIST                          currently loaded modules in the running game (handle\tpath)
WATCH on|off                  toggle auto-injection on game boot
EJECT <TITLE> <handle>        stop and unload module by handle
KILLGAME                      terminate the running game process
PROCS / PROBE / GATE / WALK   firmware diagnostic helpers
QUIT                          cleanly stop chronicinjector.elf
```

---

## Important Notes & Caveats

- **Trusted LAN Only (No Authentication):** Port `9189` binds to `0.0.0.0` by default for immediate phone/PC/PS5 access on your local network. Do not expose port `9189` to the internet.
- **Save Logs Before Restarting the Payload:** `/data/sprx-inject/session.log` is wiped (`"w"` mode) on every startup so each session stays clean. Download `session.log` from **Settings → Logs** before reloading the ELF if needed.
- **Safe Minimum Boot Delay (`3s`):** Auto-injection waits for `game_loader_ready` plus at least `3` seconds (default `5s`, configurable in **Settings → General**) so plugins never race initial game startup.
- **Active Injection Safety Locks & Error Handling:** Rename and permanent disk deletion are blocked (`HTTP 409`) while a plugin is loaded in memory. By default (`Stop Sequence on Plugin Error = OFF`), a clean per-plugin load failure shows `Injection Failed`, logs `[ERROR]`, and smart-skips to the next plugin; turning `Stop Sequence on Plugin Error = ON` halts remaining plugins immediately on failure.
- **USB & Missing Files:** Unplugging a USB drive containing configured `.sprx` files never wipes your `.ini` profiles — missing plugins are skipped and marked **File not found** until reconnected.
- **Best-Effort Ejection:** `EJECT` / `sceKernelStopUnloadModule` on PS5 hardware is currently a placeholder stub in `hijack.cpp` — use **Restart** or **Safe Mode** from the running game card to cleanly unload/reload plugins on console.
- **Unloading / Updating Without Rebooting:** Use **Settings → Terminate Payload**, send `QUIT` to port `9189`, stop `chronicinjector.elf` in Payload Manager / Prospero Manager, or send a newer build (which automatically stops and replaces the previous instance).

---

## Development & Testing Transparency

> [!NOTE]
> Parts of this fork (including the embedded Web UI, REST API server, FW 13.60 compatibility fixes, and automated test suite) were developed with **AI assistance**, and **every feature was rigorously tested and verified on real PS5 hardware (FW 13.60)**:
> - **30 automated end-to-end host tests** (`tests/test_suite.py`) covering HTTP/TCP multiplexing, profile integrity, security/path-traversal hardening, concurrency, Settings persistence, and foreground-queue state transitions.
> - **Live multi-game PS5 FW 13.60 hardware verification** (running completely standalone with `OnionHEN` disabled — `kstuff` + `ShadowMountPlus` only) testing Auto-Watch first-boot delays, ordered injection & smart skip, `stop_on_error`, `toasts_enabled`, millisecond-audited toast pacing, foreground vs. Home Screen detection, `409 Conflict` active-module locks, `Safe Mode`, `Restart`, `Kill Game`, and deployment via **Prospero Manager**, **PS5 Payload Manager (`pldmgr`)**, and **`elfldr` (`:9021`)**.

---

## Credits & License

**Special Thanks** to **StonedModder**, the original creator of **ChronicInjector** (`StonedModder/ChronicInjector`), for the foundation and inspiration that made building this Web UI possible — to **John Törnblom** (`ps5-payload-sdk`) and **itsPLK** (`ps5-payload-manager`) for the PS5 Home Screen WebApp shortcut installer pattern (`libSceAppInstUtil`) and `websrv` SystemService patterns — and to **drakmor** (`ShadowMountPlus`) for the read-only `app.db` (`tbl_contentinfo`) & multi-storage NVMe/USB game discovery approach. Includes the Public Domain **SQLite 3.46.1** amalgamation (`third_party/sqlite3.c`).

**ChronicInjector-WebUI** is derived from **ChronicInjector** (`StonedModder/ChronicInjector`) and **sprxinj** by **BlackBearReloaded**, which provide the core libhijacker/NID injection mechanism (`hijack.cpp`, `load_transaction.hpp`, `remote_frame.hpp`, `ownership.hpp`), itself crediting HYPERHEN / OnionHEN / LightningMods and John Törnblom's `ps5-payload-sdk`.

This project is licensed under the **GNU General Public License v3.0 or later (GPL-3.0-or-later)** without any warranty. See [LICENSE](LICENSE) for full terms. Any redistribution of the source or compiled ELF must remain under GPL-3.0-or-later and preserve upstream attribution.
