# Building ChronicInjector-WebUI

## What You Need

You can build `dist/chronicInjector-webui.elf` on **Linux**, **WSL**, or **native Windows (MSYS2)**—no CMake and no git submodules required.

### Option A: Linux or WSL
- [ps5-payload-sdk](https://github.com/ps5-payload-dev/sdk/releases) unpacked at `/opt/ps5-payload-sdk` (or set `PS5_PAYLOAD_SDK`).
- `make`, `clang`, `lld`, `llvm` (`llvm-config`), and `python3` (for the automated test suite and `build.py`).
- Optional for host tests: `gcc` / `g++` (or `clang` / `clang++`) and `node` (optional JS syntax check).
- Optional for deploying: `netcat` (`nc`).

### Option B: Native Windows (MSYS2 — No WSL Required)
1. Install [MSYS2](https://www.msys2.org/) into `C:\msys64` and Python 3.
2. Install the compiler & linker packages via MSYS2 `pacman`:
   ```sh
   pacman -S --needed make mingw-w64-ucrt-x86_64-clang mingw-w64-ucrt-x86_64-lld mingw-w64-ucrt-x86_64-llvm mingw-w64-ucrt-x86_64-gcc
   ```
3. Download and extract `ps5-payload-sdk.zip` from [ps5-payload-dev/sdk](https://github.com/ps5-payload-dev/sdk/releases) into `C:\msys64\opt\ps5-payload-sdk`.
4. Note for Windows `clang++.exe`: because native Win32 Clang invokes `prospero-lld` directly (not via bash), `C:\msys64\opt\ps5-payload-sdk\bin\prospero-lld.exe` should be present as the native linker wrapper forwarding to `C:\msys64\ucrt64\bin\ld.lld.exe` with the SDK's `elf_x86_64.x` linker script (and the bash script moved aside to `prospero-lld.sh`).

---

## One-Click Build (Recommended)

`build.bat` (Windows) and `build.py` (cross-platform) run all **30 automated end-to-end tests** first and then compile `dist/chronicInjector-webui.elf`:

### Windows
```bat
build.bat --clean
```

### Linux / WSL
```sh
export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
python3 build.py --clean
```

### Build Script Options
- `--clean` — remove `build/` and `dist/chronicInjector-webui.elf` before compiling
- `--test-only` — compile the native `-DMOCK_PS5` test binary and run `tests/test_suite.py` only
- `--skip-tests` — skip the automated test suite and compile the PS5 ELF directly
- `--sdk <path>` — override the `ps5-payload-sdk` directory path

---

## Direct `make` Build

```sh
export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
make
```

Output:
```text
dist/chronicInjector-webui.elf
```

That single ELF is completely self-contained, including the embedded Web UI (`injector/webui.h`), custom logo & Home Screen shortcut assets (`assets/icon0.png`, `assets/param.json`), and embedded SQLite 3.46.1 (`third_party/sqlite3.c`). Its `DT_NEEDED` dependencies are kept strictly to universal PS5 libraries (`libkernel_web.sprx`, `libSceLibcInternal.sprx`, `libSceNet.sprx`).

### Sources Compiled
- **C (`-std=c11`):** `injector/profiles.c`, `injector/webui_server.c`, `injector/app_installer.c`, `injector/appdb.c`
- **C++ (`-std=c++20 -fno-exceptions -fno-rtti`):** `injector/hijack.cpp`, `injector/main.cpp`
- **Third-Party (`-Os -std=gnu11`):** `third_party/sqlite3.c`
- **Embedded Assets (`.incbin`):** `assets/icon0.png`, `assets/param.json`
- **Headers:** `injector/webui.h`, `injector/profiles.h`, `injector/webui_server.h`, `injector/app_installer.h`, `injector/appdb.h`, `injector/ps5_platform.h`, `injector/hijack.hpp`, `injector/protocol.hpp`, `injector/load_transaction.hpp`, `injector/ownership.hpp`, `injector/plugin_file.hpp`, `injector/remote_frame.hpp`

Every build stamps a timestamp build ID (`SPRXINJ_BUILD`) into the binary. When you deploy a newer build while an older build is running, the new payload automatically asks the old one to `QUIT` (escalating to `SIGTERM`/`SIGKILL` if wedged) and takes over cleanly.

### Clean
```sh
make clean
```

---

## Running the Automated Test Suite

The test suite (`tests/test_suite.py` + `tests/mock_ps5.h`) compiles the real C/C++ production sources natively on PC/WSL (`-DMOCK_PS5`) against temporary mock `/user/appmeta/`, `/system_data/priv/mms/app.db`, `/data/sprx-inject/`, `/mnt/ext1/`, and `/mnt/usb0/` directories, starts the server on port `9189`, and runs **30 end-to-end HTTP, raw TCP, Settings, foreground-queue, security, concurrency, and stress tests**:

```sh
python3 tests/test_suite.py
```

Or on Windows:
```bat
build.bat --test-only
```

---

## Deploying to PS5 (`elfldr`, Payload Manager, Prospero Manager, or OnionHEN)

The built `dist/chronicInjector-webui.elf` is **100% standalone and port-agnostic** — it works identically with **Prospero Manager** (`http://<PS5_IP>:7070`), **PS5 Payload Manager (`pldmgr`)**, standard `elfldr` (TCP port `9021`), and OnionHEN's `onion_elfldr` (TCP port `9020`):

```sh
# Standard elfldr (port 9021):
nc -q0 <PS5_IP> 9021 < dist/chronicInjector-webui.elf

# OnionHEN onion_elfldr (port 9020):
nc -q0 <PS5_IP> 9020 < dist/chronicInjector-webui.elf
```

Or through the `Makefile`:
```sh
make deploy PS5_HOST=<PS5_IP> PS5_PORT=9021
# or for OnionHEN:
make deploy PS5_HOST=<PS5_IP> PS5_PORT=9020
```

If the ELF is already copied to `/data/` on the console:
```sh
echo "file:/data/chronicInjector-webui.elf" | nc -q0 <PS5_IP> 9021
```

---

## Verifying After Startup

1. **PS5 Toast Notification:** On boot, a notification appears on screen with your console's detected LAN IP:
   ```text
   ChronicInjector WebUI
   WebUI Active • http://<PS5_IP>:9189
   ```
2. **Web UI:** Open `http://<PS5_IP>:9189` (or `/web`) in any browser on your LAN, or tap the **ChronicInjector** WebApp tile on the PS5 Home Screen.
3. **Settings & Logs:** Open **Settings** in the top-right bar to configure the safe boot delay (min 3s), toast timing, foreground-wait queue, or view/download `/data/sprx-inject/session.log` under **Settings → Logs**.
4. **Raw TCP Check (Port `9189` on LAN or `127.0.0.1:9188` on console):**
   ```sh
   printf 'PING\n' | nc <PS5_IP> 9189
   # Expected: pong sprxinj 2.0 <build-id>

   printf 'STATUS\n' | nc <PS5_IP> 9189
   ```
5. **Stopping / Unloading:** Click **Settings → Terminate Payload**, unload `chronicinjector.elf` from Payload Manager / Prospero Manager, or send `QUIT`:
   ```sh
   printf 'QUIT\n' | nc <PS5_IP> 9189
   ```
