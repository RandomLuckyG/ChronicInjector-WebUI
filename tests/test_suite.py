#!/usr/bin/env python3
"""
chronicInjector-webui Comprehensive Automated Test Suite
Compiles the real C/C++ server + profile engine natively with MOCK_PS5
(tests/mock_ps5.h), boots it against mock /user/appmeta/, /data/sprx-inject/,
and /mnt/usb0/ directories, and verifies all HTTP APIs, Web UI, Safe Mode
volatile flag, auto-watch toasts, session.log, and raw TCP protocol
multiplexing on port 9189.
"""

import concurrent.futures
import hashlib
import http.client
import json
import os
import platform
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PORT = 9189
HOST = "127.0.0.1"


def make_minimal_png() -> bytes:
    """Valid 1x1 PNG image bytes for mock icon0.png."""
    return (
        b"\x89PNG\r\n\x1a\n"
        b"\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
        b"\x00\x00\x00\x0cIDATx\x9cc\xf8\xcf\xc0\x00\x00\x03\x01\x01\x00\x18\xdd\x8d\xb0"
        b"\x00\x00\x00\x00IEND\xaeB`\x82"
    )


def make_param_sfo(entries: dict[str, str]) -> bytes:
    """Build a valid PlayStation binary PSF/SFO file with UTF-8 string entries."""
    keys_blob = bytearray()
    data_blob = bytearray()
    index_entries = []

    for k, v in entries.items():
        k_off = len(keys_blob)
        keys_blob.extend(k.encode("utf-8") + b"\x00")
        v_bytes = v.encode("utf-8") + b"\x00"
        d_off = len(data_blob)
        d_len = len(v_bytes)
        d_max = (d_len + 3) & ~3
        data_blob.extend(v_bytes + b"\x00" * (d_max - d_len))
        index_entries.append((k_off, 0x0204, d_len, d_max, d_off))

    header_len = 20
    index_len = len(index_entries) * 16
    key_table_start = header_len + index_len
    # Align key table to 4 bytes before data table
    pad = (4 - (len(keys_blob) % 4)) % 4
    keys_blob.extend(b"\x00" * pad)
    data_table_start = key_table_start + len(keys_blob)

    out = bytearray()
    out.extend(b"\x00PSF")
    out.extend(struct.pack("<IIII", 0x00000101, key_table_start, data_table_start, len(index_entries)))
    for k_off, fmt, d_len, d_max, d_off in index_entries:
        out.extend(struct.pack("<HHIII", k_off, fmt, d_len, d_max, d_off))
    out.extend(keys_blob)
    out.extend(data_blob)
    return bytes(out)


def find_compilers() -> tuple[str, str]:
    cc = os.environ.get("CC") or shutil.which("gcc") or shutil.which("clang")
    cxx = os.environ.get("CXX") or shutil.which("g++") or shutil.which("clang++")
    if not cc or not cxx:
        raise RuntimeError(
            "C/C++ compiler (gcc/g++ or clang/clang++) not found in PATH."
        )
    return cc, cxx


def compile_mock_server(build_dir: Path) -> Path:
    cc, cxx = find_compilers()
    is_win = platform.system().lower() == "windows"
    exe = build_dir / ("chronicInjector-webui_test.exe" if is_win else "chronicInjector-webui_test")

    common = ["-Wall", "-Wextra", "-O2", "-I" + str(ROOT), "-DMOCK_PS5", '-DSPRXINJ_BUILD="testbuild"']
    sqlite_flags = [
        "-Os", "-std=gnu11", "-I" + str(ROOT),
        "-DSQLITE_THREADSAFE=1",
        "-DSQLITE_OMIT_LOAD_EXTENSION", "-DSQLITE_OMIT_DEPRECATED",
        "-DSQLITE_OMIT_TCL_VARIABLE", "-DSQLITE_OMIT_UTF16",
        "-DSQLITE_OMIT_TRACE", "-DSQLITE_OMIT_PROGRESS_CALLBACK",
        "-DSQLITE_OMIT_COMPLETE", "-DSQLITE_TEMP_STORE=3",
        "-DSQLITE_DEFAULT_MEMSTATUS=0", "-DSQLITE_DQS=0", "-DHAVE_USLEEP=1",
    ]
    c_srcs = [
        ("profiles", ROOT / "injector" / "profiles.c"),
        ("webui_server", ROOT / "injector" / "webui_server.c"),
        ("app_installer", ROOT / "injector" / "app_installer.c"),
        ("appdb", ROOT / "injector" / "appdb.c"),
    ]
    cpp_srcs = [
        ("hijack", ROOT / "injector" / "hijack.cpp"),
        ("main", ROOT / "injector" / "main.cpp"),
    ]

    objs = []
    sq_obj = build_dir / "sqlite3.o"
    sq_cmd = [cc, *sqlite_flags, "-c", "-o", str(sq_obj), str(ROOT / "third_party" / "sqlite3.c")]
    res = subprocess.run(sq_cmd, cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Failed compiling sqlite3.c:\n{res.stdout}")
    objs.append(str(sq_obj))

    for name, src in c_srcs:
        obj = build_dir / f"{name}.o"
        cmd = [cc, *common, "-std=c11", "-c", "-o", str(obj), str(src)]
        res = subprocess.run(cmd, cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"Failed compiling {src.name}:\n{res.stdout}")
        if res.stdout.strip():
            print(f"[COMPILER {src.name}]\n{res.stdout.strip()}")
        objs.append(str(obj))

    for name, src in cpp_srcs:
        obj = build_dir / f"{name}.o"
        cmd = [cxx, *common, "-std=c++20", "-fno-exceptions", "-fno-rtti", "-c", "-o", str(obj), str(src)]
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"Failed compiling {src.name}:\n{res.stdout}")
        if res.stdout.strip():
            print(f"[COMPILER {src.name}]\n{res.stdout.strip()}")
        objs.append(str(obj))

    link_libs = ["-lws2_32", "-lpthread"] if is_win else ["-lpthread"]
    link_cmd = [cxx, "-std=c++20", "-o", str(exe), *objs, *link_libs]
    res = subprocess.run(link_cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Failed linking mock server:\n{res.stdout}")
    return exe


def http_req(method: str, path: str, body: bytes | str | None = None,
             headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection(HOST, PORT, timeout=10)
    hdrs = dict(headers or {})
    if isinstance(body, str):
        body = body.encode("utf-8")
    conn.request(method, path, body=body, headers=hdrs)
    resp = conn.getresponse()
    data = resp.read()
    resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
    status = resp.status
    conn.close()
    return status, resp_hdrs, data


def raw_tcp(command: str) -> str:
    with socket.create_connection((HOST, PORT), timeout=5) as s:
        s.sendall((command + "\n").encode("utf-8"))
        chunks = []
        while True:
            b = s.recv(4096)
            if not b:
                break
            chunks.append(b)
        return b"".join(chunks).decode("utf-8", errors="replace")


def wait_for_server(timeout_s: float = 5.0) -> None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            reply = raw_tcp("PING")
            if reply.startswith("pong sprxinj"):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"Server did not become ready on port {PORT} within {timeout_s}s")


def wait_until(predicate, timeout_s: float = 4.0, desc: str = "condition"):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if predicate():
            return
        time.sleep(0.08)
    raise AssertionError(f"Timed out waiting for: {desc}")


def check_js_syntax(html_text: str) -> None:
    node = shutil.which("node")
    if not node:
        return
    start = html_text.find("<script>")
    end = html_text.rfind("</script>")
    assert start != -1 and end != -1, "Embedded <script> tag missing in Web UI HTML"
    js_code = html_text[start + len("<script>"):end]
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as tf:
        tf.write(js_code)
        js_path = tf.name
    try:
        res = subprocess.run([node, "--check", js_path], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        assert res.returncode == 0, f"Embedded Web UI JS syntax error:\n{res.stdout}"
    finally:
        os.unlink(js_path)


def run_all_tests() -> None:
    passed = []

    def step(name: str):
        passed.append(name)
        print(f"  [PASS] {name}")

    with tempfile.TemporaryDirectory(prefix="chronic_test_") as tmp:
        tmp_path = Path(tmp)
        build_dir = tmp_path / "build"
        build_dir.mkdir()
        mock_root = tmp_path / "mock_ps5"

        # 1. Build mock PS5 filesystem (internal + USB + M.2 NVMe /mnt/ext1 + app.db)
        appmeta = mock_root / "user" / "appmeta"
        appmeta_ext = appmeta / "external"
        appdb_path = mock_root / "system_data" / "priv" / "mms" / "app.db"
        data_root = mock_root / "data" / "sprx-inject"
        profiles_dir = data_root / "profiles"
        uploads_dir = data_root / "uploads"
        usb0_mods = mock_root / "mnt" / "usb0" / "mods"
        usb0_spaces = mock_root / "mnt" / "usb0" / "My Cool Mods"
        usb2_dir = mock_root / "mnt" / "usb2"
        ext1_mods = mock_root / "mnt" / "ext1" / "mods"
        nvme_game_sys = mock_root / "mnt" / "ext1" / "ps5" / "user" / "app" / "PPSA55555" / "sce_sys"

        for d in [
            appmeta / "PPSA01234",
            appmeta / "PPSA99999",
            appmeta / "PPSA77777",
            appmeta / "PPSA88888",  # uninstalled ghost folder (not in app.db)
            appmeta / "CUSA12345",
            appmeta_ext / "CUSA66666",
            appdb_path.parent,
            profiles_dir,
            uploads_dir,
            usb0_mods,
            usb0_spaces,
            usb2_dir,
            ext1_mods,
            nvme_game_sys,
        ]:
            d.mkdir(parents=True, exist_ok=True)

        png_bytes = make_minimal_png()
        nvme_png_bytes = make_minimal_png() + b"NVME"
        ext_png_bytes = make_minimal_png() + b"EXT0"
        (nvme_game_sys / "icon0.png").write_bytes(nvme_png_bytes)
        (nvme_game_sys / "param.json").write_text(
            json.dumps({"titleName": "Cyberpunk 2077 (NVMe)"}), encoding="utf-8"
        )
        (appmeta_ext / "CUSA66666" / "icon0.png").write_bytes(ext_png_bytes)
        (appmeta_ext / "CUSA66666" / "param.sfo").write_bytes(
            make_param_sfo({"TITLE_ID": "CUSA66666", "TITLE": "God of War (USB Ext PKG)"})
        )
        (appmeta / "PPSA88888" / "param.json").write_text(
            json.dumps({"titleName": "Ghost Deleted Game"}), encoding="utf-8"
        )
        (ext1_mods / "nvme_plugin.sprx").write_bytes(b"\x7fELF_NVME_PLUGIN")

        # Build authentic PS5 SQLite app.db (tbl_contentinfo)
        db = sqlite3.connect(str(appdb_path))
        try:
            db.execute(
                "CREATE TABLE tbl_contentinfo ("
                "titleId TEXT, titleName TEXT, icon0Info TEXT, metaDataPath TEXT)"
            )
            db.executemany(
                "INSERT INTO tbl_contentinfo (titleId, titleName, icon0Info, metaDataPath) "
                "VALUES (?, ?, ?, ?)",
                [
                    ("PPSA01234", "Grand Theft Auto V", "/user/appmeta/PPSA01234/icon0.png", "/user/appmeta/PPSA01234"),
                    ("PPSA99999", "", "", "/user/appmeta/PPSA99999"),
                    ("PPSA77777", "", "", "/user/appmeta/PPSA77777"),
                    ("CUSA12345", "", "/user/appmeta/CUSA12345/icon0.png", "/user/appmeta/CUSA12345"),
                    (
                        "PPSA55555",
                        "Cyberpunk 2077 (NVMe)",
                        "/mnt/ext1/ps5/user/app/PPSA55555/sce_sys/icon0.png?t=42",
                        "/mnt/ext1/ps5/user/app/PPSA55555/sce_sys",
                    ),
                    (
                        "CUSA66666",
                        "God of War (USB Ext PKG)",
                        "/user/appmeta/external/CUSA66666/icon0.png",
                        "/user/appmeta/external/CUSA66666",
                    ),
                    ("CHRN00001", "ChronicInjector", "/user/app/CHRN00001/sce_sys/icon0.png", "/user/app/CHRN00001/sce_sys"),
                    ("NPXS40001", "PlayStation Store", "", ""),
                ],
            )
            db.commit()
        finally:
            db.close()
        # PS5 Game 1: Grand Theft Auto V (param.json localizedParameters)
        (appmeta / "PPSA01234" / "param.json").write_text(
            json.dumps({
                "localizedParameters": {
                    "defaultLanguage": "en-US",
                    "en-US": {"titleName": "Grand Theft Auto V"},
                }
            }),
            encoding="utf-8",
        )
        (appmeta / "PPSA01234" / "icon0.png").write_bytes(png_bytes)

        # PS5 Game 2: Elden Ring (unconfigured -> tests grayed-out card state)
        (appmeta / "PPSA99999" / "param.json").write_text(
            json.dumps({"titleName": "Elden Ring"}),
            encoding="utf-8",
        )

        # PS5 Game 3: Unicode + escaped quotes/backslashes in param.json
        (appmeta / "PPSA77777" / "param.json").write_text(
            json.dumps({
                "localizedParameters": {
                    "defaultLanguage": "en-US",
                    "en-US": {"titleName": 'Spider-Man: "Miles" \\ Remastered \u2122'},
                }
            }),
            encoding="utf-8",
        )

        # PS4 Game 4: Bloodborne (authentic binary param.sfo!)
        (appmeta / "CUSA12345" / "param.sfo").write_bytes(
            make_param_sfo({"TITLE_ID": "CUSA12345", "TITLE": "Bloodborne"})
        )
        (appmeta / "CUSA12345" / "icon0.png").write_bytes(png_bytes)

        # Mock SPRX binary files (including spaces in USB path and order test plugins)
        base_menu_bytes = b"\x7fELF_MOCK_BASE_MENU_SPRX_PAYLOAD_001"
        cheats_bytes = b"\x7fELF_MOCK_USB_CHEATS_SPRX_PAYLOAD_002"
        (uploads_dir / "base_menu.sprx").write_bytes(base_menu_bytes)
        (usb0_mods / "cheats.sprx").write_bytes(cheats_bytes)
        (usb0_mods / "c_third.sprx").write_bytes(b"\x7fELF_ORDER_C")
        (usb0_mods / "a_first.sprx").write_bytes(b"\x7fELF_ORDER_A")
        (usb0_mods / "b_second.sprx").write_bytes(b"\x7fELF_ORDER_B")
        (usb0_spaces / "menu v2.sprx").write_bytes(b"\x7fELF_SPACES_MENU")
        (usb2_dir / "extra.sprx").write_bytes(b"\x7fELF_EXTRA")

        # Seed initial profile with one existing + one missing file (unplugged USB)
        (profiles_dir / "PPSA01234.ini").write_text(
            "MASTER=1\n"
            "1|0|/data/sprx-inject/uploads/base_menu.sprx\n"
            "1|0|/mnt/usb0/mods/unplugged.sprx\n",
            encoding="utf-8",
        )

        # Seed stale session.log that MUST be wiped clean ("w" mode) on boot
        (data_root / "session.log").write_text("OLD_STALE_SESSION_LINE\n", encoding="utf-8")

        # 2. Compile real C/C++ production sources with MOCK_PS5
        print("Compiling chronicInjector-webui mock server (profiles.c, webui_server.c, main.cpp, hijack.cpp)...")
        exe = compile_mock_server(build_dir)
        step("Compile C/C++ production sources with -DMOCK_PS5")

        # 3. Launch server on port 9189
        env = os.environ.copy()
        env["CHRONIC_MOCK_ROOT"] = str(mock_root)
        env["CHRONIC_MOCK_IP"] = "192.168.1.55"
        env["CHRONIC_PORT"] = str(PORT)

        proc = subprocess.Popen(
            [str(exe)],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        try:
            wait_for_server()
            step("Server started and bound to port 9189")

            # --- Test 1: Process naming, boot toast, session.log overwrite, boot integrity scan ---
            events_file = mock_root / "mock_events.log"
            events = events_file.read_text(encoding="utf-8")
            assert "SETPROCTITLE|chronicinjector.elf" in events, f"Missing setproctitle: {events}"
            assert "PTHREAD_SETNAME|chronicinjector.elf" in events, f"Missing pthread_setname_np: {events}"
            assert "TOAST|type=222|ChronicInjector WebUI\\nWebUI Active \u2022 http://192.168.1.55:9189" in events, (
                f"Missing boot toast: {events}"
            )
            step("Process/thread naming ('chronicinjector.elf') & Boot WebUI toast verified")

            # Verify automatic PS5 Home Screen shortcut installation (CHRN00001 -> ChronicInjector)
            sc_param = mock_root / "user" / "app" / "CHRN00001" / "sce_sys" / "param.json"
            sc_icon = mock_root / "user" / "app" / "CHRN00001" / "sce_sys" / "icon0.png"
            assert sc_param.is_file() and sc_icon.is_file(), "Home Screen shortcut files not created on startup"
            assert sc_param.read_bytes() == (ROOT / "assets" / "param.json").read_bytes(), "param.json byte mismatch"
            assert sc_icon.read_bytes() == (ROOT / "assets" / "icon0.png").read_bytes(), "icon0.png byte mismatch"
            sc_meta = json.loads(sc_param.read_text(encoding="utf-8"))
            assert sc_meta["titleId"] == "CHRN00001"
            assert sc_meta["applicationCategoryType"] == 65536
            assert sc_meta["deeplinkUri"] == "http://127.0.0.1:9189/"
            assert sc_meta["localizedParameters"]["en-US"]["titleName"] == "ChronicInjector"
            assert "APP_INSTALL|CHRN00001|/user/app/" in events, f"Missing APP_INSTALL event: {events}"
            step("PS5 Home Screen shortcut ('ChronicInjector', CHRN00001 -> http://127.0.0.1:9189/) verified")

            session_log = (data_root / "session.log").read_text(encoding="utf-8")
            assert "OLD_STALE_SESSION_LINE" not in session_log, "session.log was NOT overwritten on startup!"
            assert "Missing SPRX in profile PPSA01234: /mnt/usb0/mods/unplugged.sprx" in session_log, (
                f"Startup integrity scan warning missing from session.log:\n{session_log}"
            )
            step("session.log wiped on boot & startup profile integrity scan verified")

            # --- Test 2: Embedded Web UI (GET / directly and /web alias) ---
            st, hdrs, body = http_req("GET", "/")
            assert st == 200 and "text/html" in hdrs.get("content-type", ""), f"Bad / response: {st}"
            st_w, hdrs_w, body_w = http_req("GET", "/web")
            assert st_w == 200 and "text/html" in hdrs_w.get("content-type", "") and body_w == body, (
                f"Bad /web alias response: {st_w}"
            )
            html = body.decode("utf-8")
            for required_token in [
                "ChronicInjector-WebUI - PS5 SPRX Injector Manager",
                "/web/logo.png",
                "runBorderBreathe",
                "runAuraBreathe",
                "RUNNING NOW",
                "border:2px solid #00ff88",
                "is-grayed",
                "Kill Game",
                "Restart",
                "Safe Mode",
                "Browse PS5",
                "Upload File",
                "File not found",
                "handleGoBack",
                "handleRefresh",
                "psBackBtn",
                "psRefreshBtn",
                "btnSettings",
                "setTabGeneral",
                "setTabLogs",
                "btnTerminate",
            ]:
                assert required_token in html, f"Web UI HTML missing expected token: {required_token}"
            # Verify embedded user logo served cleanly at /web/logo.png & /favicon.ico
            st_logo, hdrs_logo, body_logo = http_req("GET", "/web/logo.png")
            expected_logo = (ROOT / "assets" / "icon0.png").read_bytes()
            assert st_logo == 200 and "image/png" in hdrs_logo.get("content-type", "")
            assert body_logo == expected_logo, "GET /web/logo.png must match assets/icon0.png byte-for-byte"
            st_fav, _, body_fav = http_req("GET", "/favicon.ico")
            assert st_fav == 200 and body_fav == expected_logo
            assert "Backup / Restore" not in html and "bakBackdrop" not in html, (
                "Backup/Restore UI should be completely removed"
            )
            st_bak, _, _ = http_req("GET", "/web/api/backup")
            assert st_bak == 404, f"Expected 404 for removed /web/api/backup, got {st_bak}"
            st_res, _, _ = http_req("POST", "/web/api/restore", body=b"")
            assert st_res == 404, f"Expected 404 for removed /web/api/restore, got {st_res}"
            check_js_syntax(html)
            step("GET / (and /web) serves valid HTML5/CSS3/JS UI (dark mint theme, grayed cards, Circle/Triangle controls)")

            # --- Test 3: Game discovery, param.json + binary param.sfo, icons ---
            st, _, body = http_req("GET", "/web/api/games")
            assert st == 200
            games_resp = json.loads(body.decode("utf-8"))
            assert games_resp["ip"] == "192.168.1.55"
            assert games_resp["watching"] is True
            assert games_resp["source"] == "app.db", f"Expected app.db source, got {games_resp.get('source')}"
            by_id = {g["id"]: g for g in games_resp["games"]}
            assert by_id["PPSA01234"]["name"] == "Grand Theft Auto V"
            assert by_id["PPSA01234"]["platform"] == "PS5"
            assert "CHRN00001" not in by_id, "Home Screen shortcut CHRN00001 must not appear as a game"
            assert "NPXS40001" not in by_id, "System app NPXS40001 must not appear as a game"
            assert "PPSA88888" not in by_id, "Uninstalled ghost folder PPSA88888 must be suppressed by app.db"
            assert by_id["PPSA55555"]["name"] == "Cyberpunk 2077 (NVMe)"
            assert by_id["PPSA55555"]["has_icon"] is True
            assert by_id["CUSA66666"]["name"] == "God of War (USB Ext PKG)"
            assert by_id["CUSA66666"]["platform"] == "PS4"
            assert by_id["CUSA66666"]["has_icon"] is True
            assert by_id["PPSA01234"]["configured"] is True
            assert by_id["PPSA01234"]["master"] is True
            assert by_id["PPSA01234"]["missing_count"] == 1
            assert by_id["PPSA99999"]["name"] == "Elden Ring"
            assert by_id["PPSA99999"]["configured"] is False
            assert by_id["PPSA99999"]["master"] is False
            assert by_id["CUSA12345"]["name"] == "Bloodborne"
            assert by_id["CUSA12345"]["platform"] == "PS4"

            st, hdrs, icon_data = http_req("GET", "/web/api/icon?id=PPSA01234")
            assert st == 200 and hdrs.get("content-type") == "image/png" and icon_data == png_bytes
            st_nvme, _, nvme_icon_data = http_req("GET", "/web/api/icon?id=PPSA55555")
            assert st_nvme == 200 and nvme_icon_data == nvme_png_bytes, "NVMe M.2 icon0Info (?t=42) failed"
            st_ext, _, ext_icon_data = http_req("GET", "/web/api/icon?id=CUSA66666")
            assert st_ext == 200 and ext_icon_data == ext_png_bytes, "USB Extended external icon failed"
            st_bad, _, _ = http_req("GET", "/web/api/icon?id=../../etc/passwd")
            assert st_bad == 400
            step("GET /web/api/games (app.db + PS5 NVMe + PS4 PKG/USB Ext + ghost filter) & GET /web/api/icon")

            # Verify seamless filesystem fallback when app.db is unavailable
            appdb_bak = appdb_path.with_suffix(".db.bak")
            appdb_path.rename(appdb_bak)
            try:
                st_fb, _, body_fb = http_req("GET", "/web/api/games")
                assert st_fb == 200
                fb_resp = json.loads(body_fb.decode("utf-8"))
                assert fb_resp["source"] == "fs"
                fb_ids = {g["id"]: g for g in fb_resp["games"]}
                assert "PPSA01234" in fb_ids and "PPSA55555" in fb_ids and "CUSA66666" in fb_ids
                assert fb_ids["PPSA55555"]["name"] == "Cyberpunk 2077 (NVMe)"
                assert fb_ids["CUSA66666"]["name"] == "God of War (USB Ext PKG)"
            finally:
                appdb_bak.rename(appdb_path)
            step("Automatic multi-storage filesystem fallback (internal + NVMe + external) when app.db unavailable")

            # --- Test 4: Live File Integrity Check & Missing USB Recovery ---
            st, _, body = http_req("GET", "/web/api/profile?id=PPSA01234")
            assert st == 200
            prof = json.loads(body.decode("utf-8"))
            assert len(prof["plugins"]) == 2
            assert prof["plugins"][0]["exists"] is True
            assert prof["plugins"][1]["exists"] is False  # unplugged.sprx missing!
            # Restore unplugged file and re-check live!
            (usb0_mods / "unplugged.sprx").write_bytes(b"\x7fELF_BACK")
            st, _, body = http_req("GET", "/web/api/profile?id=PPSA01234")
            prof2 = json.loads(body.decode("utf-8"))
            assert prof2["plugins"][1]["exists"] is True
            # Remove again so we also verify auto-watch skips missing files safely!
            (usb0_mods / "unplugged.sprx").unlink()
            step("Live integrity check (File not found -> auto-restored when USB returns)")

            # --- Test 5: Multi-Storage File Browser ---
            st, _, body = http_req("GET", "/web/api/browse?dir=/mnt/usb0/mods")
            assert st == 200
            br = json.loads(body.decode("utf-8"))
            assert "/data" in br["shortcuts"] and "/mnt/usb0" in br["shortcuts"] and "/mnt/usb2" in br["shortcuts"]
            assert "/mnt/ext1" in br["shortcuts"], f"M.2 NVMe /mnt/ext1 missing from shortcuts: {br['shortcuts']}"
            assert "/mnt/usb5" not in br["shortcuts"]
            assert any(e["name"] == "cheats.sprx" and e["type"] == "file" for e in br["entries"])
            st_nv, _, body_nv = http_req("GET", "/web/api/browse?dir=/mnt/ext1/mods")
            assert st_nv == 200 and any(e["name"] == "nvme_plugin.sprx" for e in json.loads(body_nv.decode())["entries"])
            step("GET /web/api/browse multi-storage dynamic shortcuts (USB + M.2 NVMe /mnt/ext1) & directory listing")

            # --- Test 6: Direct Upload (raw octet-stream + multipart/form-data) ---
            trainer_bytes = b"\x7fELF_MOCK_TRAINER_SPRX"
            st, _, body = http_req(
                "POST",
                "/web/api/upload?id=CUSA12345&filename=trainer.sprx",
                body=trainer_bytes,
                headers={"Content-Type": "application/octet-stream"},
            )
            assert st == 200, f"Upload failed: {st} {body}"
            assert (uploads_dir / "trainer.sprx").read_bytes() == trainer_bytes
            cusa_ini = (profiles_dir / "CUSA12345.ini").read_text(encoding="utf-8")
            assert cusa_ini == "MASTER=1\n1|0|/data/sprx-inject/uploads/trainer.sprx\n", f"Bad ini:\n{cusa_ini}"

            # Also verify multipart/form-data upload
            boundary = "----ChronicBoundary123"
            mp_body = (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="file"; filename="mp_mod.sprx"\r\n'
                f"Content-Type: application/octet-stream\r\n\r\n"
            ).encode() + b"\x7fELF_MP" + f"\r\n--{boundary}--\r\n".encode()
            st, _, body = http_req(
                "POST",
                "/web/api/upload?id=CUSA12345",
                body=mp_body,
                headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            )
            assert st == 200 and (uploads_dir / "mp_mod.sprx").read_bytes() == b"\x7fELF_MP"
            step("POST /web/api/upload (raw binary + multipart/form-data) saves file & updates profile")

            # --- Test 7: POST /web/api/profile (ordering, delays, card Master toggle) ---
            new_prof = {
                "id": "PPSA01234",
                "master": True,
                "plugins": [
                    {"enabled": True, "delay": 1, "path": "/data/sprx-inject/uploads/base_menu.sprx"},
                    {"enabled": True, "delay": 0, "path": "/mnt/usb0/mods/unplugged.sprx"},  # missing -> skipped safely!
                    {"enabled": True, "delay": 0, "path": "/mnt/usb0/mods/cheats.sprx"},
                ],
            }
            st, _, body = http_req(
                "POST", "/web/api/profile",
                body=json.dumps(new_prof),
                headers={"Content-Type": "application/json"},
            )
            assert st == 200
            expected_ini = (
                "MASTER=1\n"
                "1|1|/data/sprx-inject/uploads/base_menu.sprx\n"
                "1|0|/mnt/usb0/mods/unplugged.sprx\n"
                "1|0|/mnt/usb0/mods/cheats.sprx\n"
            )
            actual_ini = (profiles_dir / "PPSA01234.ini").read_text(encoding="utf-8")
            assert actual_ini == expected_ini, f"INI mismatch!\nExpected:\n{expected_ini}\nActual:\n{actual_ini}"

            # Card-level Master toggle OFF -> keeps all plugin lines intact!
            st, _, _ = http_req(
                "POST", "/web/api/profile",
                body=json.dumps({"id": "PPSA01234", "master": False}),
                headers={"Content-Type": "application/json"},
            )
            assert st == 200
            assert (profiles_dir / "PPSA01234.ini").read_text(encoding="utf-8").startswith("MASTER=0\n")
            # Toggle back ON
            st, _, _ = http_req(
                "POST", "/web/api/profile",
                body=json.dumps({"id": "PPSA01234", "master": True}),
                headers={"Content-Type": "application/json"},
            )
            assert st == 200
            assert (profiles_dir / "PPSA01234.ini").read_text(encoding="utf-8") == expected_ini
            step("POST /web/api/profile writes exact .ini schema, delays, order & card Master switch")

            # --- Test 8: Auto-Watch on Boot, Delay, Skip Missing, Toasts & Active Running Flag ---
            t_boot = time.time()
            (mock_root / "mock_state.ini").write_text("running_title=PPSA01234\nrunning_pid=4242\n", encoding="utf-8")
            wait_until(
                lambda: "cheats.sprx" in raw_tcp("LIST"),
                timeout_s=5.0,
                desc="auto-watch injection of base_menu.sprx and cheats.sprx",
            )
            elapsed = time.time() - t_boot
            assert elapsed >= 0.9, f"Expected >= 1s post-load delay between plugins, got {elapsed:.2f}s"

            # Verify missing unplugged.sprx was NOT deleted from .ini and was logged as skipped
            assert (profiles_dir / "PPSA01234.ini").read_text(encoding="utf-8") == expected_ini
            events = events_file.read_text(encoding="utf-8")
            assert "TOAST|type=222|Injecting (1/2)\\nbase_menu.sprx" in events
            assert "TOAST|type=222|Injected Successfully (1/2)\\nbase_menu.sprx" in events
            assert "TOAST|type=222|Injecting (2/2)\\ncheats.sprx" in events
            assert "TOAST|type=222|Injected Successfully (2/2)\\ncheats.sprx" in events
            assert "TOAST|type=222|SPRX Injection Done\\nGrand Theft Auto V" in events

            # Verify running=true in /web/api/games and injected=true + handles in /web/api/profile
            st, _, body = http_req("GET", "/web/api/games")
            gmap = {g["id"]: g for g in json.loads(body.decode("utf-8"))["games"]}
            assert gmap["PPSA01234"]["running"] is True
            assert gmap["CUSA12345"]["running"] is False

            st, _, body = http_req("GET", "/web/api/profile?id=PPSA01234")
            p_live = json.loads(body.decode("utf-8"))
            assert p_live["running"] is True
            assert p_live["plugins"][0]["injected"] is True and p_live["plugins"][0]["handle"] > 0
            assert p_live["plugins"][1]["exists"] is False and p_live["plugins"][1]["injected"] is False
            assert p_live["plugins"][2]["injected"] is True and p_live["plugins"][2]["handle"] > 0
            step("Auto-watch boot sequence, ordered delay, skip missing, PS5 toasts & live running tracking")

            # --- Test 9: Rename & Disk Delete LOCKED while actively injected ---
            st, _, _ = http_req(
                "POST", "/web/api/rename",
                body=json.dumps({
                    "id": "PPSA01234",
                    "old_path": "/data/sprx-inject/uploads/base_menu.sprx",
                    "new_name": "blocked.sprx",
                }),
                headers={"Content-Type": "application/json"},
            )
            assert st == 409, f"Expected 409 Conflict renaming injected SPRX, got {st}"

            st, _, _ = http_req(
                "POST", "/web/api/delete",
                body=json.dumps({
                    "id": "PPSA01234",
                    "path": "/data/sprx-inject/uploads/base_menu.sprx",
                    "disk": True,
                }),
                headers={"Content-Type": "application/json"},
            )
            assert st == 409, f"Expected 409 Conflict deleting injected SPRX from disk, got {st}"
            assert (uploads_dir / "base_menu.sprx").is_file()
            step("Actively injected SPRX locked against rename and disk deletion (409 Conflict)")

            # --- Test 10: Raw TCP Protocol Multiplexing on Port 9189 ---
            status_txt = raw_tcp("STATUS")
            assert "watching=1\n" in status_txt and "game=PPSA01234\n" in status_txt and "game_pid=4242\n" in status_txt
            list_txt = raw_tcp("LIST")
            lines = [ln for ln in list_txt.strip().splitlines() if ln.strip()]
            assert len(lines) == 2, f"Expected 2 loaded modules in LIST, got: {list_txt}"
            first_handle = lines[0].split("\t")[0]

            eject_reply = raw_tcp(f"EJECT PPSA01234 {first_handle}")
            assert eject_reply == "ok\n", f"Raw TCP EJECT failed: {eject_reply}"
            assert len([ln for ln in raw_tcp("LIST").strip().splitlines() if ln.strip()]) == 1

            inject_reply = raw_tcp("INJECT PPSA01234")
            assert inject_reply.startswith("ok "), f"Raw TCP INJECT failed: {inject_reply}"
            assert len([ln for ln in raw_tcp("LIST").strip().splitlines() if ln.strip()]) == 2

            # Also verify HTTP /web/api/eject + /web/api/inject
            st, _, body = http_req("GET", "/web/api/profile?id=PPSA01234")
            h_cheats = json.loads(body.decode("utf-8"))["plugins"][2]["handle"]
            st, _, _ = http_req(
                "POST", "/web/api/eject",
                body=json.dumps({"id": "PPSA01234", "handle": h_cheats}),
                headers={"Content-Type": "application/json"},
            )
            assert st == 200
            st, _, _ = http_req(
                "POST", "/web/api/inject",
                body=json.dumps({"id": "PPSA01234", "path": "/mnt/usb0/mods/cheats.sprx"}),
                headers={"Content-Type": "application/json"},
            )
            assert st == 200
            step("Raw TCP protocol (STATUS, LIST, INJECT, EJECT) & HTTP Live Inject/Eject on port 9189")

            # --- Test 11: Rename + Remove (X) vs Permanent Delete (Trash) on non-injected plugin ---
            st, _, body = http_req(
                "POST", "/web/api/rename",
                body=json.dumps({
                    "id": "CUSA12345",
                    "old_path": "/data/sprx-inject/uploads/trainer.sprx",
                    "new_name": "trainer_renamed.sprx",
                }),
                headers={"Content-Type": "application/json"},
            )
            assert st == 200, f"Rename failed: {st} {body}"
            assert not (uploads_dir / "trainer.sprx").exists()
            assert (uploads_dir / "trainer_renamed.sprx").read_bytes() == trainer_bytes
            assert "/data/sprx-inject/uploads/trainer_renamed.sprx" in (profiles_dir / "CUSA12345.ini").read_text()

            # Remove from profile ONLY (disk=false -> file stays on disk!)
            st, _, _ = http_req(
                "POST", "/web/api/delete",
                body=json.dumps({
                    "id": "CUSA12345",
                    "path": "/data/sprx-inject/uploads/trainer_renamed.sprx",
                    "disk": False,
                }),
                headers={"Content-Type": "application/json"},
            )
            assert st == 200
            assert (uploads_dir / "trainer_renamed.sprx").is_file(), "Remove (disk=false) must keep file on disk!"
            assert "trainer_renamed.sprx" not in (profiles_dir / "CUSA12345.ini").read_text()

            # Delete permanently from disk (disk=true -> file unlinked AND removed from .ini!)
            st, _, _ = http_req(
                "POST", "/web/api/delete",
                body=json.dumps({
                    "id": "CUSA12345",
                    "path": "/data/sprx-inject/uploads/mp_mod.sprx",
                    "disk": True,
                }),
                headers={"Content-Type": "application/json"},
            )
            assert st == 200
            assert not (uploads_dir / "mp_mod.sprx").exists(), "Permanent delete must unlink physical file!"
            assert "mp_mod.sprx" not in (profiles_dir / "CUSA12345.ini").read_text()
            step("POST /web/api/rename & POST /web/api/delete (Remove vs Permanent Disk Delete)")

            # --- Test 12: Safe Mode (volatile skip_once_title) & Restart ---
            # Remove delay for snappy Safe Mode / Restart test
            st, _, _ = http_req(
                "POST", "/web/api/profile",
                body=json.dumps({
                    "id": "PPSA01234",
                    "master": True,
                    "plugins": [
                        {"enabled": True, "delay": 0, "path": "/data/sprx-inject/uploads/base_menu.sprx"},
                        {"enabled": True, "delay": 0, "path": "/mnt/usb0/mods/cheats.sprx"},
                    ],
                }),
                headers={"Content-Type": "application/json"},
            )
            assert st == 200
            ini_before_safemode = (profiles_dir / "PPSA01234.ini").read_text(encoding="utf-8")

            st, _, body = http_req(
                "POST", "/web/api/safemode",
                body=json.dumps({"id": "PPSA01234"}),
                headers={"Content-Type": "application/json"},
            )
            assert st == 200
            # Wait for watch_loop to observe the Safe Mode boot and clear skip_once_title
            wait_until(
                lambda: json.loads(http_req("GET", "/web/api/games")[2].decode())["skip_once_title"] == "",
                timeout_s=3.0,
                desc="skip_once_title cleared after Safe Mode boot",
            )
            time.sleep(0.25)
            # Assert profile .ini was NEVER touched and 0 SPRX modules were injected!
            assert (profiles_dir / "PPSA01234.ini").read_text(encoding="utf-8") == ini_before_safemode
            assert raw_tcp("LIST").strip() == "", f"Safe Mode should inject 0 modules, got: {raw_tcp('LIST')}"

            # Now call Restart -> normal auto-injection MUST run again!
            st, _, _ = http_req(
                "POST", "/web/api/restart",
                body=json.dumps({"id": "PPSA01234"}),
                headers={"Content-Type": "application/json"},
            )
            assert st == 200
            wait_until(
                lambda: "base_menu.sprx" in raw_tcp("LIST") and "cheats.sprx" in raw_tcp("LIST"),
                timeout_s=3.0,
                desc="normal auto-injection after Restart",
            )

            # Kill Game via HTTP
            st, _, _ = http_req("POST", "/web/api/kill", body="{}", headers={"Content-Type": "application/json"})
            assert st == 200
            assert "game=\n" in raw_tcp("STATUS")
            step("Safe Mode (volatile skip_once_title without .ini edit), Restart auto-inject & Kill Game")

            # --- Test 13: Session Logs API & Clear ---
            st, hdrs, body = http_req("GET", "/web/api/logs")
            assert st == 200 and "text/plain" in hdrs.get("content-type", "")
            logs_txt = body.decode("utf-8")
            for expected_log in [
                "chronicInjector-webui session started",
                "Missing SPRX in profile PPSA01234",
                "Safe Mode active for PPSA01234",
            ]:
                assert expected_log in logs_txt, f"Expected entry missing in session.log: {expected_log}"

            st, _, _ = http_req("POST", "/web/api/logs/clear")
            assert st == 200
            st, _, body = http_req("GET", "/web/api/logs")
            assert "Session log cleared via Web UI" in body.decode("utf-8")
            st_dl, hdrs_dl, _ = http_req("GET", "/web/api/logs?download=1")
            assert st_dl == 200 and "attachment" in hdrs_dl.get("content-disposition", "")
            step("GET /web/api/logs (?download=1) & POST /web/api/logs/clear verified")

            # --- Advanced Test 14: Fragmented 1-byte TCP Multiplexing, HEAD & OPTIONS ---
            with socket.create_connection((HOST, PORT), timeout=5) as s:
                req_bytes = b"GET /web/api/games HTTP/1.1\r\nHost: ps5\r\n\r\n"
                for idx in range(6):  # send "GET /w" one byte at a time
                    s.sendall(req_bytes[idx:idx + 1])
                    time.sleep(0.015)
                s.sendall(req_bytes[6:])
                raw_resp = b""
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    raw_resp += chunk
                assert b"HTTP/1.1 200 OK" in raw_resp and b"Grand Theft Auto V" in raw_resp

            with socket.create_connection((HOST, PORT), timeout=5) as s:
                for ch in b"STATUS\n":
                    s.sendall(bytes([ch]))
                    time.sleep(0.015)
                tcp_frag = b""
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    tcp_frag += chunk
                assert b"watching=1\n" in tcp_frag

            st_h_root, hdrs_h_root, body_h_root = http_req("HEAD", "/")
            assert st_h_root == 200 and int(hdrs_h_root["content-length"]) == len(html.encode("utf-8")) and body_h_root == b""
            st_h, hdrs_h, body_h = http_req("HEAD", "/web")
            assert st_h == 200 and int(hdrs_h["content-length"]) == len(html.encode("utf-8")) and body_h == b""
            st_o, hdrs_o, _ = http_req("OPTIONS", "/web/api/games")
            assert st_o == 204 and hdrs_o.get("access-control-allow-origin") == "*"
            step("Advanced: 1-byte fragmented HTTP/TCP multiplexing, HEAD Content-Length & CORS OPTIONS")

            # --- Advanced Test 15: Security, Path Traversal & Input Validation ---
            assert http_req("GET", "/web/api/browse?dir=/data/../../etc")[0] == 400
            assert http_req("GET", "/web/api/icon?id=PPSA01234/../secret")[0] == 400
            for bad_path in [
                "/data/sprx-inject/../evil.sprx",
                "/data/sprx-inject/not_a_plugin.txt",
                "relative/path.sprx",
                "/data/a.sprx|0|injected",
            ]:
                st_b, _, _ = http_req(
                    "POST", "/web/api/profile",
                    body=json.dumps({
                        "id": "PPSA99999",
                        "master": True,
                        "plugins": [{"enabled": True, "delay": 0, "path": bad_path}],
                    }),
                    headers={"Content-Type": "application/json"},
                )
                assert st_b == 400, f"Expected 400 rejecting malicious path {bad_path}, got {st_b}"

            # Empty upload & bad title id rejected
            assert http_req("POST", "/web/api/upload?id=PPSA99999&filename=empty.sprx", body=b"")[0] == 400
            assert http_req("POST", "/web/api/upload?id=BADID&filename=a.sprx", body=b"123")[0] == 400
            # Traversal in upload filename stripped safely into /data/sprx-inject/uploads/
            st_tr, _, tr_body = http_req(
                "POST",
                "/web/api/upload?id=PPSA99999&filename=../../escape_test.sprx",
                body=b"\x7fELF_SAFE",
                headers={"Content-Type": "application/octet-stream"},
            )
            assert st_tr == 200
            tr_json = json.loads(tr_body.decode("utf-8"))
            assert tr_json["path"] == "/data/sprx-inject/uploads/escape_test.sprx"
            assert (uploads_dir / "escape_test.sprx").is_file()
            assert not (mock_root / "escape_test.sprx").exists()
            # Unsupported HTTP method cleanly returns 405
            assert http_req("DELETE", "/web/api/games")[0] == 405
            step("Advanced: Path traversal, pipe injection, empty upload & 405 method hardening")

            # --- Advanced Test 16: Unicode JSON Game Titles & USB Paths With Spaces ---
            st, _, body = http_req("GET", "/web/api/games")
            gmap_u = {g["id"]: g for g in json.loads(body.decode("utf-8"))["games"]}
            assert gmap_u["PPSA77777"]["name"] == 'Spider-Man: "Miles" \\ Remastered \u2122', (
                f"Unicode/escaped param.json mismatch: {gmap_u['PPSA77777']['name']!r}"
            )
            st, _, body = http_req("GET", "/web/api/browse?dir=" + urllib.parse.quote("/mnt/usb0/My Cool Mods"))
            assert st == 200
            br_sp = json.loads(body.decode("utf-8"))
            assert any(e["path"] == "/mnt/usb0/My Cool Mods/menu v2.sprx" for e in br_sp["entries"])

            st, _, _ = http_req(
                "POST", "/web/api/profile",
                body=json.dumps({
                    "id": "PPSA77777",
                    "master": True,
                    "plugins": [{"enabled": True, "delay": 0, "path": "/mnt/usb0/My Cool Mods/menu v2.sprx"}],
                }),
                headers={"Content-Type": "application/json"},
            )
            assert st == 200
            (mock_root / "mock_state.ini").write_text("running_title=PPSA77777\nrunning_pid=6101\n", encoding="utf-8")
            wait_until(
                lambda: "/mnt/usb0/My Cool Mods/menu v2.sprx" in raw_tcp("LIST"),
                timeout_s=3.0,
                desc="auto-inject USB plugin with spaces in path",
            )
            assert raw_tcp("KILLGAME").startswith("ok killed PPSA77777")
            step("Advanced: Unicode/escaped param.json titles & USB paths containing spaces")

            # --- Advanced Test 17: Strict Non-Alphabetical Load Order & MASTER=0 Suppression ---
            st, _, _ = http_req(
                "POST", "/web/api/profile",
                body=json.dumps({
                    "id": "PPSA77777",
                    "master": True,
                    "plugins": [
                        {"enabled": True, "delay": 0, "path": "/mnt/usb0/mods/c_third.sprx"},
                        {"enabled": True, "delay": 0, "path": "/mnt/usb0/mods/a_first.sprx"},
                        {"enabled": True, "delay": 0, "path": "/mnt/usb0/mods/b_second.sprx"},
                    ],
                }),
                headers={"Content-Type": "application/json"},
            )
            assert st == 200
            ev_before = len(events_file.read_text(encoding="utf-8").splitlines())
            (mock_root / "mock_state.ini").write_text("running_title=PPSA77777\nrunning_pid=6102\n", encoding="utf-8")
            wait_until(
                lambda: "b_second.sprx" in raw_tcp("LIST"),
                timeout_s=3.0,
                desc="strict 3-plugin injection sequence",
            )
            new_ev = events_file.read_text(encoding="utf-8").splitlines()[ev_before:]
            inj_order = [
                ln.split("path=")[1]
                for ln in new_ev
                if ln.startswith("INJECT|PPSA77777 ") and "path=" in ln
            ]
            assert inj_order == [
                "/mnt/usb0/mods/c_third.sprx",
                "/mnt/usb0/mods/a_first.sprx",
                "/mnt/usb0/mods/b_second.sprx",
            ], f"Wrong injection load order: {inj_order}"
            assert raw_tcp("KILLGAME").startswith("ok killed PPSA77777")

            # Now set MASTER=0 and boot again -> MUST inject 0 plugins!
            st, _, _ = http_req(
                "POST", "/web/api/profile",
                body=json.dumps({"id": "PPSA77777", "master": False}),
                headers={"Content-Type": "application/json"},
            )
            assert st == 200
            (mock_root / "mock_state.ini").write_text("running_title=PPSA77777\nrunning_pid=6103\n", encoding="utf-8")
            time.sleep(0.35)
            assert raw_tcp("LIST").strip() == "", "MASTER=0 game must not auto-inject any plugins!"
            assert "Profile PPSA77777 has MASTER=0; skipping injection" in http_req("GET", "/web/api/logs")[2].decode()
            assert raw_tcp("KILLGAME").startswith("ok killed PPSA77777")
            step("Advanced: Strict non-alphabetical load order & MASTER=0 auto-inject suppression")

            # --- Advanced Test 18: Full Original Raw TCP Command Surface ---
            assert raw_tcp("EXPECT wrongbuild PING").startswith("error service build mismatch")
            assert raw_tcp("EXPECT testbuild PING").startswith("pong sprxinj ")
            assert raw_tcp("ADD CUSA12345 /mnt/usb0/mods/cheats.sprx") == "ok\n"
            assert "CUSA12345" in raw_tcp("CATALOG")
            assert raw_tcp("ENABLE CUSA12345 off") == "ok\n"
            assert (profiles_dir / "CUSA12345.ini").read_text(encoding="utf-8").startswith("MASTER=0\n")
            assert raw_tcp("ENABLE CUSA12345 on") == "ok\n"
            assert (profiles_dir / "CUSA12345.ini").read_text(encoding="utf-8").startswith("MASTER=1\n")
            assert "base_menu.sprx" in raw_tcp("PLUGINS")
            assert raw_tcp("WATCH off") == "ok\n"
            (mock_root / "mock_state.ini").write_text("running_title=CUSA12345\nrunning_pid=6201\n", encoding="utf-8")
            time.sleep(0.3)
            assert raw_tcp("LIST").strip() == "", "WATCH off should prevent auto-injection"
            assert raw_tcp("INJECT CUSA12345 dry") == "ok dry run 1\n"
            assert "6201\teboot.bin\tCUSA12345" in raw_tcp("PROCS")
            assert raw_tcp("KILLGAME").startswith("ok killed CUSA12345")
            assert raw_tcp("WATCH on") == "ok\n"
            assert raw_tcp("REMOVE CUSA12345 cheats.sprx") == "ok\n"
            assert raw_tcp("REMOVE CUSA12345") == "ok\n"
            assert not (profiles_dir / "CUSA12345.ini").exists()
            step("Advanced: Full raw TCP command surface (EXPECT, ADD, ENABLE, REMOVE, WATCH, INJECT dry, PROCS, KILLGAME)")

            # --- Advanced Test 19: Multi-MB Binary Upload Integrity (2 MB .sprx) ---
            big_payload = (b"\x7fELF_CHRONIC_2MB_BLOCK_" + bytes(range(256))) * 7400  # ~2.06 MB
            expected_sha = hashlib.sha256(big_payload).hexdigest()
            st_big, _, body_big = http_req(
                "POST",
                "/web/api/upload?id=PPSA99999&filename=big_menu.sprx",
                body=big_payload,
                headers={"Content-Type": "application/octet-stream"},
            )
            assert st_big == 200, f"2MB upload failed: {st_big} {body_big}"
            disk_bytes = (uploads_dir / "big_menu.sprx").read_bytes()
            assert len(disk_bytes) == len(big_payload)
            assert hashlib.sha256(disk_bytes).hexdigest() == expected_sha
            step(f"Advanced: Large binary upload integrity ({len(big_payload):,} bytes SHA-256 verified)")

            # --- Advanced Test 20: 16-Way Concurrent Parallel HTTP + Raw TCP Stress Test ---
            def stress_worker(idx: int) -> None:
                mode = idx % 6
                if mode == 0:
                    code, _, data = http_req("GET", "/")
                    assert code == 200 and b"ChronicInjector-WebUI" in data
                elif mode == 1:
                    code, _, data = http_req("GET", "/web/api/games")
                    assert code == 200 and json.loads(data.decode())["ok"] is True
                elif mode == 2:
                    code, _, data = http_req("GET", "/web/api/icon?id=PPSA01234")
                    assert code == 200 and data == png_bytes
                elif mode == 3:
                    code, _, data = http_req("GET", "/web/api/profile?id=PPSA01234")
                    assert code == 200 and json.loads(data.decode())["id"] == "PPSA01234"
                elif mode == 4:
                    code, _, _ = http_req("GET", "/web/api/logs")
                    assert code == 200
                else:
                    assert raw_tcp("PING").startswith("pong sprxinj ")

            with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
                futs = [pool.submit(stress_worker, i) for i in range(32)]
                for f in futs:
                    f.result()
            step("Advanced: 32 parallel HTTP + raw TCP requests across 16 concurrent threads")

            # --- Advanced Test 21: Injection Error Toast & Smart Skip (without Kill Game) ---
            (usb0_mods / "force_fail.sprx").write_bytes(b"\x7fELF_FAIL_SIM")
            (usb0_mods / "after_fail_ok.sprx").write_bytes(b"\x7fELF_AFTER_FAIL_OK")
            st_sf, _, _ = http_req(
                "POST",
                "/web/api/profile",
                body=json.dumps({
                    "id": "CUSA12345",
                    "master": True,
                    "plugins": [
                        {"enabled": True, "delay": 0, "path": "/mnt/usb0/mods/force_fail.sprx"},
                        {"enabled": True, "delay": 0, "path": "/mnt/usb0/mods/after_fail_ok.sprx"},
                    ],
                }).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            assert st_sf == 200
            raw_tcp("WATCH on")
            (mock_root / "mock_state.ini").write_text("running_title=\nrunning_pid=-1\n", encoding="utf-8")
            time.sleep(0.2)
            (mock_root / "mock_state.ini").write_text("running_title=CUSA12345\nrunning_pid=4950\n", encoding="utf-8")
            wait_until(
                lambda: "after_fail_ok.sprx" in raw_tcp("LIST"),
                timeout_s=5.0,
                desc="smart skip from force_fail.sprx to after_fail_ok.sprx",
            )
            listed_after_fail = raw_tcp("LIST")
            assert "force_fail.sprx" not in listed_after_fail
            assert "after_fail_ok.sprx" in listed_after_fail
            assert "game=CUSA12345\n" in raw_tcp("STATUS"), "Game should remain running after clean SPRX error"
            events_fail = events_file.read_text(encoding="utf-8")
            assert "TOAST|type=222|Injecting (1/2)\\nforce_fail.sprx" in events_fail
            assert "TOAST|type=222|Injection Failed (1/2)\\nforce_fail.sprx" in events_fail
            assert "TOAST|type=222|Injecting (2/2)\\nafter_fail_ok.sprx" in events_fail
            assert "TOAST|type=222|Injected Successfully (2/2)\\nafter_fail_ok.sprx" in events_fail
            assert "TOAST|type=222|SPRX Injection Done\\nBloodborne" in events_fail
            assert "skipping to next SPRX" in (data_root / "session.log").read_text(encoding="utf-8")
            step("Advanced: Injection Failed toast & smart skip to next SPRX (game stays alive)")

            # --- Test 22: WebUI Extended APIs (status, toast-config, watch, launch, inject-profile) ---
            st_api, _, b_api = http_req("GET", "/web/api/status")
            assert st_api == 200
            status_json = json.loads(b_api.decode("utf-8"))
            assert status_json["ok"] is True and status_json["game"] == "CUSA12345"
            assert status_json["in_foreground"] is True and status_json["toast_visible_ms"] == 5000

            st_tc, _, b_tc = http_req(
                "POST",
                "/web/api/toast-config",
                body=json.dumps({"visible_ms": 4500, "gap_ms": 1200}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            assert st_tc == 200
            tc_json = json.loads(b_tc.decode("utf-8"))
            assert tc_json["visible_ms"] == 4500 and tc_json["gap_ms"] == 1200

            # Verify Settings API & hard minimum boot_delay_sec (3s) clamp + persistence
            st_sg, _, b_sg = http_req("GET", "/web/api/settings")
            assert st_sg == 200
            sg_json = json.loads(b_sg.decode("utf-8"))
            assert sg_json["min_boot_delay_sec"] == 3 and sg_json["boot_delay_sec"] >= 3
            st_sp, _, b_sp = http_req(
                "POST",
                "/web/api/settings",
                body=json.dumps({"boot_delay_sec": 0, "toast_visible_ms": 5000, "toast_gap_ms": 1000, "wait_for_foreground": True, "watching": True}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            assert st_sp == 200
            sp_json = json.loads(b_sp.decode("utf-8"))
            assert sp_json["boot_delay_sec"] == 3, f"Expected hard minimum clamp to 3s, got {sp_json}"
            st_sp2, _, b_sp2 = http_req(
                "POST",
                "/web/api/settings",
                body=json.dumps({
                    "boot_delay_sec": 6,
                    "toasts_enabled": True,
                    "toast_visible_ms": 5000,
                    "toast_gap_ms": 1000,
                    "wait_for_foreground": True,
                    "stop_on_error": False,
                    "watching": True,
                }).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            assert st_sp2 == 200
            sp2_j = json.loads(b_sp2.decode("utf-8"))
            assert sp2_j["boot_delay_sec"] == 6 and sp2_j["toasts_enabled"] is True and sp2_j["stop_on_error"] is False
            set_ini = (data_root / "settings.ini").read_text(encoding="utf-8")
            assert "BOOT_DELAY=6" in set_ini and "TOASTS_ENABLED=1" in set_ini and "STOP_ON_ERROR=0" in set_ini

            st_w, _, b_w = http_req(
                "POST",
                "/web/api/watch",
                body=json.dumps({"enabled": False}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            assert st_w == 200 and json.loads(b_w.decode("utf-8"))["watching"] is False
            st_w2, _, b_w2 = http_req(
                "POST",
                "/web/api/watch",
                body=json.dumps({"enabled": True}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            assert st_w2 == 200 and json.loads(b_w2.decode("utf-8"))["watching"] is True

            st_l, _, _ = http_req(
                "POST",
                "/web/api/launch",
                body=json.dumps({"id": "PPSA01234"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            assert st_l == 200
            st_ip, _, b_ip = http_req(
                "POST",
                "/web/api/inject-profile",
                body=json.dumps({"id": "PPSA01234", "dry": True}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            assert st_ip == 200 and json.loads(b_ip.decode("utf-8"))["ok"] is True
            step("Advanced: Extended WebUI APIs (/status, /toast-config, /watch, /launch, /inject-profile)")

            # --- Test 23: Background (Home Screen) Queue -> Auto-Inject when User Enters Game ---
            fg_sprx = uploads_dir / "home_queued.sprx"
            fg_sprx.write_bytes(b"\x7fELFhome_queued_payload")
            fg_path = "/data/sprx-inject/uploads/home_queued.sprx"
            (mock_root / "mock_state.ini").write_text(
                "running_title=CUSA12345\nrunning_pid=4999\nforeground=0\n", encoding="utf-8"
            )
            time.sleep(0.15)
            st_q, _, b_q = http_req(
                "POST",
                "/web/api/inject",
                body=json.dumps({"id": "CUSA12345", "path": fg_path}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            assert st_q == 200
            q_json = json.loads(b_q.decode("utf-8"))
            assert q_json["queued"] is True and q_json["waiting_for_foreground"] is True
            assert "home_queued.sprx" not in raw_tcp("LIST")
            st_st_bg, _, b_st_bg = http_req("GET", "/web/api/status")
            st_bg_j = json.loads(b_st_bg.decode("utf-8"))
            assert st_st_bg == 200 and st_bg_j["in_foreground"] is False and st_bg_j["pending_count"] == 1

            # Simulate user returning from Home Screen into the game (foreground=1)
            (mock_root / "mock_state.ini").write_text(
                "running_title=CUSA12345\nrunning_pid=4999\nforeground=1\n", encoding="utf-8"
            )
            wait_until(
                lambda: "home_queued.sprx" in raw_tcp("LIST"),
                timeout_s=5.0,
                desc="foreground-queued injection to execute upon returning to game",
            )
            st_st_fg, _, b_st_fg = http_req("GET", "/web/api/status")
            st_fg_j = json.loads(b_st_fg.decode("utf-8"))
            assert st_st_fg == 200 and st_fg_j["in_foreground"] is True and st_fg_j["pending_count"] == 0
            log_text_ms = (data_root / "session.log").read_text(encoding="utf-8")
            assert "Toast notification [+" in log_text_ms and "waited=" in log_text_ms
            step("Advanced: Background (Home Screen) foreground-wait queue & millisecond toast timing logs")

            # --- Test 24: Settings Behavior (toasts_enabled=False, stop_on_error=True, wait_for_foreground=False) ---
            # 24a: stop_on_error=True stops after force_fail.sprx (must NOT inject after_fail_ok.sprx)
            #      and toasts_enabled=False suppresses all paced injection toasts!
            events_before = events_file.read_text(encoding="utf-8")
            st_s_off, _, _ = http_req(
                "POST",
                "/web/api/settings",
                body=json.dumps({
                    "boot_delay_sec": 4,
                    "toasts_enabled": False,
                    "toast_visible_ms": 5000,
                    "toast_gap_ms": 1000,
                    "wait_for_foreground": False,
                    "stop_on_error": True,
                    "watching": True,
                }).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            assert st_s_off == 200
            (mock_root / "mock_state.ini").write_text(
                "running_title=CUSA12345\nrunning_pid=5101\nforeground=0\n", encoding="utf-8"
            )
            # Trigger profile inject directly via /web/api/inject-profile
            st_soe, _, b_soe = http_req(
                "POST",
                "/web/api/inject-profile",
                body=json.dumps({"id": "CUSA12345", "dry": False}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            assert st_soe == 400  # force_fail.sprx failed and stopped sequence
            lst_soe = raw_tcp("LIST")
            assert "force_fail.sprx" not in lst_soe and "after_fail_ok.sprx" not in lst_soe, (
                f"stop_on_error=True must stop before after_fail_ok.sprx, got: {lst_soe}"
            )
            events_after = events_file.read_text(encoding="utf-8")[len(events_before):]
            assert "TOAST|" not in events_after, f"toasts_enabled=False must suppress toasts, got: {events_after}"

            # 24b: wait_for_foreground=False allows immediate live inject even when foreground=0!
            st_imm, _, b_imm = http_req(
                "POST",
                "/web/api/inject",
                body=json.dumps({"id": "CUSA12345", "path": fg_path}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            assert st_imm == 200
            imm_j = json.loads(b_imm.decode("utf-8"))
            assert imm_j["queued"] is False and imm_j["handle"] > 0 and "home_queued.sprx" in raw_tcp("LIST")
            step("Advanced: Settings toggles verified live (toasts_enabled=False, stop_on_error=True, wait_for_foreground=False)")

            # --- Test 25: Clean Shutdown via POST /web/api/terminate + Settings Persistence Across Reboot ---
            st_term, _, b_term = http_req("POST", "/web/api/terminate")
            assert st_term == 200 and json.loads(b_term.decode("utf-8"))["ok"] is True
            proc.wait(timeout=5)
            assert proc.returncode == 0

            # Reboot mock server against SAME data_root and verify settings.ini persisted!
            proc2 = subprocess.Popen(
                [str(exe)], env=env, cwd=str(ROOT),
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            )
            try:
                wait_until(lambda: raw_tcp("PING").startswith("pong "), timeout_s=5.0, desc="rebooted server PING")
                st_re, _, b_re = http_req("GET", "/web/api/settings")
                assert st_re == 200
                re_j = json.loads(b_re.decode("utf-8"))
                assert re_j["boot_delay_sec"] == 4 and re_j["toasts_enabled"] is False
                assert re_j["stop_on_error"] is True and re_j["wait_for_foreground"] is False
                st_t2, _, _ = http_req("POST", "/web/api/terminate")
                assert st_t2 == 200
                proc2.wait(timeout=5)
                assert proc2.returncode == 0
            finally:
                if proc2.poll() is None:
                    proc2.kill()
            step("Clean shutdown via POST /web/api/terminate & settings.ini persistence across reboot")

        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()

    print(f"\nALL {len(passed)} END-TO-END TESTS PASSED!")


if __name__ == "__main__":
    try:
        run_all_tests()
    except Exception as exc:
        print(f"\n[FAIL] {exc}", file=sys.stderr)
        sys.exit(1)
