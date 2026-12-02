#!/usr/bin/env python3
"""
ChronicInjector-WebUI One-Click Cross-Platform Build Script
1. Runs the comprehensive automated test suite (tests/test_suite.py — 30 E2E tests).
2. Invokes the ps5-payload-sdk toolchain:
   - On Windows: automatically uses MSYS2 (C:\\msys64 + /opt/ps5-payload-sdk + Clang/LLD)
     OR WSL if MSYS2 SDK is not present.
   - On Linux/macOS: invokes make directly with PS5_PAYLOAD_SDK.
3. Outputs the ready-to-run standalone PS5 payload to dist/chronicInjector-webui.elf.
"""

import argparse
import hashlib
import os
import platform
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DIST_ELF = ROOT / "dist" / "chronicInjector-webui.elf"
SDK_CANDIDATES = [
    "/opt/ps5-payload-sdk",
    "$HOME/ps5-payload-sdk",
    "/usr/local/ps5-payload-sdk",
    "/opt/ps5sdk",
]


def banner(title: str) -> None:
    print(f"\n{'=' * 68}\n  {title}\n{'=' * 68}")


def run_tests() -> bool:
    banner("Step 1/2: Running Automated End-to-End Test Suite")
    cmd = [sys.executable, str(ROOT / "tests" / "test_suite.py")]
    proc = subprocess.run(cmd, cwd=str(ROOT))
    if proc.returncode != 0:
        print("\n[ERROR] Automated test suite failed! Aborting PS5 ELF build.")
        return False
    print("[OK] All automated tests passed.")
    return True


def windows_to_posix_path(path: Path, prefix: str) -> str:
    resolved = str(path.resolve())
    drive = resolved[0].lower()
    rest = resolved[2:].replace("\\", "/")
    return f"{prefix}/{drive}{rest}"


def detect_linux_sdk() -> str | None:
    env_sdk = os.environ.get("PS5_PAYLOAD_SDK")
    if env_sdk and Path(env_sdk, "toolchain", "prospero.mk").is_file():
        return env_sdk
    for cand in SDK_CANDIDATES:
        expanded = os.path.expandvars(cand)
        if Path(expanded, "toolchain", "prospero.mk").is_file():
            return expanded
    return None


def build_via_native_linux(sdk_path: str | None, clean: bool) -> int:
    banner("Step 2/2: Building dist/chronicInjector-webui.elf (Native Linux / ps5-payload-sdk)")
    sdk = sdk_path or detect_linux_sdk()
    if not sdk:
        print(
            "[ERROR] ps5-payload-sdk not found.\n"
            "  Install ps5-payload-sdk (https://github.com/ps5-payload-dev/sdk)\n"
            "  and set PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk (or pass --sdk <path>)."
        )
        return 2

    env = os.environ.copy()
    env["PS5_PAYLOAD_SDK"] = sdk
    print(f"[INFO] Using PS5_PAYLOAD_SDK={sdk}")
    if clean:
        subprocess.run(["make", "clean"], cwd=str(ROOT), env=env, check=False)
    proc = subprocess.run(["make", "all"], cwd=str(ROOT), env=env)
    return proc.returncode


def detect_msys2_env(sdk_override: str | None) -> tuple[Path, str] | None:
    msys_roots = [Path(r"C:\msys64"), Path(r"C:\msys32")]
    for msys in msys_roots:
        bash = msys / "usr" / "bin" / "bash.exe"
        make_exe = msys / "usr" / "bin" / "make.exe"
        clang_exe = msys / "ucrt64" / "bin" / "clang.exe"
        lld_exe = msys / "ucrt64" / "bin" / "ld.lld.exe"
        if not (bash.is_file() and make_exe.is_file() and clang_exe.is_file() and lld_exe.is_file()):
            continue

        if sdk_override:
            return bash, sdk_override

        env_sdk = os.environ.get("PS5_PAYLOAD_SDK")
        if env_sdk and Path(env_sdk, "toolchain", "prospero.mk").is_file():
            return bash, windows_to_posix_path(Path(env_sdk), "")

        default_sdk = msys / "opt" / "ps5-payload-sdk"
        if (default_sdk / "toolchain" / "prospero.mk").is_file():
            return bash, "/opt/ps5-payload-sdk"
    return None


def build_via_msys2(bash: Path, sdk_posix: str, clean: bool) -> int:
    banner("Step 2/2: Building dist/chronicInjector-webui.elf (MSYS2 Clang/LLD + ps5-payload-sdk)")
    msys_root_path = windows_to_posix_path(ROOT, "")
    print(f"[INFO] MSYS2 bash       : {bash}")
    print(f"[INFO] PS5_PAYLOAD_SDK  : {sdk_posix}")
    script = (
        'export PATH="/ucrt64/bin:/usr/bin:$PATH"; '
        f'export PS5_PAYLOAD_SDK={shlex.quote(sdk_posix)}; '
        'chmod +x "$PS5_PAYLOAD_SDK/bin/"* 2>/dev/null || true; '
        f'cd {shlex.quote(msys_root_path)} && '
        + ("make clean && " if clean else "")
        + "make all"
    )
    proc = subprocess.run([str(bash), "-c", script])
    return proc.returncode


def wsl_is_ready() -> bool:
    if not shutil.which("wsl"):
        return False
    probe = subprocess.run(
        ["wsl", "bash", "-lc", "echo ok"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return probe.returncode == 0 and b"ok" in probe.stdout


def build_via_wsl(sdk_path: str | None, clean: bool) -> int:
    banner("Step 2/2: Building dist/chronicInjector-webui.elf (Windows -> WSL ps5-payload-sdk)")
    if not wsl_is_ready():
        print(
            "[ERROR] Neither MSYS2 ps5-payload-sdk nor WSL is configured.\n"
            "  Option A (MSYS2): install make, clang, lld in C:\\msys64 and extract\n"
            "                    ps5-payload-sdk to C:\\msys64\\opt\\ps5-payload-sdk\n"
            "  Option B (WSL):   run 'wsl --install -d Ubuntu' and install ps5-payload-sdk\n"
            "                    into /opt/ps5-payload-sdk."
        )
        return 2

    wsl_root = windows_to_posix_path(ROOT, "/mnt")
    sdk_probe_script = (
        f'SDK={shlex.quote(sdk_path) if sdk_path else """$PS5_PAYLOAD_SDK"""}; '
        'if [ -z "$SDK" ] || [ ! -f "$SDK/toolchain/prospero.mk" ]; then '
        '  for d in /opt/ps5-payload-sdk "$HOME/ps5-payload-sdk" /usr/local/ps5-payload-sdk; do '
        '    if [ -f "$d/toolchain/prospero.mk" ]; then SDK="$d"; break; fi; '
        '  done; '
        'fi; '
        'if [ -z "$SDK" ] || [ ! -f "$SDK/toolchain/prospero.mk" ]; then '
        '  echo "[ERROR] ps5-payload-sdk not found inside WSL (checked /opt/ps5-payload-sdk and ~/ps5-payload-sdk)." >&2; '
        '  exit 2; '
        'fi; '
        'echo "[INFO] WSL PS5_PAYLOAD_SDK=$SDK"; '
        f'cd {shlex.quote(wsl_root)} && '
        + ('PS5_PAYLOAD_SDK="$SDK" make clean && ' if clean else '')
        + 'PS5_PAYLOAD_SDK="$SDK" make all'
    )
    proc = subprocess.run(["wsl", "bash", "-lc", sdk_probe_script])
    return proc.returncode


def print_artifact_summary() -> None:
    if not DIST_ELF.is_file():
        return
    data = DIST_ELF.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    banner("Build Complete")
    print(f"  Payload : {DIST_ELF}")
    print(f"  Size    : {len(data):,} bytes")
    print(f"  SHA-256 : {sha}")
    print(f"  Deploy  : nc -q0 <PS5_IP> 9021 < dist/chronicInjector-webui.elf")
    print(f"            (or upload & launch via Prospero Manager / Payload Manager)")
    print(f"  Web UI  : http://<PS5_IP>:9189")


def main() -> int:
    parser = argparse.ArgumentParser(description="Build ChronicInjector-WebUI PS5 ELF payload.")
    parser.add_argument("--sdk", default=None, help="Explicit path to ps5-payload-sdk")
    parser.add_argument("--skip-tests", action="store_true", help="Skip automated test suite")
    parser.add_argument("--test-only", action="store_true", help="Run automated tests only")
    parser.add_argument("--clean", action="store_true", help="Clean build objects first")
    args = parser.parse_args()

    if not args.skip_tests:
        if not run_tests():
            return 1

    if args.test_only:
        return 0

    system = platform.system().lower()
    if system == "windows":
        msys_info = detect_msys2_env(args.sdk)
        if msys_info is not None:
            rc = build_via_msys2(msys_info[0], msys_info[1], args.clean)
        else:
            rc = build_via_wsl(args.sdk, args.clean)
    else:
        rc = build_via_native_linux(args.sdk, args.clean)

    if rc != 0:
        return rc

    if not DIST_ELF.is_file():
        print(f"[ERROR] Expected output binary was not generated: {DIST_ELF}")
        return 1

    print_artifact_summary()
    return 0


if __name__ == "__main__":
    sys.exit(main())
