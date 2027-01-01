#!/usr/bin/env python3
"""Compile, link, and (when host-runnable) execute tests/smoke.c against a staged package."""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def find_ndk() -> Path:
    for var in ("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT", "ANDROID_NDK_LATEST_HOME", "ANDROID_NDK"):
        val = os.environ.get(var)
        if val and Path(val).is_dir():
            return Path(val)
    raise RuntimeError("Android NDK not found; set ANDROID_NDK_HOME")


def is_host_runnable(target: str) -> bool:
    sys_name = platform.system().lower()
    mach = platform.machine().lower()
    if target == "linux-x64":
        return sys_name == "linux" and mach in ("x86_64", "amd64")
    if target == "linux-arm64":
        return sys_name == "linux" and mach in ("aarch64", "arm64")
    if target == "linux-x64-musl":
        # Runnable when built/run inside the Alpine (musl) container on the
        # matching host arch; on a glibc host the smoke binary links against
        # the host libc anyway, so arch+OS is the right gate (as linux-x64).
        return sys_name == "linux" and mach in ("x86_64", "amd64")
    if target == "linux-arm64-musl":
        return sys_name == "linux" and mach in ("aarch64", "arm64")
    if target == "windows-arm64":
        # Cross-compiled from an x64 windows-2022 host: compile+link only,
        # never execute (same treatment as ios-*/android-arm64).
        return False
    if target == "macos-arm64":
        return sys_name == "darwin" and mach == "arm64"
    if target == "macos-x64":
        return sys_name == "darwin" and mach == "x86_64"
    if target == "windows-x64":
        return sys_name == "windows" and mach in ("amd64", "x86_64")
    return False


def run(cmd: list[str]) -> None:
    print("[smoke] +", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True)


def assert_no_glibc(exe: Path) -> None:
    """Fail if a musl-target smoke executable references glibc versions.

    Bytes-scan catches ``GLIBC_*`` version records/strings; when ``readelf``
    is available (Alpine binutils) also reject any ``GLIBC_*`` version need.
    """
    data = exe.read_bytes()
    if b"GLIBC_" in data:
        raise RuntimeError(f"musl smoke executable {exe} references GLIBC_* symbols (glibc leak)")
    readelf = shutil.which("readelf")
    if readelf:
        out = subprocess.run([readelf, "-V", str(exe)], check=True, capture_output=True, text=True).stdout
        if "GLIBC_" in out:
            raise RuntimeError(f"musl smoke executable {exe} has GLIBC_* version needs:\n{out}")
    print(f"[smoke] {exe.name}: no GLIBC_* references (musl)")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--target", required=True)
    ap.add_argument("--pkg-dir", required=True, type=Path)
    ap.add_argument("--work-dir", required=True, type=Path)
    ap.add_argument("--link-only", action="store_true")
    args = ap.parse_args()

    versions = json.loads((REPO_ROOT / "versions.json").read_text())
    baselines = versions["baselines"]

    inc = args.pkg_dir / "include"
    lib = args.pkg_dir / "lib"
    src = REPO_ROOT / "tests" / "smoke.c"
    args.work_dir.mkdir(parents=True, exist_ok=True)

    target = args.target
    if target in ("windows-x64", "windows-arm64"):
        exe = args.work_dir / "smoke.exe"
        obj = args.work_dir / "smoke.obj"
        # windows-arm64 is cross-compiled from an x64 host and only linked,
        # never executed here (see is_host_runnable). Use clang-cl --target=
        # arm64-pc-windows-msvc (the same compiler/target as the windows-arm64
        # build in build.py) so it emits ARM64 COFF objects and invokes the
        # ARM64 link.exe, rather than plain cl.exe from an x64 prompt, which
        # would produce x64 objects that cannot link the ARM64 libraries.
        # (cl.exe from the amd64_arm64 MSVC prompt would also work.)
        compiler = (
            ["clang-cl", "--target=arm64-pc-windows-msvc"]
            if target == "windows-arm64"
            else ["cl.exe"]
        )
        cmd = [
            *compiler,
            "/nologo",
            "/std:c11",
            "/MD",
            "/O2",
            "/W3",
            f"/I{inc}",
            f"/Fo{obj}",
            f"/Fe{exe}",
            str(src),
            "/link",
            "/NODEFAULTLIB:libcmt",
            str(lib / "anomaly_awslc_ssl.lib"),
            str(lib / "anomaly_awslc_crypto.lib"),
            str(lib / "anomaly_argon2.lib"),
            "ws2_32.lib",
            "advapi32.lib",
            "bcrypt.lib",
            "user32.lib",
        ]
    elif target in ("linux-x64", "linux-arm64", "linux-x64-musl", "linux-arm64-musl"):
        exe = args.work_dir / "smoke"
        cc = os.environ.get("CC") or shutil.which("cc") or shutil.which("gcc") or "clang"
        cmd = [
            cc,
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            f"-I{inc}",
            str(src),
            f"-L{lib}",
            "-lanomaly_awslc_ssl",
            "-lanomaly_awslc_crypto",
            "-lanomaly_argon2",
            "-lpthread",
            "-ldl",
            "-o",
            str(exe),
        ]
    elif target in ("macos-arm64", "macos-x64"):
        exe = args.work_dir / "smoke"
        arch = "arm64" if target == "macos-arm64" else "x86_64"
        min_ver = baselines["macos_deployment_target"]
        cmd = [
            "clang",
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-arch",
            arch,
            f"-mmacosx-version-min={min_ver}",
            f"-I{inc}",
            str(src),
            f"-L{lib}",
            "-lanomaly_awslc_ssl",
            "-lanomaly_awslc_crypto",
            "-lanomaly_argon2",
            "-lpthread",
            "-o",
            str(exe),
        ]
    elif target in ("ios-arm64", "ios-arm64-sim"):
        exe = args.work_dir / "smoke"
        sdk = "iphoneos" if target == "ios-arm64" else "iphonesimulator"
        min_flag = (
            f"-miphoneos-version-min={baselines['ios_deployment_target']}"
            if target == "ios-arm64"
            else f"-mios-simulator-version-min={baselines['ios_deployment_target']}"
        )
        cmd = [
            "xcrun",
            "--sdk",
            sdk,
            "clang",
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-arch",
            "arm64",
            min_flag,
            f"-I{inc}",
            str(src),
            f"-L{lib}",
            "-lanomaly_awslc_ssl",
            "-lanomaly_awslc_crypto",
            "-lanomaly_argon2",
            "-o",
            str(exe),
        ]
    elif target == "android-arm64":
        exe = args.work_dir / "smoke"
        ndk = find_ndk()
        api = baselines["android_api_level"]
        cc = ndk / f"toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android{api}-clang"
        cmd = [
            str(cc),
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            f"-I{inc}",
            str(src),
            f"-L{lib}",
            "-lanomaly_awslc_ssl",
            "-lanomaly_awslc_crypto",
            "-lanomaly_argon2",
            "-ldl",
            "-o",
            str(exe),
        ]
    else:
        raise RuntimeError(f"Unsupported target: {target}")

    run(cmd)
    if target.endswith("-musl"):
        assert_no_glibc(exe)
    if not args.link_only and is_host_runnable(target):
        run([str(exe)])
    else:
        print(f"[smoke] link-only OK for {target} (not runnable on this host)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
