#!/usr/bin/env python3
"""Reproducibly build, audit, smoke-test, and package awslc for one target.

Builds:
  - AWS-LC (two-pass BORINGSSL_PREFIX build for libcrypto + libssl)
  - P-H-C/phc-winner-argon2 (static library with prefixed public + internal symbols)

Outputs:
  dist/awslc-<version>-<target>.tar.gz  (Unix)
  dist/awslc-<version>-<target>.zip     (Windows)
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit_symbols import list_defined_globals, should_skip_prefix  # noqa: E402

TARGETS = (
    "linux-x64",
    "linux-arm64",
    "linux-x64-musl",
    "linux-arm64-musl",
    "macos-arm64",
    "macos-x64",
    "windows-x64",
    "windows-arm64",
    "ios-arm64",
    "ios-arm64-sim",
    "android-arm64",
)


def run(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None) -> None:
    print(f"[build] + {' '.join(cmd)}" + (f"  (cwd={cwd})" if cwd else ""), flush=True)
    subprocess.run(cmd, cwd=cwd, env=env, check=True)


def capture(cmd: list[str], cwd: Path | None = None) -> str:
    return subprocess.run(cmd, cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def find_ndk() -> Path:
    for var in ("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT", "ANDROID_NDK_LATEST_HOME", "ANDROID_NDK"):
        val = os.environ.get(var)
        if val and Path(val).is_dir():
            return Path(val)
    raise RuntimeError("Android NDK not found; set ANDROID_NDK_HOME")


def fetch_and_verify(name: str, spec: dict[str, str], dest: Path, skip_fetch: bool) -> None:
    repo = spec["repo"]
    tag = spec["tag"]
    expected = spec["commit"]

    if dest.exists():
        head = capture(["git", "rev-parse", "HEAD"], cwd=dest)
        dirty = capture(["git", "status", "--porcelain"], cwd=dest)
        if head == expected and not dirty:
            print(f"[build] {name}: reusing verified checkout {tag} ({head})")
            return
        if skip_fetch:
            raise RuntimeError(f"{name}: existing checkout at {dest} is {head} (dirty={bool(dirty)}), expected {expected}")
        shutil.rmtree(dest)

    if skip_fetch:
        raise RuntimeError(f"{name}: missing checkout at {dest} and --skip-fetch was given")

    dest.parent.mkdir(parents=True, exist_ok=True)
    run(["git", "clone", "--depth", "1", "--branch", tag, repo, str(dest)])
    head = capture(["git", "rev-parse", "HEAD"], cwd=dest)
    if head != expected:
        raise RuntimeError(f"{name}: tag {tag} resolved to {head}, expected pinned commit {expected}")
    print(f"[build] {name}: verified {tag} == {head}")


def target_cmake_args(target: str, baselines: dict) -> tuple[list[str], str]:
    """Return (extra_cmake_args, read_symbols_obj_format)."""
    if target in ("linux-x64", "linux-arm64"):
        return [], "elf"
    if target in ("linux-x64-musl", "linux-arm64-musl"):
        # Built natively inside an alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab (musl) container; pinning the
        # processor keeps Argon2's opt.c (x86_64) vs ref.c (aarch64) selection
        # deterministic regardless of the container host's uname output.
        processor = "x86_64" if target == "linux-x64-musl" else "aarch64"
        return [
            "-DCMAKE_SYSTEM_NAME=Linux",
            f"-DCMAKE_SYSTEM_PROCESSOR={processor}",
        ], "elf"
    if target == "macos-arm64":
        return [
            "-DCMAKE_OSX_ARCHITECTURES=arm64",
            f"-DCMAKE_OSX_DEPLOYMENT_TARGET={baselines['macos_deployment_target']}",
        ], "macho"
    if target == "macos-x64":
        return [
            "-DCMAKE_OSX_ARCHITECTURES=x86_64",
            f"-DCMAKE_OSX_DEPLOYMENT_TARGET={baselines['macos_deployment_target']}",
        ], "macho"
    if target == "ios-arm64":
        return [
            "-DCMAKE_SYSTEM_NAME=iOS",
            "-DCMAKE_OSX_SYSROOT=iphoneos",
            "-DCMAKE_OSX_ARCHITECTURES=arm64",
            f"-DCMAKE_OSX_DEPLOYMENT_TARGET={baselines['ios_deployment_target']}",
            "-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY",
        ], "macho"
    if target == "ios-arm64-sim":
        return [
            "-DCMAKE_SYSTEM_NAME=iOS",
            "-DCMAKE_OSX_SYSROOT=iphonesimulator",
            "-DCMAKE_OSX_ARCHITECTURES=arm64",
            f"-DCMAKE_OSX_DEPLOYMENT_TARGET={baselines['ios_deployment_target']}",
            "-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY",
        ], "macho"
    if target == "android-arm64":
        ndk = find_ndk()
        return [
            f"-DCMAKE_TOOLCHAIN_FILE={ndk}/build/cmake/android.toolchain.cmake",
            "-DANDROID_ABI=arm64-v8a",
            f"-DANDROID_PLATFORM=android-{baselines['android_api_level']}",
        ], "elf"
    if target == "windows-x64":
        return [
            "-DCMAKE_C_COMPILER=cl",
            "-DCMAKE_CXX_COMPILER=cl",
            f"-DCMAKE_MSVC_RUNTIME_LIBRARY={baselines['windows_crt']}",
        ], "pe"
    if target == "windows-arm64":
        # Cross-compiled on an x64 host. AWS-LC v5.19.0 emits GAS-syntax .S
        # files for WIN32/aarch64, which armasm64 cannot assemble; AWS-LC's
        # own Windows ARM64 CI uses clang-cl. Clang-cl with the
        # arm64-pc-windows-msvc target assembles those GAS-syntax sources
        # while still targeting the MSVC ABI/CRT (/MD). Keep asm on
        # (OPENSSL_NO_ASM=OFF) and Perl code generation on (DISABLE_PERL=OFF,
        # the default) for the win64 perlasm output.
        return [
            "-DCMAKE_SYSTEM_NAME=Windows",
            "-DCMAKE_SYSTEM_PROCESSOR=ARM64",
            "-DCMAKE_C_COMPILER=clang-cl",
            "-DCMAKE_CXX_COMPILER=clang-cl",
            "-DCMAKE_ASM_COMPILER=clang-cl",
            "-DCMAKE_C_COMPILER_TARGET=arm64-pc-windows-msvc",
            "-DCMAKE_CXX_COMPILER_TARGET=arm64-pc-windows-msvc",
            "-DCMAKE_ASM_COMPILER_TARGET=arm64-pc-windows-msvc",
            "-DOPENSSL_NO_ASM=OFF",
            "-DDISABLE_PERL=OFF",
            f"-DCMAKE_MSVC_RUNTIME_LIBRARY={baselines['windows_crt']}",
        ], "pe"
    raise RuntimeError(f"Unsupported target: {target}")


def find_lib(candidates: list[Path], label: str) -> Path:
    for p in candidates:
        if p.is_file():
            return p
    raise RuntimeError(f"Could not find {label}; checked: {[str(c) for c in candidates]}")


def generate_argon2_header(argon2_src: Path, out_dir: Path) -> None:
    """Write a prefixed, static-library-safe argon2.h + anomaly_argon2_prefix.h."""
    out_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(REPO_ROOT / "argon2" / "anomaly_argon2_prefix.h", out_dir / "anomaly_argon2_prefix.h")

    text = (argon2_src / "include" / "argon2.h").read_text(encoding="utf-8")
    # Avoid emitting __declspec(dllexport) /EXPORT: directives into static .lib
    # objects on MSVC (which would cause consumer DLLs to re-export Argon2).
    old_msvc = "#elif _MSC_VER\n#define ARGON2_PUBLIC __declspec(dllexport)\n#define ARGON2_LOCAL"
    new_msvc = "#elif defined(_MSC_VER)\n#define ARGON2_PUBLIC\n#define ARGON2_LOCAL"
    if old_msvc not in text:
        raise RuntimeError("Unexpected ARGON2_PUBLIC MSVC block in upstream argon2.h")
    text = text.replace(old_msvc, new_msvc, 1)

    guard = "#define ARGON2_H\n"
    if guard not in text:
        raise RuntimeError("Could not find ARGON2_H guard in upstream argon2.h")
    text = text.replace(guard, guard + '\n#include "anomaly_argon2_prefix.h"\n', 1)

    (out_dir / "argon2.h").write_text(text, encoding="utf-8")


def detect_compiler_version(target: str) -> str:
    try:
        if target == "windows-arm64":
            return capture(["clang-cl", "--version"]).splitlines()[0]
        if target.startswith("windows-"):
            proc = subprocess.run(["cl.exe"], capture_output=True, text=True)
            first = (proc.stderr or proc.stdout).splitlines()[0]
            return first.strip()
        if target == "android-arm64":
            ndk = find_ndk()
            cc = ndk / "toolchains/llvm/prebuilt/linux-x86_64/bin/clang"
            return capture([str(cc), "--version"]).splitlines()[0]
        cc = os.environ.get("CC") or ("clang" if target.startswith(("macos-", "ios-")) else "cc")
        return capture([cc, "--version"]).splitlines()[0]
    except Exception as exc:
        return f"unknown ({exc})"


def make_archive(stage_dir: Path, out_dir: Path, is_windows: bool) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    base = stage_dir.name
    if is_windows:
        archive = out_dir / f"{base}.zip"
        if archive.exists():
            archive.unlink()
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for path in sorted(stage_dir.rglob("*")):
                if path.is_file():
                    zf.write(path, arcname=str(Path(base) / path.relative_to(stage_dir)))
        return archive

    archive = out_dir / f"{base}.tar.gz"
    if archive.exists():
        archive.unlink()
    with tarfile.open(archive, "w:gz") as tf:
        for path in sorted(stage_dir.rglob("*")):
            arcname = str(Path(base) / path.relative_to(stage_dir))
            tf.add(path, arcname=arcname, recursive=False)
    return archive


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--target", required=True, choices=TARGETS)
    ap.add_argument("--version", default=None, help="Override version from versions.json (no leading 'v')")
    ap.add_argument("--work-dir", type=Path, default=REPO_ROOT / ".build")
    ap.add_argument("--out-dir", type=Path, default=REPO_ROOT / "dist")
    ap.add_argument("--skip-fetch", action="store_true", help="Require pre-existing verified checkouts")
    args = ap.parse_args()

    versions = json.loads((REPO_ROOT / "versions.json").read_text(encoding="utf-8"))
    version = (args.version or versions["version"]).lstrip("v")
    awslc_spec = versions["awslc"]
    argon2_spec = versions["argon2"]
    baselines = versions["baselines"]
    target = args.target
    is_win = target.startswith("windows-")

    work = args.work_dir.resolve()
    src_dir = work / "src"
    awslc_src = src_dir / "aws-lc"
    argon2_src = src_dir / "argon2"

    fetch_and_verify("aws-lc", awslc_spec, awslc_src, args.skip_fetch)
    fetch_and_verify("argon2", argon2_spec, argon2_src, args.skip_fetch)

    twork = work / target
    if twork.exists():
        shutil.rmtree(twork)
    twork.mkdir(parents=True)

    extra_cmake, obj_fmt = target_cmake_args(target, baselines)
    common_awslc = [
        "-G", "Ninja",
        "-DCMAKE_BUILD_TYPE=Release",
        "-DBUILD_SHARED_LIBS=OFF",
        "-DCMAKE_POSITION_INDEPENDENT_CODE=ON",
        "-DBUILD_TESTING=OFF",
        "-DBUILD_TOOL=OFF",
        "-DBUILD_LIBSSL=ON",
        "-DDISABLE_CPU_JITTER_ENTROPY=ON",
        "-DGENERATE_RUST_BINDINGS=OFF",
        *extra_cmake,
    ]

    # Pass 1: unprefixed AWS-LC build to discover exact target-specific symbols.
    pass1 = twork / "awslc-noprefix"
    run(["cmake", "-S", str(awslc_src), "-B", str(pass1), *common_awslc])
    run(["cmake", "--build", str(pass1), "--target", "crypto", "ssl"])

    p1_crypto = find_lib([pass1 / "crypto/crypto.lib", pass1 / "crypto/libcrypto.a"], "pass1 crypto")
    p1_ssl = find_lib([pass1 / "ssl/ssl.lib", pass1 / "ssl/libssl.a"], "pass1 ssl")

    symbols_file = twork / "symbols.txt"
    run(
        [
            "go", "run", "./util/read_symbols.go",
            "-obj-file-format", obj_fmt,
            "-out", str(symbols_file),
            str(p1_crypto),
            str(p1_ssl),
        ],
        cwd=awslc_src,
    )
    # AWS-LC's read_symbols.go skips all C++ mangled symbols, assuming they live
    # inside namespace bssl (which gets an inline namespace for BORINGSSL_PREFIX).
    # A few libssl structs/functions sit in the global namespace and would leak
    # unprefixed unless added here.
    extra_cxx_symbols = [
        # Global-namespace C++ structs/functions in libssl (skipped by read_symbols.go).
        "ssl_st",
        "ssl_ctx_st",
        "ssl_session_st",
        "ssl_ech_keys_st",
        "ssl_x509_persist_peer_ca_names",
        "tls_print_all_supported_cipher_suites",
        "lh_SSL_SESSION_call_cmp_key",
        "lh_SSL_SESSION_call_cmp_func",
        "lh_SSL_SESSION_call_doall_arg",
        "lh_SSL_SESSION_call_hash_func",
        "lh_SSL_SESSION_free",
        "lh_SSL_SESSION_num_items",
        "sk_SSL_CUSTOM_EXTENSION_call_free_func",
        "sk_SSL_CUSTOM_EXTENSION_free",
        "sk_SSL_CUSTOM_EXTENSION_new_null",
        "sk_SSL_CUSTOM_EXTENSION_num",
        "sk_SSL_CUSTOM_EXTENSION_pop_free",
        "sk_SSL_CUSTOM_EXTENSION_push",
        "sk_SSL_CUSTOM_EXTENSION_value",
        # COFF COMMON symbols in libcrypto (SectionNumber == 0, skipped by listSymbolsPE).
        "is_a_tty",
        "tty_in",
        "tty_new",
        "tty_orig",
        "tty_out",
    ]
    raw_syms = {line.strip() for line in symbols_file.read_text(encoding="utf-8").splitlines() if line.strip()}
    skipped_syms = sorted(s for s in raw_syms if should_skip_prefix(s))
    if skipped_syms:
        preview = ", ".join(skipped_syms[:30])
        more = f" ... (+{len(skipped_syms) - 30} more)" if len(skipped_syms) > 30 else ""
        print(f"[build] skipped {len(skipped_syms)} non-identifier/CRT/COMDAT symbol(s): {preview}{more}")
    existing_syms = {s for s in raw_syms if not should_skip_prefix(s)}
    existing_syms.update(extra_cxx_symbols)

    # On PE targets built with clang-cl (windows-arm64), read_symbols.go's PE
    # reader misses most defined globals: in CI run 53061019287 it extracted
    # only 1236 symbols from the clang-cl ARM64 COFF (BigObj) crypto.lib +
    # ssl.lib, missing 2557 crypto + 615 ssl C symbols (SSL_CTX_new, ...),
    # presumably because clang-cl emits COFF symbols with Type/StorageClass
    # values listSymbolsPE skips. llvm-nm saw all of them (6769 + 1448
    # defined globals in the Pass 2 audit). So for any PE target where
    # llvm-nm is available, merge its defined globals into symbols.txt
    # before Pass 2. Fail fast on windows-arm64, where the gap is known
    # and read_symbols.go alone is not sufficient; on other PE targets
    # (cl.exe, where read_symbols.go works) a missing llvm-nm is only a
    # warning.
    if obj_fmt == "pe":
        llvm_nm = shutil.which("llvm-nm")
        if llvm_nm is None:
            if target == "windows-arm64":
                raise RuntimeError(
                    "windows-arm64: llvm-nm not found in PATH; it is required to "
                    "recover the defined global symbols read_symbols.go misses "
                    "in clang-cl-built COFF archives"
                )
            print("[build] WARNING: llvm-nm not found; using read_symbols.go symbols only for PE target")
        else:
            nm_syms: set[str] = set()
            for archive in (p1_crypto, p1_ssl):
                for name, _stype in list_defined_globals(archive, "nm", llvm_nm):
                    nm_syms.add(name)
            # Exact same filter as for read_symbols.go output above:
            # should_skip_prefix drops non-identifiers (C++ mangled '?',
            # '@', '.', '$', COMDAT/section symbols), ALLOWED_EXACT CRT/UCRT
            # inline symbols (printf, time/stat wrappers, __chkstk,
            # __security_cookie, ...), and ALLOWED_PREFIXES compiler-runtime
            # symbols (__arm64_, __aarch64_, __guard_, __imp_, ...). The
            # extra '_Z' guard drops Itanium-mangled names defensively
            # (MSVC COFF mangling starts with '?', already excluded above),
            # mirroring read_symbols.go, which skips all C++ mangled
            # symbols. Only plain C/asm identifiers survive to be prefixed.
            nm_kept = {s for s in nm_syms if not should_skip_prefix(s) and not s.startswith("_Z")}
            added_syms = nm_kept - existing_syms
            print(
                f"[build] llvm-nm ({llvm_nm}): {len(nm_syms)} defined global symbol(s) in Pass 1 "
                f"PE archives, {len(nm_kept)} kept after identifier/CRT/COMDAT filtering, "
                f"{len(added_syms)} additional vs read_symbols.go"
            )
            existing_syms.update(nm_kept)

    symbols_file.write_text("\n".join(sorted(existing_syms)) + "\n", encoding="utf-8")
    sym_count = len(existing_syms)
    print(f"[build] extracted {sym_count} AWS-LC symbols for prefixing ({obj_fmt})")

    # Pass 2: prefixed AWS-LC build + install.
    pass2 = twork / "awslc-prefixed"
    install_awslc = twork / "install-awslc"
    prefix_args = [
        f"-DBORINGSSL_PREFIX={awslc_spec['prefix']}",
        f"-DBORINGSSL_PREFIX_SYMBOLS={symbols_file}",
        f"-DCMAKE_INSTALL_PREFIX={install_awslc}",
        "-DCMAKE_INSTALL_LIBDIR=lib",
    ]
    run(["cmake", "-S", str(awslc_src), "-B", str(pass2), *common_awslc, *prefix_args])
    run(["cmake", "--build", str(pass2), "--target", "crypto", "ssl"])
    run(["cmake", "--install", str(pass2)])

    # Build prefixed Argon2.
    argon2_gen_inc = twork / "argon2-include"
    generate_argon2_header(argon2_src, argon2_gen_inc)
    argon2_build = twork / "argon2-build"
    argon2_cmake = [
        "-G", "Ninja",
        "-DCMAKE_BUILD_TYPE=Release",
        "-DCMAKE_POSITION_INDEPENDENT_CODE=ON",
        f"-DARGON2_SRC_DIR={argon2_src}",
        f"-DARGON2_GEN_INCLUDE_DIR={argon2_gen_inc}",
        *extra_cmake,
    ]
    run(["cmake", "-S", str(REPO_ROOT / "argon2"), "-B", str(argon2_build), *argon2_cmake])
    run(["cmake", "--build", str(argon2_build), "--target", "anomaly_argon2"])

    # Stage package directory.
    pkg_name = f"awslc-{version}-{target}"
    stage = twork / "stage" / pkg_name
    (stage / "lib").mkdir(parents=True)
    (stage / "include").mkdir(parents=True)
    (stage / "licenses").mkdir(parents=True)

    inst_crypto = find_lib(
        [install_awslc / "lib/crypto.lib", install_awslc / "lib/libcrypto.a", install_awslc / "lib64/libcrypto.a"],
        "installed crypto",
    )
    inst_ssl = find_lib(
        [install_awslc / "lib/ssl.lib", install_awslc / "lib/libssl.a", install_awslc / "lib64/libssl.a"],
        "installed ssl",
    )
    built_argon2 = find_lib(
        [argon2_build / "anomaly_argon2.lib", argon2_build / "libanomaly_argon2.a"],
        "built anomaly_argon2",
    )

    out_crypto = "anomaly_awslc_crypto.lib" if is_win else "libanomaly_awslc_crypto.a"
    out_ssl = "anomaly_awslc_ssl.lib" if is_win else "libanomaly_awslc_ssl.a"
    out_argon2 = "anomaly_argon2.lib" if is_win else "libanomaly_argon2.a"

    shutil.copy2(inst_crypto, stage / "lib" / out_crypto)
    shutil.copy2(inst_ssl, stage / "lib" / out_ssl)
    shutil.copy2(built_argon2, stage / "lib" / out_argon2)

    shutil.copytree(install_awslc / "include" / "openssl", stage / "include" / "openssl")
    shutil.copy2(argon2_gen_inc / "argon2.h", stage / "include" / "argon2.h")
    shutil.copy2(argon2_gen_inc / "anomaly_argon2_prefix.h", stage / "include" / "anomaly_argon2_prefix.h")

    shutil.copy2(awslc_src / "LICENSE", stage / "licenses" / "LICENSE.aws-lc")
    if (awslc_src / "NOTICE").is_file():
        shutil.copy2(awslc_src / "NOTICE", stage / "licenses" / "NOTICE.aws-lc")
    shutil.copy2(argon2_src / "LICENSE", stage / "licenses" / "LICENSE.argon2")

    run_url = None
    if os.environ.get("GITHUB_SERVER_URL") and os.environ.get("GITHUB_REPOSITORY") and os.environ.get("GITHUB_RUN_ID"):
        run_url = f"{os.environ['GITHUB_SERVER_URL']}/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{os.environ['GITHUB_RUN_ID']}"

    metadata = {
        "name": "awslc",
        "version": version,
        "target": target,
        "upstream": {
            "aws-lc": {
                "repo": awslc_spec["repo"],
                "tag": awslc_spec["tag"],
                "commit": awslc_spec["commit"],
                "symbol_prefix": awslc_spec["prefix"],
                "prefixed_symbol_count": sym_count,
            },
            "argon2": {
                "repo": argon2_spec["repo"],
                "tag": argon2_spec["tag"],
                "commit": argon2_spec["commit"],
                "symbol_prefix": argon2_spec["prefix"],
            },
        },
        "libraries": {
            "crypto": f"lib/{out_crypto}",
            "ssl": f"lib/{out_ssl}",
            "argon2": f"lib/{out_argon2}",
        },
        "baselines": baselines,
        "cmake_flags": {
            "aws-lc": [*common_awslc, f"-DBORINGSSL_PREFIX={awslc_spec['prefix']}"],
            "argon2": [
                "-G", "Ninja",
                "-DCMAKE_BUILD_TYPE=Release",
                "-DCMAKE_POSITION_INDEPENDENT_CODE=ON",
                *extra_cmake,
            ],
        },
        "compiler": detect_compiler_version(target),
        "built_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "run_url": run_url,
    }
    (stage / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")

    # Verify symbol prefixing and C11 smoke test against the staged package.
    run([
        sys.executable, str(REPO_ROOT / "scripts" / "audit_symbols.py"),
        "--target", target,
        "--lib-dir", str(stage / "lib"),
        "--awslc-prefix", awslc_spec["prefix"],
        "--argon2-prefix", argon2_spec["prefix"],
    ])
    run([
        sys.executable, str(REPO_ROOT / "scripts" / "smoke_test.py"),
        "--target", target,
        "--pkg-dir", str(stage),
        "--work-dir", str(twork / "smoke"),
    ])

    archive = make_archive(stage, args.out_dir.resolve(), is_win)
    size = archive.stat().st_size
    print(f"[build] DONE: {archive} ({size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
