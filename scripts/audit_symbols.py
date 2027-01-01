#!/usr/bin/env python3
"""Audit every defined global/exported symbol in built static archives.

Fails if any symbol leaks outside the configured prefix (anomaly_awslc_ /
anomaly_argon2_) and a narrow allowlist of compiler/runtime/CRT symbols.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

# Symbols that compilers/CRTs emit into static archives (COMDAT/weak/inline)
# and that must neither be fed into BORINGSSL_PREFIX_SYMBOLS nor flagged by
# the symbol audit.
ALLOWED_EXACT = {
    "sdallocx",
    "_xmm",
    "_fltused",
    "__security_check_cookie",
    "__chkstk",
    "___chkstk_ms",
    "__GSHandlerCheck",
    "__C_specific_handler",
    "__isa_available_default",
    "__isa_available",
    "__favor",
    "RtlSecureZeroMemory",
    # MSVC UCRT inline stdio / wchar / config COMDAT functions.
    "__local_stdio_printf_options",
    "__local_stdio_scanf_options",
    "printf", "fprintf", "sprintf", "snprintf",
    "vprintf", "vfprintf", "vsprintf", "vsnprintf",
    "printf_s", "fprintf_s", "sprintf_s",
    "vprintf_s", "vfprintf_s", "vsprintf_s", "vsnprintf_s",
    "scanf", "fscanf", "sscanf",
    "vscanf", "vfscanf", "vsscanf",
    "scanf_s", "fscanf_s", "sscanf_s",
    "vscanf_s", "vfscanf_s", "vsscanf_s",
    "_snprintf", "_snprintf_l", "_snprintf_s", "_snprintf_s_l", "_snprintf_c", "_snprintf_c_l",
    "_vsnprintf", "_vsnprintf_l", "_vsnprintf_s", "_vsnprintf_s_l", "_vsnprintf_c", "_vsnprintf_c_l",
    "_scprintf", "_scprintf_l", "_scprintf_p", "_scprintf_p_l",
    "_vscprintf", "_vscprintf_l", "_vscprintf_p", "_vscprintf_p_l",
    "_sprintf_l", "_sprintf_s_l", "_sprintf_p", "_sprintf_p_l",
    "_vsprintf_l", "_vsprintf_s_l", "_vsprintf_p", "_vsprintf_p_l",
    "_fprintf_l", "_fprintf_s_l", "_vfprintf_l", "_vfprintf_s_l",
    "_printf_l", "_printf_s_l", "_vprintf_l", "_vprintf_s_l",
    "_sscanf_l", "_sscanf_s_l", "_vsscanf_l", "_vsscanf_s_l",
    "_fscanf_l", "_fscanf_s_l", "_vfscanf_l", "_vfscanf_s_l",
    "_scanf_l", "_scanf_s_l", "_vscanf_l", "_vscanf_s_l",
    "_snscanf", "_snscanf_l", "_snscanf_s", "_snscanf_s_l",
    "wprintf", "fwprintf", "swprintf", "vwprintf", "vfwprintf", "vswprintf",
    "_snwprintf", "_snwprintf_l", "_snwprintf_s", "_vsnwprintf", "_vsnwprintf_l", "_vsnwprintf_s",
    "_scwprintf", "_vscwprintf", "_vscwprintf_l", "swscanf", "vswscanf",
    # MSVC UCRT inline time/stat wrappers.
    "time", "gmtime", "localtime", "mktime", "difftime", "ctime",
    "stat", "fstat", "_stat", "_fstat",
    # MSVC UCRT inline math/stdlib wrappers.
    "strtof", "strtold", "fpclassify", "signbit", "isnan", "isinf", "isfinite", "isnormal",
}

ALLOWED_PREFIXES = (
    "__x86.get_pc_thunk.",
    "__real@",
    "__xmm@",
    "__ymm@",
    "__zmm@",
    "__mask@",
    "__@@_PchSym_",
    "__imp_",
    "__local_stdio_",
    "??_C@",
    "?_OptionsStorage@?1??__local_stdio_",
    "__stdio_common_",
    "DW.",
    "GCC_except_table",
    "OUTLINED_FUNCTION_",
    "ltmp",
    "lTMP",
    ".refptr.",
    "$LN",
    "$pdata$",
    "$unwind$",
    "$chain$",
    "__guard_",
    "__aarch64_",
    "__arm64_",
)

C_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def should_skip_prefix(sym: str) -> bool:
    """Return True if a symbol from read_symbols.go must not be #define-prefixed."""
    if not C_IDENT_RE.match(sym):
        return True
    if sym in ALLOWED_EXACT:
        return True
    if sym.startswith(ALLOWED_PREFIXES):
        return True
    return False

# Extra hard-fail check for well-known unprefixed crypto/TLS/Argon2 symbols.
FORBIDDEN_RE = re.compile(
    r"^(?:SSL|CRYPTO|EVP|OPENSSL|BORINGSSL|AWSLC|SHA|AES|BIO|BN|EC|ECDSA|ECDH|"
    r"RSA|DSA|DH|X509|PEM|ASN1|HMAC|HKDF|RAND|ERR|TLS|DTLS|ED25519|X25519|"
    r"CHACHA|POLY1305|MD4|MD5|DES|RC4|PKCS|CMS|OCSP|OBJ|NID|ENGINE|CONF|UI|"
    r"argon2|blake2b)(?:_|$)"
)


def find_nm(target: str, explicit: str | None) -> tuple[str, str]:
    """Return (kind, executable) where kind is 'nm', 'apple-nm', or 'dumpbin'."""
    if explicit:
        kind = "dumpbin" if Path(explicit).name.lower().startswith("dumpbin") else "nm"
        return kind, explicit

    if target == "android-arm64":
        for var in ("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT", "ANDROID_NDK_LATEST_HOME", "ANDROID_NDK"):
            ndk = os.environ.get(var)
            if ndk:
                cand = Path(ndk) / "toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-nm"
                if cand.is_file():
                    return "nm", str(cand)

    if target.startswith("windows-"):
        for tool in ("llvm-nm", "dumpbin"):
            found = shutil.which(tool)
            if found:
                return ("dumpbin" if tool == "dumpbin" else "nm"), found
        raise RuntimeError("Neither llvm-nm nor dumpbin found in PATH")

    if target.startswith(("macos-", "ios-")):
        found = shutil.which("nm")
        if not found:
            raise RuntimeError("nm not found in PATH")
        return "apple-nm", found

    for tool in ("llvm-nm", "nm"):
        found = shutil.which(tool)
        if found:
            return "nm", found
    raise RuntimeError("nm not found in PATH")


def list_defined_globals(archive: Path, kind: str, exe: str) -> list[tuple[str, str]]:
    """Return list of (symbol_name, sym_type) for defined global symbols."""
    if kind == "dumpbin":
        proc = subprocess.run(
            [exe, "/NOLOGO", "/SYMBOLS", str(archive)],
            check=True,
            capture_output=True,
            text=True,
            errors="replace",
        )
        syms: list[tuple[str, str]] = []
        # Example: 008 00000000 SECT3  notype ()    External     | anomaly_awslc_SHA256
        pat = re.compile(r"^[0-9A-Fa-f]+\s+[0-9A-Fa-f]+\s+(SECT[0-9A-Fa-f]+|ABS)\s+.*\bExternal\b.*\|\s*(\S+)")
        for line in proc.stdout.splitlines():
            m = pat.match(line)
            if m:
                syms.append((m.group(2), m.group(1)))
        return syms

    args = [exe, "-gU", "-P", str(archive)] if kind == "apple-nm" else [exe, "-g", "--defined-only", "-P", str(archive)]
    proc = subprocess.run(args, check=True, capture_output=True, text=True, errors="replace")
    syms = []
    for raw in proc.stdout.splitlines():
        line = raw.strip()
        if not line or line.endswith(":"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        name, stype = parts[0], parts[1]
        if len(stype) != 1:
            continue
        # Skip undefined and local (lowercase) symbols.
        if stype in ("U", "u", "w", "v", "n", "-"):
            continue
        if stype.islower():
            continue
        syms.append((name, stype))
    return syms


def is_allowed_cxx(sym: str, prefix: str, is_windows: bool) -> bool:
    if is_windows and sym.startswith("?"):
        # MSVC string literals, dynamic init/atexit, UCRT stdio options storage,
        # and placement new/delete COMDATs.
        if sym.startswith(("??_C@", "??__F", "??__E", "?_OptionsStorage@?1??__local_stdio_", "?__empty_global_delete@@")):
            return True
        # MSVC hash-named anonymous lambda COMDATs.
        if re.search(r"<lambda_[0-9a-f]{32}>", sym):
            return True
        if sym in (
            "??2@YAPEAX_KPEAX@Z",
            "??3@YAXPEAX0@Z",
            "??_U@YAPEAX_KPEAX@Z",
            "??_V@YAXPEAX0@Z",
        ):
            return True
        if f"@{prefix}@bssl@" in sym or f"{prefix}_" in sym:
            return True
        if "@std@@" in sym or "@std@" in sym:
            return True
        return False
    if sym.startswith("_Z"):
        # Itanium ABI: namespace bssl { inline namespace <prefix> { ... } }
        if f"{len(prefix)}{prefix}" in sym or re.search(rf"\d+{re.escape(prefix)}_", sym):
            return True
        # Standard library inline/template instantiations (weak/COMDAT).
        if sym.startswith(("_ZSt", "_ZNSt", "_ZNKSt", "_ZNSa", "_ZNKSa", "_ZN9__gnu_cxx", "_ZTISt", "_ZTSSt", "_ZTVSt")):
            return True
        return False
    return False


def is_allowed(sym: str, prefix: str, target: str, allow_cxx: bool) -> bool:
    is_macho = target.startswith(("macos-", "ios-"))
    is_windows = target.startswith("windows-")

    norm = sym[1:] if (is_macho and sym.startswith("_")) else sym

    if norm.startswith(prefix + "_"):
        return True
    if allow_cxx and is_allowed_cxx(norm, prefix, is_windows):
        return True
    if FORBIDDEN_RE.match(norm):
        return False
    if norm in ALLOWED_EXACT or sym in ALLOWED_EXACT:
        return True
    if norm.startswith(ALLOWED_PREFIXES) or sym.startswith(ALLOWED_PREFIXES):
        return True
    return False


# Glibc-only ABI symbols: undefined references to any of these in a musl
# archive mean glibc objects/headers leaked into the build. These are checked
# against undefined symbols (``nm -u``); a raw ``GLIBC_`` byte scan of a
# relocatable ``.a`` is vacuous because relocatable objects carry no
# ``GLIBC_*`` version tags (version needs only appear once linked). The
# authoritative ``GLIBC_*`` version check is smoke_test.py's linked-executable
# check (``readelf -V`` + bytes).
GLIBC_ONLY_UNDEFINED_EXACT = {
    "__errno_location",
    "__memcpy_chk",
    "__memmove_chk",
    "__memset_chk",
    "__sprintf_chk",
    "__snprintf_chk",
    "__fprintf_chk",
    "__printf_chk",
}
GLIBC_ONLY_UNDEFINED_PREFIXES = (
    "__isoc99_",
    "__isoc23_",
)


def list_undefined_globals(archive: Path, kind: str, exe: str) -> list[str]:
    """Return undefined global symbol names via ``nm -u`` (dumpbin fallback)."""
    if kind == "dumpbin":
        proc = subprocess.run(
            [exe, "/NOLOGO", "/SYMBOLS", str(archive)],
            check=True,
            capture_output=True,
            text=True,
            errors="replace",
        )
        syms: list[str] = []
        pat = re.compile(r"\bExternal\b.*\|\s*(\S+)")
        for line in proc.stdout.splitlines():
            if "UNDEF" not in line:
                continue
            m = pat.match(line) or pat.search(line)
            if m:
                syms.append(m.group(1))
        return syms

    args = [exe, "-u", "-g", "-P", str(archive)] if kind == "apple-nm" else [exe, "-g", "--undefined-only", "-P", str(archive)]
    proc = subprocess.run(args, check=True, capture_output=True, text=True, errors="replace")
    syms = []
    for raw in proc.stdout.splitlines():
        line = raw.strip()
        if not line or line.endswith(":"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        name, stype = parts[0], parts[1]
        if stype not in ("U", "u"):
            continue
        syms.append(name)
    return syms


def find_glibc_only_undefined(archive: Path, kind: str, exe: str) -> list[str]:
    """Return glibc-only ABI symbols referenced (undefined) by a musl archive."""
    hits: list[str] = []
    seen: set[str] = set()
    for name in list_undefined_globals(archive, kind, exe):
        if name in seen:
            continue
        seen.add(name)
        if name in GLIBC_ONLY_UNDEFINED_EXACT or name.startswith(GLIBC_ONLY_UNDEFINED_PREFIXES):
            hits.append(name)
    return sorted(hits)


def audit_archive(archive: Path, prefix: str, target: str, kind: str, exe: str, allow_cxx: bool) -> list[tuple[str, str]]:
    syms = list_defined_globals(archive, kind, exe)
    if not syms:
        raise RuntimeError(f"No defined global symbols found in {archive}")
    bad: list[tuple[str, str]] = []
    seen: set[str] = set()
    for name, stype in syms:
        if name in seen:
            continue
        seen.add(name)
        if not is_allowed(name, prefix, target, allow_cxx):
            bad.append((name, stype))
    print(f"[audit] {archive.name}: {len(seen)} unique defined global symbols, {len(bad)} unprefixed")
    return bad


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--target", required=True)
    ap.add_argument("--lib-dir", required=True, type=Path)
    ap.add_argument("--awslc-prefix", default="anomaly_awslc")
    ap.add_argument("--argon2-prefix", default="anomaly_argon2")
    ap.add_argument("--nm", default=None, help="Explicit nm/llvm-nm/dumpbin path")
    args = ap.parse_args()

    kind, exe = find_nm(args.target, args.nm)
    print(f"[audit] using {kind}: {exe}")

    is_win = args.target.startswith("windows-")
    specs = [
        ("anomaly_awslc_crypto.lib" if is_win else "libanomaly_awslc_crypto.a", args.awslc_prefix, True),
        ("anomaly_awslc_ssl.lib" if is_win else "libanomaly_awslc_ssl.a", args.awslc_prefix, True),
        ("anomaly_argon2.lib" if is_win else "libanomaly_argon2.a", args.argon2_prefix, False),
    ]

    is_musl = args.target.endswith("-musl")
    total_bad = 0
    for fname, prefix, allow_cxx in specs:
        path = args.lib_dir / fname
        if not path.is_file():
            print(f"[audit] ERROR: missing archive {path}", file=sys.stderr)
            return 1
        if is_musl:
            # Relocatable .o files inside a .a carry no GLIBC_* version tags,
            # so a raw b"GLIBC_" byte scan would be vacuous. Check undefined
            # symbols (nm -u) for glibc-only ABI symbols instead; smoke_test.py's
            # linked-executable GLIBC_* check (readelf -V + bytes) remains the
            # authoritative version-need check.
            glibc_hits = find_glibc_only_undefined(path, kind, exe)
            if glibc_hits:
                total_bad += len(glibc_hits)
                print(f"[audit] FAIL: glibc-only undefined symbols in musl archive {fname}: {', '.join(glibc_hits)}", file=sys.stderr)
            else:
                print(f"[audit] {fname}: no glibc-only undefined symbols (musl)")
        bad = audit_archive(path, prefix, args.target, kind, exe, allow_cxx)
        if bad:
            total_bad += len(bad)
            print(f"[audit] FAIL: unprefixed symbols in {fname}:", file=sys.stderr)
            for name, stype in sorted(bad)[:100]:
                print(f"  {stype} {name}", file=sys.stderr)
            if len(bad) > 100:
                print(f"  ... and {len(bad) - 100} more", file=sys.stderr)

    if total_bad:
        print(f"[audit] FAILED with {total_bad} unprefixed symbol(s)", file=sys.stderr)
        return 1
    print("[audit] OK: all defined global symbols are properly prefixed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
