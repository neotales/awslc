# awslc

Anomaly's reproducible, prebuilt, symbol-prefixed static libraries for [AWS-LC](https://github.com/aws/aws-lc) (`libcrypto` + `libssl`) and reference [Argon2](https://github.com/P-H-C/phc-winner-argon2).

Consumers can link a single static binary or embedded shared library with no CMake, NASM, Perl, Go, or system OpenSSL required on developer machines, and with zero symbol collisions against a host process that already links OpenSSL, BoringSSL, AWS-LC, or Argon2.

This repository is the `neotales/awslc` fork of `anomalyco/awslc`: alongside upstream's eight targets it adds `linux-x64-musl`, `linux-arm64-musl`, and `windows-arm64` (see [Targets and baselines](#targets-and-baselines)), so musl/Alpine and Windows-on-ARM consumers get the same audited, symbol-prefixed archives. AWS-LC and Argon2 themselves are not forked: upstream repositories are pinned by exact tag and commit SHA in [`versions.json`](versions.json), verified on every build, compiled with `BORINGSSL_PREFIX=anomaly_awslc` (and `anomaly_argon2_` for Argon2), audited for leaked symbols, and smoke-tested with a C11 program.

## Pinned versions

See [`versions.json`](versions.json) for the authoritative pins:

| Upstream | Tag | Commit | Symbol prefix |
| --- | --- | --- | --- |
| `aws/aws-lc` | `v5.19.0` | `99ba05918ab9a80159d7404f8aefc2c21fb668ed` | `anomaly_awslc_` (C++: `bssl::anomaly_awslc`) |
| `P-H-C/phc-winner-argon2` | `20190702` | `62358ba2123abd17fccf2a108a301d4b52c01a7c` | `anomaly_argon2_` |

Release versions follow `<aws-lc-version>-<packaging-rev>` (e.g. `5.19.0-1`, tag `v5.19.0-1`).

## Targets and baselines

| Target | Runner | Baseline / ABI | Archive |
| --- | --- | --- | --- |
| `linux-x64` | `ubuntu-22.04` | glibc 2.35, baseline x86-64 (runtime CPU dispatch in AWS-LC; SSE2 in Argon2) | `.tar.gz` |
| `linux-arm64` | `ubuntu-22.04-arm` | glibc 2.35, aarch64 | `.tar.gz` |
| `linux-x64-musl` | `ubuntu-24.04` (Alpine 3.21 container) | musl libc, `x86_64-unknown-linux-musl`, baseline x86-64 (SSE2 in Argon2); built natively inside `alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab` (multi-arch manifest list digest, verified with `docker buildx imagetools inspect alpine:3.21`) with `build-base cmake ninja go perl python3 git linux-headers` | `.tar.gz` |
| `linux-arm64-musl` | `ubuntu-24.04-arm` (Alpine 3.21 container) | musl libc, `aarch64-unknown-linux-musl` | `.tar.gz` |
| `macos-arm64` | `macos-15` | `MACOSX_DEPLOYMENT_TARGET=14.4` | `.tar.gz` |
| `macos-x64` | `macos-15` | `MACOSX_DEPLOYMENT_TARGET=14.4`, cross-compiled | `.tar.gz` |
| `windows-x64` | `windows-2022` | MSVC dynamic CRT `/MD` (`MultiThreadedDLL`, verified with `/NODEFAULTLIB:libcmt`) | `.zip` |
| `windows-arm64` | `windows-2022` | `clang-cl` cross-compile targeting `arm64-pc-windows-msvc` with the MSVC ARM64 SDK (`amd64_arm64` developer prompt, `/MD` verified with `/NODEFAULTLIB:libcmt`); AWS-LC `v5.19.0` emits GAS-syntax `.S` files for `WIN32/aarch64` that `armasm64` cannot assemble, so `clang-cl` is the C/C++/ASM compiler (as in AWS-LC's own Windows ARM64 CI), `OPENSSL_NO_ASM=OFF`, `DISABLE_PERL=OFF`; smoke test is compile+link only (not executed on the x64 host) | `.zip` |
| `ios-arm64` | `macos-15` | `iphoneos` SDK, iOS 17.4 | `.tar.gz` |
| `ios-arm64-sim` | `macos-15` | `iphonesimulator` SDK, iOS 17.4 | `.tar.gz` |
| `android-arm64` | `ubuntu-22.04` | Android NDK `arm64-v8a`, API 28 | `.tar.gz` |

## Build options

- Static-only, position-independent (`BUILD_SHARED_LIBS=OFF`, `CMAKE_POSITION_INDEPENDENT_CODE=ON`).
- `BUILD_TESTING=OFF`, `BUILD_TOOL=OFF`, `BUILD_LIBSSL=ON` (includes TLS 1.2/1.3, DTLS 1.2, and QUIC-TLS `SSL_set_quic_method`).
- `DISABLE_CPU_JITTER_ENTROPY=ON` (equivalent to `AWS_LC_SYS_NO_JITTER_ENTROPY=1`) so AWS-LC uses the OS RNG without 10–50 ms startup jitter sampling or `abort()` on coarse VM timers.
- Two-pass AWS-LC prefix build: pass 1 builds unprefixed `crypto` and `ssl`, `util/read_symbols.go` extracts all target-specific C/asm symbols (plus global-namespace C++ identifiers in `libssl` that `read_symbols.go` skips, such as `ssl_st`, `ssl_ctx_st`, `ssl_session_st`, and `tls_print_all_supported_cipher_suites`), and pass 2 rebuilds with `BORINGSSL_PREFIX=anomaly_awslc` and `BORINGSSL_PREFIX_SYMBOLS`.
- Argon2 is compiled via [`argon2/CMakeLists.txt`](argon2/CMakeLists.txt) with both public and internal symbols prefixed (`anomaly_argon2_*`). Only the public `argon2*` macros are installed in `include/anomaly_argon2_prefix.h` (included automatically by `include/argon2.h`). On MSVC, `__declspec(dllexport)` is stripped from the packaged `argon2.h` so consumer DLLs do not re-export Argon2 symbols.

## Archive layout

```text
awslc-<version>-<target>/
  lib/
    libanomaly_awslc_crypto.a   # anomaly_awslc_crypto.lib on Windows
    libanomaly_awslc_ssl.a      # anomaly_awslc_ssl.lib on Windows
    libanomaly_argon2.a         # anomaly_argon2.lib on Windows
  include/
    openssl/...                 # includes boringssl_prefix_symbols.h
    argon2.h                    # includes anomaly_argon2_prefix.h
    anomaly_argon2_prefix.h
  licenses/
    LICENSE.aws-lc
    NOTICE.aws-lc
    LICENSE.argon2
  metadata.json
```

Library filenames are prefixed so `-lanomaly_awslc_ssl -lanomaly_awslc_crypto -lanomaly_argon2` never accidentally resolves to a system `libssl`/`libcrypto`.

The musl archives (`linux-x64-musl`, `linux-arm64-musl`) have the identical layout above; `audit_symbols.py` additionally checks undefined symbols (`nm -u`) on musl archives for glibc-only ABI symbols (`__isoc99_*`, `__isoc23_*`, `__errno_location`, `__memcpy_chk`, `__memmove_chk`, `__memset_chk`, `__sprintf_chk`, `__snprintf_chk`, `__fprintf_chk`, `__printf_chk`) — relocatable `.o` files inside a `.a` carry no `GLIBC_*` version tags, so a raw byte scan there would be vacuous — and `smoke_test.py`'s linked-executable `GLIBC_*` check (`readelf -V` + bytes) remains the authoritative check that the musl smoke executable has zero `GLIBC_*` version needs before running it.

### Downloads

On `anomalyco/awslc`, published to both GitHub Releases and `https://anoma.ly/release` (the `Publish to anoma.ly/release` step is gated with `if: github.repository_owner == 'anomalyco'`, and the `publish` job has no `release` environment, so `neotales/awslc` publishes cleanly to GitHub Releases — with `SHA256SUMS.txt` and build-provenance attestation — without Anomaly credentials):

- Manifest: `https://anoma.ly/release/awslc/lib/stable.json` (and `dev.json`)
- Latest archive: `https://anoma.ly/release/awslc/lib/stable/<target>`

## Verify hashes and attestations

```sh
sha256sum -c SHA256SUMS.txt
gh attestation verify awslc-5.19.0-1-linux-x64.tar.gz --repo anomalyco/awslc
```

## Build locally

Requires `cmake`, `ninja`, `go` (1.20+), `perl`, `python3`, and a C/C++ compiler (plus `nasm` and an MSVC x64 developer prompt on Windows, or `ANDROID_NDK_HOME` for `android-arm64`).

```sh
python3 scripts/build.py --target linux-x64
```

This clones and verifies both upstreams into `.build/src/`, builds, runs [`scripts/audit_symbols.py`](scripts/audit_symbols.py) and [`scripts/smoke_test.py`](scripts/smoke_test.py), and writes the archive to `dist/`.

For the musl targets, build natively inside Alpine (the supported path, mirroring CI):

```sh
docker run --rm -v "$PWD:/work" -w /work -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab sh -c \
  'trap '\''chown -R "$HOST_UID:$HOST_GID" .build dist 2>/dev/null || true'\'' EXIT; apk add --no-cache build-base cmake ninja go perl python3 git linux-headers && python3 scripts/build.py --target linux-x64-musl'
# or: --target linux-arm64-musl  (on an arm64 host / ubuntu-24.04-arm runner)
```

`windows-arm64` is cross-compiled on `windows-2022` with `clang-cl` (`arm64-pc-windows-msvc`) plus the MSVC ARM64 SDK, from an `amd64_arm64` MSVC developer prompt (`ilammy/msvc-dev-cmd` with `arch: amd64_arm64`; no `nasm` needed — `clang-cl` is verified with `Get-Command clang-cl` and installed via `llvm` only if missing); run `python3 scripts/build.py --target windows-arm64` from that prompt.

## Upstream tracking and releases

- [`.github/workflows/check-upstream.yml`](.github/workflows/check-upstream.yml) runs daily (and on `workflow_dispatch`), checks the latest release tag on `aws/aws-lc` and latest tag on `P-H-C/phc-winner-argon2`, resolves the exact peeled commit SHA, updates `versions.json` (resetting the packaging revision to `1` on a new AWS-LC tag, or incrementing it on an Argon2-only bump), and opens a PR.
  - Note: PRs created with the default `GITHUB_TOKEN` do not trigger `pull_request` workflows automatically; add a `PR_TOKEN` repository secret (or close/reopen the PR / dispatch `CI`) to run the matrix before merging.
- [`.github/workflows/release.yml`](.github/workflows/release.yml) runs on pushes to `main`, `v*` tag pushes, and `workflow_dispatch`. On `main`, if `v<version>` from `versions.json` does not yet have a GitHub Release, it automatically builds, audits, smoke-tests, attests, creates the `v<version>` GitHub Release (and tag), and publishes to `https://anoma.ly/release` (`stable`). Use `workflow_dispatch` with `channel=dev` to rehearse on the `dev` channel.
