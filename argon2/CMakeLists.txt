cmake_minimum_required(VERSION 3.16)
if(POLICY CMP0091)
  cmake_policy(SET CMP0091 NEW)
endif()

project(anomaly_argon2 C)

set(ARGON2_SRC_DIR "" CACHE PATH "Path to P-H-C/phc-winner-argon2 checkout")
set(ARGON2_GEN_INCLUDE_DIR "" CACHE PATH "Path to generated prefixed argon2.h directory")
if(NOT ARGON2_SRC_DIR OR NOT EXISTS "${ARGON2_SRC_DIR}/src/argon2.c")
  message(FATAL_ERROR "ARGON2_SRC_DIR must point to phc-winner-argon2")
endif()
if(NOT ARGON2_GEN_INCLUDE_DIR OR NOT EXISTS "${ARGON2_GEN_INCLUDE_DIR}/argon2.h")
  message(FATAL_ERROR "ARGON2_GEN_INCLUDE_DIR must contain the generated argon2.h")
endif()

set(ARGON2_SOURCES
  "${ARGON2_SRC_DIR}/src/argon2.c"
  "${ARGON2_SRC_DIR}/src/core.c"
  "${ARGON2_SRC_DIR}/src/blake2/blake2b.c"
  "${ARGON2_SRC_DIR}/src/thread.c"
  "${ARGON2_SRC_DIR}/src/encoding.c"
)

# Use SSE2-only opt.c on x86_64 (baseline x86-64, no -march=native); ref.c
# elsewhere. This covers: x86_64 musl (opt.c, SSE2 is baseline on x86_64) and
# aarch64/arm64 musl + windows-arm64 (ARM64) targets (ref.c, portable C).
# CMAKE_SYSTEM_PROCESSOR is pinned by scripts/build.py for the musl and
# windows-arm64 targets so this selection is deterministic when cross-built.
set(_argon2_arch "${CMAKE_SYSTEM_PROCESSOR}")
if(CMAKE_OSX_ARCHITECTURES)
  list(GET CMAKE_OSX_ARCHITECTURES 0 _argon2_arch)
endif()
if(_argon2_arch MATCHES "^(x86_64|AMD64|amd64)$")
  list(APPEND ARGON2_SOURCES "${ARGON2_SRC_DIR}/src/opt.c")
elseif(_argon2_arch MATCHES "^(aarch64|arm64|ARM64)$")
  list(APPEND ARGON2_SOURCES "${ARGON2_SRC_DIR}/src/ref.c")
else()
  list(APPEND ARGON2_SOURCES "${ARGON2_SRC_DIR}/src/ref.c")
endif()

add_library(anomaly_argon2 STATIC ${ARGON2_SOURCES})
set_target_properties(anomaly_argon2 PROPERTIES
  POSITION_INDEPENDENT_CODE ON
  C_VISIBILITY_PRESET hidden
  OUTPUT_NAME anomaly_argon2
)

target_include_directories(anomaly_argon2 PRIVATE
  "${ARGON2_GEN_INCLUDE_DIR}"
  "${CMAKE_CURRENT_SOURCE_DIR}"
  "${ARGON2_SRC_DIR}/src"
)

if(MSVC)
  target_compile_options(anomaly_argon2 PRIVATE
    /O2 /W3 /FI "${CMAKE_CURRENT_SOURCE_DIR}/anomaly_argon2_internal_prefix.h"
  )
  target_compile_definitions(anomaly_argon2 PRIVATE _CRT_SECURE_NO_WARNINGS)
else()
  target_compile_options(anomaly_argon2 PRIVATE
    -O3 -Wall -ffunction-sections -fdata-sections
    -include "${CMAKE_CURRENT_SOURCE_DIR}/anomaly_argon2_internal_prefix.h"
  )
  if(NOT ANDROID)
    target_compile_options(anomaly_argon2 PRIVATE -pthread)
  endif()
endif()
