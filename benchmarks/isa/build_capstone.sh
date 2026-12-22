#!/usr/bin/env bash
# Out-of-tree Clang -O3 Ninja build of multi-arch Capstone 6.0.0-Alpha11
# (commit b2bf6327b5) into target/capstone-bench/libcapstone.so.
#
# Usage:
#   ./benchmarks/isa/build_capstone.sh [CAPSTONE_SRC] [OUT_DIR]
#
# Defaults:
#   CAPSTONE_SRC = /home/claude/projects/mishegos/src/worker/capstone/capstone
#   OUT_DIR      = <repo-root>/target/capstone-bench
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CAPSTONE_SRC="${1:-/home/claude/projects/mishegos/src/worker/capstone/capstone}"
OUT_DIR="${2:-${REPO_ROOT}/target/capstone-bench}"
BUILD_DIR="${OUT_DIR}/build"

if [[ ! -f "${CAPSTONE_SRC}/CMakeLists.txt" ]]; then
    echo "error: Capstone source not found at ${CAPSTONE_SRC}" >&2
    exit 1
fi

mkdir -p "${BUILD_DIR}"

cmake -S "${CAPSTONE_SRC}" -B "${BUILD_DIR}" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_C_COMPILER=clang \
    -DCMAKE_C_FLAGS="-O3 -DNDEBUG" \
    -DCAPSTONE_BUILD_SHARED_LIBS=ON \
    -DCAPSTONE_BUILD_STATIC_LIBS=OFF \
    -DCAPSTONE_BUILD_TESTS=OFF \
    -DCAPSTONE_BUILD_LEGACY_TESTS=OFF \
    -DCAPSTONE_BUILD_CSTEST=OFF \
    -DCAPSTONE_BUILD_CSTOOL=OFF \
    -DCAPSTONE_BUILD_DIET=OFF \
    -DCAPSTONE_USE_DEFAULT_ALLOC=ON \
    -DCAPSTONE_ARM_SUPPORT=ON \
    -DCAPSTONE_AARCH64_SUPPORT=ON \
    -DCAPSTONE_MIPS_SUPPORT=ON \
    -DCAPSTONE_X86_SUPPORT=ON \
    -DCAPSTONE_PPC_SUPPORT=ON \
    -DCAPSTONE_EVM_SUPPORT=ON \
    -DCAPSTONE_WASM_SUPPORT=ON \
    -DCAPSTONE_RISCV_SUPPORT=ON

cmake --build "${BUILD_DIR}" --target capstone -j"$(nproc)"
cp -f "${BUILD_DIR}/libcapstone.so" "${OUT_DIR}/libcapstone.so"
echo "built ${OUT_DIR}/libcapstone.so"
