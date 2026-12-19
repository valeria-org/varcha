#!/bin/bash
# Windows cross-check from a Linux host: cargo clippy with warnings denied for
# x86_64-pc-windows-msvc and x86_64-pc-windows-gnu, the whole workspace (the
# C binding included), all targets, with all features and without default
# features, once per toolchain. Each toolchain needs both Windows standard
# libraries (rustup target add x86_64-pc-windows-msvc x86_64-pc-windows-gnu).
#
# Usage: bash tools/windows-check.sh LOG_DIR [TOOLCHAIN...]
#   (default toolchains: 1.100.1, 1.99.0 and the minimum supported 1.97.1)
# Environment: VARCHA_CPUS, a CPU list for taskset (optional).
# Writes LOG_DIR/win-TOOLCHAIN-TARGET-{all,nodef}.log and appends one line per
# run to LOG_DIR/summary.txt. Exit status 0 only if every run passes.
set -u
L=${1:?usage: windows-check.sh LOG_DIR [TOOLCHAIN...]}
shift
[ $# -gt 0 ] || set -- 1.100.1 1.99.0 1.97.1
cd "$(dirname "$0")/.." || exit 1
mkdir -p "$L"
export CARGO_INCREMENTAL=0
unset RUSTUP_TOOLCHAIN
if [ -n "${VARCHA_CPUS:-}" ]; then PIN="taskset -c $VARCHA_CPUS"; else PIN=""; fi
fail=0
for tc in "$@"; do
    for tg in x86_64-pc-windows-msvc x86_64-pc-windows-gnu; do
        for kind in all nodef; do
            if [ $kind = all ]; then f=--all-features; else f=--no-default-features; fi
            name=win-$tc-$tg-$kind
            s=$(date +%s)
            CARGO_TARGET_DIR=target/win-$tc $PIN cargo +$tc clippy --offline --workspace $f --all-targets --target $tg -- -D warnings > "$L/$name.log" 2>&1
            rc=$?
            echo "$name rc=$rc $(( $(date +%s) - s ))s" >> "$L/summary.txt"
            [ $rc -eq 0 ] || fail=1
        done
    done
done
exit $fail
