#!/bin/bash
# Fetch the two LLVM MC test trees that the A1 inventory reads, at the pinned
# llvm-project commit, and nothing else: a shallow, partial, sparse fetch of
# one commit. About 28.5 MB before compression (17,392 tree objects and 856
# files). Git checks every object against the commit hash.
#
# Usage: bash tools/fetch-llvm-mc.sh DEST
#   DEST must not exist. Afterwards pass
#     --llvm DEST/llvm/test/MC/X86 --llvm-dis DEST/llvm/test/MC/Disassembler/X86
#   to tools/check_xed_inventory.py (backends/x86/XED-INVENTORY.md), or the
#   same paths to the census and comparison tools that take --llvm.
# The trees are reference data; keep them outside the repository.
set -eu
DEST=${1:?usage: fetch-llvm-mc.sh DEST}
COMMIT=a8d64261bc4d45209be621bd01a4349aa99e50dd
[ ! -e "$DEST" ] || { echo "$DEST exists" >&2; exit 1; }
git init -q "$DEST"
cd "$DEST"
git remote add origin https://github.com/llvm/llvm-project.git
git sparse-checkout set --no-cone /llvm/test/MC/X86/ /llvm/test/MC/Disassembler/X86/
git fetch -q --depth 1 --filter=blob:none origin "$COMMIT"
git -c advice.detachedHead=false checkout -q FETCH_HEAD
[ "$(git rev-parse HEAD)" = "$COMMIT" ] || { echo "HEAD is not $COMMIT" >&2; exit 1; }
x86=$(git ls-files llvm/test/MC/X86 | wc -l)
dis=$(git ls-files llvm/test/MC/Disassembler/X86 | wc -l)
echo "llvm-project $COMMIT: llvm/test/MC/X86 $x86 files, llvm/test/MC/Disassembler/X86 $dis files"
[ "$x86" -eq 666 ] && [ "$dis" -eq 190 ] || { echo "expected 666 and 190 files" >&2; exit 1; }
