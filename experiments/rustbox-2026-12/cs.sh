#!/bin/bash
# usage: cs.sh PATTERN [grep opts] -- counts matches per area (excluding target dirs)
pat="$1"; shift
cd /home/claude/projects/varcha-ws/varcha-e1
for area in crates/core crates/layout crates/disasm backends/x86 backends/arm "backends/cil backends/cpython backends/evm backends/lua backends/mips backends/power backends/wasm" bindings/c bindings/cpp bindings/python benchmarks consumers fuzz tools coverage wip; do
  n=$(grep -rEo "$@" --exclude-dir=target --exclude-dir=.git --include='*.rs' --include='*.h' --include='*.hpp' --include='*.py' --include='*.pyi' --include='*.c' --include='*.cpp' --include='*.cc' --include='*.md' --include='*.psv' --include='*.toml' -- "$pat" $area 2>/dev/null | wc -l)
  [ "$n" != 0 ] && printf "  %-40s %s\n" "$(echo $area | cut -c1-40)" "$n"
done
