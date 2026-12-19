#!/bin/bash
# Medium check of the e1 worktree: mid.sh LABEL
cd /home/claude/projects/varcha-ws/varcha-e1
L=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/e1/mid-$1
mkdir -p $L; : > $L/summary.txt
export CARGO_INCREMENTAL=0
T="taskset -c 8-19"
run() { name=$1; shift; s=$(date +%s); "$@" > "$L/$name.log" 2>&1; rc=$?; echo "$name rc=$rc $(( $(date +%s)-s ))s" >> "$L/summary.txt"; return $rc; }
echo "commit $(git rev-parse --short HEAD) $(git status --porcelain | wc -l) dirty" >> $L/summary.txt
run fmt cargo fmt --all --check
run rustabi python3 -I tools/check_rust_abi.py
run clippy $T cargo clippy --offline --workspace --all-targets --all-features -- -D warnings
run test $T cargo test --offline --workspace --all-features
run test-nodef $T cargo test --offline -p varcha-core -p varcha-layout -p varcha-x86 -p varcha-arm -p varcha --no-default-features
run cbuild $T cargo build --offline --release -p varcha-c
run c-client sh -c 'clang -std=c11 -O2 -Wall -Wextra -Werror -Ibindings/c/include consumers/examples/client.c -Ltarget/release -lvarcha -Wl,-rpath,$PWD/target/release -o target/c_client && target/c_client consumers/examples/parity.psv consumers/examples/profile-bits.csv'
run cpp-client sh -c 'clang++ -std=c++17 -O2 -Wall -Wextra -Werror -Ibindings/c/include -Ibindings/cpp/include consumers/examples/client.cpp target/release/libvarcha.a -lpthread -ldl -lm -o target/cpp_client && target/cpp_client consumers/examples/parity.psv consumers/examples/profile-bits.csv'
run native-abi env VARCHA_LIBRARY=$PWD/target/release/libvarcha.so PYTHONPATH=bindings/python python3 -B tools/check_native_abi.py bindings/c/include/varcha.h --clang clang
run python sh -c 'cd bindings/python && VARCHA_LIBRARY=$OLDPWD/target/release/libvarcha.so python3 -B -m unittest discover -s tests'
{
  echo "---"
  grep -E "test result" "$L/test.log" "$L/test-nodef.log" | awk '/test result/{p+=$4;f+=$6} END{print "tests passed",p,"failed",f}'
  tail -n 3 "$L/c-client.log" "$L/cpp-client.log" | grep -E "passed|Checked"
  tail -n 1 "$L/native-abi.log"; tail -n 2 "$L/rustabi.log"
  grep -E "^Ran|^OK|FAILED" "$L/python.log"
} >> $L/summary.txt
echo ALLDONE >> $L/summary.txt
