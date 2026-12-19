#!/bin/bash
# trybuild.sh NAME : build c4 into target/c4-new, copy to target/varcha-c4-NAME, show sizes vs the NASM build
cd /home/claude/projects/varcha-ws/varcha-a1a4
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=target/c4-new taskset -c 8-19 cargo build --release --offline --manifest-path benchmarks/c4/Cargo.toml 2>&1 | grep -E "^(error|warning)" -A7 | head -30
cp target/c4-new/release/varcha-c4 target/varcha-c4-$1
size target/varcha-c4-nasm target/varcha-c4-$1 | awk '{print $1, $6}'
for b in nasm $1; do nm -C -S target/varcha-c4-$b | grep -E " [tT] varcha_x86::print::" | awk '{print $3, $2, $4}' | sed 's/, varcha_x86::print::Listing>/>/' | sort > /tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/a4n/sym-$b.txt; done
diff /tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/a4n/sym-nasm.txt /tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/a4n/sym-$1.txt && echo "print symbols identical in size"
