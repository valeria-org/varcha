#!/bin/bash
# Pinned, high-priority benchmark runner for rustbox.
# Usage: run.sh LABEL CORE -- COMMAND...
# Waits until the 1-minute load average is below $MAXLOAD (default 16: the
# mishegos campaign keeps the E-cores busy), records load and frequency,
# then runs COMMAND at nice -20 pinned to CORE. Output goes to $OUT/LABEL.txt.
set -u
LABEL=$1; CORE=$2; shift 3
OUT=${OUT:-/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/bench/out}
MAXLOAD=${MAXLOAD:-16}
mkdir -p "$OUT"
waited=0
while :; do
    load=$(cut -d' ' -f1 /proc/loadavg)
    if awk -v l="$load" -v m="$MAXLOAD" 'BEGIN{exit !(l < m)}'; then break; fi
    sleep 20; waited=$((waited + 20))
    if [ $waited -ge 3600 ]; then echo "gave up waiting (load $load)" >&2; break; fi
done
{
    echo "# label=$LABEL core=$CORE start=$(date -Is) load_before=$(cat /proc/loadavg) waited=${waited}s"
    echo "# mhz_core=$(cat /sys/devices/system/cpu/cpu$CORE/cpufreq/scaling_cur_freq 2>/dev/null)"
    echo "# cmd=$*"
} > "$OUT/$LABEL.txt"
sudo -n nice -n -20 sudo -n -u "$USER" env "PATH=$PATH" "HOME=$HOME" taskset -c "$CORE" "$@" >> "$OUT/$LABEL.txt" 2>&1
rc=$?
echo "# end=$(date -Is) rc=$rc load_after=$(cat /proc/loadavg)" >> "$OUT/$LABEL.txt"
exit $rc
