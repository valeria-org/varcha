#!/bin/bash
# Pinned benchmark runner: one timed command on one core, with its context.
#
# Usage: OUT=DIR bash benchmarks/gates/run.sh LABEL CORE -- COMMAND...
#
# Waits until the one-minute load average is below MAXLOAD (default 4; on a
# shared host other jobs may keep it higher), then runs COMMAND pinned to CORE
# and writes its output to $OUT/LABEL.txt, after a header with the load, the
# core's frequency and the command. With passwordless sudo the command runs at
# nice -20; otherwise at normal priority, which the header records. sudo
# resets the environment: pass variables through `env` inside COMMAND.
set -u
LABEL=$1; CORE=$2; shift 3
: "${OUT:?set OUT to the output folder}"
MAXLOAD=${MAXLOAD:-4}
mkdir -p "$OUT"
waited=0
while :; do
    load=$(cut -d' ' -f1 /proc/loadavg)
    awk -v l="$load" -v m="$MAXLOAD" 'BEGIN{exit !(l < m)}' && break
    sleep 20; waited=$((waited + 20))
    if [ $waited -ge 3600 ]; then echo "gave up waiting (load $load)" >&2; break; fi
done
if sudo -n true 2>/dev/null; then prio=nice-20; else prio=normal; fi
{
    echo "# label=$LABEL core=$CORE start=$(date -Is) load_before=$(cat /proc/loadavg) waited=${waited}s priority=$prio"
    echo "# mhz_core=$(cat /sys/devices/system/cpu/cpu$CORE/cpufreq/scaling_cur_freq 2>/dev/null)"
    echo "# cmd=$*"
} > "$OUT/$LABEL.txt"
if [ $prio = nice-20 ]; then
    sudo -n nice -n -20 sudo -n -u "$USER" env "PATH=$PATH" "HOME=$HOME" taskset -c "$CORE" "$@" >> "$OUT/$LABEL.txt" 2>&1
else
    taskset -c "$CORE" "$@" >> "$OUT/$LABEL.txt" 2>&1
fi
rc=$?
echo "# end=$(date -Is) rc=$rc load_after=$(cat /proc/loadavg)" >> "$OUT/$LABEL.txt"
exit $rc
