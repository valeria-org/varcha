"""Runs one mishegos mutation mode with the Varcha workers. See README.md.

Pipeline: mishegos -m MODE -s 0 SPEC | mishegos-filter --limit N | zstd.
The filter writes its statistics and the repeated records beside the
compressed records (stats-LABEL.tsv, dups-LABEL.tsv, records-LABEL.tsv.zst).
Every process is pinned with taskset. This process makes itself the child
subreaper, so the mishegos workers, which outlive mishegos by a moment
when the filter closes the pipe, are reaped here. wait4 reports each
process's user and system time together with the descendants it reaped
itself, so the CPU time of mishegos and all its workers is the sum over
every process except the filter and zstd, which are counted separately.

Usage: python3 -I campaign.py --mode sliding --inputs 20000000 --out DIR
       [--spec FILE] [--mishegos DIR] [--filter PATH] [--cpus 8-19]
"""
import argparse
import ctypes
import os
import signal
import subprocess
import sys
import time

PR_SET_CHILD_SUBREAPER = 36
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--mode", required=True, choices=["sliding", "havoc", "structured"])
    p.add_argument("--inputs", type=int, required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--label", default=None)
    p.add_argument("--spec", default=os.path.join(ROOT, "target", "mishegos", "workers.spec"))
    p.add_argument("--mishegos", default=os.environ.get("MISHEGOS"),
                   required="MISHEGOS" not in os.environ,
                   help="mishegos checkout (default: the MISHEGOS environment variable)")
    p.add_argument("--filter", default=os.path.join(ROOT, "target", "release", "mishegos-filter"))
    p.add_argument("--cpus", default="8-19")
    a = p.parse_args()

    # mishegos workers stop through PR_SET_PDEATHSIG(SIGHUP) when mishegos
    # exits. Under nohup SIGHUP is ignored and the workers would wait for
    # ever, so restore the default for every child.
    signal.signal(signal.SIGHUP, signal.SIG_DFL)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
        sys.exit("prctl(PR_SET_CHILD_SUBREAPER) failed")

    label = a.label or a.mode
    os.makedirs(a.out, exist_ok=True)
    stats = os.path.join(a.out, f"stats-{label}.tsv")
    dups = os.path.join(a.out, f"dups-{label}.tsv")
    records = os.path.join(a.out, f"records-{label}.tsv.zst")
    log = open(os.path.join(a.out, f"mishegos-{label}.log"), "wb")
    pin = ["taskset", "-c", a.cpus]

    started = time.time()
    mishegos = subprocess.Popen(
        pin + ["./src/mishegos/mishegos", "-m", a.mode, "-s", "0", a.spec],
        cwd=a.mishegos, stdout=subprocess.PIPE, stderr=log)
    filt = subprocess.Popen(
        pin + [a.filter, "--limit", str(a.inputs), "--stats", stats, "--dups", dups],
        stdin=mishegos.stdout, stdout=subprocess.PIPE)
    out = open(records, "wb")
    zstd = subprocess.Popen(pin + ["zstd", "-q", "-3", "-T2", "-c"], stdin=filt.stdout, stdout=out)
    mishegos.stdout.close()
    filt.stdout.close()
    out.close()

    named = {mishegos.pid: "mishegos", filt.pid: "filter", zstd.pid: "zstd"}
    cpu = {"mishegos": [0.0, 0.0], "workers": [0.0, 0.0], "filter": [0.0, 0.0], "zstd": [0.0, 0.0]}
    status = {}
    reaped = 0
    filter_done = None
    while True:
        try:
            pid, st, ru = os.wait4(-1, 0)
        except ChildProcessError:
            break
        reaped += 1
        who = named.get(pid, "workers")
        cpu[who][0] += ru.ru_utime
        cpu[who][1] += ru.ru_stime
        if pid in named:
            status[who] = st
        if who == "filter":
            filter_done = time.time()
    finished = time.time()
    for proc in (mishegos, filt, zstd):
        proc.returncode = status.get(named[proc.pid], 0)
    log.close()

    total = os.times()
    with open(os.path.join(a.out, f"stats-{label}.tsv")) as f:
        lines = f.read()
    panics = open(os.path.join(a.out, f"mishegos-{label}.log"), "rb").read().count(b"panicked")
    tree = sum(cpu["mishegos"]) + sum(cpu["workers"])
    summary = [
        ("mode", a.mode),
        ("label", label),
        ("cpus", a.cpus),
        ("spec", a.spec),
        ("wall-seconds", f"{(filter_done or finished) - started:.1f}"),
        ("processes-reaped", str(reaped)),
        ("mishegos-cpu-seconds", f"{sum(cpu['mishegos']):.1f}"),
        ("workers-cpu-seconds", f"{sum(cpu['workers']):.1f}"),
        ("mishegos-tree-cpu-hours", f"{tree / 3600:.4f}"),
        ("filter-cpu-seconds", f"{sum(cpu['filter']):.1f}"),
        ("zstd-cpu-seconds", f"{sum(cpu['zstd']):.1f}"),
        ("children-cpu-seconds", f"{total.children_user + total.children_system:.1f}"),
        ("records-bytes", str(os.path.getsize(records))),
        ("worker-panics", str(panics)),
        ("filter-status", str(status.get("filter"))),
    ]
    text = "".join(f"{k}\t{v}\n" for k, v in summary)
    with open(os.path.join(a.out, f"run-{label}.tsv"), "w") as f:
        f.write(text + lines)
    sys.stdout.write(text + lines)


if __name__ == "__main__":
    main()
