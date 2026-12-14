"""Recompute the checked-in medians and validate study inputs and output invariants."""
from collections import Counter
import csv
from pathlib import Path
from statistics import median
from run import require, summarize, validate

DATA = Path(__file__).with_name("results")


def read(name):
    with (DATA / name).open(newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file))


def check(raw, medians, rounds=3, target=30000):
    for row in raw:
        i = int(row["trial"])
        require(i in range(4), f"bad trial {i}")
        require(row["revision"] == ("before" if i in (0, 3) else "after"), "ABBA order")
        n = int(row["units"])
        require(0 <= int(row["available"]) <= n, "availability")
        require(n > 0 and int(row["passes"]) == (target + n - 1) // n, "passes")
        ns = int(row["elapsed_ns"]) / int(row["total"])
        require(abs(ns - float(row["ns_per_unit"])) <= 5.01e-7, "elapsed time")
        require(int(row["thread_cycles"]) > 0, "missing counter")
        require(row["kind"] == ("native" if row["stage"].startswith("va_") else "rust"), "kind")
    expected = [{k: str(v) for k, v in row.items()} for row in summarize(validate(raw, rounds))]
    require(expected == medians, "summary does not match raw samples")


def check_dispatch():
    widths = dict(address16=981, arithmetic16=511, branch16=344, compiler16=197,
                  address32=981, arithmetic32=511, branch32=344, compiler32=258)
    wide = dict(mixed=282, backend=103117, cpp=79790, holdout=120891)
    rows = read("amd64/dispatch.csv")
    common = ["Full", "Compact", "Expand", "Summary", "Iced"]
    expected = set()
    for step in "jkl":
        for names, extra, trials in [
            (widths, ["Frozen", "Prior", "IcedReuse"], 8 if step == "l" else 6),
            (wide, ["Archived", "Yaxpeax"], 21 if step == "l" else 14)
        ]:
            for stream in names:
                for engine in common + extra:
                    for side in ["id", "record"]:
                        expected.update((step, stream, engine, side, i) for i in range(trials))
    for row in rows:
        stream = row["stream"]
        key = (row["step"], stream, row["engine"], row["consumer"], int(row["trial"]))
        require(key in expected, f"extra dispatch sample {key}")
        expected.remove(key)
        units = int(row["units"])
        mode = stream[-2:] if stream in widths else "64"
        require(row["mode"] == mode and units == (widths | wide)[stream], "dispatch units")
        target = 65536 if stream in widths else 131072
        require(int(row["passes"]) == (target + units - 1) // units, "dispatch denominator")
        require(0 < float(row["ns"]) < float("inf"), "dispatch sample")
    require(not expected, f"missing {len(expected)} dispatch samples")
    print(f"Verified {len(rows)} dispatch samples")


def check_amd64():
    check_dispatch()
    raw = read("amd64/samples.csv")
    summaries = read("amd64/summary.csv")
    require(len(raw) == 6292 and len(summaries) == 572, "incomplete AMD64 trials")
    for step in "defg":
        trials = [dict(r, kind="rust") for r in raw if r["step"] == step]
        med = [dict(r) for r in summaries if r["step"] == step]
        require(len(med) == 143, f"missing stage in {step}")
        for row in med:
            del row["step"]
        check(trials, med, 2 if step == "d" else 3, 18000 if step == "d" else 30000)

    extra = 0
    for name, step in [("alignment", "h"), ("projection", "l")]:
        trials = read(f"amd64/{name}-samples.csv")
        require(len(trials) == 1716 and all(r["step"] == step for r in trials), name)
        med = read(f"amd64/{name}-summary.csv")
        for row in med:
            require(row.pop("step") == step, name)
        check([dict(r, kind="rust") for r in trials], med)
        extra += len(trials)

    reference_count = sum(check_references(path) for path in [
        "amd64/references.csv", "amd64/merged-references.csv"
    ])
    print(f"Verified {len(raw)+extra} AMD64 stage and {reference_count} reference samples")


def check_references(path):
    references = read(path)
    streams = dict(mixed=282, backend=103117, cpp=79790, holdout=120891)
    engines = ["Archived", "Full", "Compact", "Expand", "Summary", "Iced", "Yaxpeax"]
    expected = {(s, c, e) for s in streams for c in ["record", "id"] for e in engines}
    for row in references:
        key = (row["stream"], row["consumer"], row["engine"])
        require(key in expected, f"unexpected or duplicate reference {key}")
        expected.remove(key)
        count = streams[row["stream"]]
        require(int(row["passes"]) == (131072 + count - 1) // count, "passes")
        times = [float(row[f"sample{i}_ns"]) for i in range(21)]
        require(all(0 < t < float("inf") for t in times), "reference timing")
        for field, value in [("min", min(times)), ("median", median(times)), ("max", max(times))]:
            require(f"{value:.2f}" == row[f"{field}_ns"], f"wrong {field} for {key}")
    require(not expected, f"missing references {expected}")
    return len(references) * 21


def main():
    check_amd64()
    raw = read("samples.csv")
    require(len(raw) == 1668, "incomplete direct comparison")
    check(raw, read("summary.csv"))
    trials = read("transitions.csv")
    summaries = read("transition-summary.csv")
    pairs = {"base-a", "a-b", "b-c"}
    require({r["pair"] for r in trials} == pairs == {r["pair"] for r in summaries}, "pairs")
    for pair in pairs:
        rows = [r for r in trials if r["pair"] == pair]
        med = [dict(r) for r in summaries if r["pair"] == pair]
        for row in med:
            del row["pair"]
        check(rows, med)
    info = {r["key"]: r["value"] for r in read("run.csv")}
    builds = {r["revision"]: r for r in read("builds.csv")}
    for label, rev in [("before", "base2"), ("after", "c")]:
        require(info[label] == builds[rev]["source"], "source mismatch")
        require(info[label + "_rust"] == builds[rev]["binary"], "binary mismatch")
    fallback = Counter()
    for row in read("fallbacks.csv"):
        fallback[row["revision"], row["stream"]] += int(row["count"])
    for rev in "abc":
        counts = [fallback[rev, s] for s in ["mixed", "backend", "cpp"]]
        require(counts == ([3, 1209, 2021] if rev == "c" else [6, 5236, 8866]), "fallback totals")
    print(f"Verified {len(raw)} direct and {len(trials)} intermediate samples")


if __name__ == "__main__":
    main()
