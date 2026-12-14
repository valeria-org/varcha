# mishegos workers and triage

[mishegos](https://github.com/trailofbits/mishegos) is Trail of Bits' differential fuzzer for x86-64 decoders. It feeds the same inputs to every worker library and records each verdict. This directory adds Varcha as a worker. With the triage in the fuzz workspace, it compares Varcha's x86-64 decoder with every mishegos worker. The recorded campaign is in [RESULTS.md](../RESULTS.md#mishegos-campaign-x86-64), and the categories are in [README.md](../README.md#mishegos-workers).

No mishegos file is copied here. The worker includes `worker.h` and `mish_common.h` from a mishegos checkout. mishegos itself and its workers are built in that checkout as its README describes.

## Workers

[varcha.c](varcha.c) builds two workers from one source. Both decode the first instruction of each input at IP 0 through the C ABI ([varcha.h](../../bindings/c/include/varcha.h)), with `va_x86_decode` on the default x86-64 profile.

* `varcha` keeps the default decoding. A complete record is `S_SUCCESS` with its length and the Intel listing of `va_x86_inst_format_with`. The default decoder keeps maximum structural recognition (CONTRACT.md, Operands and effects), so a record that is unavailable or carries `INVALID_LOCK` or `INVALID_ENCODING` is also `S_SUCCESS`. Its text ends in a marker such as ` ;varcha:unavailable,invalid-lock`, so triage can tell it apart. `VA_TRUNCATED` is `S_PARTIAL`. Every other rejection is `S_FAILURE`, with the status name (`invalid`, `unsupported`, `operand`) as text.
* `varcha-strict` adds the `strict-encoding` option (`STRICT_ENCODING`, found by name with `va_option_at`). Strict decoding is opt-in, and this worker exists only to show what it rejects. The product default is unchanged.

## Build

```sh
cd fuzz/mishegos
make MISHEGOS=/path/to/mishegos       # a mishegos checkout with its workers built
cd .. && CARGO_TARGET_DIR=../target cargo build --release --frozen
```

`make` builds `libvarcha.a` with `cargo build --release -p varcha-c` into `target/mishegos/cargo`, with debug assertions and overflow checks as in the fuzzer's release profile, so an arithmetic fault prints a panic on the worker's stderr. Each worker links the static library, so a later rebuild of the repository does not change a running campaign. The outputs are `target/mishegos/varcha.so`, `varcha-strict.so` and `workers.spec`, which lists every worker of the mishegos checkout followed by the two Varcha workers. The cargo command builds `varcha-fuzz` and `mishegos-filter`.

## Run

```sh
python3 -I fuzz/mishegos/campaign.py --mishegos /path/to/mishegos --mode sliding --inputs 100000000 --out target/mishegos/campaign
target/release/varcha-fuzz mishegos --records target/mishegos/campaign/records-sliding.tsv.zst \
    --dups target/mishegos/campaign/dups-sliding.tsv --stats target/mishegos/campaign/stats-sliding.tsv \
    --label sliding --threads 12 --report target/mishegos/campaign/report-sliding \
    --regressions target/mishegos/campaign/regressions
```

[campaign.py](campaign.py) runs `mishegos -m MODE -s 0 workers.spec` in the mishegos checkout, which the Ghidra worker needs as its working directory. Its output goes to `mishegos-filter` and then to `zstd`. Every process is pinned with `taskset -c 8-19` (`--cpus`). `-s 0` keeps every input, so the filter sees and counts all of them. It stops after `--inputs` inputs and closes the pipe, which ends mishegos and its workers. The script is the child subreaper of the pipeline. It reaps every process with `wait4` and records the user and system time of mishegos and all its workers, and separately of the filter and zstd, in `run-MODE.tsv`. A panic message in the worker log is counted there too.

`mishegos-filter` ([source](../src/bin/mishegos-filter.rs)) parses mishegos's raw output. A verdict is a length (`S_SUCCESS`) or a rejection (`S_FAILURE` or `S_PARTIAL`). As in the fuzzer, two rejections agree. For each worker it counts the statuses and the agreements and disagreements with `varcha` (`stats-MODE.tsv`). It writes each input on which some worker disagrees as a tab-separated record: the input in hex and each worker's status, length and escaped text. Records are deduplicated by the input and the workers' verdicts. The verdicts are part of the key because DynamoRIO and Ghidra can read past the input, so the same bytes can get different verdicts. `dups-MODE.tsv` gives the number of occurrences of each repeated record. Disk use is about 28 bytes per record after zstd.

`varcha-fuzz mishegos` ([source](../src/mishegos.rs)) reads the records and runs the fuzzer's single-input checks on every one at IP 0, as `varcha-fuzz case` does: decode differential against iced, LLVM, XED and yaxpeax with the reviewed categories, API consistency, encoding, replay, listing round trips and one stream check in `--stream-every` records. An unexplained fuzzer finding becomes a reproducer in `--regressions`. Then it classifies every worker that disagrees with `varcha` by the rules in [README.md](../README.md#mishegos-workers). Each record counts as many times as it occurred. `--report DIR` receives:

* `summary.md`: CPU time, the filter's per-worker comparison with the category totals and a check that they balance, every worker category with its occurrences, records and sample inputs, the unexplained disagreements and the fuzzer's counters.
* `samples.txt`: full evidence for up to `--samples` sampled records per category, chosen by reservoir sampling within each thread.
* `unexplained.txt`: the evidence for each unexplained signature.
* `categories.tsv`: occurrences, records and sample inputs per category.

The command exits with status 1 if a disagreement or fuzzer finding is unexplained or the counts do not balance. The run options of `varcha-fuzz run` (`--threads`, `--no-asm`, `--xed-lib`, `--llvm-lib`, `--out`) apply.

## Worker versions

The recorded campaign used the mishegos checkout at commit 3880fcb with the workers listed in [RESULTS.md](../RESULTS.md#mishegos-campaign-x86-64). The mishegos XED worker selects chip ALL, which keeps MPX and the short UD0. The fuzzer's XED removes both (README, check 6). Every difference this causes has its own category.
