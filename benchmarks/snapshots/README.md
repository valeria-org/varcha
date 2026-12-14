# Retaining an instruction without the input buffer

An expanded `Decoded` borrows its bytes. `snapshot()` copies the original profile, incoming checkpoint and up to 15 bytes into a self-contained Rust value. `CompactStream::try_snapshot` can also retain a span directly from the summary reader. `Snapshot::view` decodes again. Prefer a borrowed compact view when many subsequent operations need the operands and the source can stay alive.

## Cost on two short streams

Medians in ns per instruction on an i5-9600KF, Windows x64, rustc 1.100.1, release profile, `targets,alloc`. Each row has 16 samples per revision with alternating launch order, a separate warm-up process and 128 passes over 1,024 instructions per sample. These short repeated sequences isolate retention and reuse. They give no estimate of throughput on unfamiliar code or other machines.

| Operation | AMD64 boxed | AMD64 inline | A64 boxed | A64 inline |
|---|---:|---:|---:|---:|
| Save an already decoded record | 34.243 | 10.958 | 31.929 | 10.532 |
| Reopen a retained record | 79.513 | 80.127 | 54.016 | 55.559 |
| Decode, retain and drop | 127.893 | 81.042 | 94.687 | 54.095 |
| Compact scan, retain and drop | — | 19.284 | — | 24.404 |

Saving into a preallocated vector excludes dropping its previous contents. The combined operations include destruction. Reopening cost 0.8% more on AMD64 and 2.9% more on A64 in this run. Both revisions decode the retained bytes on every reopen. No hardware counters were collected.

Both snapshots occupy 88 bytes on this host. The 16-byte boxed slice descriptor became 15 inline bytes and a length byte. Each former snapshot also owned one heap allocation with a one-to-fifteen byte payload. Inline snapshots require no allocation or destructor. Compact borrowed views still occupy 48 bytes.

With the same three operations linked into both programs, Windows PE virtual `.text` was 478,056 → 477,976 bytes and `.rdata` was 205,286 → 205,230. The compiler's `.seh_stackalloc` directive for the inlined main loop changed from 1,416 to 1,432 bytes. The iterator used to collect initial decodes reserved 1,704 bytes in both builds. These local reservations exclude callees. Adding the new scan loop to the timed inline executable pulled in compact readers and raised file size from 696,832 to 719,360 bytes. The comparison includes stricter profile validation at decoder creation.

## Reproduce

Run `python -I -B benchmarks/snapshots/compare.py` to check [the samples](times.csv) and recover the table. Use `--baseline PATH --current PATH --csv NEW.csv` for a new comparison with a prior checkout using boxed snapshots and matching backends. The [harness](bench.rs) checks each restored instruction and origin against the expanded reader. The inline run also checks every compact save against the expanded save. The [parity tests](../../crates/disasm/tests/parity.rs) exercise this on the shared multi-profile corpus. For equal-operation size checks, omit `--cfg inline_snapshot` for both builds and pass `--emit=asm,link` to rustc.

Each stream repeats eight instructions 128 times. The SHA-256 digests of the full inputs are

- AMD64 `2b5baab480bdf95beefef343fda0802ca8afc4c9cbcf08c20aceb43fa80f5db9`
- A64 `e9d1ad4967971326cf2ccd3909fa2c66cc66dd74e645f56de81689673ea5e24d`
