# Shared evidence and validation record

Moved from the root STATUS.md on 14 December 2026. The [release ledger](../STATUS.md) records gate status. This page keeps the detailed evidence as written by the earlier run.

## Coverage, streams and retention

The [coverage ledgers](README.md) track 430 profile and family rows. These include scoped fixture sets, opcode inventories and documented gaps. Their denominators overlap. The [Arm A-profile inventory](../backends/arm/INVENTORY.md) identifies 4,349 A64 instruction records plus 292 aliases. Full native coverage remains open. The facade and bindings expose 17 named presets. A preset describes a configuration and does not certify complete coverage.

[Runtime decoder selection](../benchmarks/native/README.md) accepts both supported families through one borrowed Rust view. With both enabled the decoder, view and optional view slot each occupy 48 bytes on x64. A batch of 64 slots takes 3,072 bytes. An inlining change reduced the initial batch medians by 27.7–41.4% in seven streams. On those inputs, callback visits cost within 2.4% of typed x86 visits and 3.8–5.4% more than typed A64 visits.

The [checked seek comparison](../benchmarks/seek/README.md) measured 65.18 → 6.63 ns per AMD64 instruction and 35.83 → 11.13 ns per A64 instruction on two repeated streams. The Rust decoder stayed at 112 bytes. Linking both compact and expanded readers into the measurement program added 17,920 bytes to the executable.

The [detached Rust snapshot](../benchmarks/snapshots/README.md) retains the encoded span, checkpoint and profile without an allocator. Saving an expanded record took 10.96 ns on an AMD64 loop and 10.53 ns on A64. Reopening the span by decoding it again cost 0.8–2.9% more in the same comparison. The shared parity tests compare compact and expanded snapshots across every named preset.

The optional comparison programs use separate reference checkouts and pinned crates. No production crate links to those implementations or loads their tables. The Windows and [Linux](../cmake/LINUX.md) SDKs and wheels contain the same Rust engine. The GNU/Linux wheels use `linux_x86_64` and `linux_aarch64` tags and require a compatible glibc. Package validation checks the CPU in the shared library and every ELF object in the static archive. Both Linux SDKs include the same C and C++17 consumer tests.

## Validation record

Release checks use `tools/verify.py`. It compiles the isolated operation features on both supported families, verifies the Cargo graph for each target and the SDK, rejects work-in-progress features, checks public header names and [Rust and C declarations](../tools/check_rust_abi.py), builds documentation for all Rust libraries with warnings denied, checks hosted and freestanding builds, and links a client without an allocator.

The release check through structural JMPABS decoding, the SME transfer catalog and stream diagnostics passed 991 tests with all features, 572 without defaults, 44 with isolated backends and 179 optional checks including four preset stream tests. The freestanding applications linked at 1,316,656 bytes for x86-64 and 1,378,496 bytes for AArch64. The [source archive check](../tools/package_source.py) used an empty Cargo home to build the supported targets, six Rust documentation examples and the C library.

The ABI 5 packages passed shared C and static C++17 consumer tests on Windows x64 and in offline Debian 12 x86-64 and AArch64 guests. The AArch64 guest used QEMU software emulation. The installed wheels passed 377 tests on CPython 3.11 on all three platforms and CPython 3.12 on Windows. Each of the four Python runs included a separate comparison over 34,854 instructions across 28 configurations. Each run checked 31,502 x86 field records and diagnostics for 1,830 x86 and 2,118 A64 failures. The [ABI check](../tools/check_native_abi.py) covered 224 functions, 95 records and 741 fields. The [Linux validation tests](../tools/check_linux_packages.py) rejected 20 incorrect configurations or package mutations per platform. See [SDK build instructions](../README.md#reproduce-the-checks).

The [preset identity comparison](PRESETS.md) uses independently chosen words and reports 780,923 input and preset combinations. It compares scan and expanded results, including errors, and pins the public form code, modifiers, mnemonic, instruction boundaries and availability. Its digests track changes between builds. They do not establish silicon behavior.

[Feature names and reserved positions](PRESETS.md#feature-names-and-reserved-positions) are checked separately from preset identities. Rust, C, C++17 and Python share a ledger of 314 named feature bits and 198 reserved positions. The [XABORT flow change](PRESETS.md#xabort-flow-correction) affected 73 rows. Restoring just that field in a comparison reproduced every prior x86 identity hash.

The [processor profile check](PRESETS.md#named-processor-profiles) covers 1,165,356 inputs across nine CPUs and three modes. Both Ryzen profiles accept shorter encodings than XED for the same 88 branches with an operand-size prefix. All 36 truncated inputs use the short UD0 dialect. Rust checks these profiles at another 8,554,185 split positions.

The [Rust stream check](PRESETS.md#streaming-at-every-split) tests all 4,437,058 splits of the independent profile inputs, both final and non-final. The full visitor, compact visitor and summary scanner agreed on progress and errors for each split, including 3,408,859 requests for more input. Separate builds use decoding alone and enable all operation features.

[Stream diagnostics](../README.md#inspecting-a-failed-read) report the failing checkpoint and optional evidence through Rust, C, C++17 and Python. [A64 layout tests](../crates/disasm/tests/mops_layout.rs) reject direct control transfers into a MOPS main stage or epilogue after placement, including when a branch expands. Data references remain valid. Indirect branch destinations are outside the static check.

The [detached assembly API](../bindings/README.md) lets native and Python callers rebuild validated instructions without retaining source mappings. The C boundary shares the checked A64 constructor for byte-free field queries and formatting. Python x86 semantic queries can inspect detached targets outside the displacement range at IP zero. Callers can supply `ip=` for the physical layout in `x86_details`.

A [shared regression matrix](../consumers/examples/parity.psv) covers 507 cases across all 17 named presets. The Rust, C, C++17 and Python clients compare the complete input, canonical encoding, form ID, advance, flow, availability, modifiers, explicit operands, effects, default text and semantic span boundaries. A separate [stream comparison](../tools/check_batches.py) checks partial input, batch decoding, summaries and renderings. These checks measure API consistency.

**ABI 6 requires matching native clients and wheels.** Rebuild and reinstall when upgrading from ABI 1–5. ABI 5 removed the WIP exports. ABI 6 renames `va_profile.extensions_hi` to `extensions_1`, `va_extension_hi_at` to `va_extension_1_at`, the A64 record fields `feature`, `streaming_feature` and `va_arm_fp_controls.extension` to `options`, `streaming_options` and `extensions`, and the `option` and `extension` fields of `va_arm_mops_form`, `va_x86_padlock_info` and `va_x86_d3now_info` to `options` and `extensions`. It adds an `ftz` byte to `va_x86_mxcsr`, which grows from 4 to 5 bytes; no other layout changes. The 40-byte profile carries `options`, `extensions`, `extensions_1` and `extensions_2`.

### GNU/Linux packages on rustbox

On 15 December 2026 the [Linux packages](../cmake/LINUX.md) were rebuilt on rustbox from the frozen 0.1 tree: `cb78719`, the API freeze at `5905e5a`, plus `5c57eff`, which changes only links in a shipped evidence page (see below). The host is the same as for the first rustbox run on 14 December at `5dd9fa2`: Ubuntu 26.04 on x86-64 (Linux 7.0, Intel Core Ultra 7 265, glibc 2.43) with rustc and Cargo 1.100.1, GCC 15.2, GNU ld 2.46, `aarch64-linux-gnu-gcc` 15.2 with the Ubuntu arm64 glibc 2.43 cross libraries, CMake 4.2.3, Ninja 1.13.2, Python 3.14.4 and QEMU 10.2.1 in user mode. The commands below ran on the efficiency cores. Both Cargo builds used `--frozen` and `CARGO_INCREMENTAL=0`, without rustflags from Cargo configuration files.

| Command | Result |
|---|---|
| `python3 -B tools/package_linux.py` | Pass. The x86-64 shared C and static C++17 clients passed. The wheel, installed into an isolated environment, passed 435 Python tests. The ABI check covered 302 functions, 119 records and 920 fields. The stream comparison checked 34,854 instructions across 28 configurations, 31,502 x86 field records and the diagnostics of 1,830 x86 and 2,118 A64 failures |
| `python3 -I -B tools/package_linux.py --check dist/linux` | Pass, with the same results from the copied artifacts |
| `python3 -B tools/package_linux.py --cross-gnu` | Pass for what the host can run. The AArch64 SDK and wheel were cross-built. The C example, linked once to the shared and once to the static library, passed under `qemu-aarch64 -L /usr/aarch64-linux-gnu` |
| `python3 -I -B tools/check_linux_packages.py` | Pass. Each SDK rejected all 21 negative controls |

| Artifact | Bytes | SHA-256 |
|---|---|---|
| `dist/linux/varcha-0.1.0-x64-linux-gnu.zip` | 10,469,271 | `d1d7656d328cc3e0ea538b4cbd540b58fa08a62fe4c52bdca597b2d3332f34d8` |
| `dist/linux/varcha-0.1.0-py3-none-linux_x86_64.whl` | 1,665,523 | `86345d8905395d2dab484042f21b282aea4b1765dc045d31afed39f130672156` |
| `dist/linux-arm64/varcha-0.1.0-arm64-linux-gnu.zip` | 10,281,801 | `2a357a3a1ab0cb9582c100d3c95d6ef2080397141660bc804f1f9a49bba5ae11` |
| `dist/linux-arm64/varcha-0.1.0-py3-none-linux_aarch64.whl` | 1,651,770 | `d59caff084d1433bb2de4f8523db9dbe7c6668c5ae68745cf201649f8ab8ef70` |

Both shared libraries depend only on `libc.so.6` and `libgcc_s.so.1`, plus the loader on x86-64. Their newest required glibc version is 2.34. The AArch64 `libvarcha.so` is an AArch64 ELF64 shared object. All 494 members of `libvarcha.a` are AArch64 relocatable objects. The cross-configured C consumer found the extracted SDK through `find_package(Varcha CONFIG REQUIRED)`. Under QEMU each AArch64 C executable checked 507 parity rows and 512 profile bit positions. With `LD_DEBUG=libs`, the shared client loaded `libvarcha.so` from the extracted SDK. The AArch64 wheel carries the `py3-none-linux_aarch64` tag, a valid `RECORD`, no Python dependencies and the SDK's library. Its binding sources match the checkout.

`tools/verify.py`, which builds with an empty Cargo home and without incremental compilation, linked the freestanding consumer at 1,895,768 bytes for `aarch64-unknown-none` and 1,760,200 bytes for `x86_64-unknown-none`. At `5dd9fa2` it measured 1,841,560 and 1,712,184 bytes.

What changed since the run at `5dd9fa2`:

- **A packaging regression, fixed in `5c57eff`.** At `cb78719` both builds stopped in `tools/check_package_docs.py` with "unresolved local file links". `e510211` (A3, merged at `053dc81`) linked the shipped `coverage/x86-ultra7-265.md` to `tools/check_mxcsr.rs`, `backends/x86/tests/fp_state.rs` and `backends/x86/EFFECTS.md`. No SDK or wheel contains these files. The Linux record was last made at `5dd9fa2`, before that merge. `5c57eff` names the three by their source-archive paths, as `backends/x86/FLAGS.md` does for its unshipped tests. The SDK and wheel contents are unchanged. The Windows build runs the same check, so it needs `5c57eff` too.
- Python tests, 433 to 435: `ed2836c` (the C5 printing round's `va_arm_inst_format`) and `84dac55` (B3, A64 literal loads beyond 1 MiB) each add one.
- ABI check, 301 to 302 functions: `va_arm_inst_format` (`ed2836c`). 919 to 920 fields: the `ftz` byte of `va_x86_mxcsr` (`d279058`). The E1 renames of ABI 6 changed names, not counts. The stream comparison's figures did not move.
- The SDK ZIPs grew by 269,128 bytes (x86-64) and 267,786 bytes (AArch64), the wheels by 72,097 and 73,964. The libraries carry the code of the rounds merged since. The [footprint record](../benchmarks/footprint/README.md#rustbox-frozen-01-tree-15-december-2026) attributes the growth by round.
- The static archive holds 494 objects instead of 493. The toolchain and `Cargo.lock` are unchanged, so the extra object is one more code-generation unit of a Varcha crate; rustc sets their number from the crate's size.

Three problems were fixed before the first run.

- The package check omitted `LICENSE`, which CMake has installed in the SDK since the license was added. Every Linux build stopped at "unexpected SDK contents".
- Ubuntu's Python has no `ensurepip` without `python3-venv`. The script now creates the environment without pip and installs the wheel with the interpreter's own pip through `pip --python`.
- The user Cargo configuration on this host enables incremental builds, wraps rustc with sccache and links x86-64 through clang and mold. Incremental release builds slow the decoder. The mold link also made the x86-64 library require `GLIBC_2.39`. The script now sets `CARGO_INCREMENTAL=0` and ignores configuration rustflags unless `RUSTFLAGS` is set. The configured clang linker driver still applies.

Still to run. The first two need software this host lacks, `g++-aarch64-linux-gnu` and an AArch64 Python. Installing either is a download that has not been approved, so both stay blocked here.

- The AArch64 C++17 client. The host has `aarch64-linux-gnu-gcc` but not `aarch64-linux-gnu-g++` or the arm64 libstdc++ headers, so `--cross-gnu` built only the C example. Installing `g++-aarch64-linux-gnu` lets it build and run the shipped examples project.
- The AArch64 wheel at run time. Installing it, the Python tests, the ABI check and the stream comparison need Python on AArch64. Run `python3 -I tools/package_linux.py --check dist/linux-arm64` on an AArch64 GNU/Linux machine. That also runs both clients natively.
- A run on a glibc older than 2.43. The libraries require 2.34, but no older runtime was tested.
- The Windows SDK and wheel, on the Windows machine.

### Varcha 0.2.0 (ABI 10, all 10 targets) packages on rustbox — 23 December 2026

Packaging scripts and docs were updated from the frozen 0.1 two-backend preview to **Varcha 0.2.0 / ABI 10 / all 10 active targets (`1..=10`)**: `bindings/python/build_wheel.py` (added all 9 newer `.py` modules for 19 binding files, updated ABI 10 docstring and summary), `tools/package_source.py` (removed obsolete disabled-backend exclusions, expanded tracked suffix/filename allowlist, preserved `RUSTUP_TOOLCHAIN` and `CARGO_INCREMENTAL=0` in `/tmp` verification), `tools/package_windows.py` (added `RUSTFLAGS=""` default and `CARGO_INCREMENTAL=0`), `tools/check_batches.py` (expanded from `{X86, ARM}` to all 10 targets with exact `MAX_EVIDENCE` bounds from `crates/disasm/src/diagnostic.rs`), `cmake/SDK.md` (10 targets, 100 presets, 890 parity rows, 2,560 profile bits, ABI 10 `634`/`244`/`1,799`) and `cmake/LINUX.md`.

Verified on `rustbox` (Ubuntu 26.04 x86-64, Linux 7.0, glibc 2.43, `rustc 1.100.1 (20ddd0171 2026-11-25)`, GCC/G++ 15.2.0, `aarch64-linux-gnu-gcc`/`g++` 15.2.0 with `libstdc++-15-dev-arm64-cross`, CMake 4.2.3, Ninja 1.13.2, QEMU 10.2.1, Python 3.14.4 plus uv CPython 3.11.16 and 3.12.14) with `RUSTUP_TOOLCHAIN=1.100.1 CARGO_INCREMENTAL=0 taskset -c 8-19`:

| Command | Result |
|---|---|
| `python3 -I -B tools/package_source.py` | Pass. Packed 2,233 active files (`3,252` local markdown links). Verified offline with empty `CARGO_HOME`: `coverage.py`, `check_rust_abi.py` (`634` functions, `244` records, `1,799` fields; rejected 8 mutations), `cargo fmt --check`, `cargo check --workspace --all-targets --all-features`, 9 integration test suites (`51` passed, `1` ignored), `tour` example, `parity` (`2` passed), `README.md` doctests (`7` passed) and `cargo build --release -p varcha-c` |
| `python3 -B tools/package_linux.py` | Pass. `check_package_docs.py --bindings` matched 2 SDK headers and 19 Python binding files (`16` SDK links, `9` wheel links). `shared_c` (`2.41` s) and `static_cpp` (`1.25` s) passed. Isolated venv wheel install (`pip --no-index --no-deps`): ABI `10`, `625` Python tests (`4.800` s), `check_native_abi.py` (`634`/`244`/`1,799`), and `check_batches.py` across all 10 targets (`119` profiles, `57,994` rounds, `99,196` instructions, `242,864` renderings, `9,961` symbolic references, `31,502` x86 field rows, failure diagnostics on every target: X86 `1,830`, ARM `3,990`, MIPS `2,928`, POWER `1,456`, EVM `638`, LUA `1,118`, CPYTHON `988`, WASM `1,894`, CIL `1,726`, RISCV `806`) |
| `python3 -I -B tools/package_linux.py --check dist/linux` | Pass. Re-verified copied artifacts: `shared_c` (`1.94` s), `static_cpp` (`1.29` s), `625` Python tests (`6.784` s), ABI `10`, and `check_batches.py` |
| `python3 -I -B tools/check_wheel.py` (Python 3.14.4, 3.11.16, 3.12.14) | Pass on all three interpreters: unpacked site-free wheel passed `625` tests (`6.548` s / `7.872` s / `7.397` s), `check_native_abi.py` (`634`/`244`/`1,799`) and `check_batches.py` |
| `python3 -B tools/package_linux.py --cross-gnu` | Pass. Cross-built AArch64 SDK and wheel; `shared_c` (`23.62` s) and **`static_cpp` (`13.25` s)** both compiled with `aarch64-linux-gnu-gcc`/`g++` 15.2.0 and passed under `qemu-aarch64 10.2.1` |
| `python3 -I -B tools/check_linux_packages.py` | Pass. Both `x86_64` and `aarch64` rejected all `21` negative controls |

| Artifact | Bytes | SHA-256 |
|---|---|---|
| `varcha-0.2.0-source.zip` | 9,749,275 | `dd5314e71410d9d6183ff21c0c615fbbc51ac62a645893cc55dd57c3e17386ac` |
| `dist/linux/varcha-0.2.0-x64-linux-gnu.zip` | 14,675,289 | `df87036c6960e04df91c85e8002ba2694b478eca4820b187d34d71655fb2e6ec` |
| `dist/linux/varcha-0.2.0-py3-none-linux_x86_64.whl` | 3,283,600 | `400b0105a2a946c00b367a8f3eaecd61345bc1a988161fc9cd1d0e9b8f017852` |
| `dist/linux-arm64/varcha-0.2.0-arm64-linux-gnu.zip` | 14,271,956 | `db7377103092bcfdf3b7320b97d6da3a5c0f2c6f1cfe421235620645c0dde0c3` |
| `dist/linux-arm64/varcha-0.2.0-py3-none-linux_aarch64.whl` | 3,239,921 | `ef81d794f5f2b55ac37fc2bb5d07a193c346ff9da03fea9ec7effdb1cddd403e` |

Both `libvarcha.so` binaries depend only on `libc.so.6` and `libgcc_s.so.1` (plus `ld-linux-x86-64.so.2` on x86-64) with newest required glibc symbol version `2.34`. `readelf -p .comment` confirms `rustc version 1.100.1 (20ddd0171 2026-11-25)` and `GCC 15.2.0` (plus `clang version 23.1.0git` in the AArch64 artifact). Static archives contain `478` ELF64 relocatable objects (`x86_64`) and `577` (`aarch64`). Copies of the built artifacts and logs are kept locally in `target/e3-dist-0.2.0/`.

Still requiring another host:
- Native Windows x64 MSVC run of `python tools/package_windows.py`.
- Native AArch64 Python runtime test of `dist/linux-arm64` (`python3 -I tools/package_linux.py --check dist/linux-arm64`).
- Testing on a glibc older than 2.43 (minimum required symbol version is 2.34).

## Release work recorded by the earlier run

1. **Inventory and correctness.** Pin an independent form inventory for each promised profile and fill in valid, invalid, unavailable and incomplete cases. Preserve reviewed ID mappings across releases. Broaden differential checks, including independent assembly and invalid inputs. Resolve known differences explicitly.
2. **Effects and printing.** Complete implicit register, memory, conditional and stack effects. Treat missing effects as unknown unless the family documents them. Both active backends expose semantic spans and inline address resolution. Finish classifying residual syntax, dialect-specific spellings and alias controls. Extend processor rules as evidence becomes available.
3. **Construction and movement.** The [layout API](../README.md#moving-code) now reports emitted parts and address fields, resolves explicit external symbols, preserves A64 MOPS groups and supports opt-in range expansion on x86 and A64. Widening is the default. Source and output checks include wrapped intervals on narrow address spaces. The [iced relocation comparison](../backends/x86/BLOCKS.md) matched 116 layouts byte for byte and verified 47 pointer targets across seven layouts with different pointer placement. Four more fixtures require an explicit change to IP width. Ten API examples are accounted for separately. A64 page associations bind a label and signed addend to an adjacent pair. Further work includes extending mnemonic selection beyond the current x86 scalar and vector catalogs, additional immediate alternatives, additional native branch expansions and relocation kinds.
4. **Delivery.** Stabilize the Rust API, header layouts and binding ownership contracts. Extend bindings for additional target-specific constructors, fixups and metadata. Test additional OS/architecture pairs, set licensing and publication policy and validate clean install artifacts. Current SDK and wheel builds target Windows x64, GNU/Linux x86-64 and GNU/Linux AArch64.
5. **Performance.** Follow the [architecture and performance milestones](../PERFORMANCE.md) throughout implementation, before stabilizing APIs. Compact per-target records, shared specialized scanning, deferred analysis and independent before-and-after performance and coverage checks are release work for both supported families. See [measurements](../benchmarks/README.md).
