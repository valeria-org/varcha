# Armv8.1-M Mainline instruction examples

[Arm DDI0553B.v, C2.4](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=531) lists individual instructions and aliases. The [fixture](tests/fixtures/mainline.txt) uses the decimal section suffix as its first column. It supplies **577 distinct encodings across all 493 sections**. Some sections cover multiple instructions. These examples establish one or more successful readings per section. They leave additional operand combinations, optional features, exception behavior and constrained encodings to separate tests.

## How to reproduce

Install the Varcha wheel and put LLVM MC 21.1.0 on PATH. From the repository root run

```text
python -I tools/check_mainline.py
```

The [checker](../../tools/check_mainline.py) assembles the UAL examples for both `thumbv8.1m.main` and `thumbebv8.1m.main`. It uses integer and floating-point MVE, FP64, FP16, DSP, Security, PACBTI and CDE on CP0. The examples on CP1 keep the general coprocessor layout. The input also includes five additional instructions to finish IT, VPT and VPST groups. Each group starts at address zero with empty state.

- LLVM disassembles the little-endian inputs. Varcha checks both instruction byte orders against those readings. The comparison resolves PC-relative addresses and normalizes whitespace, one floating-point literal, ISB and ESB spellings. For single-register PUSH and POP it checks the preferred spelling against the original assembly and the explicit spelling against LLVM disassembly. The checker expects LLVM's diagnostic for the ESB hint it assembled.
- Both orders must consume the expected number of bytes and instructions, reproduce each encoding via exact replay and checked encoding, and remain stable on normalization. Every interior split of each leading instruction must report more data or truncated input according to finality, without advancing.
- A block with the original address must reproduce each group. TBB and TBH need external table context for relocation. Both examples must report that missing context when moved.

Related coverage includes the [short Thumb atlas](THUMB16.md), [wide scalar arithmetic](THUMB_WIDE.md), [MVE](MVE.md), [loops](LOOPS.md), [coprocessor transfers](MCP.md), [custom operations](CDE.md), [status registers](STATUS32.md) and [FP context](MSTATE.md).
