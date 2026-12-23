# Varcha RISC-V

The RISC-V backend (`varcha-riscv`, `Target::Riscv = 10`) provides `#![no_std]`, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]` decoding, formatting, side-effect queries, encoding, instruction selection, PC-relative pair construction, and label-aware block assembly for `RV32` and `RV64`. It has zero heap allocations, zero third-party dependencies, and zero generated tables.

Covered extensions: base `RV32I` / `RV64I`, `M`, `A`, `F`, `D`, `Q`, `C`, `Zicsr`, `Zifencei`, `Zca`, `Zcf`, `Zcd`, `Zcb`, `Zba`, `Zbb`, `Zbc`, `Zbs`, `Zicond`, `Zawrs`, `Zfh`, `Zfa`, `Zbkb`, `Zbkc`, `Zbkx`, `Zknd`, `Zkne`, `Zknh`, `Zksed`, `Zksh`, and privileged instructions.

See the append-only [`FORMS.psv`](FORMS.psv) identity lock and the [`coverage/riscv.psv`](../../coverage/riscv.psv) ledger.

## Profiles and presets

Modes `32` and `64` are supported (`Profile::mode`). On `RV32`, `Profile::next_ip` wraps modulo `2^32` and `decode`, `encode`, and `exact` return `Error::Range` when `ip > u32::MAX`. Instruction addresses require 2-byte alignment, tightening to 4-byte alignment when `opt::STRICT` is set and no compressed extension (`C`, `ZCA`, `ZCF`, `ZCD`, or `ZCB`) is enabled.

The facade defines four named presets in [`crates/disasm/src/profiles.rs`](../../crates/disasm/src/profiles.rs):

| Preset | Constant | Mode | Extensions |
|---|---|---:|---|
| `rv32i` | `varcha_riscv::RV32I` | `32` | None (base `RV32I`) |
| `rv32gc` | `varcha_riscv::RV32` | `32` | `ext::GC` (`M \| A \| F \| D \| ZICSR \| ZIFENCEI \| C`) |
| `rv64i` | `varcha_riscv::RV64I` | `64` | None (base `RV64I`) |
| `rv64gc` | `varcha_riscv::RV64` / `DEFAULT` | `64` | `ext::GC` |

To enable all implemented extensions, use `ext::MASK` (`(1 << 28) - 1`) on `RV32`, or `ext::MASK & !ext::ZCF` on `RV64` (`Zcf` is RV32-only).

### Option and extension masks

`varcha_riscv::opt` (`Profile::options`):

| Constant | Bit | Name | Meaning |
|---|---:|---|---|
| `opt::STRICT` | `1 << 0` | `"strict"` | Reject instructions whose extension is absent from `Profile::extensions` with `Error::Profile` instead of decoding with `available = false`. |
| `opt::NO_ALIASES` | `1 << 1` | `"no-aliases"` | Emit canonical base/compressed mnemonics, architectural `xN`/`fN` register names, and numeric hex CSR numbers. |

`opt::DEFAULT` is `0` and `opt::MASK` is `STRICT | NO_ALIASES`.

`varcha_riscv::ext` (`Profile::extensions`) defines bits `0..=27`: `M`, `A`, `F`, `D`, `Q`, `C`, `ZICSR`, `ZIFENCEI`, `ZCA`, `ZCF`, `ZCD`, `ZCB`, `ZBA`, `ZBB`, `ZBC`, `ZBS`, `ZICOND`, `ZAWRS`, `ZFH`, `ZFA`, `ZBKB`, `ZBKC`, `ZBKX`, `ZKND`, `ZKNE`, `ZKNH`, `ZKSED`, `ZKSH` (plus group masks `G`, `GC`, `DEFAULT = GC`, and `MASK = (1 << 28) - 1`). Both `extensions_1` and `extensions_2` must be `0`.

`check_profile(profile)` validates the profile independently of input bytes: non-RISC-V targets return `Error::Unsupported`, and invalid modes or unknown extension/option bits return `Error::Profile`.

## Registers and CSRs

- Integer registers `x0..x31` use IDs `0..=31` (`REG_X0..=REG_X31`, with ABI aliases `REG_ZERO`, `REG_RA`, `REG_SP`, ..., `REG_T6`).
- Floating-point registers `f0..f31` use IDs `32..=63` (`REG_F0..=REG_F31`, with ABI aliases `REG_FT0..=REG_FT11`).
- In `varcha_core::Memory`, `base` always holds the architectural GPR ID `0..=31` (including `0` for `x0`/`zero`).
- `reg_name(reg, abi)` returns ABI names (`zero`, `ra`, `sp`, ..., `fa0`) when `abi` is `true`, or architectural names (`x0`..`x31`, `f0`..`f31`) otherwise.
- `csr_name(csr)` returns standard names for well-known 12-bit CSRs, including the seven RV32-only `*h` high CSRs: `0x310` (`mstatush`), `0x31a` (`menvcfgh`), `0xb80` (`mcycleh`), `0xb82` (`minstreth`), `0xc80` (`cycleh`), `0xc81` (`timeh`), and `0xc82` (`instreth`). In `RV64` mode, the formatter keeps those seven high CSRs numeric (hex) rather than printing their RV32-only names.

## Decoding, compact views, and 32-byte `Inst`

`decode(profile, bytes, ip, state, final_input)` decodes one 16-bit compressed instruction (when the low halfword satisfies `lo & 3 != 3`) or 32-bit instruction. Encodings with `lo & 0x1c == 0x1c` return `Error::Unsupported`. Incomplete inputs return `Error::NeedMore` when `final_input` is `false` and `Error::Truncated` when `true`. Under default options, structurally valid instructions missing their extension decode with `available = false`; `opt::STRICT` returns `Error::Profile`.

Instruction modifier bits in `Instruction::modifiers`: `MOD_AQ` (`1 << 0`), `MOD_RL` (`1 << 1`), `MOD_RM_PRESENT` (`1 << 2`), 3-bit FP rounding mode at `MOD_RM_SHIFT = 3` (`MOD_RM_MASK`), `MOD_COMPRESSED` (`1 << 6`), and 4-bit `fence` `fm` mode at `MOD_FENCE_FM_SHIFT = 7` (`MOD_FENCE_FM_MASK`).

- **`CompactDecoder`**: `new`, `profile`, `scan`, `read`, and `decode_inst`.
- **`CompactInstruction<'a>`** (32 bytes, borrowed): exposes `profile`, `bytes`, `ip`, `len`, `is_empty`, `word`, `code`, `flow`, `is_available`, `modifiers`, `opcode_offset`, `mnemonic`, `operands`, `summary`, `expand`, and `to_inst`.
- **`Inst`** (32 bytes, owned, no borrow): stores `ip`, `extensions`, `word`, `options`, `code`, `mode`, `len`, `flow`, and `available`. Detached/constructed records created via `Inst::from_instruction` with empty `bytes` report `len() == 0` while `advance()` remains `2` or `4`. Methods include `from_instruction`, `next_ip`, `operand_count`, `operand`, `operands`, `rd`, `raw_rs1`, `raw_rs2`, `raw_rs3`, `csr`, `imm`, `to_bits`, `from_bits` (validates every field and rejects reserved bits), `to_instruction`, and `expand`.
- **Direct helpers**: `format_inst`, `encode_inst` (rejects `!is_available()` with `Error::Profile`), `effects_inst`, facade `varcha::RiscvInstText` (`fmt::Display`), and facade `varcha::riscv_effects(&inst) -> riscv::Effect`.

## Formatting

Default formatting emits ABI register names, named CSRs (except RV32-only `*h` high CSRs in `RV64` mode), and standard pseudo/alias forms (`nop`, `mv`, `li`, `j`, `jr`, `ret`, `beqz`, `bnez`, `neg`, `not`, `seqz`, `snez`, `fmv.*`, `fabs.*`, `fneg.*`, `csrr`, `csrw`, etc.). Setting `opt::NO_ALIASES` or `printing::Options::no_aliases` emits canonical base/compressed mnemonics, `xN`/`fN` names, and numeric hex CSRs.

Notable formatting rules:

- **Widening `fcvt.*` rounding modes**: for `fcvt.s.h`, `fcvt.d.h`, `fcvt.d.s`, `fcvt.d.w`, `fcvt.d.wu`, `fcvt.q.d`, `fcvt.q.s`, `fcvt.q.w`, `fcvt.q.wu`, `fcvt.q.l`, and `fcvt.q.lu`, an omitted rounding mode defaults to `rne` (`0`), so `rm == 0` is omitted and `rm == 7` emits explicit `, dyn`. Other FP instructions omit `rm == 7` and emit `rm < 5`.
- **Zero-shift compressed HINTs**: under `NO_ALIASES` / `no_aliases`, `c.slli`, `c.srli`, and `c.srai` with shift amount `0` format as `c.slli64`, `c.srli64`, and `c.srai64`.
- **`fli.*` immediates**: render with the standard Zfa table strings (`-1.0`, `min`, `0.5`, `inf`, `nan`, etc.).

## Selection, pseudo-pairs, `exact`, and form lock

- `encode(inst, ip, out)` and `exact(inst)` validate profile, alignment, RV32 IP bounds, and round-trip decoding back to the same form and operands. `exact` refreshes derived fields and detaches `bytes`.
- `select(profile, ip, mnemonic, args)` matches case-insensitive ASCII mnemonics, explicit `c.*` forms, and standard pseudo-instructions, choosing the shortest valid encoding enabled by `profile` (auto-compressing when `C`, `Zca`, `Zcf`, `Zcd`, or `Zcb` allow).
- `auipc_addi(profile, ip, rd, target)` emits an 8-byte `auipc rd, hi20; addi rd, rd, lo12` pair; `auipc_jalr(profile, ip, rd, temp, target)` emits `auipc temp, hi20; jalr rd, temp, lo12` (for `call`, pass `rd = temp = REG_RA`; for `tail`, pass `rd = REG_ZERO, temp = REG_T1`). On `RV64`, offsets outside signed 32-bit reach (`[-0x8000_0800, 0x7fff_f7ff]`) return `Error::Range`.
- [`FORMS.psv`](FORMS.psv) is the append-only `(profile, form, bytes, mnemonic)` lock containing **712** rows (**326** `RV32` + **386** `RV64`) covering all **407** `Form` variants. [`tests/form_identity.rs`](tests/form_identity.rs) verifies every row under `opt::STRICT`; set `VARCHA_LOCK_APPEND=1` when adding new forms.

## Block layout

`varcha::riscv::Assembler` aliases `BlockAssembler` specialized to `Target::Riscv` ([`crates/disasm/src/riscv_asm.rs`](../../crates/disasm/src/riscv_asm.rs)), providing `exact`, `reference`, `select`/`select_at`, `auipc_addi`, `auipc_jalr`, `auipc_label`, `auipc_addi_label`, `auipc_jalr_label`, ALU/load/store helpers, `c_j`, `c_jal`, `c_beqz`, `c_bnez`, `beq`/`bne`/`blt`/`bge`/`bltu`/`bgeu`, `jal`/`j`/`jr`/`jalr`, `nop`, `ret`, `ecall`, and `ebreak`.

Layout rules ([`crates/disasm/src/layout/riscv_branch.rs`](../../crates/disasm/src/layout/riscv_branch.rs)):

- **Compressed widening (`BranchPolicy::Widen`)**: widens `c.j` -> `jal zero`, `c.jal` -> `jal ra`, `c.beqz` -> `beq rs1, zero`, and `c.bnez` -> `bne rs1, zero` (failing with `Error::Range` under `BranchPolicy::Exact`).
- **Direct conditional expansion (`BranchPolicy::Direct` or `Indirect`)**: expands out-of-range `beq`, `bne`, `blt`, `bge`, `bltu`, and `bgeu` (including widened `c.beqz`/`c.bnez`) into an 8-byte inverted branch skipping a 32-bit `jal zero, target` (`Expansion::ConditionalDirect`).
- **PC-relative `auipc` validation**: moving a bare decoded `auipc` (`old_ip != new_ip` without a label reference in slot `1`) fails with `Error::Context`. A label-bound `addi`/`jalr` lo12 instruction must immediately follow a matching `auipc` in the same block at `ip - 4` targeting the same register and label, or validation fails with `Error::Context`.

## Bindings (C ABI 10, C++17, Python)

### C ABI 10

[`bindings/c/include/varcha.h`](../../bindings/c/include/varcha.h) exposes `VA_RISCV = 10`, four records (`va_riscv_effect`, `va_riscv_fields`, `va_riscv_inst`, `va_riscv_header`), and 18 functions: `va_riscv_select`, `va_riscv_auipc_addi`, `va_riscv_auipc_jalr`, `va_riscv_reg_name`, `va_riscv_csr_name`, `va_riscv_effects`, `va_riscv_decode`, `va_riscv_inst_{header,fields,operands,mnemonic,expand,pack,to_bits,from_bits,effects,format,encode}`.

```c
va_name pname = {0};
va_profile rp = {0};
va_preset_at(VA_RISCV, 3, &pname, &rp); /* "rv64gc" */
const uint8_t code[] = {0x93, 0x00, 0x10, 0x00, 0x01, 0x00}; /* addi ra, zero, 1; c.nop */
va_cursor cur = {0};
cur.ip = 0x1000;
va_riscv_inst rows[2];
size_t written = 0, needed = 0;
va_riscv_decode(rp, code, sizeof(code), 1, &cur, rows, sizeof(rows[0]), 2, &written, &needed);

va_riscv_fields fields = {0};
va_riscv_effect eff = {0};
va_riscv_inst_fields(&rows[0], &fields);
va_riscv_inst_effects(&rows[0], &eff);
uint64_t bits[4] = {0};
va_riscv_inst_to_bits(&rows[0], bits);
```

### C++17

[`bindings/cpp/include/varcha.hpp`](../../bindings/cpp/include/varcha.hpp) exposes `varcha::riscv_inst`, `varcha::riscv_header`, `decoder::decode_riscv`, `varcha::riscv::{select,auipc_addi,auipc_jalr,reg_name,csr_name,effects,header,fields,operands,mnemonic,expand,pack,to_bits,from_bits,inst_effects,format,encode}`, and `varcha::riscv::assembler`.

```cpp
varcha::profile rp{};
varcha::named_profile(VA_RISCV, "rv64gc", rp);
varcha::bytes code{0x93, 0x00, 0x10, 0x00};
varcha::decoder dec(rp, code, 0x1000);
std::vector<varcha::riscv_inst> rows;
dec.decode_riscv(rows, 4);

std::string text;
varcha::riscv::format(rows[0], text);
va_riscv_effect eff{};
varcha::riscv::inst_effects(rows[0], eff);

varcha::instruction p0, p1;
varcha::riscv::auipc_addi(rp, 0x1000, 10, 0x12345, p0, p1);
```

### Python

[`bindings/python/varcha/_riscv.py`](../../bindings/python/varcha/_riscv.py) exports `RiscvInst`, `RiscvFields`, `RiscvEffect`, `RiscvAssembler`, `riscv_select`, `riscv_auipc_addi`, `riscv_auipc_jalr`, `riscv_reg_name`, `riscv_csr_name`, and `riscv_effects`, alongside `Decoder.decode_riscv`.

```python
import varcha as v

rv64 = v.Profile.named(v.Target.RISCV, "rv64gc")
stream = bytes.fromhex("930010000100")
rows = v.Decoder(rv64, stream, 0x1000).decode_riscv(4)
assert rows[0].fields.rd == 1 and rows[0].effects.gpr_write == 2
assert v.RiscvInst.from_bits(rows[0].to_bits()) == rows[0]
assert v.riscv_reg_name(1, abi_name=True) == "ra"
assert v.riscv_csr_name(0x300) == "mstatus"

asm = v.RiscvAssembler(rv64)
end = v.Label("end")
asm.instruction("addi", v.Operand.reg(10), v.Operand.reg(0), v.Operand.signed(1))
asm.branch("beq", end, v.Operand.reg(10), v.Operand.reg(0))
asm.bind(end)
asm.instruction("nop")
image = asm.assemble(0x1000)
```

## Verification evidence

- **Form-ID lock**: [`tests/form_identity.rs`](tests/form_identity.rs) verifies all **712** `(mode, form)` rows in [`FORMS.psv`](FORMS.psv) under `opt::STRICT`.
- **LLVM differential inventory**: [`tests/llvm_inventory.rs`](tests/llvm_inventory.rs) (`differential_rv32_all_extensions`, `differential_rv64_all_extensions`) assembles, decodes, checks availability, re-encodes, formats both default-alias and `NO_ALIASES` text, and re-assembles against live `/usr/lib/llvm-21/bin/llvm-mc` (`llvm-mc 21.1.8` on this host).
- **QEMU execution**: [`tests/qemu_riscv.rs`](tests/qemu_riscv.rs) builds minimal ELF32 and ELF64 binaries using `select`, `encode`, and `auipc_addi`, and executes them under `/usr/bin/qemu-riscv32` and `/usr/bin/qemu-riscv64` (`10.2.1` on this host).
- **Unit, record, and layout tests**: [`tests/records.rs`](tests/records.rs), [`tests/select.rs`](tests/select.rs), [`crates/disasm/tests/riscv_layout.rs`](../../crates/disasm/tests/riscv_layout.rs), [`bindings/python/tests/test_riscv.py`](../../bindings/python/tests/test_riscv.py), and 20 shared parity rows across the four presets in [`consumers/examples/parity.psv`](../../consumers/examples/parity.psv).
- **Differential fuzzing**: `varcha-fuzz --family rv32|rv64` (see [`fuzz/README.md`](../../fuzz/README.md)) checks `step`, `nonfinal`, `diagnose`, `CompactDecoder`, `NativeDecoder`/`NativeView`/`NativeRecord`, `Inst`, `exact`, `encode`, `stream::check`, LLVM-C `21.1.8` disassembler lengths, and batched `llvm-mc` listing round-trips under `.option norelax` in both default-alias and `no-aliases` modes.
- **Benchmarks**: On `rustbox` (23 December 2026, P-core 3 `nice -20`), `varcha-compact` runs in `7.44–12.84` ns/insn (**0.173–0.209×** `raki`, **0.404×** `riscv-decode`) and `varcha-record+print` runs in `37.27–43.58` ns/insn (**0.432–0.453×** `raki`, **0.09–0.10×** Capstone 6 `iter`, **0.11–0.12×** LLVM-C `21.1.8`). See [`benchmarks/isa/README.md`](../../benchmarks/isa/README.md#pinned-p-core-results-rustbox-23-december-2026).
