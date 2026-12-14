# Early 16-bit opcode dialects

The same bytes can identify different instructions on an 8086 and on a later x86. For example, `0F 64 FE` starts with POP CS followed by JE −2 when the early rules are enabled. In a generic 16-bit profile all three bytes form PCMPGTB mm7, mm6. Select the dialect from the origin of the code. A decoder cannot infer that choice from the first byte.

These seven independent rules belong to `Profile::extensions_2`. Select them together with `EARLY_16`, or enable just the required bits. The generic default mask `DEFAULT_EXTENSIONS_2` omits all seven. Supplying any of these bits in 32- or 64-bit mode returns `Error::Profile`.

| Bit | Rust constant | Interpretation in mode 16 |
|---:|---|---|
| 4 | `POP_CS` | 0F alone pops a 16-bit selector into CS. No following byte belongs to this instruction. |
| 5 | `EARLY_SEGMENT` | 8C and 8E use only the low two bits of ModRM.reg, selecting ES, CS, SS or DS. 8E can load CS. |
| 6 | `EARLY_JCC` | 60–6F alias short conditional jumps 70–7F. This includes 62, and 64–67 cease to be prefixes. |
| 7 | `EARLY_RET` | C0 and C1 alias near returns C2 and C3. C8 and C9 alias far returns CA and CB. C0 and C8 consume a 16-bit stack adjustment. |
| 8 | `EARLY_MOV_IMM` | C6 and C7 ignore ModRM.reg. F8 as the ModRM byte selects AL or AX as the destination, even when RTM is enabled. |
| 9 | `EARLY_LOCK` | F1 aliases the F0 LOCK prefix. LOCK is allowed on original primary operations even without a memory destination. |
| 10 | `EARLY_PUSH` | FF /7 is another encoding of the word PUSH FF /6. |

```rust
use varcha_core::{Profile, Target};
use varcha_x86::{EARLY_16, Register, decode_fields, pop, encode};

let profile = Profile::new(Target::X86, 16).with_extensions_2(EARLY_16);
let (first, _) = decode_fields(profile, &[0x0f, 0x64, 0xfe], 0, true).unwrap();
assert_eq!(first.bytes, &[0x0f]);
assert_eq!(first.operands(), [Register::CS.operand()]);
let rebuilt = pop(profile, Register::CS).unwrap();
let mut output = [0; 1];
assert_eq!(encode(&rebuilt, 0, &mut output), Ok(1));
assert_eq!(output, [0x0f]);
```

The example requires the `encode` feature. The `asm` selector also accepts `Mnemonic::Pop` with `Register::CS`. A generic profile continues to treat a lone 0F as incomplete. With `POP_CS`, the early interpretation takes priority even over a configured Cyrix escape. It admits only a word pop. An operand-size override or repeat prefix on this form is rejected. Segment and address overrides follow the existing prefix policy when their bytes are still prefixes.

## LOCK and reserved groups

In `x86-16-early`, `F1 F0 90` is one three-byte instruction. Its prefix span covers two bytes. Diagnostics report an allowed LOCK, checked assembly emits `F0 90` and replay retains both prefixes. In generic 16-bit mode the same stream starts with INT1. The following LOCK NOP is recognized by default, marked unavailable and diagnosed with #UD. The early LOCK rule applies after resolving primary aliases. It excludes later primary assignments, RTM, PAUSE and extended opcode maps. It disables HLE interpretation. Independent operand, addressing, feature and mode checks still apply.

[Shirriff's 8086 die analysis](https://www.righto.com/2023/07/undocumented-8086-instructions.html) identifies the F0 and F1 group decoder outputs and the shared FF /6 and /7 microcode. [8088 single stepping](https://www.os2museum.com/wp/undocumented-8086-opcodes/) corroborates the F1 boundary. [Morse's 8086 description](https://stevemorse.org/8086/8086.pdf#page=105) and [Intel's 80386 compatibility notes](https://css.csail.mit.edu/6.566/2015/readings/i386/s15_06.htm) distinguish the original LOCK rule from later memory-destination restrictions. The [8086 trace collection](https://github.com/SingleStepTests/8086/blob/main/v1/README.md#per-instruction-notes) excludes both prefixes. No bus timing or LOCK pin observation is inferred.

Generic 16-, 32- and 64-bit profiles retain a structural reading of the [unassigned ModRM groups](https://cdrdv2-public.intel.com/929356/334569-093-sdm-vol-2d.pdf#page=176) FF /7 and C6/C7 /1–7 using the corresponding PUSH and immediate MOV fields. C6 F8 and C7 F8 remain XABORT and XBEGIN. These structural readings exclude APX. The available bit is clear and `INVALID_ENCODING` is set. The nominal shape describes the address and immediate bytes to consume. It makes no claim that modern CPUs perform these operations. Strict decoding rejects them. The 1,434 regression inputs compare spans and operands with assigned selectors, all shorter input cuts, strict errors and refusal to encode. Earlier PUSH uses the stack effects for a word operand. The irregular byte operations in FE /2–7 and other undocumented groups remain outside this rule.

## Processor generations

The seven rules describe the 8086 and 8088. The `intel-8086` and `intel-8088` [generation models](GENERATIONS.md) select all of them with the 8086 ceiling. `check_profile` rejects any of these bits together with a ceiling of the 80186 or later, since those processors assign 60–6F, C0, C1, C8 and C9 and trap on 0F. Without a ceiling the rules stay independent switches, as in `x86-16-early`.

Under the 8086 ceiling an alias takes the generation of its canonical operation. `C1` is RET and remains available. Without `EARLY_RET` the same byte starts the 80186 shift by an immediate count, which the ceiling marks unavailable. POP CS is an 8086 form, matching iced's `INTEL8086_ONLY` code. Without `EARLY_JCC`, 64h–67h remain prefixes, and any ceiling below the 80386 marks them unavailable, together with FS, GS and 32-bit operands.

## Fields, edits and relocation

Duplicate opcodes share the ordinary form ID, immediate and address spans, mnemonic, flag dependencies and control-flow classification of their canonical operation. A decoded instruction retains its source bytes. Use same-IP replay through the facade for byte preservation. Checked encoding emits canonical 70–7F, C2/C3/CA/CB and low segment fields. An immediate MOV built from a C6/C7 form uses /0. A fresh register MOV can also select a register-immediate opcode.

The encoder checks for collisions before writing caller storage. Enabling `POP_CS` blocks modern 0F escapes and near Jcc promotion. Enabling `EARLY_JCC` blocks later primary opcodes 60–6F, including automatically emitted 66 and 67 prefixes. It does not reinterpret bytes in immediates or secondary opcode maps. The segment rule rejects FS and GS in segment MOVs. The immediate MOV rule blocks XBEGIN and XABORT, even when constructing from a modern form ID. Short conditional branches still relocate with 16-bit IP wraparound. If a target is out of range and the near form is blocked, the caller must choose a different layout.

## Evidence and limits

[PCjs documents the early opcode assignments](https://www.pcjs.org/documents/manuals/intel/8086/) including POP CS, MOV CS and the repeated segment encodings. [The OS/2 Museum account of 8088 hardware tests](https://www.os2museum.com/wp/undocumented-8086-opcodes/) supplies the conditional jump and return mappings. The [SingleStepTests 8086 v1 hardware notes](https://github.com/SingleStepTests/8086/blob/main/v1/README.md#per-instruction-notes) describe the two-bit segment selector and ignored immediate MOV field. They explicitly omit POP CS from the trace set. The [iced instruction-info fixture](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/InstructionInfo/InstructionInfoTest_16.txt) independently records the one-byte POP CS and its CS write.

The effects record covers explicit operands. POP CS writes CS without changing flags. Its implicit stack read and SP update are outside those operand masks. Neither POP CS nor MOV CS supplies an IP or a flat target. `Flow::Next` describes linear decoding. Changing CS can affect future fetches while already prefetched bytes remain in the queue. No physical fetch address is predicted.

These are selected encoding rules. Other opcode families, the instruction-length limit, address and prefix policies, diagnostics and hardware features follow the selected Varcha profile. The [8086 generation model](GENERATIONS.md) adds the legality of later forms. Neither models cycle timing, queue state, interrupt inhibition or undefined shift results. Without a generation ceiling, individual switches can be combined with later features for analysis.

## Offline verification

Run from the repository root. Tests use static inputs and never execute decoded bytes.

```sh
cargo test --frozen -p varcha-x86 --all-features --test early
cargo run --frozen -p varcha-x86 --example check_info -- ../iced/src/UnitTests/Intel/InstructionInfo
```

[The tests](tests/early.rs) cover all 256 possible following bytes for POP CS, all 4,096 Jcc opcode and displacement pairs, every ModRM byte for 8C, 8E, C6 and C7, all four return aliases, default and strict behavior, scan boundaries, edits and collisions. [The instruction-info comparison](INSTRUCTION-INFO.md) checks the generic truncated escape and the explicit early interpretation of the same 0F byte.
