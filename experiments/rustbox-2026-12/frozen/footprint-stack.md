## Record sizes

| Type | Bytes |
|---|---:|
| `x86::Inst` | 48 |
| `x86::CompactInstruction` | 48 |
| `arm::Inst` | 32 |
| `arm::CompactInstruction` | 40 |
| `NativeRecord` | 56 |
| `NativeView` | 48 |
| `Summary` | 40 |
| `Snapshot` | 88 |
| `Instruction` | 304 |
| `Operand` | 32 |
| `Effects` | 32 |
| `Statement` | 320 |
| `Mapping` | 104 |

## Peak stack per call

Bytes below the caller's frame, beyond an empty call (0 bytes). A known 10,000-byte frame measures 10016.

| Entry point | Peak bytes | Calls | Reached by |
|---|---:|---:|---|
| `arm::CompactDecoder::decode_inst` | 1312 | 88281 | smlall (c1000000) |
| `arm::CompactDecoder::read` | 1296 | 88281 | smlall (c1000000) |
| `arm::Inst::to_instruction` | 2848 | 88281 | smlall (c1000000) |
| `arm::audit::audit` | 1776 | 88281 | smlall (c1000000) |
| `arm::decode` | 2368 | 88281 | smlall (c1000000) |
| `arm::encode` | 2432 | 88281 | smlall (c1000000) |
| `arm::format_inst` | 3576 | 88281 | fcpy (0550c000) |
| `format_into (A64)` | 3288 | 88281 | fcpy (0550c000) |
| `format_into (Fast)` | 2520 | 91027 | 64-bit mov (66c747500200) |
| `format_into (GAS)` | 2520 | 91027 | 64-bit mov (66c747500200) |
| `format_into (Intel)` | 2520 | 91027 | 64-bit mov (66c747500200) |
| `x86::CompactDecoder::decode` | 1824 | 91027 | 64-bit vprefetchnta (c5f81803) |
| `x86::CompactDecoder::decode_inst` | 2624 | 91027 | 16-bit fiadd (de07) |
| `x86::CompactDecoder::summary` | 1952 | 91027 | 64-bit vprefetchnta (c5f81803) |
| `x86::Inst::mnemonic` | 592 | 91027 | 16-bit pshufb (0f3800ca) |
| `x86::Inst::to_instruction` | 1008 | 91027 | 16-bit pshufb (0f3800ca) |
| `x86::InstFormatter::format_bytes (Fast)` | 2840 | 91027 | 64-bit mov (66c747500200) |
| `x86::InstFormatter::format_bytes (GAS)` | 2840 | 91027 | 64-bit mov (66c747500200) |
| `x86::InstFormatter::format_bytes (Intel)` | 2840 | 91027 | 64-bit mov (66c747500200) |
| `x86::analyze (effects)` | 512 | 91027 | 64-bit vprefetchnta (c5f81803) |
| `x86::decode` | 2992 | 91027 | 64-bit vprefetchnta (c5f81803) |
| `x86::encode` | 1408 | 91027 | 64-bit vprefetchnta (c5f81803) |
| `x86::op_info_for` | 7792 | 91027 | 64-bit vprefetchnta (c5f81803) |

| Relocation of a whole stream | Peak bytes | Instructions |
|---|---:|---:|
| `relocate_owned` (mixed) | 5944 | 282 |
| `relocate_owned` (backend) | 5944 | 103117 |
| `relocate_owned` (cpp) | 5944 | 79790 |
| `relocate_owned` (holdout) | 5944 | 120891 |
