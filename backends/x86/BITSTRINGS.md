# Register-indexed memory bit strings

For `BT`, `BTS`, `BTR` and `BTC` with a memory base and a register index, [`usage`](USAGE.md) reports the nominal memory expression and sets `UNKNOWN_MEMORY`. Once the original index register value is known, [`bit_string_use`](src/bit_string.rs) returns the selected word and bit. This is a separate query. The original operands, flags, encoding and nominal uses stay unchanged.

```rust
use varcha_x86::{bit_string_use, decode_fields, Register, DEFAULT};

let (i, _) = decode_fields(DEFAULT, &[0x0f, 0xab, 0x08], 0, true).unwrap();
// BTS dword ptr [rax], ecx. ECX = -1 selects bit 31 of the preceding dword.
let hit = bit_string_use(&i, 0xffff_ffff).unwrap();
let offset = hit.memory.effective_address(0, |reg, _, _| {
    (reg == Register::RAX).then_some(0x1003)
}).unwrap();
assert_eq!((offset, hit.bit), (0x0fff, 31));
```

Pass the register's raw value as a `u64`. The **operand width** selects the signed low 16, 32 or 64 bits. For a width `w` and signed index `n` the displacement in bytes is `floor(n / w) × (w / 8)`. The bit within that word is `n mod w` in the range `0..w`. Word boundaries are relative to the supplied base, even at unaligned addresses. The returned `MemoryUse` retains the access mode, address width and segment. `effective_address` wraps the adjusted offset at the address width. `virtual_address` then adds the supplied segment base. As with all address queries, supply zero for a flat segment.

Register destinations and immediate offsets have no dynamic word selection and return `Error::Unsupported`. An immediate bit index can already include an assembler adjustment in the encoded displacement. This query does not infer a second adjustment. The returned memory expression describes the architectural operand. It makes no prediction about faults, cache lines or bus transactions. No memory is read.

## Language bindings

Pass the original index bits as an unsigned integer to `va_x86_bit_string_use(&view, index, &word, &bit)`, `instruction::x86_bit_string_use(index, word, bit)` or `Instruction.x86_bit_string_use(index)`. The native calls set both outputs only on success. Python returns a pair. Evaluate the resulting `va_x86_use` or `X86Use` with the same address helpers as a nominal memory event.

```python
import varcha as v
i = v.decode(v.Target.X86, bytes.fromhex("0f ab 08"))
word, bit = i.x86_bit_string_use(0xffffffff)
offset = word.effective_address({v.x86_gpr(0, 64).value: 0x1003})
assert (offset, bit) == (0xfff, 31)
```

## Evidence and checks

* [Intel SDM 090, Volume 2, Table 1-2 and Figure 1-2](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=694) defines the signed register range, byte displacement rounded toward negative infinity and bit within the byte.
* [Unicorn 2.1.4's x86 translator](https://github.com/unicorn-engine/unicorn/blob/2.1.4/qemu/target/i386/translate.c#L7135-L7168) scales the signed quotient by the operand size and masks the low bits for the bit number. It applies the adjustment before [address truncation and segment selection](https://github.com/unicorn-engine/unicorn/blob/2.1.4/qemu/target/i386/translate.c#L543-L597). This is a static source comparison.
* The [independent tests](tests/bit_string.rs) compute the addressed **byte** in 128-bit arithmetic and reconstruct the containing word. They check 17 raw index values on each of 56 mode, width, address and opcode combinations, plus all 65,536 low word patterns on one 16-bit BT. Additional cases include address wrap with FS, relative targets, an explicit LOCK, reversed BP and SI, and an APX register pair. The optional LLVM MC 21.1.0 check assembles the 56 examples and one REX2 example. It verifies the input bytes. No target instruction executes.

```sh
cargo test --frozen -p varcha-x86 --no-default-features --test bit_string
cargo test --frozen -p varcha-x86 --all-features --test bit_string -- --include-ignored
```
