# Knights Corner differential check

Follow the [comparison workspace setup](../README.md#reproduce) and use
[valeria-org/iced at eb021de2c929](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33)
in the sibling `iced` directory. From the Varcha root, run

```sh
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features knc-check --bin knc_check
```

[knc_check](src/bin/knc_check.rs) selects the first valid unprefixed VEX or
MVEX example of each of the 255 KNC codes in `DecoderTest64.txt`. It
then compares strict `KNIGHTS_CORNER` decoding with the live iced decoder
using `DecoderOptions::KNC`. The client accepts an alternative path to
that fixture file as its first argument. It never executes inspected bytes.

The mutation groups cover all ModRM bytes with extension-bit combinations,
VEX W and L, MVEX W and V′, source fields, all 256 MVEX control bytes,
SIB bytes and address-size overrides. The four mask-register branches
use a displacement byte in place of ModRM. A separate VSIB sweep crosses
all 32 index registers with R/R′, E, SSS and mask selections for 19 forms.
Counts include repeated byte sequences across these groups.

| Result | Attempts |
|---|---:|
| Accepted and compared as KNC | 3,538,237 |
| Rejected by both decoders | 3,885,784 |
| AVX-512 opmask neighbors outside KNC | 4,136 |
| Total | 7,428,157 |

The last group arises when a mutation changes W or L. The iced option
also recognizes VEX opmask operations requiring AVX-512. The checker
verifies that Varcha rejects these under the KNC profile.

For accepted inputs the checker compares form identity, instruction length,
field locations, registers, memory widths and addresses, displacement,
immediates, branch targets, writemask, eviction hint, conversion, swizzle,
rounding and exception suppression. It re-decodes canonical output with both
libraries. For 6,152 branches Varcha retains an address-size prefix that
iced drops. For 16,640 memory operands Varcha removes a zero displacement.
The checker verifies equivalent bytes by shifting the branch origin or
requesting a minimal displacement in iced. It also checks 3,189,821 typed
rebuilds without address overrides, including every seed. This comparison
covers sampled encodings and operand metadata. It makes no claim about
runtime behavior or the meaning of undocumented selectors.
