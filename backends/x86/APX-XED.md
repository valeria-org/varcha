# Intel XED APX comparison

[The comparison client](../../tools/check_xed.py) reads all 69 tests in
[the pinned Intel XED APX directory](https://github.com/intelxed/xed/tree/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/tests/tests-apx).
It verifies the hashes of the test inputs and expected output in the source
archive. It uses an installed Varcha Python package and its native library.
It never runs XED, shell commands from the archive or sample instructions.

## Stream results

| XED test | Source | Instructions | Bytes |
|---:|---|---:|---:|
| 0 | REX2 MOV | 768 | 3,072 |
| 1 | REX2 LEA | 32,768 | 196,608 |
| 29 | Encoder samples | 4,119 | 29,778 |
| 64 | Conditional test default flags | 16 | 96 |
| **Total** | | **37,671** | **229,554** |

The test matches each XED offset to the actual input bytes. It compares
the instruction boundary, replay, availability and Intel spelling. It
normalizes numeric bases, spacing, unit scales, optional `ptr`, fixed
tile-configuration width, the explicit EVEX hint, condition-code synonyms
and SAL/SHL. Disabling APX preserves every identity and operand while
marking the instruction unavailable.

Canonical encoding preserved 36,834 byte strings. It removed a redundant
zero displacement from one LEA, cleared the operand-size prefix field
when W takes precedence in 830 cases and cleared an ignored W in six.
Each change was decoded again and compared for form, modifiers, operands,
effects and flow. These streams overlap. They do not enumerate all legal
APX encodings or measure performance.

## Profile interpretation

The `_N3` suffix on XED's ISA-set names does not always predict the
`APX_NCI_NDD_NF` requirement in Intel APX revision 7. The synthetic
APX_F-only profile follows the per-instruction CPUID tables. Among the
4,119 examples in test 29, 666 promoted integer examples with ND=NF=0
are unavailable despite lacking the suffix. These include 642 labeled
`APX_F` and eight each for LZCNT, POPCNT and TZCNT. Four stack pairs
bearing the suffix are available. The comparison pins these differences.
See the [ADC table](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=131)
and [POP2 exception table](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=319).
This check concerns a hypothetical feature combination.

## Individual tests

The 65 remaining tests cover 28 short readings, seven verbose readings,
20 encoder requests and ten negative controls. Short readings compare
normalized Intel text. Two W=1 word transfers use the same GPR32 names
as XED. Their [literal listings](FORMAT.md#register-widths) separately
verify that the wide spelling is available. UMONITOR's address width is
visible on the register and the scatter mask is a decorator. For test 9
XED prints `addr32 umonitor r23d` while retaining byte 64 in its encoding.
Varcha prints `fs umonitor r23d`. The [Intel SDM](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=2021)
specifies the segment contribution to the linear address. The checker
verifies FS and the 32-bit R23D address on both the original and canonical bytes.
Verbose
readings compare instruction length and mnemonic. Encoder requests check
the named operation and the expected bytes after decoding and re-encoding.
They do not parse XED's assembly request language. Negative controls
check strict rejection or feature unavailability. Test 8 exercises
[REX2.R4 and CR18](SYSTEM.md). See also the [MSR field ordering](MSR.md)
and [tile memory families](AMX.md).

## Reproduce

Download the [pinned XED source archive](https://codeload.github.com/intelxed/xed/zip/65b44abb914477fa25fbe78f0dcc6abd4d6586f1)
and supply its path to either command. The first uses an installed
wheel. The second builds and tests a new wheel on Windows.

```text
python -I tools/check_xed.py path/to/xed.zip
python tools/package_windows.py --xed path/to/xed.zip
```
