| Use case | Code (.text) | Read-only data (.rodata + .data.rel.ro) | Total |
|---|---:|---:|---:|
| x86 decode | 288,080 | 275,624 | 563,704 |
| x86 decode, format | 492,448 | 344,696 | 837,144 |
| x86 decode, format, encode, info, relocate | 637,072 | 491,744 | 1,128,816 |
| A64 decode | 174,784 | 47,536 | 222,320 |
| A64 decode, format | 357,856 | 116,632 | 474,488 |
| A64 decode, format, encode, info, relocate | 490,480 | 122,520 | 613,000 |
| Both families, everything | 1,095,904 | 610,624 | 1,706,528 |

Baseline probe: .text 246,931, read-only data 23,492 bytes.
