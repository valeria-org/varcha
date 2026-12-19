| Use case | Code (.text) | Read-only data (.rodata + .data.rel.ro) | Total |
|---|---:|---:|---:|
| x86 decode | 283,632 | 274,960 | 558,592 |
| x86 decode, format | 436,944 | 288,584 | 725,528 |
| x86 decode, format, encode, info, relocate | 562,784 | 350,864 | 913,648 |
| A64 decode | 174,784 | 47,536 | 222,320 |
| A64 decode, format | 357,856 | 116,624 | 474,480 |
| A64 decode, format, encode, info, relocate | 485,312 | 121,592 | 606,904 |
| Both families, everything | 1,021,328 | 469,016 | 1,490,344 |

Baseline probe: .text 246,931, read-only data 23,492 bytes.
