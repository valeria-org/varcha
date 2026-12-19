| Use case | Code (.text) | Read-only data (.rodata + .data.rel.ro) | Total |
|---|---:|---:|---:|
| x86 decode | 288,080 | 275,624 | 563,704 |
| x86 decode, format | 442,432 | 289,328 | 731,760 |
| x86 decode, format, encode, info, relocate | 586,736 | 436,376 | 1,023,112 |
| A64 decode | 174,784 | 47,536 | 222,320 |
| A64 decode, format | 357,856 | 116,632 | 474,488 |
| A64 decode, format, encode, info, relocate | 490,480 | 122,520 | 613,000 |
| Both families, everything | 1,045,568 | 555,264 | 1,600,832 |

Baseline probe: .text 246,931, read-only data 23,492 bytes.
