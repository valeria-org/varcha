| Use case | Code (.text) | Read-only data (.rodata + .data.rel.ro) | Total |
|---|---:|---:|---:|
| x86 decode | 283,632 | 274,960 | 558,592 |
| x86 decode, format | 436,944 | 288,584 | 725,528 |
| x86 decode, format, encode, info, relocate | 565,936 | 351,064 | 917,000 |
| A64 decode | 174,784 | 47,536 | 222,320 |
| A64 decode, format | 357,856 | 116,632 | 474,488 |
| A64 decode, format, encode, info, relocate | 490,480 | 122,520 | 613,000 |
| Both families, everything | 1,026,368 | 469,944 | 1,496,312 |

Baseline probe: .text 246,931, read-only data 23,492 bytes.
