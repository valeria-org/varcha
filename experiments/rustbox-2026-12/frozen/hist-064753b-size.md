| Use case | Code (.text) | Read-only data (.rodata + .data.rel.ro) | Total |
|---|---:|---:|---:|
| x86 decode | 283,632 | 274,960 | 558,592 |
| x86 decode, format | 436,944 | 288,584 | 725,528 |
| x86 decode, format, encode, info, relocate | 562,784 | 350,864 | 913,648 |
| A64 decode | 174,784 | 47,536 | 222,320 |
| A64 decode, format | 357,856 | 116,632 | 474,488 |
| A64 decode, format, encode, info, relocate | 487,856 | 122,344 | 610,200 |
| Both families, everything | 1,023,776 | 469,768 | 1,493,544 |

Baseline probe: .text 246,931, read-only data 23,492 bytes.
