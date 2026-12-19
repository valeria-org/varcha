| Use case | Code (.text) | Read-only data (.rodata + .data.rel.ro) | Total |
|---|---:|---:|---:|
| x86 decode | 282,848 | 275,472 | 558,320 |
| x86 decode, format | 437,040 | 289,176 | 726,216 |
| x86 decode, format, encode, info, relocate | 574,048 | 436,080 | 1,010,128 |
| A64 decode | 174,784 | 47,536 | 222,320 |
| A64 decode, format | 357,856 | 116,632 | 474,488 |
| A64 decode, format, encode, info, relocate | 490,480 | 122,520 | 613,000 |
| Both families, everything | 1,032,848 | 554,960 | 1,587,808 |

Baseline probe: .text 246,931, read-only data 23,492 bytes.
