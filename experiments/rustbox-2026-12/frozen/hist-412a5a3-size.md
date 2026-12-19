| Use case | Code (.text) | Read-only data (.rodata + .data.rel.ro) | Total |
|---|---:|---:|---:|
| x86 decode | 282,832 | 275,472 | 558,304 |
| x86 decode, format | 437,024 | 289,176 | 726,200 |
| x86 decode, format, encode, info, relocate | 574,080 | 436,080 | 1,010,160 |
| A64 decode | 174,784 | 47,536 | 222,320 |
| A64 decode, format | 357,856 | 116,632 | 474,488 |
| A64 decode, format, encode, info, relocate | 490,480 | 122,520 | 613,000 |
| Both families, everything | 1,032,880 | 554,960 | 1,587,840 |

Baseline probe: .text 246,931, read-only data 23,492 bytes.
