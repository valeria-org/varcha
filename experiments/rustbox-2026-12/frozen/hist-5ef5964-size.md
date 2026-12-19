| Use case | Code (.text) | Read-only data (.rodata + .data.rel.ro) | Total |
|---|---:|---:|---:|
| x86 decode | 283,632 | 274,960 | 558,592 |
| x86 decode, format | 436,944 | 288,584 | 725,528 |
| x86 decode, format, encode, info, relocate | 562,784 | 350,864 | 913,648 |
| A64 decode | 174,784 | 47,536 | 222,320 |
| A64 decode, format | 279,136 | 108,664 | 387,800 |
| A64 decode, format, encode, info, relocate | 406,528 | 113,632 | 520,160 |
| Both families, everything | 942,896 | 461,056 | 1,403,952 |

Baseline probe: .text 246,931, read-only data 23,492 bytes.
