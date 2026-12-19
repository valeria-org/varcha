
`varcha-strict` never accepts an input that the default rejects and never gives another length. It rejects 25,074,879 structural records and 383,136 reserved hints (`reservednop`, and PREFETCH and PREFETCHW on their reserved ModRM.reg values) of the default decoding, which is exactly the strict-mode behaviour the documentation describes. The mishegos copies of iced and yaxpeax gave the fuzzer's verdict on every input, and LLVM did as well. Every difference between the mishegos XED worker and the fuzzer's XED is the chip ALL configuration: MPX in 0F 1A and 0F 1B, and the short UD0.

### Categories

Occurrences per worker, summed over the three modes. The categories are defined in [README.md](README.md#mishegos-workers). `fuzzer.*` is the fuzzer's own category for that oracle and `same-as-ORACLE.*` the fuzzer's category for an oracle with the worker's verdict.

