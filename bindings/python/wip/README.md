# Inactive Python architecture sources

Files in this directory sit outside the `varcha` package and its test discovery directory. They are excluded from the wheel. The active SDK supports x86 in 16-, 32- and 64-bit modes and A64.

The `varcha` directory retains standalone inactive modules. `_abi.py`, `_engine.py` and `exports.py` contain the matching declarations and methods extracted from the shared files. The fragments depend on active types and on native exports absent from the current SDK. The `tests` directory retains the inactive suites and the original mixed cases where their assumptions differ from the active tests.

The [archived examples](examples.md) refer to those interfaces. They are excluded from the active documentation checks.
