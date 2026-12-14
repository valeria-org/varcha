# Disabled work in progress

The active [release scope](STATUS.md) covers x86 and AArch64. Earlier evidence for other targets is preserved under `wip/INVENTORY.md` and `wip/arm-inventory.md` in the repository. The source archive omits those records and the disabled implementations. The current SDK and wheel do not expose these interfaces.

The [workspace](Cargo.toml) excludes the dormant crates. Rust sections labelled `wip-*` in shared files are inactive, with no corresponding Cargo feature. This also applies to `--workspace --all-features`. Earlier development manifests are stored under `wip/` with the suffix `.toml.wip`. They record the previous feature wiring. The AArch32 and disabled facade test entry points are archived in `backends/arm/tests/wip/` and `crates/disasm/tests/wip/`. The inactive C headers are archived under `bindings/c/wip/`. The active movement tests use x86 and A64. The removed parity rows live in `consumers/wip/parity.psv`. Historical A32 and T32 ledgers live in `coverage/wip/arm.psv`.

Numeric IDs 3 through 9 remain reserved. The public Rust `Target` enum omits the corresponding variants. Archived target declarations and layout rules in `wip/target-ids.patch` preserve the earlier assignments for future development. The patch records the change in reverse and is separate from the active build.
