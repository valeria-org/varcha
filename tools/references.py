"""Optional comparisons. Reads local references and never modifies their checkouts."""
import argparse
import os
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--references", type=Path, default=ROOT.parent,
                        help="Directory containing iced")
    parser.add_argument("--iced-prefixes", action="store_true",
                        help="Check all three x86 modes against the pinned iced prefix matrix")
    parser.add_argument("--iced-relax", action="store_true",
                        help="Check scalar and vector AMD64 memory relocation against the pinned iced block encoder")
    parser.add_argument("--iced-assembler", action="store_true",
                        help="Check all typed Rust assembly methods in the optional comparison workspace")
    parser.add_argument("--llvm", action="store_true", help="Run optional llvm-mc checks")
    parser.add_argument("--llvm-arm23", type=Path, help="LLVM 23 llc executable for newer A64 forms")
    parser.add_argument("--llvm-arm", type=Path, help="Pinned LLVM MC/AArch64 examples for --llvm")
    parser.add_argument("--unicorn-x86", action="store_true",
                        help="Check protected-mode stack accesses with Python Unicorn 2.1.4")
    parser.add_argument("--unicorn-arm", action="store_true",
                        help="Check scalar A64 dependencies with LLVM MC and Python Unicorn 2.1.4")
    parser.add_argument("--aarchmrs", type=Path, help="AARCHMRS Instructions.json for SVE MOVPRFX and A64 feature checks with --llvm")
    parser.add_argument("--llvm-x86", type=Path, help="Pinned LLVM MC/X86 examples for --llvm")
    parser.add_argument("--binutils-i386", type=Path, help="Pinned GNU gas i386 tests for --llvm")
    parser.add_argument("--xed-witnesses", type=Path,
                        help="Also compare x86 selection with the XED inventory witnesses.tsv")
    parser.add_argument("--preset-inputs", type=Path,
                        help="Also test every split in the detailed ISA preset CSV in two builds")
    parser.add_argument("--liblisa", type=Path,
                        help="Also compare flag rules to the pinned semantics.7z with 7-Zip")
    args = parser.parse_args()
    base = args.references.resolve()
    env = dict(os.environ, CARGO_NET_OFFLINE="true",
               VARCHA_ICED_FIXTURES=str(base / "iced/src/UnitTests/Intel"))
    # Isolated MTE and FP guests are standalone checks. See backends/arm/README.md.
    filters = ["--skip", "qemu_mte_addresses", "--skip", "qemu_simd_conversion",
               "--skip", "qemu_simd_arithmetic", "--skip", "qemu_simd_bf16",
               "--skip", "qemu_simd_controls"]
    if args.unicorn_arm and not args.llvm:
        parser.error("--unicorn-arm requires --llvm")
    if not args.unicorn_arm:
        filters.extend(["--skip", "observed_scalar_dependencies", "--skip", "observed_cumulative_flags",
                        "--skip", "observed_load_addresses"])
    if not args.unicorn_x86:
        filters.extend(["--skip", "protected_mode_stack_observations"])
    for path, key, prefix in [
            (args.llvm_arm, "VARCHA_LLVM_AARCH64", "llvm_arm_files_"),
            (args.aarchmrs, "VARCHA_AARCHMRS", "llvm_movprfx"),
            (args.llvm_arm23, "VARCHA_LLVM_ARM23", "llvm_arm23_"),
            (args.llvm_x86, "VARCHA_LLVM_X86", "llvm_x86_files_"),
            (args.binutils_i386, "VARCHA_BINUTILS_I386", "binutils_i386_files_")]:
        if path:
            if not args.llvm:
                parser.error("native instruction fixtures require --llvm")
            env[key] = str(path.resolve(strict=True))
        if key not in env:
            filters.extend(["--skip", prefix])
    if "VARCHA_AARCHMRS" not in env:
        filters.extend(["--skip", "llvm_sve_sharing", "--skip", "llvm_arm23_scalable_profiles",
                        "--skip", "llvm_arm23_a64_profiles"])
    # The complete preset comparison runs in optimized builds and accepts
    # either inventory without requiring LLVM or the guest-based tests.
    filters.extend(["--skip", "independent_preset_streams"])
    if args.preset_inputs:
        env["VARCHA_PRESET_INPUTS"] = str(args.preset_inputs.resolve(strict=True))
        for features in ("targets", "all"):
            subprocess.run(["cargo", "test", "--frozen", "--release", "-p", "varcha",
                            "--no-default-features", "--features", features, "--test", "preset_streams",
                            "--", "--include-ignored", "--nocapture"], cwd=ROOT, env=env, check=True)
    if args.liblisa:
        env["LIBLISA_ARCHIVE"] = str(args.liblisa.resolve(strict=True))
    if "LIBLISA_ARCHIVE" not in env:
        filters.extend(["--skip", "liblisa_archive"])
    if args.llvm:
        subprocess.run(["cargo", "test", "--frozen", "-p", "varcha", "-p", "varcha-arm",
                        "-p", "varcha-x86", "--features", "varcha/all,varcha/std",
                        "--", "--ignored", *filters], cwd=ROOT, env=env, check=True)
    elif args.liblisa:
        subprocess.run(["cargo", "test", "--frozen", "--all-features", "-p", "varcha-x86",
                        "--test", "measured_flags", "--", "--ignored", "liblisa_archive"],
                       cwd=ROOT, env=env, check=True)
    subprocess.run(["cargo", "run", "--frozen", "-p", "varcha-x86", "--all-features",
                    "--example", "check_info", "--", base / "iced/src/UnitTests/Intel/InstructionInfo"],
                   cwd=ROOT, env=env, check=True)
    subprocess.run(["cargo", "run", "--frozen", "-p", "varcha-x86", "--all-features",
                    "--example", "check_format", "--", base / "iced/src/UnitTests/Intel/Formatter"],
                   cwd=ROOT, env=env, check=True)
    if args.iced_prefixes:
        subprocess.run(["cargo", "run", "--frozen", "--release", "--manifest-path",
                        "benchmarks/comparison/Cargo.toml", "--features", "map38-check",
                        "--bin", "check_prefixes"], cwd=ROOT, env=env, check=True)
    if args.iced_relax:
        subprocess.run(["cargo", "run", "--frozen", "--release", "--manifest-path",
                        "benchmarks/comparison/Cargo.toml", "--features", "relax-check",
                        "--bin", "check_relax", "--", base / "iced/src/UnitTests/Intel/Decoder"],
                       cwd=ROOT, env=env, check=True)
    if args.iced_assembler:
        subprocess.run(["cargo", "run", "--frozen", "--release", "--manifest-path",
                        "benchmarks/comparison/Cargo.toml", "--features", "codeasm-check",
                        "--bin", "check_codeasm", "--", base / "iced/src/rust/iced-x86/src/code_asm"],
                       cwd=ROOT, env=env, check=True)
    for check in ("check_memory", "check_stack", "check_decoder", "check_encoder", "check_selection"):
        extra = ["--x87-effects", "--evex0f-effects", "--map38-effects",
                 "--map3a-effects", "--fp16-effects", "--vendor-effects",
                 "--simd0f-effects", "--system-effects", "--state-effects", "--fixed01-effects",
                 "--xop-effects", "--mpx-effects", "--knc-effects", "--historical-effects"
                 ] if check == "check_decoder" else []
        if check == "check_selection" and args.xed_witnesses:
            extra.append(str(args.xed_witnesses.resolve(strict=True)))
        subprocess.run(["cargo", "run", "--frozen", "-p", "varcha-x86", "--all-features",
                        "--example", check, "--", base / "iced/src/UnitTests/Intel/Decoder", *extra],
                       cwd=ROOT, env=env, check=True)


if __name__ == "__main__":
    main()
