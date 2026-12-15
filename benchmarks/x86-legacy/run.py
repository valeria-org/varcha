"""Compare Intel 16/32-bit decoding on independent fixture and compiler streams."""
from argparse import ArgumentParser
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import struct
import subprocess as sp


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = ROOT / "target/x86-legacy"
PINS = {
    "DecoderTest16": "5e6a05de45f1b2025cdcc09d94c258b4f216011d8c784035263e1d5204e00551",
    "DecoderTest32": "e009319a36c6a1c305123e51e33f1c911f2796f7434270dec9aefae966f8647a",
    "MemoryTest16": "87569b0c0d21f634643ea535ae5e0672bc7f13793610c638057199ec023a8195",
    "MemoryTest32": "306e2787acd7cd2bb5eceed22e0a34fb66f3cf6a825e144c0a539357e159d53b",
}
FLAGS = ["rustc", "--edition=2024", "-Copt-level=3", "-Ccodegen-units=1"]
ALU = set("Add Or Adc Sbb And Sub Xor Cmp Inc Dec Imul Test".split())


def require(test, message):
    if not test:
        raise ValueError(message)


def source(root, key):
    data = (root / f"{key}.txt").read_bytes().replace(b"\r\n", b"\n")
    require(sha256(data).hexdigest() == PINS[key], f"unpinned {key}")
    for line in data.decode().splitlines():
        if line.strip() and not line.startswith("#") and "decopt=" not in line:
            raw, name, *_ = line.split(",")
            yield bytes.fromhex(raw), name.strip()


def workloads(path, paired=False):
    for bits in (16, 32):
        memory = [b for b, name in source(path, f"MemoryTest{bits}") if name.startswith("Add_rm")]
        dec = list(source(path, f"DecoderTest{bits}"))
        arithmetic = [b for b, name in dec if name.split("_")[0] in ALU]
        jumps = [b for b, name in dec if name.startswith(("J", "Call_")) and "_rel" in name]
        for kind, bodies in (("address", memory), ("arithmetic", arithmetic), ("branch", jumps)):
            require(bodies and all(0 < len(b) <= 15 for b in bodies), kind)
            key = OUT / f"{kind}{bits}"
            key.with_suffix(".bin").write_bytes(b"".join(bodies))
            key.with_suffix(".widths").write_bytes(bytes(map(len, bodies)))
        sources = {"compiler": HERE / "input.c"}
        if paired:
            sources["floating"] = HERE.parent / "comparison/vector.c"
        for name, src in sources.items():
            key = OUT / f"{name}{bits}"
            obj = key.with_suffix(".o")
            sp.run(["clang", "--target=i386-unknown-none-elf", f"-m{bits}", "-march=i386", "-O2",
                    "-ffreestanding", "-fno-pic", "-fno-jump-tables", "-fno-align-functions",
                    "-c", src, "-o", obj], check=True)
            sp.run(["llvm-objcopy", "--only-section=.text", "-O", "binary", obj, key.with_suffix(".bin")],
                   check=True)
        for kind in (*sources, "address", "arithmetic", "branch"):
            data = (OUT / f"{kind}{bits}.bin").read_bytes()
            require(data, kind)
            print(f"{kind}{bits}  {len(data)} bytes  SHA-256 {sha256(data).hexdigest()}")
    if paired:
        # The long-mode x87 stream: the same source for x86-64 without SSE,
        # so that every float and double operation is an x87 escape.
        key = OUT / "floating64"
        obj = key.with_suffix(".o")
        sp.run(["clang", "--target=x86_64-unknown-none-elf", "-m64", "-mno-sse", "-O2",
                "-ffreestanding", "-fno-pic", "-fno-jump-tables", "-fno-align-functions",
                "-c", HERE.parent / "comparison/vector.c", "-o", obj], check=True)
        sp.run(["llvm-objcopy", "--only-section=.text", "-O", "binary", obj, key.with_suffix(".bin")],
               check=True)
        data = key.with_suffix(".bin").read_bytes()
        require(data, "floating64")
        print(f"floating64  {len(data)} bytes  SHA-256 {sha256(data).hexdigest()}")


def reference(manifest):
    cmd = ["cargo", "build", "--release", "--frozen", "--manifest-path", manifest,
           "--target-dir", OUT / "reference", "-p", "iced-x86", "--message-format", "json-render-diagnostics"]
    lines = sp.check_output(cmd, env={**os.environ, "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "1"})
    dirs = set()
    for line in lines.splitlines():
        item = json.loads(line)
        if item["reason"] != "compiler-artifact":
            continue
        for path in map(Path, item["filenames"]):
            if path.suffix == ".rlib":
                dirs.add(path.parent)
                if item["target"]["name"] == "iced_x86":
                    library = path
    return library, [part for path in sorted(dirs) for part in ("-L", path)]


def crate(flags, name, path, extra):
    target = OUT / f"lib{name}.rlib"
    sp.run([*flags, "--crate-name", name, "--crate-type=rlib", path, *extra, "-o", target],
           cwd=OUT, check=True)
    return target


def sections(exe):
    data = exe.read_bytes()
    pe = struct.unpack_from("<I", data, 60)[0]
    require(data[pe:pe+4] == b"PE\0\0", exe)
    count, optional = struct.unpack_from("<H12xH", data, pe+6)
    result = {}
    for n in range(count):
        name, size = struct.unpack_from("<8sI", data, pe+24+optional+40*n)
        result[name.rstrip(b"\0").decode()] = size
    return result


def footprint(flags, core, engines):
    for name, engine in engines.items():
        exe, asm = OUT / "probe.exe", OUT / "probe.s"
        command = [*flags, HERE / "probe.rs", "-L", OUT, "--extern", f"engine={engine}",
                   "--extern", f"varcha_core={core}", f"--emit=asm={asm},link={exe}", "--cfg", name]
        sp.run(command, cwd=OUT, check=True)
        size = sections(exe)
        text = asm.read_text()
        body, = re.findall(r"^\s*\.seh_proc [A-Za-z_][^\n]*4scan[^\n]*\n(.*?)\.seh_endproc", text, re.S | re.M)
        local = sum(map(int, re.findall(r"\.seh_stackalloc (\d+)", body)))
        pushes = body.count(".seh_pushreg")
        print(f"{name} .text={size['.text']} .rdata={size['.rdata']} stack={local}+{pushes}*8 "
              f"calls={body.count('callq')}")
        (OUT / f"{name}.s").write_text(body)


def build(frozen, prior, manifest, controls):
    compiler = sp.check_output(["rustc", "-vV"], text=True).strip()
    print(compiler)
    print(sp.check_output(["clang", "--version"], text=True).splitlines()[0])
    iced, flags = reference(manifest)
    engines = {}
    source = Path("crates/core/src/lib.rs")
    core = crate(FLAGS, "varcha_core", ROOT / source, ["--cfg", 'feature="format"'])
    features = [arg for f in ["asm", "format", "encode", "info", "relocate"]
                for arg in ("--cfg", f'feature="{f}"')]
    for name, root in (("frozen", frozen), ("prior", prior), ("current", ROOT)):
        require((ROOT / source).read_bytes() == (root / source).read_bytes(), "core types changed")
        src = root / "backends/x86/src"
        h = sha256()
        for p in sorted(src.rglob("*.rs"), key=lambda p: p.relative_to(src).as_posix()):
            h.update(p.relative_to(src).as_posix().encode() + b"\0" + p.read_bytes().replace(b"\r\n", b"\n"))
        print(name, h.hexdigest(), flush=True)
        engines[name] = crate(FLAGS, name, src / "lib.rs",
                              [*features, "--extern", f"varcha_core={core}"])
    links = [arg for name, path in {**engines, "iced": iced, "varcha_core": core}.items()
             for arg in ("--extern", f"{name}={path}")]
    exe = OUT / ("compare.exe" if os.name == "nt" else "compare")
    sp.run([*FLAGS, *controls, HERE / "main.rs", *links, *flags, "-L", OUT, "-o", exe], cwd=OUT, check=True)
    if "host: x86_64-pc-windows-msvc" in compiler:
        footprint([*FLAGS, *flags], core, {**engines, "iced": iced})
    return exe


def audit(controls):
    # Keep this check in its own executable so code layout in the timed
    # runner remains identical with and without the supplementary checks.
    deps = [arg for name in ("varcha_core", "prior", "current")
            for arg in ("--extern", f"{name}={OUT / f'lib{name}.rlib'}")]
    exe = OUT / ("audit.exe" if os.name == "nt" else "audit")
    sp.run([*FLAGS, *controls, HERE / "audit.rs", *deps, "-L", OUT, "-o", exe], cwd=OUT, check=True)
    sp.run([exe], cwd=OUT, check=True)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("frozen", type=Path, help="frozen general decoder tree")
    parser.add_argument("prior", type=Path, help="compact x86-64 tree before this change")
    parser.add_argument("--comparison", type=Path, default=ROOT / "benchmarks/comparison/Cargo.toml")
    parser.add_argument("--cycles", type=int, default=0)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--redundant-selectors", action="store_true",
                        help="check expanded SSE and HRESET coverage against same-length selector controls")
    parser.add_argument("--scalar-repeat", action="store_true",
                        help="bridge scalar F2/F3 coverage with same-length archived prefix controls")
    parser.add_argument("--paired", action="store_true",
                        help="add prior full and summary consumers, checksums and two compiler holdouts")
    parser.add_argument("--audit", action="store_true",
                        help="also compare aliases, legacy bit groups and prefixes against PRIOR_TREE")
    args = parser.parse_args()
    require(args.cycles >= 0 and bool(args.cycles) == bool(args.out), "use positive --cycles with --out")
    OUT.mkdir(parents=True, exist_ok=True)
    manifest = args.comparison.resolve(strict=True)
    iced = manifest.parents[3] / "iced"
    revision = sp.check_output(["git", "-C", iced, "rev-parse", "HEAD"], text=True).strip()
    require(revision == "eb021de2c9296bd3916fbc0645de1882d766aa33", "unexpected iced revision")
    workloads(iced / "src/UnitTests/Intel/Decoder", args.paired)
    controls = ["--cfg", "scalar_repeat"] if args.scalar_repeat else []
    if args.redundant_selectors:
        controls += ["--cfg", "redundant_selectors"]
    if args.paired:
        controls += ["--cfg", "paired_legacy"]
    exe = build(args.frozen.resolve(strict=True), args.prior.resolve(strict=True), manifest, controls)
    sp.run([exe, "0"], cwd=OUT, check=True)
    if args.audit:
        audit(controls)
    if args.cycles:
        raw = sp.check_output([exe, str(args.cycles)], cwd=OUT)
        args.out.write_bytes(raw)


if __name__ == "__main__":
    main()
