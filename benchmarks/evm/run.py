"""Offline EVM comparison with pinned execution-specs and contract inputs."""
import argparse
import ast
import csv
import hashlib
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CONTRACTS = {
    "weth9": "5566bf50796faf93c9b6f6adacd3b32c70bfe16b48ffc59db6cd144cbdc89739",
    "usdc_proxy": "c1bcd4dc4f30c4dcf6c9fe462abeaf2efefc065dcb4dec74996e471f1ce219b4",
    "zeroex_proxy": "d42864ddb13d60ff6efb2181810ed03dbe0ea65a453ec894b2a232e6abe2e981",
    "uniswap_v3_router": "faa4f4725cc76b44fb4dfd026c60d056daa7d99b40cdc59d74fd18518534acd3",
    "seaport_1_1": "b576eb61c2dfd35404f209ebe93f8371b9d2cb58f915730a4d4aca38368a98c6",
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def enum(path, expected, name):
    data = path.read_bytes().replace(b"\r\n", b"\n")
    blob = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
    require(blob == expected, f"wrong source {path} ({blob})")
    definition, = (node for node in ast.parse(data).body
                   if isinstance(node, ast.ClassDef) and node.name == name)
    return [node for node in definition.body if isinstance(node, ast.Assign)]


def external(spec, output):
    # Read only declarations. No Python from the reference tree is evaluated.
    descriptors = {}
    path = spec / "packages/testing/src/execution_testing/vm/opcodes.py"
    for item in enum(path, "c8fbe90618c6186fc628fc68f787ede844c0cd25", "Opcodes"):
        call = item.value
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == "Opcode"):
            continue
        key = ast.literal_eval(call.args[0])
        values = {k.arg: ast.literal_eval(k.value) for k in call.keywords
                  if k.arg in ("popped_stack_items", "pushed_stack_items", "min_stack_height")}
        pop = values.get("popped_stack_items", 0)
        effects = pop, values.get("pushed_stack_items", 0), values.get("min_stack_height", pop)
        require(descriptors.setdefault(key, effects) == effects, f"conflicting stack descriptor {key}")
    require(len(descriptors) == 160, "unexpected reference descriptor count")
    with (ROOT / "coverage/evm.csv").open() as f:
        profiles = list(csv.DictReader(f))
    require([int(p["mode"]) for p in profiles] == list(range(11)), "wrong profile grid")
    rows = iter(output.splitlines())
    print(next(rows))
    checked = active = 0
    for profile in profiles:
        path = spec / "src/ethereum/forks" / profile["profile"] / "vm/instructions/__init__.py"
        ops = {ast.literal_eval(node.value): node.targets[0].id
               for node in enum(path, profile["blob"], "Ops")}
        require(len(ops) == int(profile["assigned"]) and 0xfe not in ops, profile)
        for byte in range(256):
            row = next(rows).split(",")
            require(row[:3] == ["op", profile["mode"], str(byte)], row)
            name = ops.get(byte)
            width = int(name[4:]) if name and name.startswith("PUSH") else 0
            enabled = name is not None or byte == 0xfe
            step, available, pop, push, depth, trap = map(int, row[4:])
            require((step, available, trap) == (1 + width, enabled, name is None), row)
            if enabled:
                require(row[3] == ("KECCAK256" if name == "KECCAK" else name or "INVALID"), row)
                require((pop, push, depth) == descriptors[byte], row)
                active += 1
            else:
                require(pop == push == 0, row)
            checked += 1
    print(next(rows))
    require(not list(rows), "extra output")
    print(f"execution-specs matched {checked} classifications and {active} active descriptors")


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


def footprint(out, flags, links):
    # Use the same crate name, summary consumer and default linker in all probes.
    for name in ("archived", "current", "compact"):
        engine = "current" if name == "compact" else name
        exe = out / "probe.exe"
        asm = out / "probe.s"
        command = [*flags, HERE / "probe.rs", "-L", out, "--extern", f"engine={links[engine]}",
                   "--extern", f"varcha_core={links['varcha_core']}", f"--emit=asm={asm},link={exe}"]
        if name == "compact":
            command += ["--cfg", "compact"]
        subprocess.run(command, cwd=out, check=True)
        size = sections(exe)
        text = asm.read_text()
        body, = re.findall(r"^\s*\.seh_proc [^\n]*4scan[^\n]*\n(.*?)\.seh_endproc", text, re.S | re.M)
        local = sum(map(int, re.findall(r"\.seh_stackalloc (\d+)", body)))
        pushes = body.count(".seh_pushreg")
        print([line.strip() for line in body.splitlines() if "callq" in line])
        print(f"{name} .text={size['.text']} .rdata={size['.rdata']} stack={local}+{pushes}*8 "
              f"calls={body.count('callq')}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("spec", type=Path)
    parser.add_argument("contracts", type=Path)
    parser.add_argument("--cycles", type=int, default=0)
    parser.add_argument("--out", type=Path, help="timing CSV, required for positive --cycles")
    args = parser.parse_args()
    require(args.cycles >= 0 and bool(args.cycles) == bool(args.out), "use --cycles with --out")
    old = args.baseline.resolve(strict=True)
    require(old != ROOT, "select a separate baseline source tree")
    core = ROOT / "crates/core/src/lib.rs"
    require(core.read_bytes() == (old / "crates/core/src/lib.rs").read_bytes(),
            "choose a baseline with matching core types")
    evm = Path("backends/evm/src/lib.rs")
    print("baseline lib.rs SHA-256", hashlib.sha256((old / evm).read_bytes()).hexdigest())
    print(subprocess.check_output(["rustc", "-Vv"], text=True).strip())
    with tempfile.TemporaryDirectory(prefix="varcha-evm-") as directory:
        out = Path(directory)
        fixtures = []
        for name, digest in CONTRACTS.items():
            text = (args.contracts / (name + ".hex")).read_text().strip().removeprefix("0x")
            data = bytes.fromhex(text)
            require(hashlib.sha256(data).hexdigest() == digest, f"wrong fixture {name}")
            fixtures.append(out / name)
            fixtures[-1].write_bytes(data)
        flags = ["rustc", "--edition=2024", "-Copt-level=3", "-Ccodegen-units=1"]
        links = {}
        for name, source in [("varcha_core", core), ("archived", old / evm), ("current", ROOT / evm)]:
            extra = []
            if name != "varcha_core":
                extra = ["--extern", f"varcha_core={links['varcha_core']}"]
                for feature in ["asm", "encode", "info", "relocate"]:
                    extra += ["--cfg", f'feature="{feature}"']
            target = out / f"lib{name}.rlib"
            subprocess.run([*flags, source, "--crate-name", name, "--crate-type=lib",
                            "--cfg", 'feature="format"', *extra, "-o", target], cwd=out, check=True)
            links[name] = target
        exe = out / ("compare.exe" if os.name == "nt" else "compare")
        dependencies = [arg for name, path in links.items() for arg in ("--extern", f"{name}={path}")]
        subprocess.run([*flags, HERE / "main.rs", *dependencies, "-L", out, "-o", exe], cwd=out, check=True)
        external(args.spec, subprocess.check_output([exe, "verify", *fixtures], text=True))
        if os.name == "nt" and "x86_64-pc-windows-msvc" in subprocess.check_output(["rustc", "-vV"], text=True):
            footprint(out, flags, links)
        if args.cycles:
            print("Timing verified workloads", flush=True)
            raw = subprocess.check_output([exe, str(args.cycles), *fixtures])
            args.out.write_bytes(raw)


if __name__ == "__main__":
    main()
