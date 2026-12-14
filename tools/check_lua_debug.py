"""Compare installed Varcha Lua debug edits with PUC Lua compilers, without executing bytecode."""
import argparse
from dataclasses import replace
import os
from pathlib import Path
import subprocess
import tempfile

from varcha import LuaChunk


def source(loop: str, gap: int, copies: int, name: str = "z") -> bytes:
    space = "\n" * gap
    body = f"t[i]={name} " * copies
    return (f"local function loop(t,n)\n local {name}=n\n"
            f"{space} for {loop} do {body}end\n return t\nend\nreturn loop\n").encode("ascii")


def check(compiler: Path, folder: Path, loop: str, gap: int) -> int:
    src = folder / "debug.lua"
    chunk = folder / "debug.luac"

    def compile_source(copies: int, name: str = "z") -> bytes:
        src.write_bytes(source(loop, gap, copies, name))
        subprocess.run([compiler, "-o", chunk, src], check=True)
        return chunk.read_bytes()

    def compare(result: LuaChunk, expected: bytes, description: str) -> None:
        if result.data != expected:
            raise ValueError(f"{compiler} {loop} gap={gap} {description} did not match fresh compilation")
        # Ask the compiler's own loader and listing path to read the edited file.
        chunk.write_bytes(result.data)
        subprocess.run([compiler, "-p", "-l", "-l", chunk], check=True, stdout=subprocess.DEVNULL)

    original = compile_source(1)
    proto = LuaChunk.parse(original).prototype(1)
    info = proto.for_loop(16)
    lines = proto.word_lines()
    word = proto.code[info.body:info.step]
    if len(word) != 4 or lines[info.body // 4] != gap + 3 or info.generic != ("pairs" in loop):
        raise ValueError(f"Unexpected compiler layout from {compiler}")

    count = 0
    for copies in (0, 2, 118, 119, 127, 128, 129, 257):
        expected = compile_source(copies)
        changed = proto.splice_with_debug(info.body, info.step, word * copies, [gap + 3] * copies)
        compare(changed, expected, f"body x{copies}")
        restored = changed.prototype(1).splice_with_debug(
            info.body, info.body + copies * 4, word, [gap + 3])
        compare(restored, original, f"restore body x{copies}")
        count += 2
    appended = proto.splice_with_debug(info.step, info.step, word, [gap + 3])
    compare(appended, compile_source(2), "append before step")
    count += 1
    for length in (126, 127, 253, 254):
        name = "z" * length
        locals_ = [replace(local, name=name.encode("ascii")) if local.name == b"z" else local
                   for local in proto.locals]
        changed = proto.rewrite_with_debug(proto.code, lines, locals_)
        compare(changed, compile_source(1, name), f"local name of length {length}")
        count += 1
    return count


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("luac_dir", type=Path, help="directory with the four luac-<version> binaries")
    args = parser.parse_args()
    root = args.luac_dir.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="varcha-lua-") as tmp:
        for version in ("5.1.5", "5.2.4", "5.3.6", "5.4.8"):
            compiler = root / (f"luac-{version}" + (".exe" if os.name == "nt" else ""))
            banner = subprocess.run([compiler, "-v"], check=True, capture_output=True)
            if version.encode("ascii") not in banner.stdout + banner.stderr:
                raise ValueError(f"Expected Lua {version} from {compiler}")
            count = sum(check(compiler, Path(tmp), loop, gap)
                        for loop in ("i=1,n", "i,j in pairs(t)") for gap in (0, 127))
            print(f"Lua {version} matched {count} complete debug chunks")


if __name__ == "__main__":
    main()
