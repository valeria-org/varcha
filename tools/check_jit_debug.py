"""Compare installed LuaJIT debug edits with the two pinned v2 compilers.

Compile and list input only. Never invoke a compiled or rewritten function.
"""
import argparse
from dataclasses import replace
import os
from pathlib import Path
import subprocess
import tempfile

from varcha import JitChunk, JitFlags


class Compiler:
    def __init__(self, src: Path, work: Path, frame: str, bitops: bool):
        self.src = src
        self.work = work
        self.frame = frame
        self.bitops = bitops
        self.binary = src / ("luajit.exe" if os.name == "nt" else "luajit")

    def run(self, flags: str, *args: Path) -> bytes:
        env = dict(os.environ, LUA_PATH=str(self.src / "?.lua"))
        result = subprocess.run([self.binary, f"-b{self.frame}{flags}", *args], cwd=self.work,
                                env=env, stdout=subprocess.PIPE, check=True)
        return result.stdout

    def compile(self, source: Path) -> bytes:
        output = self.work / "case.luac"
        self.run("g", source, output)
        return output.read_bytes()

    def check_loop(self, header: str, gap: int) -> int:
        def compile_source(copies: int, name: str = "outer") -> bytes:
            space = "\n" * gap
            body = "t[i]=a " * copies
            init = "~n" if self.bitops else "n"
            source = (f"local {name}\nlocal function loop(t,n)\n local a={init}\n"
                      f"{space} for {header} do {body}end\n return {name}\nend\nreturn loop\n")
            path = self.work / "case.lua"
            path.write_bytes(source.encode("ascii"))
            return self.compile(path)

        def compare(chunk: JitChunk, expected: bytes) -> None:
            if chunk.data != expected:
                raise ValueError(f"{self.binary} {self.frame} {header} failed byte comparison")
            output = self.work / "changed.luac"
            output.write_bytes(chunk.data)
            if b"BYTECODE" not in self.run("l", output):
                raise ValueError(f"Missing listing from {self.binary}")

        original = compile_source(1)
        chunk = JitChunk.parse(original)
        if chunk.profile.mode != (211 if self.bitops else 210) or bool(chunk.flags & JitFlags.FR2) != (self.frame == "X"):
            raise ValueError("Unexpected dialect or frame layout")
        p = chunk.prototype(0)
        loop = p.for_loop(16)
        if (loop.body, loop.step) != (20, 24) or loop.specialized != ("in pairs" in header):
            raise ValueError(f"Unexpected loop output {loop}")
        word = p.code[loop.body:loop.step]
        line = 4 + gap
        count = 0
        for copies in (0, 3, 127, 128, 257):
            expected = compile_source(copies)
            result = p.splice_with_debug(loop.body, loop.step, word * copies, [line] * copies)
            compare(result, expected)
            restored = result.prototype(0).splice_with_debug(loop.body, loop.body + 4 * copies,
                                                             word, [line])
            compare(restored, original)
            count += 2
        # Rename an upvalue in the child and its defining local in the parent.
        # Each operation must preserve the other's code and packed records.
        name = b"u" * 255
        updated = p.rewrite_with_debug(p.code, replace(p.debug_info(), upvalue_names=(name,)))
        root = updated.prototype()
        debug = root.debug_info()
        locals_ = tuple(replace(l, name=name) if l.name == b"outer" else l for l in debug.locals)
        changed = root.rewrite_with_debug(root.code, replace(debug, locals=locals_))
        compare(changed, compile_source(1, name.decode("ascii")))
        return count + 1

    def check_modules(self) -> tuple[int, int, int]:
        # Both pinned source trees include 19 jit modules and 8 DynASM files.
        modules = sorted((self.src / "jit").glob("*.lua"))
        modules.extend(sorted((self.src.parent / "dynasm").glob("*.lua")))
        if len(modules) != 27:
            raise ValueError(f"Expected 27 pinned Lua files in {self.src.parent}")
        protos = loops = 0
        for path in modules:
            blob = self.compile(path)
            chunk = JitChunk.parse(blob)
            for index in range(chunk.prototype_count):
                p = chunk.prototype(index)
                info = p.debug_info()
                if info is None or p.rewrite_with_debug(p.code, info).data != blob:
                    raise ValueError(f"Debug round trip failed for {path} prototype {index}")
                protos += 1
                for i in p.instructions:
                    if i.mnemonic in ("FORL", "ITERL"):
                        loop = p.for_loop(i.ip)
                        if p.for_loop(loop.prep) != loop or p.for_loop(loop.step) != loop:
                            raise ValueError(f"Inconsistent loop for {path} prototype {index}")
                        loops += 1
        return len(modules), protos, loops


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("luajit_dir", type=Path, help="directory with the classic and reference trees")
    root = parser.parse_args().luajit_dir.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="varcha-jit-") as tmp:
        for tree in ("classic", "reference"):
            for frame in ("W", "X"):
                c = Compiler(root / tree / "src", Path(tmp), frame, tree == "reference")
                edits = sum(c.check_loop(header, gap) for header, gap in
                            (("i=1,n", 0), ("i,v in pairs(t)", 256), ("i,v in ipairs(t)", 65536)))
                files, functions, loops = c.check_modules()
                print(f"{tree} -b{frame} matched {edits} edits, {files} modules, "
                      f"{functions} prototypes and {loops} loops")


if __name__ == "__main__":
    main()
