"""Compare an installed wheel with two pinned LuaJIT source trees.

Only the original C writer sees the fixed C test records. Each LuaJIT
compiler sees benign source and its own unmodified dump. No test invokes
a compiled or rewritten function, installs patches in a VM or traces code.
"""
import argparse
import collections
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

from varcha import (Decoder, JitChunk, JitFlags, JitPatchKind, JitProtoFlags,
                    JitTraceStart, Profile, Target, jit_patch, jit_recover_snapshot)

# SHA256 of the referenced source files, ignoring checkout line endings.
PIN = {
    "classic": ("2c74bb7d8a0052087d080e3ff5995094fb6d906f64fe63e029e2b422e22ee8e9",
                "a74ce62e2bcc1ae64e75f122878cf1e5cd2526f5e0a7cc0b347d11ddd1ce330f"),
    "reference": ("2b64b1544959ca30b3a25bb1dea23bb97641f23142658a73f74a2de4428f1f03",
                  "325dfd607ca581e6052f5cc86ad59ee905c937f6dee67e048b864e7d58a93c2f"),
}
TRACE = "1faa9dd6f22cf8cd15cf69e734bb3b87e09744313924c39a2b52174a50ec82f3"
EXT = ".exe" if os.name == "nt" else ""
SOURCE = """
local function numeric(n)
  local sum = 0
  for i=1,n do sum = sum+i end
  while n > 0 do n=n-1 end
  return sum
end
local function generic(t)
  for k,v in pairs(t) do t[k] = v+3.25 end
  for k,v in ipairs(t) do t[k] = v+1 end
  return t
end
local function closure(f, ...) return f(1, numeric(...)) end
return numeric, generic, closure
"""
BITS = """
local function bits(a,b)
  for i=1,b do a=a & i end
  return ~a, a & b, a | b, a ~ b, a << b, a >> b, a ~>> b
end
return bits
"""
# Traverse only these freshly compiled functions, using the public
# jit.util API to read their header, frame size and instruction words.
INSPECT = """
local util = require("jit.util")
local f = assert(loadfile(os.getenv("DUMP"),os.getenv("MODE")))
local function visit(p)
  local t = util.funcinfo(p)
  for n=1,t.gcconsts do
    local child = util.funck(p,-n)
    if type(child) == "proto" then visit(child) end
  end
  io.write(t.stackslots, " ", t.isvararg and 1 or 0)
  for pc=0,t.bytecodes-1 do
    io.write(" ", string.format("%08x",util.funcbc(p,pc)%4294967296))
  end
  print()
end
visit(f)
"""


def pack(words, big=False):
    return b"".join(w.to_bytes(4, "big" if big else "little") for w in words)


def writer(src, mode, cc, tmp, counts):
    path = Path(__file__).with_name("jit_writer.c").resolve()
    exe = tmp / ("writer" + EXT)
    subprocess.run([cc, "-O2", "-I", src, path, "-o", exe], cwd=tmp, check=True)
    lines = subprocess.check_output([exe], cwd=tmp, text=True).splitlines()
    assert len(lines) == 9
    for line in lines:
        header, count, *rest = map(int, line.split())
        assert header == (89 if mode == 210 else 96)
        starts, words, expected = rest[:3], rest[3:3+count], rest[3+count:]
        assert len(expected) + 1 == len(words)
        counts["writer_cases"] += 1
        for big in (False, True):
            profile = Profile(Target.LUA, mode, int(big))
            traces = []
            for pc, word in enumerate(words):
                info = jit_patch(profile, word)
                assert info.header == (pc == 0)
                if info.trace:
                    assert info.original is None and info.kind == JitPatchKind.TRACE
                    traces.append(JitTraceStart(pc, info.trace, starts[info.trace - 1]))
                elif pc:
                    assert info.original == expected[pc-1]
            traces.sort(key=lambda t: t.trace)
            assert [t.word for t in traces] == [w for w in starts if w]
            for fr2 in (False, True):
                actual = jit_recover_snapshot(profile, pack(words, big), traces, fr2=fr2)
                assert actual == pack(expected, big)
                counts["writer_checks"] += 1


def synthetic(words, traced):
    """Apply documented patch shapes to a copy, never to the loaded object."""
    starts = []
    output = list(words)
    for pc, word in enumerate(words):
        op = word & 255
        if not pc and op not in (89, 96):
            continue
        if pc and op == 82 and words[pc - 1] & 255 == 70:
            # ITERN reads this displacement directly, bypassing dispatch.
            continue
        if pc and op not in (70, 74, 75, 76, 77, 79, 82, 85):
            continue
        if not traced:
            if not pc or op in (79, 82, 85):
                output[pc] = word + 1
            continue
        if op == 77:
            output[pc] = word + 1
            continue
        trace = 300 + len(starts)
        starts.append(JitTraceStart(pc, trace, word))
        if op in (70, 74, 75, 76):
            output[pc] = trace << 16 | 0x757
        else:
            output[pc] = trace << 16 | ((word + 2) & 65535)
    return pack(output), starts


def compiler(src, mode, tmp, source, frame, debug, counts):
    exe = src / ("luajit" + EXT)
    dump = tmp / "fixture.luac"
    env = dict(os.environ, LUA_PATH=str(src / "?.lua"), DUMP=str(dump), MODE="b" + frame)
    module = isinstance(source, Path)
    options = "-b" + frame + debug + ("" if module else "e")
    subprocess.run([exe, options, source, dump], env=env, cwd=tmp, check=True)
    data = dump.read_bytes()
    reports = subprocess.check_output([exe, "-e", INSPECT], env=env, cwd=tmp, text=True)
    chunk = JitChunk.parse(data)
    assert bool(chunk.flags & JitFlags.FR2) == (frame == "X")
    if not module:
        assert chunk.profile.mode == (211 if source == BITS else 210)
    runtime = Profile(Target.LUA, mode)
    counts["compiled_dumps"] += 1
    assert len(reports.splitlines()) == chunk.prototype_count
    for index, row in enumerate(reports.splitlines()):
        p = chunk.prototype(index)
        stack, vararg, *values = row.split()
        assert p.stack_size == int(stack)
        assert bool(p.flags & JitProtoFlags.VARARG) == bool(int(vararg))
        words = [int(value, 16) for value in values]
        assert pack(words[1:]) == p.code
        header = (89 if mode == 210 else 96) + 3 * int(vararg) + (int(stack) << 8)
        if words[0] != header:
            # Cross-frame loads synthesize BC_NOT instead of an executable
            # prototype header. Use the specified layout's native header.
            assert words[0] == 19 + (int(stack) << 8)
            words[0] = header
            counts["cross_frame_headers"] += 1
        counts["prototypes"] += 1
        for traced in (False, True):
            raw, roots = synthetic(words, traced)
            restored = p.recover_snapshot(runtime, raw, roots)
            assert restored == p.code
            assert jit_recover_snapshot(runtime, raw, roots, fr2=frame == "X") == restored
            counts["restored_bodies"] += 1
            counts["trace_starts"] += len(roots)
            if module:
                counts["restored_words"] += len(restored) // 4
                continue
            assert p.splice(0, len(restored), restored).data == data
            for got, old in zip(Decoder(runtime, restored), p.instructions, strict=True):
                assert got.mnemonic == old.mnemonic and got.operands == old.operands
                assert got.encode() == old.bytes and got.effects == old.effects
                counts["restored_words"] += 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="directory with classic and reference")
    parser.add_argument("--cc", default="clang", help="C compiler compatible with clang -O2")
    parser.add_argument("--modules", action="store_true", help="also compile 27 modules per tree in both layouts")
    args = parser.parse_args()
    counts = collections.Counter()
    extra = collections.Counter()
    with tempfile.TemporaryDirectory() as name:
        for tree, profile in (("classic", 210), ("reference", 211)):
            src = args.directory.resolve() / tree / "src"
            for filename, pin in zip(("lj_bcwrite.c", "lj_bc.h", "lj_trace.c"), (*PIN[tree], TRACE)):
                raw = (src / filename).read_bytes().replace(b"\r\n", b"\n")
                if hashlib.sha256(raw).hexdigest() != pin:
                    raise ValueError(f"{tree} {filename} differs from the pinned source")
            writer(src, profile, args.cc, Path(name), counts)
            for source in (SOURCE, BITS) if profile == 211 else (SOURCE,):
                for frame in ("W", "X"):
                    for debug in ("s", "g"):
                        compiler(src, profile, Path(name), source, frame, debug, counts)
            if args.modules:
                sources = sorted((src / "jit").glob("*.lua")) + sorted((src.parent / "dynasm").glob("*.lua"))
                assert len(sources) == 27
                for source in sources:
                    for frame in ("W", "X"):
                        compiler(src, profile, Path(name), source, frame, "g", extra)
    print(dict(counts))
    if args.modules:
        print("modules", dict(extra))


if __name__ == "__main__":
    main()
