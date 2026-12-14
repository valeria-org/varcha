"""Report release PE sections and local x64 MSVC frame sizes, without running a DLL."""
from argparse import ArgumentParser
from pathlib import Path
import re
from struct import unpack_from


def dll_sizes(path):
    data = path.read_bytes()
    pe, = unpack_from("<I", data, 0x3c)
    if data[pe:pe + 6] != b"PE\0\0\x64\x86":
        raise ValueError(f"{path} is not a Windows x64 PE")
    count, = unpack_from("<H", data, pe + 6)
    optional, = unpack_from("<H", data, pe + 20)
    start = pe + 24 + optional
    print(f"DLL size {len(data)} bytes")
    for n in range(count):
        name, size, _, raw = unpack_from("<8sIII", data, start + n * 40)
        section = name.rstrip(b"\0").decode()
        print(f"{section:8} {size:9} virtual bytes, {raw:9} on disk")


def frames(paths):
    for path in paths:
        asm = path.read_text(encoding="utf-8")
        for match in re.finditer(r"^\.seh_proc\s+(\S+)(.*?)(?:^\s*\.seh_endproc)", asm,
                                 re.M | re.S):
            name, body = match.groups()
            frame = sum(map(int, re.findall(r"\.seh_stackalloc (\d+)", body)))
            frame += body.count(".seh_pushreg ") * 8
            if (name in {"va_x86_select_vector", "va_x86_vector_lookup"}
                    or name.endswith(("vector_mnemonic", "VectorIndex5named", "VectorIndex5build",
                                      "VectorIndexStorage12get_or_build"))
                    or "VectorIndex" in name and frame >= 4096):
                print(f"{frame:5} frame bytes  {name}")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("assembly", type=Path, nargs="+")
    args = parser.parse_args()
    dll_sizes(args.dll)
    frames(args.assembly)
