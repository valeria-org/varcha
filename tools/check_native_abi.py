"""Verify installed C declarations against the wheel, without generating code.

The C header uses fixed-width integers, naturally aligned structures, simple
pointer arguments and fixed arrays. Reject new syntax until it is reviewed.
Optional Clang layout output provides independent compiler offsets.
"""
import argparse
import ctypes as C
from pathlib import Path
import re
import subprocess

from varcha import _abi


ALIASES = {
    "va_x86_condition": "Conditional",
    "va_x86_knc_info": "KncInfo",
    "va_x86_vector_candidate": "VectorCandidate",
    "va_x86_vector_info": "VectorInfo",
    "va_x86_vector_options": "VectorOptions",
    "va_x87_condition_info": "X87Condition",
}
NATIVE = {
    "char": C.c_char, "size_t": C.c_size_t, "double": C.c_double,
    "uint8_t": C.c_uint8, "uint16_t": C.c_uint16,
    "uint32_t": C.c_uint32, "uint64_t": C.c_uint64,
    "int8_t": C.c_int8, "int16_t": C.c_int16, "int32_t": C.c_int32, "int64_t": C.c_int64,
}
STRUCT = re.compile(r"typedef\s+struct\s*(?:\w+\s*)?\{([^}]+)\}\s*(va_\w+)\s*;")
FUNC = re.compile(r"(\w+)\s+(va_\w+)\s*\(([^;]*)\);")


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def classes(names):
    by_name = {name.lower(): value for name, value in vars(_abi).items()
               if isinstance(value, type) and issubclass(value, C.Structure)}
    pairs = {n: by_name[ALIASES.get(n, n[3:]).replace("_", "").lower()] for n in names}
    require(len(pairs) == len(by_name) and set(pairs.values()) == set(by_name.values()),
            "C and ctypes structure sets differ")
    return pairs


def declarations(line, types, *, parameter=False):
    base, tail = line.removeprefix("const ").split(None, 1)
    for decl in tail.split(","):
        m = re.fullmatch(r"\s*(\*)?\s*(\w+)(?:\[(\d+)\])?\s*", decl)
        require(m, f"unhandled C declarator {decl!r}")
        star, name, size = m.groups()
        kind = types[base]
        if star or size and parameter:
            kind = C.POINTER(kind)
        elif size:
            kind = kind * int(size)
        yield name, kind


def compatible(wanted, actual):
    # Raw buffers have an explicit length. ctypes exposes their address.
    return actual is wanted or (actual is C.c_void_p and wanted is C.POINTER(C.c_uint8))


def layouts(raw, types, records, clang, header):
    offsets = {}
    if clang:
        text = subprocess.check_output([
            clang, "-x", "c", "-std=c11", "-Xclang", "-fdump-record-layouts-complete",
            "-fsyntax-only", header,
        ], text=True)
        for block in text.split("*** Dumping AST Record Layout")[1:]:
            title = block.splitlines()[1].partition("struct ")[2]
            at = re.search(r":(\d+):\d+\)$", title)
            key = int(at[1]) if at else title
            offsets[key] = block
    total = 0
    for m in STRUCT.finditer(raw):
        body, name = m.groups()
        actual = records[name]
        fields = [f for line in body.split(";") if line.strip()
                  for f in declarations(line.strip(), types)]
        require(len(fields) == len(actual._fields_), f"{name} field count")
        for (cfield, want), (pyfield, got) in zip(fields, actual._fields_, strict=True):
            alias = name == "va_x86_cpuid_test" and cfield == "reg" and pyfield == "register"
            require((alias or cfield == pyfield) and compatible(want, got),
                    f"{name}: {cfield} {want} vs {pyfield} {got}")
        total += len(fields)
        if clang:
            block = offsets.get(name) or offsets.get(raw.count("\n", 0, m.start()) + 1)
            require(block, f"no compiler layout for {name}")
            sizes = re.search(r"sizeof=(\d+), align=(\d+)", block)
            require(sizes and tuple(map(int, sizes.groups())) == (C.sizeof(actual), C.alignment(actual)),
                    f"{name} compiler size or alignment")
            found = [(field, int(pos)) for pos, field in
                     re.findall(r"^ *(\d+) \|   \S.*? (\w+)$", block, re.M)]
            expected = [(field, getattr(actual, py).offset)
                        for (field, _), (py, _) in zip(fields, actual._fields_, strict=True)]
            require(found == expected, f"{name} compiler offsets {found} vs {expected}")
    return total


def check(header, clang):
    raw = header.read_text(encoding="utf-8")
    raw = re.sub(r"/\*.*?\*/", lambda m: "\n" * m[0].count("\n"), raw, flags=re.S)
    dll = _abi.lib()
    version = re.search(r"#define VA_ABI_VERSION (\d+)u", raw)
    require(version and int(version[1]) == dll.va_version() == _abi.ABI_VERSION, "ABI version")
    records = classes([m[2] for m in STRUCT.finditer(raw)])
    require(len(records) == raw.count("typedef struct"), "unparsed C record")
    types = NATIVE | records
    for orig, alias in re.findall(r"typedef\s+(va_\w+)\s+(va_\w+)\s*;", raw):
        types[alias] = types[orig]
    fields = layouts(raw, types, records, clang, header)
    functions = set()
    for ret, name, args in FUNC.findall(raw):
        require(name not in functions, f"duplicate declaration {name}")
        functions.add(name)
        entry = getattr(dll, name)
        expected = [] if args == "void" else [
            kind for part in args.split(",") for _, kind in declarations(part.strip(), types, parameter=True)
        ]
        require(entry.restype is types[ret], f"{name} return type")
        require(entry.argtypes is not None and len(expected) == len(entry.argtypes),
                f"{name} parameter count")
        for n, (want, got) in enumerate(zip(expected, entry.argtypes, strict=True), 1):
            require(compatible(want, got), f"{name} parameter {n}: {want} vs {got}")
    require(functions == set(re.findall(r"\b(va_\w+)\s*\(", raw)), "unparsed C prototype")
    required = set(_abi.REQUIRED_SYMBOLS)
    require(len(required) == len(_abi.REQUIRED_SYMBOLS), "duplicate required native symbol")
    require(required == functions, f"loader and header exports differ {required ^ functions}")
    registered = {name for name in vars(dll) if name.startswith("va_")}
    require(registered == functions, f"unlisted entry points {registered ^ functions}")
    print(f"ABI {dll.va_version()}, {len(functions)} functions, {len(records)} records, "
          f"{fields} fields" + (" with compiler layout checks" if clang else ""))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("header", type=Path)
    parser.add_argument("--clang", help="optional native Clang executable")
    args = parser.parse_args()
    check(args.header, args.clang)
