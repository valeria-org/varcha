"""Cross-check the Rust C boundary with the public header offline.

Only fixed-layout records, integers, doubles, pointers and fixed arrays are
accepted. The compiler layout and installed library checks are separate.
"""
from pathlib import Path
import re


C_ROOT = Path(__file__).resolve().parents[1] / "bindings/c"
NATIVE = {
    "uint8_t": "u8", "uint16_t": "u16", "uint32_t": "u32", "uint64_t": "u64",
    "int8_t": "i8", "int16_t": "i16", "int32_t": "i32", "int64_t": "i64",
    "size_t": "usize", "double": "f64",
    # The C mnemonic array holds UTF-8 bytes.
    "char": "u8",
}
C_RECORD = re.compile(r"typedef\s+struct\s*(?:\w+\s*)?\{([^}]+)\}\s*(va_\w+)\s*;")
C_FUNCTION = re.compile(r"(\w+)\s+(va_\w+)\s*\(([^;]*)\);")
MODULE = re.compile(r"^(?:pub(?:\([^)]+\))?\s+)?mod (\w+);", re.M)
RECORD = re.compile(r"#\[repr\(C\)\]\s*(?:#\[derive\([^)]+\)\]\s*)?pub struct (\w+)\s*\{([^}]+)\}")
FUNCTION = re.compile(r'#\[unsafe\(no_mangle\)\]\s*pub (?:unsafe )?extern "C" fn (va_\w+)'
                      r'\s*\(([^)]*)\)\s*->\s*(\w+)\s*\{')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def c_type(base):
    if base.startswith("va_"):
        return base
    return NATIVE[base]


def c_fields(declaration, parameter=False):
    # In a parameter list T name[N] is a pointer. In a record its length
    # contributes to the layout.
    text = declaration.strip()
    const = text.startswith("const ")
    base, tail = text.removeprefix("const ").split(None, 1)
    for part in tail.split(","):
        match = re.fullmatch(r"\s*(\*)?\s*(\w+)(?:\[(\d+)\])?\s*", part)
        require(match, f"unparsed C declaration {declaration}")
        star, name, size = match.groups()
        kind = c_type(base)
        if star or (size and parameter):
            kind = ("*const " if const else "*mut ") + kind
        elif size:
            kind = f"[{kind}; {size}]"
        yield name, kind


def c_api(source):
    text = re.sub(r"/\*.*?\*/", "", source, flags=re.S)
    records, functions = {}, {}
    aliases = {alias: orig for orig, alias in re.findall(r"typedef\s+(va_\w+)\s+(va_\w+)\s*;", text)}
    def resolve_alias(kind):
        for alias, orig in aliases.items():
            kind = re.sub(rf"\b{alias}\b", orig, kind)
        return kind
    for body, name in C_RECORD.findall(text):
        records[name] = [(field, resolve_alias(kind)) for line in body.split(";") if line.strip()
                         for field, kind in c_fields(line)]
    require(len(records) == text.count("typedef struct"), "duplicate or unparsed C record")
    for result, name, args in C_FUNCTION.findall(text):
        require(name not in functions, f"duplicate C declaration {name}")
        args = [] if args.strip() == "void" else args.split(",")
        functions[name] = resolve_alias(c_type(result)), [resolve_alias(kind) for arg in args for _, kind in c_fields(arg, True)]
    require(set(functions) == set(re.findall(r"\b(va_\w+)\s*\(", text)), "unparsed C export")
    return records, functions


def rust_sources(root):
    # Scan the active module tree only. Other files are disabled work in progress.
    def visit(path, key):
        text = re.sub(r"//[^\n]*", "", path.read_text(encoding="utf-8"))
        yield key, text
        parent = path.parent if key == "lib" else path.with_suffix("")
        for child in MODULE.findall(text):
            sub = child if key == "lib" else f"{key}::{child}"
            yield from visit(parent / f"{child}.rs", sub)
    return dict(visit(root / "lib.rs", "lib"))


def rust_fields(body):
    for line in body.split(","):
        if line.strip():
            match = re.fullmatch(r"\s*(?:pub(?:\(\w+\))?\s+)?(\w+)\s*:\s*([^,]+?)\s*", line)
            require(match, f"unparsed Rust field {line}")
            yield match.groups()


def match_records(sources, header):
    # Ordered field names uniquely identify the public counterpart of
    # each private Rust struct, apart from the two borrowed span aliases.
    require(header["va_span"] == header["va_name"], "va_span differs from va_name")
    signatures = {}
    for name, fields in header.items():
        if name not in ("va_span", "va_name"):
            key = tuple(f for f, _ in fields)
            require(key not in signatures, f"ambiguous C record {name}")
            signatures[key] = name
    mapping, bodies = {}, {}
    for module, text in sources.items():
        records = RECORD.findall(text)
        require(len(records) == text.count("repr(C)"), f"unparsed repr(C) in {module}")
        for name, body in records:
            fields = list(rust_fields(body))
            if (module, name) == ("x86", "CpuidTest"):
                fields = [("reg" if n == "register" else n, t) for n, t in fields]
            if (module, name) == ("lib", "Name"):
                mapping[module, name] = "va_name"
            elif (module, name) == ("vm", "Span"):
                mapping[module, name] = "va_span"
            else:
                key = tuple(f for f, _ in fields)
                require(key in signatures, f"unmatched {module}::{name} fields {key}")
                mapping[module, name] = signatures.pop(key)
            bodies[module, name] = fields
    require(not signatures, f"missing Rust records {list(signatures.values())}")
    return mapping, bodies


def resolve(mapping, module, kind):
    if kind.startswith(("*mut ", "*const ")):
        ref, target = kind.split(None, 1)
        return f"{ref} {resolve(mapping, module, target)}"
    array = re.fullmatch(r"\[(.+);\s*(\d+)\]", kind)
    if array:
        return f"[{resolve(mapping, module, array[1])}; {array[2]}]"
    if kind in NATIVE.values():
        return kind
    if "::" in kind:
        path, name = kind.rsplit("::", 1)
        return mapping[path, name]
    for key in (module, module.rpartition("::")[0], module.partition("::")[0], "lib"):
        if (key, kind) in mapping:
            return mapping[key, kind]
    raise ValueError(f"{module} contains unknown type {kind}")


def check(header, sources):
    records, functions = c_api(header)
    mapping, bodies = match_records(sources, records)
    for (module, name), fields in bodies.items():
        record = mapping[module, name]
        for (field, kind), (_, expected) in zip(fields, records[record], strict=True):
            actual = resolve(mapping, module, kind)
            # Rust names both borrowed spans `Name`. Their layouts match (above).
            if expected == "va_span" and actual == "va_name":
                expected = "va_name"
            require(actual == expected, f"{record}.{field} Rust {actual}, C {expected}")
    exports = set()
    for module, text in sources.items():
        matches = FUNCTION.findall(text)
        require(len(matches) == text.count("no_mangle"), f"unparsed export in {module}")
        for name, args, result in matches:
            require(name not in exports, f"duplicate export {name}")
            exports.add(name)
            actual = resolve(mapping, module, result), [
                resolve(mapping, module, kind) for _, kind in rust_fields(args)]
            expected = functions.get(name)
            require(actual == expected, f"{name} Rust {actual}, C {expected}")
    require(exports == set(functions), f"missing Rust exports {set(functions) - exports}")
    return len(exports), len(records), sum(map(len, records.values()))


def controls(header, sources):
    """Check that common forms of drift fail before building either library."""
    cases = (
        ("lib", "operands: [Operand; 5]", "operands: [Operand; 4]", "va_instruction.operands"),
        ("lib", "target: u16,", "target: i16,", "va_profile.target"),
        ("lib", "read: u32,\n    written: u32,", "written: u32,\n    read: u32,", "unmatched lib::Effects"),
        ("lib", "fn va_version() -> u32", "fn va_version() -> u64", "va_version Rust"),
        ("lib", "fn va_version()", "fn va_unlisted()", "va_unlisted Rust"),
        ("lib", "profile: *mut Profile) -> i32", "profile: *const Profile) -> i32", "va_default Rust"),
        ("lib", "#[repr(C)]\npub struct Profile", "pub struct Profile", "missing Rust records"),
        ("usage", "active: *mut u64,", "active: *mut u32,", "va_x86_masked_memory_use Rust"),
    )
    for module, old, new, diagnostic in cases:
        require(old in sources[module], f"stale declaration in negative control {old!r}")
        changed = sources[module].replace(old, new, 1)
        try:
            check(header, {**sources, module: changed})
        except ValueError as exc:
            if diagnostic not in str(exc):
                raise
        else:
            raise AssertionError(f"accepted ABI change {old!r} to {new!r}")
    print(f"Rejected {len(cases)} Rust declaration mutations")


if __name__ == "__main__":
    header = (C_ROOT / "include/varcha.h").read_text(encoding="utf-8")
    sources = rust_sources(C_ROOT / "src")
    exports, records, fields = check(header, sources)
    print(f"Rust/C declarations agree on {exports} functions, {records} records, {fields} fields")
    controls(header, sources)
