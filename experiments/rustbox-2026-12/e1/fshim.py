"""Rename F1/F3 accessor definitions and add #[deprecated] shims with the old names.
Usage: fshim.py add | remove"""
import re, sys
from pathlib import Path
A = "backends/arm/src/"
X = "backends/x86/src/"
U = "u64"
S = "&'static str"
# file, impl header line text, old, new, return type, extra params
SPECS = [
    (A+"atomic.rs", "impl Form {", "feature", "options", U, ""),
    (A+"branch64.rs", "impl Form {", "feature", "options", U, ""),
    (A+"crypto.rs", "impl Op {", "feature", "options", U, ""),
    (A+"integer.rs", "impl Form {", "feature", "options", U, ""),
    (A+"mte.rs", "impl Op {", "feature", "options", U, ""),
    (A+"pauth/forms.rs", "impl Form {", "feature", "options", U, ""),
    (A+"simd/mixed.rs", "impl Form {", "feature", "options", U, ""),
    (A+"mops.rs", "impl Form {", "option", "options", U, ""),
    (A+"system/forms.rs", "impl Form {", "option", "options", U, ""),
    (A+"load/special.rs", "impl Op {", "extension", "extensions", U, ""),
    (A+"mops.rs", "impl Form {", "extension", "extensions", U, ""),
    (A+"ordered.rs", "impl Form {", "extension", "extensions", U, ""),
    (A+"simd/mixed.rs", "impl Form {", "extension", "extensions", U, ""),
    (A+"system/forms.rs", "impl Form {", "extension", "extensions", U, ""),
    (X+"d3now.rs", "impl D3NowOp {", "extension", "extensions", U, ""),
    (X+"padlock.rs", "impl PadLockOp {", "extension", "extensions", U, ""),
    (X+"cyrix.rs", "impl CyrixOp {", "extension", "extensions_1", U, ""),
    (X+"historical.rs", "impl HistoricalOp {", "extension", "extensions_1", U, ""),
    (X+"msr.rs", "impl MsrOp {", "extension", "extensions_1", U, ""),
    (X+"ace.rs", "impl AceOp {", "extension_2", "extensions_2", U, ""),
    (A+"branch64.rs", "impl Form {", "name", "mnemonic", S, ""),
    (A+"crypto.rs", "impl Op {", "name", "mnemonic", S, ""),
    (A+"integer.rs", "impl Form {", "name", "mnemonic", S, ""),
    (A+"lsui.rs", "impl Form {", "name", "mnemonic", S, ""),
    (A+"mops.rs", "impl Form {", "name", "mnemonic", S, ""),
    (A+"mte.rs", "impl Op {", "name", "mnemonic", S, ""),
    (A+"ordered.rs", "impl Form {", "name", "mnemonic", S, ""),
    (A+"pauth/forms.rs", "impl Form {", "name", "mnemonic", S, ""),
    (A+"simd/mixed.rs", "impl Operation {", "name", "mnemonic", S, ""),
    (A+"simd/mixed.rs", "impl Form {", "name", "mnemonic", S, ""),
    (A+"sme/array.rs", "impl Arithmetic {", "name", "mnemonic", S, ""),
    (A+"sme/tiles.rs", "impl Form {", "name", "mnemonic", S, ""),
    (A+"sme/transfer.rs", "impl Transfer {", "name", "mnemonic", S, ""),
    (A+"sve/predicated.rs", "impl Arithmetic {", "name", "mnemonic", S, ""),
    (A+"system/forms.rs", "impl Form {", "name", "mnemonic", S, ""),
    (A+"system/operation.rs", "impl Operation {", "name", "mnemonic", S, ""),
    (X+"ace.rs", "impl AceOp {", "name", "mnemonic", S, ""),
    (X+"amx.rs", "impl AmxOp {", "name", "mnemonic", S, ""),
    (X+"cyrix.rs", "impl CyrixOp {", "name", "mnemonic", S, ""),
    (X+"descriptor.rs", "impl DescriptorOp {", "name", "mnemonic", S, ""),
    (X+"fixed01.rs", "impl Fixed01 {", "name", "mnemonic", S, ""),
    (X+"historical.rs", "impl HistoricalOp {", "name", "mnemonic", S, ""),
    (X+"keylocker.rs", "impl KeyLockerOp {", "name", "mnemonic", S, ""),
    (X+"mpx.rs", "impl MpxOp {", "name", "mnemonic", S, ""),
    (X+"msr.rs", "impl MsrOp {", "name", "mnemonic", S, ""),
    (X+"opmask.rs", "impl MaskOp {", "name", "mnemonic", "Option<&'static str>", "bits: u8"),
    (X+"state.rs", "impl StateOp {", "name", "mnemonic", S, ""),
    (X+"system.rs", "impl SystemOp {", "name", "mnemonic", S, ""),
]
TAG = "// E1-SHIM"

def add():
    for file, header, old, new, ret, extra in SPECS:
        p = Path(file)
        t = p.read_bytes().decode()
        nl = "\r\n" if "\r\n" in t else "\n"
        params = ", " + extra if extra else ""
        args = extra.split(":")[0] if extra else ""
        sig = re.compile(rf"(\n    pub )(const )?fn {old}\(self{re.escape(params)}\) -> {re.escape(ret)} \{{")
        hits = sig.findall(t)
        # find the definition inside the impl block that starts with header
        start = t.index("\n" + header) if ("\n" + header) in t else t.index(header)
        m = sig.search(t, start)
        assert m, (file, old)
        is_const = m.group(2) or ""
        t = t[:m.start()] + f"{m.group(1)}{is_const}fn {new}(self{params}) -> {ret} {{" + t[m.end():]
        h = t.index(header, start)
        eol = t.index("\n", h) + 1
        shim = (f"    #[deprecated] {TAG}{nl}    #[allow(missing_docs)] {TAG}{nl}"
                f"    pub {is_const}fn {old}(self{params}) -> {ret} {{ self.{new}({args}) }} {TAG}{nl}")
        t = t[:eol] + shim + t[eol:]
        p.write_bytes(t.encode())
        print(file, old, "->", new, "const" if is_const else "")

def remove():
    for file in sorted({s[0] for s in SPECS}):
        p = Path(file)
        t = p.read_bytes().decode()
        lines = t.split("\n")
        kept = [l for l in lines if TAG not in l]
        p.write_bytes("\n".join(kept).encode())
        print(file, len(lines) - len(kept))

{"add": add, "remove": remove}[sys.argv[1]]()
