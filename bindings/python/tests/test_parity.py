"""Public interface regression cases shared with the three compiled clients."""
from pathlib import Path
import re
import unittest

from varcha import Decoder, Memory, Profile, Status, Target, VarchaError, presets


def operand(o):
    v = o.value
    if isinstance(v, bytes):
        value = v.hex()
    elif isinstance(v, Memory):
        value = ":".join(map(str, (v.base, v.index, v.scale, v.displacement, v.width,
                                    "-" if v.target is None else v.target)))
    else:
        value = str(v)
    return f"{int(o.kind)}:{value}"


def effects(e):
    return ",".join("-1" if n is None else str(n) for n in
                    (e.read, e.written, e.cleared, e.set, e.undefined_flags, e.reads, e.writes,
                     e.pop, e.push))


class ParityTest(unittest.TestCase):
    def test_documented_usage(self):
        root = Path(__file__).resolve().parents[3]
        for path in (root / "README.md", root / "bindings/python/README.md"):
            examples = re.findall(r"^```python\n(.*?)\n```$", path.read_text(encoding="utf-8"),
                                  re.MULTILINE | re.DOTALL)
            self.assertTrue(examples)
            for n, source in enumerate(examples, 1):
                with self.subTest(path=path, example=n):
                    exec(compile(source, str(path), "exec"), {})

    def test_preset_matrix(self):
        matrix = Path(__file__).resolve().parents[3] / "consumers/examples/parity.psv"
        seen = set()
        for row, line in enumerate(matrix.read_text(encoding="ascii").splitlines()[1:], 2):
            target, name, raw, expected, *fields = line.split("|")
            with self.subTest(preset=name, row=row):
                t = Target(int(target))
                p = Profile.named(t, name)
                seen.add((t, name))
                data = bytes.fromhex(raw)
                stream = Decoder(p, data, 4096)
                i, = stream.batch()
                self.assertEqual(stream.position, len(data))
                self.assertEqual(stream.ip, 4096 + i.advance)
                self.assertEqual(i.profile, p)
                self.assertEqual(i.replay(), data)
                if t is Target.X86:
                    compact, = Decoder(p, data, 4096).scan_x86_fields()
                    detail = i.x86_details()
                    for key in ("code", "advance", "flow", "available", "modifiers", "ip"):
                        self.assertEqual(getattr(compact, key), getattr(i, key), key)
                    for key in ("prefix_len", "opcode", "modrm", "sib", "displacement",
                                "immediate", "immediate2"):
                        self.assertEqual(getattr(compact, key), getattr(detail, key), key)
                if expected in ("-", "context"):
                    self.assertEqual(i.available, expected == "context")
                    with self.assertRaises(VarchaError) as error:
                        i.encode()
                    self.assertEqual(error.exception.status,
                                     Status.CONTEXT if expected == "context" else Status.PROFILE)
                else:
                    self.assertEqual(i.encode().hex(), expected)
                if expected == "-":
                    with self.assertRaises(VarchaError) as error:
                        i.exact()
                    self.assertEqual(error.exception.status, Status.PROFILE)
                elif t is Target.CIL:
                    with self.assertRaises(VarchaError) as error:
                        i.exact()
                    self.assertEqual(error.exception.status, Status.UNSUPPORTED)
                elif expected != "context":
                    detached = i.exact()
                    self.assertEqual(detached.profile, p)
                    self.assertEqual((detached.bytes, detached.ip), (b"", 4096 if t is Target.ARM else 0))
                    canonical_zero = {"30ec001e": "b0ec001e", "00ff2ce3": "00f02ce3", "25ed005e": "a5ed005e"}
                    want = canonical_zero.get(raw, expected) if t is Target.ARM and p.mode != 64 else expected
                    self.assertEqual(detached.encode(4096).hex(), want)
                    if t is Target.X86:
                        self.assertEqual(detached.x86_usage(), i.x86_usage())
                        self.assertEqual(detached.x86_cpuid(), i.x86_cpuid())
                        self.assertEqual(detached.x86_diagnostics(), i.x86_diagnostics())
                    elif want == expected:
                        self.assertEqual(detached.format(), i.format())
                    for key in ("code", "modifiers", "flow", "mnemonic", "operands", "available", "effects"):
                        self.assertEqual(getattr(detached, key), getattr(i, key), key)
                result = i.render()
                self.assertEqual(result.text, fields[-1])
                self.assertEqual("".join(t.text for t in result.tokens), result.text)
                offset = 0
                for token in result.tokens:
                    self.assertEqual(token.offset, offset)
                    self.assertTrue(token.text)
                    if token.operand is not None:
                        self.assertIn(token.operand, range(len(i.operands)))
                    offset += len(token.text.encode())
                self.assertEqual(fields, [
                    str(i.code), str(i.advance), str(int(i.flow)), str(int(i.available)),
                    str(i.modifiers), ",".join(map(operand, i.operands)) or "-",
                    effects(i.effects), i.format(),
                ])
        self.assertEqual(seen, {(t, name) for t in Target for name in presets(t)})
