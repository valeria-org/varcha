import sys, re
root = "/home/claude/projects/varcha-ws/varcha-c4/backends/x86/src/read/"
targets = {
    "compact/index.rs": [("CACHE", "Entry; CAPACITY")],
    "compact/legacy.rs": [("WIDTHS", "[Width; 2]; CAPACITY"), ("X87_HEADS", "u32; 2048")],
    "compact/lengths.rs": [("HEADS", "u8; 32768"), ("ADDRESS_SIB", "u8; 2048")],
    "compact.rs": [("REG_FIELDS", "u16; 2048"), ("LOW_FIELDS", "u16; 2048")],
}
for f, names in targets.items():
    p = root + f
    raw = open(p, 'rb').read().decode()
    crlf = '\r\n' in raw
    d = raw.replace('\r\n', '\n')
    for name, ty in names:
        head = f"const {name}: &[{ty}] = &{{"
        assert d.count(head) == 1, (f, head)
        start = d.index(head)
        # find the end of this item: the first "\n};" after start
        end = d.index("\n};", start)
        d = d[:start] + f"static {name}: [{ty}] = {{" + d[start + len(head):]
    out = d.replace('\n', '\r\n') if crlf else d
    open(p, 'wb').write(out.encode())
    print(f, 'ok')
