"""gen.py: write var/gA{a}B{b}C{c}.rs variants of var/v0.rs (the E3g head)."""
C='/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1prefix'
s=open(C+'/var/v0.rs','rb').read().decode()
blk="""                let b1 = w[1];\r
                let rex = LEADS[usize::from(b1)];\r
                if rex & VECTOR != 0 {\r
                    return Ok(None);\r
                }\r
                let w1 = u64::from_le_bytes(*w[1..].first_chunk().unwrap());\r
                let w2 = u64::from_le_bytes(*w[2..].first_chunk().unwrap());\r
                let is_rex = b1 & 0xf0 == 0x40;\r
                let x = core::hint::select_unpredictable(is_rex, w2, w1);\r
"""
assert s.count(blk)==1
A = [blk,
"""                let b1 = w[1];\r
                let rex = LEADS[usize::from(b1)];\r
                let w1 = u64::from_le_bytes(*w[1..].first_chunk().unwrap());\r
                let w2 = u64::from_le_bytes(*w[2..].first_chunk().unwrap());\r
                let is_rex = b1 & 0xf0 == 0x40;\r
                let x = core::hint::select_unpredictable(is_rex, w2, w1);\r
""",
"""                let b1 = w[1];\r
                let is_rex = b1 & 0xf0 == 0x40;\r
                let rex = if is_rex { b1 } else { 0 };\r
                let w1 = u64::from_le_bytes(*w[1..].first_chunk().unwrap());\r
                let x = w1 >> (8 * u32::from(is_rex));\r
""",
"""                let b1 = w[1];\r
                let is_rex = b1 & 0xf0 == 0x40;\r
                let rex = if is_rex { b1 } else { 0 };\r
                let w1 = u64::from_le_bytes(*w[1..].first_chunk().unwrap());\r
                let w2 = u64::from_le_bytes(*w[2..].first_chunk().unwrap());\r
                let x = core::hint::select_unpredictable(is_rex, w2, w1);\r
"""]
miss_a="""    let Some(layout) = e.layout else {\r
        return Ok(None);\r
    };\r
    // The 90h alias"""
miss_b="""    let Some(layout) = e.layout else {\r
        if OPSIZE && raw & 0xf8 == 0xd8 && w[0] != 0x66 {\r
            core::hint::cold_path();\r
            if let Some((h, len)) = legacy::x87_long(p, w, rex, at, x) {\r
                return Ok(Some(finish(h, rex, mr, len)));\r
            }\r
        }\r
        return Ok(None);\r
    };\r
    // The 90h alias"""
assert s.count(miss_a)==1
names=[]
for a in range(4):
    for b in range(2):
        for c in range(2):
            t=s.replace(blk, ("                core::hint::cold_path();\r\n" if b else "") + A[a])
            if c: t=t.replace(miss_a, miss_b)
            n=f"gA{a}B{b}C{c}"
            open(f"{C}/var/{n}.rs","wb").write(t.encode())
            names.append(n)
print(" ".join(names))
