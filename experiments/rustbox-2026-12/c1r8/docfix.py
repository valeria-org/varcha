p='/home/claude/projects/varcha-ws/varcha-c1/backends/x86/src/read/compact/lengths.rs'
s=open(p).read()
reps=[
('''//! in the time of one. In long mode a plain head's length comes from one
//! table entry per opcode, ModRM.reg and REX.W, built from the plain cache,
//! without a branch. Every head a chain cannot measure goes to the summary
//! reader.''','''//! in the time of one. In long mode a plain head's length comes from one
//! table entry by map, opcode, REX.W and ModRM.mod and ModRM.reg, built
//! from the plain cache, without a branch. Every head a chain cannot
//! measure goes to the summary reader.'''),
('''/// a flag in part of a register: such a write waits on the register's old
/// value, which tied the two chains of the scan together.''','''/// a flag in part of a register: such a write waits on the register's old
/// value, which tied the chains of the scan together.'''),
]
for a,b in reps:
    assert a in s, a[:50]; s=s.replace(a,b,1)
open(p,'w').write(s)
print('ok')
