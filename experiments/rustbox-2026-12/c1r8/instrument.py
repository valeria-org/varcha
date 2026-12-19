"""Add or remove debug counters in lengths.rs and their re-exports. instrument.py on|off"""
import sys, re
R='/home/claude/projects/varcha-ws/varcha-c1/'
def ed(p, old, new, must=True):
    s=open(R+p,newline='').read()
    crlf='\r\n' in s
    if crlf: old=old.replace('\n','\r\n'); new=new.replace('\n','\r\n')
    if old not in s:
        if must: sys.exit(f'{p}: missing {old!r}')
        return
    s=s.replace(old,new,1); open(R+p,'w',newline='').write(s)
on = sys.argv[1] == 'on'
pairs = [
 ('backends/x86/src/read/compact.rs','mod index;\n','mod index;\npub use index::lengths::STATS;\n'),
 ('backends/x86/src/read.rs','pub use compact::{CompactDecoder, CompactInstruction};','pub use compact::{CompactDecoder, CompactInstruction, STATS};'),
 ('backends/x86/src/lib.rs','pub use read::{','pub use read::STATS;\npub use read::{'),
 ('backends/x86/src/read/compact/lengths.rs','use super::*;\n','use super::*;\nuse core::sync::atomic::{AtomicUsize, Ordering::Relaxed};\n/// Debug.\npub static STATS: [AtomicUsize; 8] = [const { AtomicUsize::new(0) }; 8];\n#[inline(always)]\nfn bump(i: usize, n: usize) { STATS[i].fetch_add(n, Relaxed); }\n'),
 ('benchmarks/inst/src/bin/shapes.rs','            println!("{h},{job},{n},{passes},{acc}");\n','            println!("{h},{job},{n},{passes},{acc}");\n            eprintln!("stats {:?}", x86::STATS.iter().map(|x| x.load(std::sync::atomic::Ordering::Relaxed) / passes).collect::<Vec<_>>());\n'),
]
for p,a,b in pairs:
    if on: ed(p,a,b)
    else: ed(p,b,a)
# bump markers: lines containing '/*bump N*/' are toggled between comment and code
p=R+'backends/x86/src/read/compact/lengths.rs'
s=open(p).read()
if on: s=re.sub(r'// BUMP\((\d+), ([^)]*)\)', r'bump(\1, \2); // BUMP', s)
else: s=re.sub(r'bump\((\d+), ([^)]*)\); // BUMP', r'// BUMP(\1, \2)', s)
open(p,'w').write(s)
