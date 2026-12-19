import re, sys
R='/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/probe/'
X='backends/x86/src/'; A='backends/arm/src/'
# (file, line regex, tag, optional enum scope)
T=[
 ('crates/core/src/lib.rs', r'pub const fn rflags\(', 'core.rflags'),
 ('crates/core/src/lib.rs', r'pub extensions_hi: u64', 'core.extensions_hi'),
 ('crates/core/src/lib.rs', r'pub const fn with_extensions_hi', 'core.with_extensions_hi'),
 ('crates/core/src/lib.rs', r'pub extensions_2: u64', 'core.extensions_2'),
 ('crates/core/src/lib.rs', r'pub const fn with_extensions_2', 'core.with_extensions_2'),
 ('crates/core/src/lib.rs', r'pub a: u64', 'core.State.a', 'pub struct State'),
 ('crates/core/src/lib.rs', r'pub b: u64', 'core.State.b', 'pub struct State'),
 ('crates/core/src/lib.rs', r'pub read: u32', 'core.Effects.read', 'pub struct Effects'),
 ('crates/core/src/lib.rs', r'pub written: u32', 'core.Effects.written', 'pub struct Effects'),
 ('crates/core/src/lib.rs', r'pub reads: u8', 'core.Effects.reads', 'pub struct Effects'),
 ('crates/core/src/lib.rs', r'pub writes: u8', 'core.Effects.writes', 'pub struct Effects'),
 ('crates/disasm/src/listing.rs', r'pub struct Display<', 'facade.Display'),
 (X+'lib.rs', r'pub const SHA: u64', 'x86.SHA'),
 (X+'lib.rs', r'pub const SM3: u64', 'x86.SM3'),
 (X+'lib.rs', r'pub const SHA512: u64', 'x86.SHA512'),
 (X+'lib.rs', r'pub const SM4: u64', 'x86.SM4'),
 (X+'lib.rs', r'pub const CLFSH: u64', 'x86.CLFSH'),
 (X+'lib.rs', r'pub const CLFLUSHOPT: u64', 'x86.CLFLUSHOPT'),
 (X+'lib.rs', r'pub const fn high8\(', 'x86.high8'),
 (X+'lib.rs', r'pub const fn high_byte\(', 'x86.high_byte'),
 (X+'simd3a.rs', r'^\s+Pcmpestr[mi]64,', 'x86.Pcmpestr64'),
 (X+'construct.rs', r'^\s+(Eq|Gt)(8|16|32),', 'x86.EvexCompare', 'pub enum EvexCompare'),
 (X+'construct.rs', r'^\s+[A-Z][a-z]+(Ps|Pd),', 'x86.Packed.mixed', 'pub enum Packed'),
 (X+'construct.rs', r'^\s+Mov[A-Z][A-Za-z0-9]*,', 'x86.EvexMove', 'pub enum EvexMove'),
 (X+'construct.rs', r'^\s+[A-Z][a-z]+(Ss|Sd),', 'x86.ScalarFp', 'pub enum ScalarFp'),
 (X+'fp16.rs', r'^\s+Addph,', 'x86.Fp16.Addph'),
 (X+'opinfo.rs', r'pub const [A-Z_]+: u32', 'x86.OpFlags.consts', 'impl OpFlags'),
 (X+'opinfo.rs', r'pub const fn contains\(self, flag: u32\)', 'x86.OpFlags.contains', 'impl OpFlags'),
 (X+'cpuid.rs', r'^pub struct Test \{', 'x86.cpuid.Test'),
 (X+'cpuid.rs', r'^pub enum Register \{', 'x86.cpuid.Register'),
 (X+'diagnostics.rs', r'^pub enum Exception \{', 'x86.Exception'),
 (X+'effects/observations.rs', r'^pub enum CpuProfile \{', 'x86.CpuProfile'),
 (X+'vector_form.rs', r'pub fn opcode_map\(', 'x86.opcode_map'),
 (X+'knc.rs', r'pub fn opcode_map\(', 'x86.opcode_map'),
 (X+'d3now.rs', r'^\s+Pfrsqit1,', 'x86.Pfrsqit1'),
 (X+'cyrix.rs', r'pub const fn extension\(', 'x86.acc.extension->hi'),
 (X+'historical.rs', r'pub const fn extension\(', 'x86.acc.extension->hi'),
 (X+'msr.rs', r'pub const fn extension\(', 'x86.acc.extension->hi'),
 (X+'d3now.rs', r'pub fn extension\(', 'x86.acc.extension'),
 (X+'padlock.rs', r'pub fn extension\(', 'x86.acc.extension'),
 (X+'amx.rs', r'pub const fn extensions\(', 'x86.acc.extensions'),
 (X+'keylocker.rs', r'pub fn extensions\(', 'x86.acc.extensions'),
 (X+'ace.rs', r'pub const fn extension_2\(', 'x86.acc.extension_2'),
 (A+'lib.rs', r'pub const SHA2: u64', 'arm.SHA2'),
 (A+'lib.rs', r'pub const [CVZN]: u32', 'arm.CVZN'),
 (A+'lib.rs', r'pub const NZCV: u32', 'arm.NZCV'),
 (A+'system.rs', r'pub const FLAGS: Register', 'arm.system.FLAGS'),
]
for f in ['atomic.rs','branch64.rs','crypto.rs','integer.rs','mte.rs','pauth/forms.rs','simd/mixed.rs']:
    T.append((A+f, r'pub (const )?fn feature\(self\)', 'arm.acc.feature'))
for f in ['mops.rs','system/forms.rs']:
    T.append((A+f, r'pub (const )?fn option\(self\) -> u64', 'arm.acc.option'))
for f in ['mops.rs','ordered.rs','load/special.rs','simd/mixed.rs','system/forms.rs']:
    T.append((A+f, r'pub (const )?fn extension\(self\)', 'arm.acc.extension'))
T.append((A+'rcw.rs', r'pub (const )?fn extensions\(self\)', 'arm.acc.extensions'))
# fields
for f in ['simd/scalar/control.rs','sme/outer.rs','atomic.rs','sve.rs','sve/fp.rs','simd/qc.rs','pauth/effects.rs','sme.rs','simd/controls.rs']:
    T.append((A+f, r'^\s+pub (streaming_)?feature: u64', 'arm.field.feature'))
for f in ['fpatomic.rs','sme/outer.rs','rcw.rs','sve.rs','sve/fp.rs','sme.rs','simd/controls.rs']:
    T.append((A+f, r'^\s+pub (streaming_)?extensions?: u64', 'arm.field.extension'))
# name() accessors that return mnemonics
for f in ['branch64.rs','crypto.rs','integer.rs','lsui.rs','mops.rs','mte.rs','ordered.rs','sve/predicated.rs','simd/mixed.rs','sme/array.rs','sme/tiles.rs','sme/transfer.rs','system/forms.rs','system/operation.rs','pauth/forms.rs']:
    T.append((A+f, r'pub (const )?fn name\(self\) -> &', 'arm.acc.name'))
for f in ['apple.rs','fpatomic.rs','rcw.rs']:
    T.append((A+f, r'pub (const )?fn mnemonic\(self\)', 'arm.acc.mnemonic'))
for f in ['ace.rs','amx.rs','cyrix.rs','descriptor.rs','fixed01.rs','historical.rs','keylocker.rs','mpx.rs','msr.rs','state.rs','system.rs']:
    T.append((X+f, r'pub (const )?fn name\(self\) -> &', 'x86.acc.name'))
T.append((X+'opmask.rs', r'pub (const )?fn name\(self, bits', 'x86.acc.name'))
for f in ['avx10_aux.rs','knc.rs','vector_form.rs','vector_select.rs']:
    T.append((X+f, r'pub (const )?fn mnemonic\(self\)', 'x86.acc.mnemonic'))

done={}
files={}
for t in T:
    f,rx,tag=t[0],t[1],t[2]; scope=t[3] if len(t)>3 else None
    if f not in files: files[f]=open(R+f,'rb').read().decode().split('\n')
    L=files[f]; out=[]; inscope = scope is None; depth=0; n=0
    i=0
    new=[]
    active = scope is None
    for line in L:
        if scope is not None and line.lstrip().startswith(scope) :
            active=True; depth=0
        if active and re.search(rx,line):
            ind=re.match(r'\s*',line).group(0)
            new.append(f'{ind}#[deprecated(note = "PROBE:{tag}")]\r' if line.endswith('\r') else f'{ind}#[deprecated(note = "PROBE:{tag}")]')
            n+=1
        new.append(line)
        if scope is not None and active:
            depth += line.count('{') - line.count('}')
            if depth<=0 and '}' in line: active=False
    files[f]=new
    done[(f,tag)]=n
for f,L in files.items(): open(R+f,'wb').write('\n'.join(L).encode())
for (f,tag),n in done.items():
    print(n, tag, f) if n==0 or '-v' in sys.argv else None
print('total inserted', sum(done.values()))
