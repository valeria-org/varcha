//! Handwritten MC source. Assemble first, then compare native decoding,
//! operand text, typed reconstruction and reassembly of the normalized text.
#![cfg(all(feature = "asm", feature = "format"))]
mod support;
use support::llvm;
use varcha_core::{Instruction, Operand, Profile, State, Syntax};
use varcha_mips::*;

const IP: u64 = 0x1004;
const ASSEMBLY: &str = r#"shared
wsbh $3, $6
seb $3, $6
seh $3, $6
rdhwr $3, $29
mfc0 $7, $4, 3
mtc0 $7, $4, 3
di $7
ei $7
tlbr
tlbwi
tlbwr
tlbp
eret
deret
wait
mfc2 $7, $4, 3
mtc2 $7, $4, 3
synci -120($6)
cache 17, -120($6)
pref 4, -120($6)
lwc2 $7, -120($6)
swc2 $7, -120($6)
ldc2 $7, -120($6)
sdc2 $7, -120($6)
sdbbp 56
jalr.hb $3, $6
clz $3, $6
clo $3, $6
lbe $7, -120($6)
lbue $7, -120($6)
lhe $7, -120($6)
lhue $7, -120($6)
lwe $7, -120($6)
sbe $7, -120($6)
she $7, -120($6)
swe $7, -120($6)
cachee 17, -120($6)
prefe 4, -120($6)
wide
dsbh $3, $6
dshd $3, $6
dmfc0 $7, $4, 3
dmtc0 $7, $4, 3
dmfc2 $7, $4, 3
dmtc2 $7, $4, 3
dclz $3, $6
dclo $3, $6
old
madd $3, $6
maddu $3, $6
msub $3, $6
msubu $3, $6
teqi $7, -1
tgei $7, -1
tgeiu $7, -1
tlti $7, -1
tltiu $7, -1
tnei $7, -1
jr.hb $6
jalx 512
lwl $7, -120($6)
lwr $7, -120($6)
swl $7, -120($6)
swr $7, -120($6)
lwle $7, -120($6)
lwre $7, -120($6)
swle $7, -120($6)
swre $7, -120($6)
oldwide
ldl $7, -120($6)
ldr $7, -120($6)
sdl $7, -120($6)
sdr $7, -120($6)
new
lsa $7, $4, $6, 3
seleqz $7, $4, $6
selnez $7, $4, $6
bitswap $3, $6
align $7, $4, $6, 2
rdhwr $3, $4, 3
addiupc $7, -120
lwpc $7, -120
auipc $7, -525
aluipc $7, -525
aui $7, $4, 65011
tlbinv
tlbinvf
eretnc
evp $7
dvp $7
sigrie 13
nal
bal -120
bc2eqz $7, -120
bc2nez $7, -120
newwide
daui $7, $4, 65011
dahi $7, $7, 65011
dati $7, $7, 65011
dlsa $7, $4, $6, 3
dbitswap $3, $6
dalign $7, $4, $6, 7
ldpc $7, -120
lwupc $7, -120"#;

fn source(p: Profile) -> Vec<&'static str> {
    let new = p.options & R6 != 0;
    let wide = p.mode == 64;
    let mut enabled = false;
    let mut selected = Vec::new();
    for line in ASSEMBLY.lines() {
        enabled = match line {
            "shared" => true,
            "wide" => wide,
            "old" => !new,
            "oldwide" => !new && wide,
            "new" => new,
            "newwide" => new && wide,
            _ => {
                if enabled {
                    selected.push(line);
                }
                continue;
            }
        };
    }
    selected
}

fn assemble<S: AsRef<str>>(cpu: &str, triple: &str, lines: &[S]) -> Vec<u8> {
    let mut input = String::from(r#"module asm ".set noat\0A.set noreorder\0A"#);
    for line in lines {
        input.push_str(line.as_ref());
        input.push_str("\\0A");
    }
    input.push_str("\"\n");
    let object = llvm(
        "llc",
        &[
            &format!("-mtriple={triple}"),
            &format!("-mcpu={cpu}"),
            "-mattr=+eva",
            "-filetype=obj",
            "-o",
            "-",
        ],
        input.into_bytes(),
    );
    let bytes = llvm(
        "llvm-objcopy",
        &["-O", "binary", "--only-section=.text", "-", "-"],
        object,
    );
    assert_eq!(bytes.len(), 4 * lines.len());
    bytes
}

/// LLVM uses raw signed offsets for PCREL. Varcha stores resolved addresses,
/// aligning IP only for LDPC and ALUIPC. Classic JALX uses an absolute target.
fn to_mc(i: &Instruction<'_>) -> String {
    let mut text = String::new();
    format(i, Syntax::Default, &mut text).unwrap();
    match i.mnemonic {
        "rdhwr" if i.operands[2] == Operand::Imm(0) => text.truncate(text.len() - 3),
        "wait" if i.operands[0] == Operand::Imm(0) => text.truncate(4),
        _ => {}
    }
    let target = match i.operands().last() {
        Some(Operand::Target(t)) => *t,
        Some(Operand::Mem(m)) if m.target.is_some() => m.target.unwrap(),
        _ => return text,
    };
    let (base, scale) = match i.mnemonic {
        "jalx" => (0, 1),
        "addiupc" | "lwpc" | "lwupc" => (IP, 1),
        "ldpc" => (IP & !7, 1),
        "auipc" => (IP, 65536),
        "aluipc" => (IP & !65535, 65536),
        _ => (IP + 4, 1),
    };
    let delta = target.wrapping_sub(base);
    let delta = if i.profile.mode == 32 {
        delta as i32 as i64
    } else {
        delta as i64
    };
    text.truncate(text.rfind(' ').unwrap() + 1);
    text.push_str(&(delta / scale).to_string());
    text
}

#[test]
#[ignore = "Requires MIPS-enabled llc and llvm-objcopy"]
fn llvm_standard_scalar_and_system() {
    for (profile, cpu, expected, be, le) in [
        (MIPS32, "mips32r2", 58, "mips", "mipsel"),
        (MIPS32.with_options(R6), "mips32r6", 59, "mips", "mipsel"),
        (MIPS64, "mips64r2", 70, "mips64", "mips64el"),
        (
            MIPS64.with_options(R6),
            "mips64r6",
            75,
            "mips64",
            "mips64el",
        ),
    ] {
        for (order, triple) in [(0, le), (BIG_ENDIAN, be)] {
            let p = profile.with_options(profile.options | EVA | COP2 | order);
            let lines = source(p);
            assert_eq!(lines.len(), expected);
            let object = assemble(cpu, triple, &lines);
            let mut observed = Vec::new();
            for (&line, wire) in lines.iter().zip(object.as_chunks::<4>().0) {
                let (i, _) = decode(p, wire, IP, State::default(), true)
                    .unwrap_or_else(|e| panic!("{cpu} {line} {e:?}"));
                assert!(i.available);
                let text = to_mc(&i);
                assert_eq!(text, line, "{cpu} {triple} {wire:02x?}");
                let made = standard_from_code(p, IP, i.code, i.operands()).unwrap();
                assert_eq!(made.effects, i.effects);
                let mut out = [0u8; 4];
                assert_eq!(encode(&made, IP, &mut out), Ok(4));
                assert_eq!(*wire, out);
                observed.push(text);
            }
            assert_eq!(assemble(cpu, triple, &observed), object);
            println!("{cpu} {triple} matched {expected} statements");
        }
    }
}
