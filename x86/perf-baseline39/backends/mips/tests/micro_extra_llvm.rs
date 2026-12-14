//! Independent, handwritten MC cases for the integer and system additions.
//! GNU signatures and disputed MC encodings have separate manual checks.
#![cfg(all(feature = "asm", feature = "format", feature = "info"))]
mod support;

use support::llvm;
use varcha_core::{Instruction, Operand, State, Syntax};
use varcha_mips::*;

const IP: u64 = 0x1006;

const BOTH: &str = r#"lwp $7, -120($6)
swp $7, -120($6)
lwm32 $16, $17, $31, -120($6)
swm32 $16, $17, $31, -120($6)
lwm32 $31, -120($6)
swm32 $31, -120($6)
cache 17, 120($6)
pref 4, 120($6)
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
di $7
ei $7
synci -120($6)
tlbp
tlbr
tlbwi
tlbwr
eret
deret
wait 5
break 7, 5
sdbbp 56
teq $3, $6, 4
tge $3, $6, 4
tgeu $3, $6, 4
tlt $3, $6, 4
tltu $3, $6, 4
tne $3, $6, 4"#;

const PRE: &str = r#"teqi $7, -1
tgei $7, -1
tgeiu $7, -1
tlti $7, -1
tltiu $7, -1
tnei $7, -1
rdhwr $3, $29
lwle $7, -120($6)
lwre $7, -120($6)
swle $7, -120($6)
swre $7, -120($6)"#;

const LATEST: &str = r#"lwc2 $7, -120($6)
swc2 $7, -120($6)
ldc2 $7, -120($6)
sdc2 $7, -120($6)
mfc0 $7, $4, 3
mtc0 $7, $4, 3
mfhc0 $7, $4, 3
mthc0 $7, $4, 3
mfc2 $7, $4
mtc2 $7, $4
rdpgpr $7, $4
wrpgpr $7, $4
rdhwr $7, $3, 5
clo $3, $4
bitswap $3, $4
sigrie 7
bc2eqzc $7, 64
bc2nezc $7, 64
auipc $7, 12
aluipc $7, 12
evp $0
dvp $0
tlbinv
tlbinvf
eretnc
lwpc $7, -120
addiupc $7, -120
jalrc.hb $3, $6"#;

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
            "-mattr=+micromips,+eva",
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

/// LLVM uses raw signed offsets for PCREL and branch immediates.
fn to_mc(i: &Instruction<'_>) -> String {
    let mut text = String::new();
    format(i, Syntax::Default, &mut text).unwrap();
    let (base, scale) = match i.mnemonic {
        "rdhwr" if i.operands[2] == Operand::Imm(0) => {
            text.truncate(text.len() - 3);
            return text;
        }
        "auipc" => (IP, 65536),
        "aluipc" => (IP & !65535, 65536),
        "lwpc" | "addiupc" => (IP & !3, 1),
        "bc2eqzc" | "bc2nezc" => (IP + 4, 1),
        _ => return text,
    };
    let address = match i.operands[1] {
        Operand::Target(t) => t,
        Operand::Mem(m) => m.target.unwrap(),
        _ => panic!(),
    };
    text.truncate(text.rfind(' ').unwrap() + 1);
    text.push_str(&(address.wrapping_sub(base) as i32 / scale).to_string());
    text
}

#[test]
#[ignore = "Requires MIPS-enabled llc and llvm-objcopy"]
fn llvm_micro_scalar_system() {
    for (revision, cpu, items) in [(0, "mips32r5", PRE), (R6, "mips32r6", LATEST)] {
        let lines: Vec<_> = BOTH.lines().chain(items.lines()).collect();
        for (order, triple) in [(0, "mipsel"), (BIG_ENDIAN, "mips")] {
            let p = MIPS32.with_options(MICROMIPS | EVA | COP2 | XPA | order | revision);
            let wire = assemble(cpu, triple, &lines);
            let mut observed = Vec::new();
            for (&line, bytes) in lines.iter().zip(wire.as_chunks::<4>().0) {
                let (i, _) = decode(p, bytes, IP, State::default(), true)
                    .unwrap_or_else(|e| panic!("{cpu} {line} {bytes:02x?} {e:?}"));
                assert!(i.available);
                let text = to_mc(&i);
                assert_eq!(text, line, "{cpu} {triple} {bytes:02x?}");
                let made = micro::from_code(p, IP, i.code, i.operands()).unwrap();
                assert_eq!(made.effects, i.effects);
                assert_eq!(micro::effects(&made), micro::effects(&i));
                let mut out = [0; 4];
                assert_eq!(encode(&made, IP, &mut out), Ok(4));
                assert_eq!(*bytes, out);
                observed.push(text);
            }
            assert_eq!(assemble(cpu, triple, &observed), wire);
            println!("{cpu} {triple} matched {} statements", lines.len());
        }
    }
}
