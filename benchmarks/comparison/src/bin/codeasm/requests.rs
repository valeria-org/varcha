//! Optional transport of the final typed test requests for other language
//! clients. No textual assembly, source or product definitions are produced.
use super::*;
use std::fmt::Write;

pub(super) struct Request {
    pub profile: Profile,
    pub api: &'static str,
    pub name: String,
    pub vector: VectorOptions,
    pub flags: u32,
    pub edits: u64,
}

impl Request {
    pub fn new(mode: u32, name: &str) -> Self {
        Self {
            profile: Profile { mode, ..DEFAULT },
            api: "scalar",
            name: name.to_string(),
            flags: 0,
            edits: 0,
            vector: VectorOptions::default(),
        }
    }
    pub fn header() {
        println!(
            "method\tmode\toptions\textensions\thi\text2\tapi\tname\targs\tflags\tprefix\tbits\tmask\tbroadcast\tedits\tip\tstatus\tcode\tmodifiers\tbytes"
        );
    }
    pub fn write(
        &self,
        method: &str,
        args: &[Operand<'_>],
        ip: u64,
        result: Result<Option<&Instruction<'_>>>,
    ) {
        let p = self.profile;
        let v = self.vector;
        let mut operands = String::new();
        for arg in args {
            if !operands.is_empty() {
                operands.push(',')
            }
            match arg {
                Operand::Reg(n) => write!(operands, "r:{n}"),
                Operand::Imm(n) => write!(operands, "i:{n}"),
                Operand::Signed(n) => write!(operands, "s:{n}"),
                Operand::Target(n) => write!(operands, "t:{n}"),
                Operand::Mem(m) => {
                    assert_eq!(m.target, None);
                    write!(
                        operands,
                        "m:{}:{}:{}:{}:{}",
                        m.base, m.index, m.scale, m.displacement, m.width
                    )
                }
                _ => unreachable!(),
            }
            .unwrap();
        }
        if operands.is_empty() {
            operands.push('-')
        }
        let mut hex = String::new();
        let (status, code, modifiers) = match result {
            Ok(None) => {
                hex.push('-');
                ("ok", 0, 0)
            }
            Ok(Some(i)) => {
                let mut out = [0; 15];
                let n = encode(i, ip, &mut out).unwrap();
                for b in &out[..n] {
                    write!(hex, "{b:02x}").unwrap()
                }
                ("ok", i.code, i.modifiers)
            }
            Err(e) => {
                hex.push('-');
                (
                    match e {
                        Error::Operand => "operand",
                        Error::Invalid => "invalid",
                        Error::Profile => "profile",
                        _ => panic!("unexpected request {method} {e:?}"),
                    },
                    0,
                    0,
                )
            }
        };
        println!(
            "{method}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{operands}\t{}\t{}\t{}\t{}\t{}\t{}\t{ip}\t{status}\t{code}\t{modifiers}\t{hex}",
            p.mode,
            p.options,
            p.extensions,
            p.extensions_hi,
            p.extensions_2,
            self.api,
            self.name,
            self.flags,
            v.prefix as u8,
            v.bits,
            v.evex.mask,
            u8::from(v.evex.broadcast),
            self.edits
        );
    }
}
