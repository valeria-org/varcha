//! Physical group aliases in the scalar pool. The source supplies all
//! request fields, including HLE, APX controls and the count encoding.
use super::fixture::{field, hex};
use super::qualified::{address, iced_arg, register};
use varcha_core::{Operand, Profile};
use varcha_x86::{Mnemonic, Modifiers as M, decode_fields, encode, select};

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Groups {
    pub modes: [usize; 3],
    pub alu82: usize,
    pub sal: usize,
    pub test: usize,
    pub explicit_one: usize,
    pub apx: usize,
    pub evex_only: usize,
    pub sal_evex_only: usize,
    pub exact: usize,
}

fn modifiers(text: &str) -> M {
    let mut flags = M::NONE;
    for word in text.split_ascii_whitespace() {
        flags = flags
            | match word {
                "lock" => M::LOCK,
                "xacquire" => M::XACQUIRE,
                "xrelease" => M::XRELEASE,
                "{nf}" => M::NF,
                _ => continue,
            };
    }
    flags
}

fn xed_arg(s: &str) -> Operand<'static> {
    if let Some(hex) = s.strip_prefix("0x") {
        Operand::Imm(u64::from_str_radix(hex, 16).unwrap())
    } else if let Some((ty, mem)) = s.split_once(" ptr [") {
        let bits = match ty {
            "byte" => 8,
            "word" => 16,
            "dword" => 32,
            "qword" => 64,
            _ => panic!("unexpected width {ty}"),
        };
        // This corpus has no IP-relative operands in the selected groups.
        assert!(!mem.contains("ip"));
        address(mem.strip_suffix(']').unwrap(), bits, 0)
    } else {
        Operand::Reg(register(s))
    }
}

impl Groups {
    pub fn iced(&mut self, row: &[&str], p: Profile, bytes: &[u8]) {
        let name = if row[1].ends_with("_82") {
            format!("{}_82", row[2])
        } else if row[1].starts_with("Sal_") {
            "sal_r6".to_owned()
        } else if row[1].starts_with("Test_") && row[1].ends_with("r1") {
            "test_r1".to_owned()
        } else {
            return;
        };
        let args = ["op0=", "op1="].map(|key| iced_arg(field(row[4], key).unwrap()));
        let mut flags = modifiers(row[4]);
        if name == "sal_r6" && row[1].ends_with("_imm8") {
            flags = flags | M::FULL_IMMEDIATE;
        }
        let canonical = field(row[4], "enc=").map(hex);
        self.check(
            p,
            &name,
            &args,
            flags,
            bytes,
            canonical.as_deref().unwrap_or(bytes),
        );
    }

    pub fn xed(&mut self, row: &[&str], p: Profile, bytes: &[u8]) {
        let form = row[2];
        let op = form.split('_').next().unwrap();
        let shift = matches!(op, "ROL" | "ROR" | "RCL" | "RCR" | "SHL" | "SHR" | "SAR");
        let immediate = shift && form.contains("_IMM");
        let apx = shift && form.contains("_APX");
        // XED calls both groups SHL. Legacy aliases have an explicit r6
        // suffix. APX IFORMs merge both so read ModRM.reg in the input.
        let sal = op == "SHL"
            && (form.ends_with("r6")
                || form.contains("_APX") && bytes[0] == 0x62 && bytes[5] & 0x38 == 0x30);
        let name = if form.contains("_82r") {
            format!("{op}_82")
        } else if sal {
            "sal_r6".to_owned()
        } else if op == "TEST" && form.ends_with("r1") {
            "test_r1".to_owned()
        } else if apx || immediate && bytes.last() == Some(&1) {
            op.to_owned()
        } else {
            return;
        };
        assert!(matches!(row[14], "exact" | "same"));
        let mut flags = modifiers(row[6]);
        if immediate {
            flags = flags | M::FULL_IMMEDIATE;
        }
        if apx {
            flags = flags | M::EVEX;
        }
        let marker = format!("{} ", op.to_ascii_lowercase());
        let (_, text) = row[6].split_once(&marker).unwrap();
        let args = text.split(", ").map(xed_arg).collect::<Vec<_>>();
        self.check(p, &name, &args, flags, bytes, &hex(row[12]));
    }

    fn check(
        &mut self,
        p: Profile,
        name: &str,
        args: &[Operand<'_>],
        flags: M,
        raw: &[u8],
        canonical: &[u8],
    ) {
        let op = Mnemonic::named(name).unwrap();
        let built = select(p, op, args, flags)
            .unwrap_or_else(|e| panic!("{name} {args:?} {flags:?} {raw:02x?}: {e}"));
        let mut out = [0; 15];
        let n = encode(&built, 4096, &mut out).unwrap();
        assert_eq!(&out[..n], canonical, "{built:?} {raw:02x?}");
        assert!(built.available);
        let original = decode_fields(p, raw, 4096, true).unwrap().0;
        for i in [original, decode_fields(p, &out[..n], 4096, true).unwrap().0] {
            assert!(i.available);
            assert_eq!(
                (i.code, i.modifiers, i.effects),
                (built.code, built.modifiers, built.effects)
            );
            assert_eq!(i.operands(), built.operands());
        }
        self.modes[match p.mode {
            16 => 0,
            32 => 1,
            64 => 2,
            _ => unreachable!(),
        }] += 1;
        self.alu82 += usize::from(matches!(op, Mnemonic::Alu82(_)));
        self.test += usize::from(op == Mnemonic::TestR1);
        self.sal += usize::from(op == Mnemonic::SalR6);
        self.explicit_one += usize::from(
            flags.bits() & M::FULL_IMMEDIATE.bits() != 0 && args.last() == Some(&Operand::Imm(1)),
        );
        if raw[0] == 0x62 {
            self.apx += 1;
            if args.len() == 2 && flags.bits() & M::NF.bits() == 0 {
                self.evex_only += 1;
                self.sal_evex_only += usize::from(op == Mnemonic::SalR6);
            }
        }
        self.exact += usize::from(canonical == raw);
    }
}
