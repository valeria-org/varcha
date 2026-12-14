use super::{check, field, hex};
use std::{fs, path::Path};
use varcha_core::{Effects, Error, Instruction, Operand, Profile, Target};
use varcha_x86::*;

#[derive(Debug, Default)]
pub(super) struct Rows {
    valid: usize,
    invalid: usize,
    unchecked: usize,
    pub rex_differences: usize,
}

impl Rows {
    // Return true for a separately accounted disagreement with iced's
    // NoInvalidCheck projection. All other rows also enter the common checks.
    pub fn inspect(
        &mut self,
        row: &[&str],
        (i, fields): &(Instruction<'_>, Fields),
        bytes: &[u8],
        label: &str,
    ) -> bool {
        let op = mpx_op(i).unwrap();
        assert_eq!(i.bytes, bytes, "{label}");
        assert_eq!(width(i), if i.profile.mode == 64 { 64 } else { 32 });
        assert_eq!(hint_status(i), None);
        let strict = i.profile.with_options(i.profile.options | STRICT_ENCODING);
        let invalid = row[1] == "INVALID";
        let unchecked = row[4].contains("decopt=NoInvalidCheck");
        if !invalid && !unchecked {
            assert!(i.available, "{label}");
            assert_eq!(
                decode_fields(strict, bytes, i.ip, true).unwrap().0.code,
                i.code
            );
            assert_eq!(check(i, fields, bytes, row, false), None, "{label}");
            self.valid += 1;
            return false;
        }
        assert!(!i.available, "{label}");
        let d = diagnostics(i, None).unwrap();
        assert!(d.invalid_operand, "{label}");
        assert_eq!(d.fault, Some(Exception::InvalidOpcode));
        assert!(matches!(
            decode_fields(strict, bytes, i.ip, true),
            Err(Error::Invalid)
        ));
        #[cfg(feature = "encode")]
        assert_eq!(encode(i, i.ip, &mut []), Err(Error::Profile));
        if invalid {
            assert!(
                field(row[4], "code=")
                    .unwrap()
                    .to_ascii_lowercase()
                    .starts_with(op.mnemonic())
            );
            self.invalid += 1;
            return false;
        }
        // iced's unchecked decoder discards REX.R and REX.B in BND fields.
        // Varcha retains each actual index including its reserved high bit.
        let mut masked = *i;
        let mut different = false;
        for arg in &mut masked.operands {
            if let Operand::Reg(id @ 349..=356) = arg {
                *id -= 8;
                different = true;
            }
        }
        assert_eq!(check(&masked, fields, bytes, row, false), None, "{label}");
        if different {
            assert_eq!(i.profile.mode, 64);
            assert_eq!(check(i, fields, bytes, row, false), Some("register"));
            self.rex_differences += 1;
        } else {
            self.unchecked += 1;
        }
        different
    }

    pub fn compare(&self, root: &Path, mode: u32) {
        let expected = if mode == 64 {
            (60, 68, 6, 12)
        } else {
            (13, 58, 8, 0)
        };
        assert_eq!(
            (
                self.valid,
                self.invalid,
                self.unchecked,
                self.rex_differences
            ),
            expected
        );
        let path = root.join(format!("../InstructionInfo/InstructionInfoTest_{mode}.txt"));
        let mut count = 0;
        for line in fs::read_to_string(path)
            .unwrap()
            .lines()
            .filter(|s| !s.starts_with('#') && s.contains("decopt=MPX"))
        {
            let row: Vec<_> = line.split(',').map(str::trim).collect();
            assert_eq!(row[3], "MPX");
            let p = Profile::new(Target::X86, mode);
            let bytes = hex(row[0]);
            let i = decode_fields(p.with_extensions_1(MPX), &bytes, 0, true)
                .unwrap()
                .0;
            assert!(i.available && i.bytes == bytes);
            assert!(
                row[1]
                    .to_ascii_lowercase()
                    .starts_with(mpx_op(&i).unwrap().mnemonic())
            );
            let mut effects = Effects::default();
            assert_eq!(i.operands().len(), 2);
            for (n, operand) in i.operands().iter().enumerate() {
                match field(row[4], &format!("op{n}=")).unwrap() {
                    "r" => effects.reads |= 1 << n,
                    "w" => effects.writes |= 1 << n,
                    "nma" => assert!(matches!(operand, Operand::Mem(_))),
                    a => panic!("{line}: unexpected {a}"),
                }
            }
            assert_eq!(i.effects, effects, "{line}");
            let fallback = decode_fields(p, &bytes, 0, true).unwrap().0;
            assert_eq!(fallback.mnemonic, "reservednop");
            assert_eq!(fallback.effects, Effects::default());
            count += 1;
        }
        assert_eq!(count, if mode == 16 { 0 } else { 17 });
        println!("{mode}: MPX matched {count} effects and inactive fallbacks");
    }
}
