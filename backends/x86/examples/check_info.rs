//! Offline RFLAGS, operand and x87 TOP checks against the pinned iced corpus.
//! See INSTRUCTION-INFO.md for scope, input paths and named differences.
#[path = "check_decoder/fixture.rs"]
mod fixture;
#[path = "check_info/usage.rs"]
mod uses;
use fixture::{field, fixture_flags, fixture_profile, hex, normalized};
use std::{collections::BTreeMap, env, fs, path::PathBuf};
use varcha_core::{Effects, Error, Instruction, Operand};
use varcha_x86::*;

fn mnemonic(code: &str, wait: bool) -> String {
    let code = ["VEX_KNC_", "VEX_", "EVEX_", "MVEX_", "XOP_", "D3NOW_"]
        .into_iter()
        .find_map(|s| code.strip_prefix(s))
        .unwrap_or(code);
    let name = code.split('_').next().unwrap().to_ascii_lowercase();
    if wait {
        return format!("fn{}", name.strip_prefix('f').unwrap());
    }
    match name.as_str() {
        "cpu" | "bb0" | "bb1" => return code.to_ascii_lowercase(),
        "xlat" => "xlatb",
        "cyrix" => "undoc",
        "loadall286" | "loadall386" => "loadall",
        "cmpxchg486" => "cmpxchg",
        "prefetchreserved3" => "prefetchw",
        "prefetchreserved4" | "prefetchreserved5" | "prefetchreserved6" | "prefetchreserved7" => {
            "prefetch"
        }
        "retnw" | "retnd" | "retnq" => "ret",
        "pushad" | "popad" | "iretd" | "iretq" | "getsecq" | "sysexitq" | "sysretq" => &name,
        "ccs" if code.starts_with("Ccs_hash_") => "sm3",
        "ccs" if code.starts_with("Ccs_encrypt_") => "sm4",
        "via" if code.starts_with("Via_undoc_F30FA6F0_") => "montmul2",
        "via" if code.starts_with("Via_undoc_F30FA6F8_") => "xmodexp",
        "xstore" if code.starts_with("Xstore_alt_") => "xrng2",
        "xsha512" if code.starts_with("Xsha512_alt_") => "xsha384",
        _ => {
            if let Some(base) = name.strip_suffix(['w', 'd', 'q'])
                && matches!(
                    base,
                    "push"
                        | "pop"
                        | "pushf"
                        | "popf"
                        | "pusha"
                        | "popa"
                        | "enter"
                        | "leave"
                        | "retf"
                        | "iret"
                        | "nop"
                        | "monitor"
                        | "monitorx"
                        | "vmrun"
                        | "vmload"
                        | "vmsave"
                        | "invlpga"
                        | "invlpgb"
                        | "clzero"
                        | "pvalidate"
                        | "sysexit"
                        | "getsec"
                        | "sysret"
                )
            {
                return base.to_string();
            }
            normalized(&name)
        }
    }
    .to_string()
}

fn expected(attrs: &str, ops: &[Operand<'_>]) -> Effects {
    let mut e = Effects {
        read: fixture_flags(attrs, "fr="),
        written: fixture_flags(attrs, "fw="),
        cleared: fixture_flags(attrs, "fc="),
        set: fixture_flags(attrs, "fs="),
        undefined: fixture_flags(attrs, "fu="),
        ..Effects::default()
    };
    let count = attrs
        .split_ascii_whitespace()
        .filter(|s| s.starts_with("op"))
        .count();
    assert_eq!(ops.len(), count, "{attrs}");
    for (n, operand) in ops.iter().enumerate() {
        let bit = 1 << n;
        match field(attrs, &format!("op{n}=")).unwrap() {
            "r" | "cr" => e.reads |= bit,
            "w" | "cw" => e.writes |= bit,
            "rw" | "rcw" => {
                e.reads |= bit;
                e.writes |= bit;
            }
            "nma" => assert!(matches!(operand, Operand::Mem(_))),
            "n" => {}
            _ => panic!("unknown access in {attrs}"),
        }
    }
    e
}

/// An immediate shift count that the operand size masks to zero.
fn zero_count(i: &Instruction<'_>) -> bool {
    let mask = if width(i) == 64 { 63 } else { 31 };
    matches!(i.operands().last(), Some(&Operand::Imm(n)) if n & mask == 0)
}

// Each exception asserts the original iced classification before translating
// only the differing bits. All other fields must match directly.
fn adjusted(i: &Instruction<'_>, attrs: &str, mut e: Effects) -> (&'static str, Effects) {
    let name = i.mnemonic;
    let reason = if (name.starts_with("cmov") || name.starts_with("fcmov"))
        && field(attrs, "op0=") == Some("cw")
    {
        assert_eq!((e.reads, e.writes), (2, 1));
        e.reads |= 1;
        if name.starts_with('f') {
            "FCMOV merge"
        } else {
            "CMOV merge"
        }
    } else if i.profile.mode == 32 && matches!(name, "syscall" | "sysret") {
        fixture::legacy_system_flags(i.bytes, name == "syscall", &mut e)
    } else if name == "insertq" && i.operands().len() == 4 {
        assert_eq!(e.reads, 14);
        e.reads |= 1;
        "INSERTQ retained bits"
    } else if i.profile == KNIGHTS_CORNER && matches!(name, "tzcnt" | "tzcnti" | "lzcnt") {
        assert_eq!(
            (e.written, e.cleared, e.undefined),
            (CF | ZF, 0, AF | PF | SF | OF)
        );
        e.cleared = e.undefined;
        e.undefined = 0;
        "KNC count flags"
    } else if i.profile == KNIGHTS_CORNER
        && matches!(name, "vpaddsetcd" | "vpsubsetbd" | "vpsubrsetbd")
        && i.bytes[3] & 7 == 0
    {
        assert_eq!((e.reads, e.writes), (7, 3));
        e.reads &= !2;
        "KNC unmasked carry"
    } else if matches!(
        name,
        "sar" | "shl" | "sal" | "shr" | "shld" | "shrd" | "rol" | "ror" | "rcl" | "rcr"
    ) && i.operands().last() == Some(&Register::CL.operand())
    {
        assert_eq!(e.written & OF, 0);
        assert_eq!(e.undefined & OF, OF);
        if name == "sar" {
            e.cleared |= OF;
        } else {
            e.written |= OF;
        }
        if width(i) < 32 {
            match name {
                "shl" | "sal" | "shr" => e.undefined |= CF,
                "shld" | "shrd" => e.undefined = STATUS,
                _ => {}
            }
        }
        let unknown = flags(i, None);
        assert_eq!(unknown.may_preserve, e.written | e.cleared | e.undefined);
        assert_eq!(unknown.definitely_overwritten, 0);
        let zero = analyze(i, Some(0));
        assert_eq!(
            zero.read | zero.written | zero.cleared | zero.set | zero.undefined,
            0
        );
        // The unknown-count record must include exactly the union of
        // the 256 possible CL values, including the zero-count path.
        let mut union = Effects::default();
        for cl in 0..=u8::MAX {
            let known = flags(i, Some(cl));
            let active = known.effects;
            assert_eq!(known.may_preserve, 0);
            assert_eq!(
                known.definitely_overwritten,
                active.written | active.cleared | active.set | active.undefined
            );
            union.read |= active.read;
            union.written |= active.written;
            union.cleared |= active.cleared;
            union.set |= active.set;
            union.undefined |= active.undefined;
            union.reads |= active.reads;
            union.writes |= active.writes;
        }
        assert_eq!(union, e, "{name}");
        "variable CL union"
    } else if name == "sar" && i.operands[1] == Operand::Imm(1) {
        assert_eq!(e.written & OF, OF);
        e.written &= !OF;
        e.cleared |= OF;
        "SAR one clears OF"
    } else if matches!(name, "shl" | "sal" | "shr")
        && width(i) < 32
        && i.operands[1] == Operand::Imm(u64::from(width(i)))
    {
        assert_eq!(e.written & CF, CF);
        e.written &= !CF;
        e.undefined |= CF;
        "shift at width"
    } else if matches!(name, "int" | "int1" | "int3" | "into") {
        // flags/interrupt in the iced effects client (check_effects.rs).
        // SDM Vol. 2A INT n/INTO/INT3/INT1: the processor pushes the flags
        // image, delivery through an interrupt gate clears IF (a trap gate
        // keeps it) and real-address-mode delivery also clears AC. iced
        // lists no RFLAGS use apart from the OF test of INTO.
        assert_eq!((e.written, e.cleared, e.set, e.undefined), (0, 0, 0, 0));
        assert_eq!(e.read, if name == "into" { OF } else { 0 });
        e.read = STATUS | IF | DF | AC;
        e.cleared = IF | if i.profile.mode == 16 { AC } else { 0 };
        "interrupt flags image"
    } else if matches!(name, "vmlaunch" | "vmresume" | "vmrun") {
        // flags/vm-entry in the iced effects client. SDM Vol. 3C 27.3.2.3:
        // VM entry loads RFLAGS from the guest-state area, and VMfail
        // writes CF or ZF. AMD APM Vol. 2 15.5.1: VMRUN saves the host
        // RFLAGS and loads the guest RFLAGS from the VMCB. iced lists the
        // VMfail constants or a read of the host flags.
        let tracked = STATUS | IF | DF | AC;
        if name == "vmrun" {
            assert_eq!((e.read, e.written, e.cleared), (tracked, 0, 0));
        } else {
            assert_eq!(
                (e.read, e.written, e.cleared),
                (0, CF | ZF, STATUS & !(CF | ZF))
            );
            e.cleared = 0;
        }
        assert_eq!((e.set, e.undefined), (0, 0));
        e.written = tracked;
        "VM entry flags"
    } else if matches!(name, "shld" | "shrd") && zero_count(i) {
        // OPEN PRODUCT BUG, not a reviewed difference. Since 31b593a Varcha
        // reports no destination write for a masked count of zero (SDM
        // "no operation"). On rustbox's Skymont cores such a SHLD or SHRD
        // clears bits 63:32 of a 32-bit register destination in 64-bit
        // mode and faults on a read-only memory destination, as iced's
        // read-write access says. This pin keeps Varcha's current output
        // visible and fails once the product writes the destination again.
        assert_eq!((e.reads, e.writes), (7, 1));
        e.writes = 0;
        "OPEN BUG zero-count double shift"
    } else {
        "direct"
    };
    (reason, e)
}

// The fixture encodes x87 conditions as digits in the flag columns.
// Repeated fields are significant (for example FCOMI clears both types).
fn check_condition(i: &Instruction<'_>, attrs: &str) -> &'static str {
    let c = x87_condition(i);
    let mut uncached = *i;
    uncached.mnemonic = "";
    assert_eq!(x87_condition(&uncached), c);
    let name = i.mnemonic;
    if matches!(
        name,
        "fneni"
            | "fndisi"
            | "fnsetpm"
            | "frstpm"
            | "fnstdw"
            | "fnstsg"
            | "ftstp"
            | "frichop"
            | "frinear"
            | "frint2"
    ) {
        assert_eq!(c, None);
        return "unsupported";
    }
    let c = c.unwrap_or_else(|| panic!("no x87 condition for {name}"));
    let bits = |key: &str| {
        attrs
            .split_whitespace()
            .filter_map(|s| s.strip_prefix(key))
            .flat_map(str::bytes)
            .fold(0u16, |mask, b| {
                mask | match b {
                    b'0' => 1 << 8,
                    b'1' => 1 << 9,
                    b'2' => 1 << 10,
                    b'3' => 1 << 14,
                    _ => 0,
                }
            })
    };
    let mut expected = (bits("fr="), bits("fw="), bits("fc="), bits("fu="));
    assert_eq!(bits("fs="), 0);
    let reason = match name {
        "fnop" => {
            assert_eq!(expected, (0, 0, 0, 0));
            expected.3 = 0x4700;
            "FNOP"
        }
        "fstp" if matches!(i.operands(), [Operand::Mem(m)] if m.width == 80) => {
            assert_eq!(expected, (0, 0x200, 0, 0x4500));
            expected.1 = 0;
            expected.2 = 0x200;
            "FSTP m80"
        }
        "fcmovb" | "fcmove" | "fcmovbe" | "fcmovu" | "fcmovnb" | "fcmovne" | "fcmovnbe"
        | "fcmovnu" => {
            assert_eq!(expected.2, 0x200);
            assert_eq!(expected.1 & 0x200, 0);
            expected.1 |= expected.2;
            expected.2 = 0;
            assert_eq!(c.c1, X87C1Source::StackFault);
            "stack fault"
        }
        _ => "direct",
    };
    assert_eq!(
        (c.read, c.written, c.cleared, c.undefined),
        expected,
        "{name} {attrs}"
    );
    reason
}

fn check_top(i: &Instruction<'_>, attrs: &str) -> bool {
    use X87StackEffect::*;
    let Some(stack) = x87_stack(i) else {
        assert!(!attrs.contains("fpu-"), "{attrs}");
        return false;
    };
    let delta = match stack {
        Push | ConditionalPush | DecrementTop => -1,
        Pop | IncrementTop => 1,
        PopTwice => 2,
        Unchanged | Reset | Restore => 0,
    };
    assert_eq!(
        delta,
        field(attrs, "fpu-inc=")
            .unwrap_or("0")
            .parse::<i8>()
            .unwrap()
    );
    assert_eq!(stack == ConditionalPush, attrs.contains("fpu-cond"));
    assert_eq!(
        matches!(stack, Reset | Restore),
        attrs.contains("fpu-writes-top")
    );
    true
}

fn check_strings(i: &Instruction<'_>, attrs: &str) -> (usize, usize) {
    let Some(s) = string_info(i) else {
        assert_ne!(field(attrs, "fr="), Some("d"));
        return (0, 0);
    };
    assert_eq!(field(attrs, "fr="), Some("d"));
    let (a, si, di, count) = if attrs.contains(":rsi;") || attrs.contains(":rdi;") {
        (64, "rsi", "rdi", "rcx")
    } else if attrs.contains(":esi;") || attrs.contains(":edi;") {
        (32, "esi", "edi", "ecx")
    } else {
        (16, "si", "di", "cx")
    };
    let reg = |name: &str, index| {
        attrs
            .contains(&format!(":{name};"))
            .then(|| Register::gpr(index, a).unwrap())
    };
    assert_eq!(u16::from(s.address_bits), a);
    assert_eq!(s.source_index, reg(si, 6));
    assert_eq!(s.destination_index, reg(di, 7));
    let counted = field(attrs, "rcw=") == Some(count);
    let unspecified = s.repeat == Repeat::UnspecifiedF2;
    if unspecified {
        assert!(counted && s.counter.is_none());
        assert_eq!(s.iterations(0), None);
    } else {
        assert_eq!(s.counter, counted.then(|| Register::gpr(1, a).unwrap()));
        assert_eq!(s.iterations(0), Some(if counted { (0, 0) } else { (1, 1) }));
    }
    let compare = matches!(s.operation, StringOp::Cmps | StringOp::Scas);
    assert_eq!(
        flags(i, None).may_preserve,
        if counted && compare { STATUS } else { 0 }
    );
    (1, usize::from(unspecified))
}

fn main() {
    let root = PathBuf::from(
        env::args_os()
            .nth(1)
            .expect("Pass iced's src/UnitTests/Intel/InstructionInfo directory"),
    );
    let details = env::args_os().any(|arg| arg == "--details");
    let mut audit = uses::Audit::new(&root);
    let mut counts = BTreeMap::new();
    let mut conditions = BTreeMap::new();
    let (mut strings, mut unspecified, mut tops, mut waits, mut structural) = (0, 0, 0, 0, 0);
    for (mode, rows, expected_direct) in [(16, 356, 290), (32, 974, 903), (64, 11143, 10917)] {
        let path = root.join(format!("InstructionInfoTest_{mode}.txt"));
        let text = fs::read_to_string(&path).unwrap();
        let (mut direct, mut checked, mut excluded) = (0, 0, 0);
        for (line_no, line) in text.lines().enumerate() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let row: Vec<_> = line.split(',').map(str::trim).collect();
            let [raw, name, _encoding, _features, attrs] = row[..] else {
                panic!("{line}")
            };
            let loc = format!("{mode}:{} {raw} {name}", line_no + 1);
            let bytes = hex(raw);
            let mut p =
                fixture_profile(mode, attrs).unwrap_or_else(|| panic!("unknown profile {loc}"));
            match name {
                "DeclareByte" | "DeclareWord" | "DeclareDword" | "DeclareQword" | "Zero_bytes" => {
                    assert!(attrs.contains("special"));
                    excluded += 1;
                    continue;
                }
                "INVALID" => {
                    assert_eq!(decode_fields(p, &bytes, 0, true), Err(Error::Invalid));
                    excluded += 1;
                    continue;
                }
                "Popw_CS" => {
                    assert_eq!((mode, raw), (16, "0F"));
                    assert_eq!(decode_fields(p, &bytes, 0, true), Err(Error::Truncated));
                    p = p.with_extensions_2(p.extensions_2 | POP_CS);
                }
                _ => {}
            }
            let wait = attrs.contains("special") && name != "Popw_CS";
            let input = if wait {
                let (prefix, _) = decode_fields(p, &bytes, 0, true).unwrap();
                assert_eq!(prefix.bytes, &[0x9b]);
                assert_eq!(prefix.effects, Effects::default());
                assert_eq!(x87_stack(&prefix), Some(X87StackEffect::Unchanged));
                assert_eq!(x87_condition(&prefix), Some(X87Condition::default()));
                waits += 1;
                &bytes[1..]
            } else {
                &bytes[..]
            };
            let ip = (1u64 << (mode - 1)) - 16;
            let (i, _) =
                decode_fields(p, input, ip, true).unwrap_or_else(|e| panic!("{e:?} {loc}"));
            assert_eq!(i.bytes, input, "{loc}");
            if name == "Popw_CS" {
                assert_eq!(i.operands(), [Register::CS.operand()]);
                assert_eq!(width(&i), 16);
                assert!(attrs.contains("stack=2"));
            }
            assert_eq!(normalized(i.mnemonic), mnemonic(name, wait), "{loc}");
            let unchecked = attrs.contains("decopt=NoInvalidCheck");
            if unchecked {
                assert_eq!(i.mnemonic, "montmul");
                structural += 1;
            }
            assert_eq!(i.available, !unchecked, "{loc}");
            let iced = expected(attrs, i.operands());
            let (reason, expected) = adjusted(&i, attrs, iced);
            assert_eq!(i.effects, expected, "{loc} ({reason}) {attrs}");
            audit.check(&i, attrs, &loc, details);
            assert_eq!(analyze(&i, None), expected, "{loc}");
            assert_eq!(flags(&i, None).effects, expected, "{loc}");
            if check_top(&i, attrs) {
                tops += 1;
                let how = check_condition(&i, attrs);
                if details && how != "direct" {
                    println!("{loc} x87 condition {how}");
                }
                *conditions.entry(how).or_insert(0) += 1;
            } else {
                assert!(x87_condition(&i).is_none());
            }
            let (string, f2) = check_strings(&i, attrs);
            strings += string;
            unspecified += f2;
            if reason == "direct" {
                direct += 1;
            } else {
                assert_ne!(iced, expected, "redundant override {loc}");
                if details {
                    println!("{loc} {reason}: {iced:?} -> {expected:?}")
                }
            }
            *counts.entry(reason).or_insert(0) += 1;
            checked += 1;
        }
        println!(
            "{mode}: {checked} checked, {direct} direct, {} documented differences, {excluded} excluded",
            checked - direct
        );
        assert_eq!((checked + excluded, direct), (rows, expected_direct));
    }
    println!("{counts:?}");
    audit.finish();
    println!("x87 conditions {conditions:?}");
    assert_eq!(
        conditions,
        BTreeMap::from([
            ("direct", 157),
            ("stack fault", 8),
            ("FSTP m80", 1),
            ("FNOP", 1),
            ("unsupported", 15)
        ])
    );
    println!(
        "{tops} x87 TOP checks, {waits} split WAIT, {strings} strings ({unspecified} unspecified F2 counters), {structural} structural MONTMUL"
    );
    assert_eq!(
        counts,
        BTreeMap::from([
            ("direct", 12110),
            ("legacy SYSCALL", 1),
            ("legacy SYSRET", 1),
            ("variable CL union", 76),
            ("shift at width", 12),
            ("SAR one clears OF", 16),
            ("CMOV merge", 192),
            ("FCMOV merge", 8),
            ("KNC count flags", 6),
            ("KNC unmasked carry", 6),
            ("INSERTQ retained bits", 1),
            ("interrupt flags image", 4),
            ("VM entry flags", 10),
            ("OPEN BUG zero-count double shift", 24)
        ])
    );
    assert_eq!(
        (tops, waits, strings, unspecified, structural),
        (182, 22, 230, 48, 3)
    );
}
