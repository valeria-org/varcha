//! Stack-address size is a property of SS, independent of CS and prefixes.
use varcha_core::{Error, Profile};
use varcha_x86::{Access::*, Register as R, *};

fn inspect(mode: u32, bits: u32, bytes: &[u8]) -> (UsageSummary, Vec<Usage>) {
    let i = decode_fields(Profile { mode, ..DEFAULT }, bytes, 0x4000, true)
        .unwrap()
        .0;
    assert_eq!(i.bytes, bytes);
    let mut list = Vec::new();
    let info = usage_with_stack(&i, bits, |u| list.push(u)).unwrap();
    assert_eq!(info.effects, i.effects);
    if bits == mode {
        let mut default = Vec::new();
        assert_eq!(usage(&i, |u| default.push(u)), Ok(info));
        assert_eq!(default, list);
    }
    (info, list)
}

#[test]
fn implicit_stack_is_independent_of_size_prefixes() {
    for mode in [16, 32] {
        for bits in [16, 32] {
            let sp = if bits == 16 { R::SP } else { R::ESP };
            for width in [16, 32] {
                for address in [16, 32] {
                    let mut raw = vec![];
                    if mode != width {
                        raw.push(0x66);
                    }
                    if mode != address {
                        raw.push(0x67);
                    }
                    for (op, delta) in [(0x50, -1), (0x58, 1), (0x9c, -1), (0x9d, 1), (0xc3, 1)] {
                        raw.push(op);
                        let (s, uses) = inspect(mode, bits, &raw);
                        raw.pop();
                        let delta = delta * i64::from(width / 8);
                        assert_eq!(s.stack_delta, Some(delta));
                        assert!(uses.iter().any(|u|matches!(u,Usage::Register(r) if r.role == UseRole::Stack && r.register == sp && r.access == ReadWrite)));
                        let m = uses
                            .iter()
                            .find_map(|u| match u {
                                Usage::Memory(m) => Some(m),
                                _ => None,
                            })
                            .unwrap();
                        assert_eq!(m.role, UseRole::Stack);
                        assert_eq!(m.address_bits as u32, bits);
                        assert_eq!(m.memory, sp.memory(delta.min(0), width as u16));
                        assert_eq!(m.segment, Some(R::SS));
                    }
                }
            }
        }
    }
}

#[test]
fn explicit_updates_and_wrapping_pop() {
    let add_sp = [0x66, 0x83, 0xc4, 8];
    let add_esp = &add_sp[1..];
    assert_eq!(inspect(32, 16, &add_sp).0.stack_delta, Some(8));
    assert_eq!(inspect(32, 32, &add_sp).0.stack_delta, None);
    assert_eq!(inspect(32, 16, add_esp).0.stack_delta, Some(8));
    assert_eq!(
        inspect(32, 16, &[0x81, 0xc4, 1, 0, 1, 0]).0.stack_delta,
        Some(1)
    );
    for bits in [16, 32] {
        let (s, uses) = inspect(32, bits, &[0x8f, 0x44, 0x24, 0x08]);
        assert_eq!(s.stack_delta, Some(4));
        assert_eq!(s.unknown, if bits == 16 { UNKNOWN_MEMORY } else { 0 });
        let mem: Vec<_> = uses
            .iter()
            .filter_map(|u| match u {
                Usage::Memory(m) => Some(m),
                _ => None,
            })
            .collect();
        assert_eq!(mem[0].memory, R::ESP.memory(12, 32));
        assert_eq!(mem[0].address_bits, 32);
        assert_eq!(mem[1].address_bits as u32, bits);
        assert_eq!(
            mem[1].memory.base,
            if bits == 16 { R::SP.id() } else { R::ESP.id() }
        );
        assert_eq!(inspect(32, bits, &[0x5c]).0.stack_delta, None);
    }
}

#[test]
fn incompatible_stack_is_rejected_before_visiting() {
    for (mode, bits) in [
        (16, 64),
        (32, 64),
        (32, 0),
        (16, 8),
        (64, 16),
        (64, 32),
        (32, 65552),
    ] {
        let i = decode_fields(Profile { mode, ..DEFAULT }, &[0x50], 0, true)
            .unwrap()
            .0;
        assert_eq!(
            usage_with_stack(&i, bits, |_| panic!("unexpected visit")),
            Err(Error::Profile)
        );
    }
}

#[test]
#[ignore = "uses Python and Unicorn 2.1.4 in x86 protected mode"]
fn protected_mode_stack_observations() {
    let out = std::process::Command::new("python")
        .args(["-I", "-B", "tests/stack_address/oracle.py"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rows = String::from_utf8(out.stdout).unwrap();
    assert_eq!(rows.lines().count(), 240);
    let mut known = 0;
    let mut events = 0;
    for row in rows.lines() {
        let mut f = row.split_ascii_whitespace();
        let mode = f.next().unwrap().parse().unwrap();
        let stack = f.next().unwrap().parse().unwrap();
        let hex = f.next().unwrap();
        let bytes: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|p| u8::from_str_radix(&hex[p..p + 2], 16).unwrap())
            .collect();
        let observed = f.next().unwrap().parse::<i64>().unwrap();
        let (summary, uses) = inspect(mode, stack, &bytes);
        if let Some(delta) = summary.stack_delta {
            assert_eq!(delta, observed, "{row}");
            known += 1;
        } else {
            assert_ne!(summary.unknown & UNKNOWN_STACK, 0);
        }
        let mut memory = Vec::new();
        for u in uses {
            if let Usage::Memory(m) = u {
                let base: u32 = match m.memory.base {
                    37 | 69 => 0x18000,
                    38 | 70 => 0x29400,
                    _ => panic!("unexpected base {m:?}"),
                };
                assert_eq!(m.memory.index, 0);
                assert!(matches!(m.access, Read | Write));
                let mask = if m.address_bits == 16 {
                    65535
                } else {
                    u32::MAX
                };
                let address = base.wrapping_add_signed(m.memory.displacement as i32) & mask;
                memory.push((address, m.memory.width, m.access == Write));
            }
        }
        memory.sort_unstable();
        events += memory.len();
        let actual: Vec<_> = memory
            .iter()
            .map(|(a, b, w)| format!("{a},{b},{}", u8::from(*w)))
            .collect();
        assert_eq!(actual, f.collect::<Vec<_>>(), "{row}");
    }
    assert_eq!((known, events), (208, 496));
}
