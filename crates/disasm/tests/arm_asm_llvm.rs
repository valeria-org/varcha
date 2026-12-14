//! Independent A64 assembly fixtures. LLVM receives explicit byte distances
//! so --show-encoding cannot leave labels as unresolved fixups.
#![cfg(all(feature = "arm", feature = "asm"))]

use std::{
    io::Write,
    process::{Command, Output, Stdio},
};
use varcha::{
    BranchPolicy, Error, Failure, Label, Mapping, Options, Outcome, Statement, Symbol,
    arm::{
        A64, Assembler, Condition as C,
        Gpr::{Sp, W, Wsp, X},
    },
};

// Above 32 bits and just before a page boundary. ADR still uses byte offsets.
const BASE: u64 = 0x1_0000_0ffc;

fn llvm(text: &str) -> Output {
    let mut child = Command::new("llvm-mc")
        .args(["--triple=aarch64", "--show-encoding"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    std::thread::scope(|scope| {
        let writer = scope.spawn(move || input.write_all(text.as_bytes()));
        let result = child.wait_with_output().unwrap();
        writer.join().unwrap().unwrap();
        result
    })
}

#[derive(Default)]
struct Cases {
    source: String,
    bytes: Vec<u8>,
    rejected: String,
}

fn options(symbols: &[Symbol]) -> Options<'_> {
    Options {
        branches: BranchPolicy::Exact,
        symbols,
    }
}

impl Cases {
    fn block(&mut self, a: &Assembler<'_, '_>, text: &str, symbols: &[Symbol]) {
        let mut map = vec![Mapping::default(); a.len()];
        let mut out = vec![0; text.lines().count() * 4];
        assert_eq!(
            a.assemble_into(BASE, &mut map, &mut out, options(symbols)),
            Ok(out.len()),
            "{text}"
        );
        self.source.push_str(text);
        self.source.push('\n');
        self.bytes.extend_from_slice(&out);
    }

    fn verify(self) {
        let output = llvm(&self.source);
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success() && errors.is_empty(), "{errors}");
        let asm = String::from_utf8(output.stdout).unwrap();
        let mut words = asm
            .lines()
            .filter_map(|line| line.split_once("encoding: ["))
            .map(|(_, tail)| tail.split_once(']').unwrap().0);
        assert_eq!(self.source.lines().count(), 2164);
        let (encoded, tail) = self.bytes.as_chunks::<4>();
        assert!(tail.is_empty());
        assert_eq!(encoded.len(), self.source.lines().count());
        for (line, word) in self.source.lines().zip(encoded) {
            let expected = word
                .iter()
                .map(|b| format!("0x{b:02x}"))
                .collect::<Vec<_>>()
                .join(",");
            assert_eq!(words.next(), Some(expected.as_str()), "{line}");
        }
        assert_eq!(words.next(), None);
        let output = llvm(&self.rejected);
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert_eq!(self.rejected.lines().count(), 19);
        let rejected: Vec<_> = errors
            .lines()
            .filter(|s| s.contains("error:"))
            .map(|s| s.split(':').nth(1).unwrap().parse::<usize>().unwrap())
            .collect();
        assert_eq!(rejected, (1..=19).collect::<Vec<_>>(), "{errors}");
        assert!(!String::from_utf8_lossy(&output.stdout).contains("encoding: ["));
        println!("LLVM MC verified 2164 A64 encodings and 19 range rejections");
    }
}

fn arithmetic(cases: &mut Cases) {
    // All 32 register numbers in each role, including SP/WSP for immediates
    // and ZR for register inputs and flag-setting destinations.
    for (reg, prefix, stack, sp) in [(W as fn(u8) -> _, "w", Wsp, "wsp"), (X, "x", Sp, "sp")] {
        let named = |n| {
            if n == 31 {
                format!("{prefix}zr")
            } else {
                format!("{prefix}{n}")
            }
        };
        let base = |n| {
            if n == 31 {
                (stack, sp.to_owned())
            } else {
                (reg(n), named(n))
            }
        };
        for d in 0..32 {
            let n = (d + 9) % 32;
            let m = (d + 19) % 32;
            let mut slots = [Statement::Data(&[]); 5];
            let mut a = Assembler::with_storage(A64, &mut slots).unwrap();
            a.add(reg(d), reg(n), reg(m)).unwrap();
            a.sub(reg(d), reg(n), reg(m)).unwrap();
            a.adds(reg(d), reg(n), reg(m)).unwrap();
            a.subs(reg(d), reg(n), reg(m)).unwrap();
            a.cmp(reg(n), reg(m)).unwrap();
            let (dst, lhs, rhs) = (named(d), named(n), named(m));
            let source = format!(
                "add {dst},{lhs},{rhs}\n\
                               sub {dst},{lhs},{rhs}\n\
                               adds {dst},{lhs},{rhs}\n\
                               subs {dst},{lhs},{rhs}\n\
                               cmp {lhs},{rhs}"
            );
            cases.block(&a, &source, &[]);

            let (dest, out) = base(d);
            let (left, src) = base(n);
            for (value, imm) in [
                (0u32, "#0"),
                (1, "#1"),
                (4095, "#4095"),
                (4096, "#1, lsl #12"),
                (4095 << 12, "#4095, lsl #12"),
            ] {
                let mut a = Assembler::with_storage(A64, &mut slots).unwrap();
                a.add(dest, left, value).unwrap();
                a.sub(dest, left, value).unwrap();
                a.adds(reg(d), left, value).unwrap();
                a.subs(reg(d), left, value).unwrap();
                a.cmp(left, value).unwrap();
                let source = format!(
                    "add {out},{src},{imm}\n\
                                   sub {out},{src},{imm}\n\
                                   adds {dst},{src},{imm}\n\
                                   subs {dst},{src},{imm}\n\
                                   cmp {src},{imm}"
                );
                cases.block(&a, &source, &[]);
            }
        }
    }
    let mut slots = [Statement::Data(&[]); 1];
    let mut a = Assembler::with_storage(A64, &mut slots).unwrap();
    for amount in [4097u32, 1 << 24] {
        assert!(a.add(X(9), X(10), amount).is_err());
        cases.rejected.push_str(&format!("add x9,x10,#{amount}\n"));
    }
    assert!(a.cmp(Sp, 4097u32).is_err());
    cases.rejected.push_str("cmp sp,#4097\n");
    assert!(a.is_empty());
}

fn labels(cases: &mut Cases) {
    let mut slots = [Statement::Data(&[]); 22];
    let mut a = Assembler::with_storage(A64, &mut slots).unwrap();
    let start = a.label().unwrap();
    let done = a.label().unwrap();
    a.bind(start).unwrap();
    a.b(done).unwrap();
    a.bl(start).unwrap();
    a.b_cond(C::Eq, done).unwrap();
    a.cbz(W(12), start).unwrap();
    a.cbnz(X(8), done).unwrap();
    a.tbz(W(3), 0, start).unwrap();
    a.tbnz(W(31), 31, done).unwrap();
    a.tbz(X(25), 32, start).unwrap();
    a.tbnz(X(29), 63, done).unwrap();
    a.adr(X(17), start).unwrap();
    a.bind(done).unwrap();
    a.b_cond(C::Ne, done).unwrap();
    a.adr(X(4), done).unwrap();
    a.ret().unwrap();
    a.nop().unwrap();
    for n in [0, 16, 30] {
        a.br(X(n)).unwrap();
        a.blr(X(n)).unwrap();
    }
    cases.block(
        &a,
        "b #40
bl #-4
b.eq #32
cbz w12,#-12
cbnz x8,#24
tbz w3,#0,#-20
tbnz wzr,#31,#16
tbz x25,#32,#-28
tbnz x29,#63,#8
adr x17,#-36
b.ne #0
adr x4,#-4
ret
nop
br x0
blr x0
br x16
blr x16
br x30
blr x30",
        &[],
    );

    for (reg, name, bits) in [(W(17), "w17", 32), (X(17), "x17", 64)] {
        for bit in 0..bits {
            let mut a = Assembler::with_storage(A64, &mut slots).unwrap();
            let l = a.label().unwrap();
            a.bind(l).unwrap();
            a.tbz(reg, bit, l).unwrap();
            a.tbnz(reg, bit, l).unwrap();
            cases.block(
                &a,
                &format!("tbz {name},#{bit},#0\ntbnz {name},#{bit},#-4"),
                &[],
            );
        }
    }
    for (cc, text) in [
        (C::Eq, "eq"),
        (C::Ne, "ne"),
        (C::Hs, "hs"),
        (C::Lo, "lo"),
        (C::Mi, "mi"),
        (C::Pl, "pl"),
        (C::Vs, "vs"),
        (C::Vc, "vc"),
        (C::Hi, "hi"),
        (C::Ls, "ls"),
        (C::Ge, "ge"),
        (C::Lt, "lt"),
        (C::Gt, "gt"),
        (C::Le, "le"),
        (C::Al, "al"),
        (C::Nv, "nv"),
    ] {
        let mut a = Assembler::with_storage(A64, &mut slots).unwrap();
        let l = a.label().unwrap();
        a.bind(l).unwrap();
        a.b_cond(cc, l).unwrap();
        cases.block(&a, &format!("b.{text} #0"), &[]);
    }
}

fn ranges(cases: &mut Cases) {
    type Emit = fn(&mut Assembler<'_, '_>, Label) -> Outcome<()>;
    let branches: [(&str, i64, i64, Emit); 8] = [
        ("b", 1 << 27, 4, |a, l| a.b(l)),
        ("bl", 1 << 27, 4, |a, l| a.bl(l)),
        ("b.ne", 1 << 20, 4, |a, l| a.b_cond(C::Ne, l)),
        ("cbz wzr,", 1 << 20, 4, |a, l| a.cbz(W(31), l)),
        ("cbnz xzr,", 1 << 20, 4, |a, l| a.cbnz(X(31), l)),
        ("tbz w9,#31,", 1 << 15, 4, |a, l| a.tbz(W(9), 31, l)),
        ("tbnz x30,#63,", 1 << 15, 4, |a, l| a.tbnz(X(30), 63, l)),
        ("adr x9,", 1 << 20, 1, |a, l| a.adr(X(9), l)),
    ];
    for (op, limit, unit, emit) in branches {
        let mut slots = [Statement::Data(&[]); 1];
        let mut a = Assembler::with_storage(A64, &mut slots).unwrap();
        let label = a.label().unwrap();
        emit(&mut a, label).unwrap();
        for offset in [-limit, limit - unit, -limit - unit, limit] {
            let symbols = [Symbol {
                label,
                address: BASE.checked_add_signed(offset).unwrap(),
            }];
            let line = format!("{op} #{offset}");
            if (-limit..limit).contains(&offset) {
                cases.block(&a, &line, &symbols);
            } else {
                let mut output = [0xa5; 4];
                let result = a.assemble_into(
                    BASE,
                    &mut [Mapping::default()],
                    &mut output,
                    options(&symbols),
                );
                assert_eq!(
                    result,
                    Err(Failure {
                        statement: 0,
                        reason: Error::Range
                    }),
                    "{line}"
                );
                assert_eq!(output, [0xa5; 4]);
                cases.rejected.push_str(&line);
                cases.rejected.push('\n');
            }
        }
    }
}

#[test]
#[ignore = "requires llvm-mc for A64 typed assembly"]
fn llvm_arm_assembler() {
    let mut cases = Cases::default();
    arithmetic(&mut cases);
    labels(&mut cases);
    ranges(&mut cases);
    cases.verify();
}
