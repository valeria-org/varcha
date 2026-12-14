use super::*;

/// Enumerate the AArch32 scalar floating-point and transfer operations. Use
/// [Op::code] for the A32 or T32 form key, and [Op::example] for its operands.
pub fn forms() -> impl Iterator<Item = Op> {
    use Scalar::*;
    let kinds = [
        Mla,
        Mls,
        Nmls,
        Nmla,
        Mul,
        Nmul,
        Add,
        Sub,
        Div,
        Fnms,
        Fnma,
        Fma,
        Fms,
        SelectEq,
        SelectVs,
        SelectGe,
        SelectGt,
        MaxNum,
        MinNum,
        Move,
        Absolute,
        Negate,
        Sqrt,
        Compare,
        CompareException,
        CompareZero,
        CompareZeroException,
        RoundCurrent,
        RoundZero,
        RoundExact,
        RoundAway,
        RoundEven,
        RoundPlus,
        RoundMinus,
        FromUnsigned,
        FromSigned,
        ToUnsignedCurrent,
        ToSignedCurrent,
        ToUnsignedZero,
        ToSignedZero,
        ToUnsignedAway,
        ToSignedAway,
        ToUnsignedEven,
        ToSignedEven,
        ToUnsignedPlus,
        ToSignedPlus,
        ToUnsignedMinus,
        ToSignedMinus,
        FromHalfBottom,
        FromHalfTop,
        ToHalfBottom,
        ToHalfTop,
        ChangePrecision,
        Immediate,
    ];
    let scalar = [F16, F32, F64].into_iter().flat_map(move |p| {
        let ops = kinds.into_iter().filter_map(move |k| p.scalar(k).ok());
        let fixed = (0..8).filter_map(move |k| {
            p.fixed(k & 4 != 0, k & 2 != 0, if k & 1 != 0 { 32 } else { 16 })
                .ok()
        });
        let multiple = (0..16).filter_map(move |k| {
            p.multiple(k & 8 != 0, k & 4 != 0, k & 2 != 0, k & 1 != 0)
                .ok()
        });
        ops.chain(fixed).chain(multiple).chain([
            p.transfer(false),
            p.transfer(true),
            p.core(false),
            p.core(true),
        ])
    });
    let other = [
        Op::MOVE_HIGH,
        Op::INSERT_HIGH,
        Op::BFLOAT_BOTTOM,
        Op::BFLOAT_TOP,
        Op::JAVASCRIPT,
        Op::singles(false),
        Op::singles(true),
    ];
    let lanes = [8, 16, 32].into_iter().flat_map(|bits| {
        [
            Op::lane(false, false, bits),
            Op::lane(true, false, bits),
            Op::lane(true, true, bits),
            Op::duplicate(false, bits),
            Op::duplicate(true, bits),
        ]
        .into_iter()
        .flatten()
    });
    let control = [
        System::Fpsid,
        System::Fpscr,
        System::Mvfr2,
        System::Mvfr1,
        System::Mvfr0,
        System::Fpexc,
    ]
    .into_iter()
    .flat_map(|reg| [reg.op(false), reg.op(true)].into_iter().flatten());
    scalar.chain(other).chain(lanes).chain(control)
}

impl Op {
    /// A well-formed example with no source span. Its availability follows
    /// the specified profile, just as on decode. A list uses two S registers
    /// or one D register. A core pair uses r0 and r1.
    pub fn example(self, p: Profile) -> Result<Instruction<'static>> {
        validate(p, 0)?;
        if !matches!(p.mode, 16 | 32) {
            return Err(Error::Profile);
        }
        let f = describe(self.0).ok_or(Error::Operand)?;
        let extra = match f.shape {
            Single => 1 << 23,
            List => 2,
            Pair => 1 << 16,
            _ => 0,
        };
        let mut i = Instruction::new(p, 0, &[], 0, "");
        unpack(&mut i, self.0 | extra, f)?;
        i.advance = 4;
        Ok(i)
    }
}
