REP = [
("""    Fpcr = 0,
    NearestEven = 1,
    NearestAway = 2,
    PositiveInfinity = 3,
    NegativeInfinity = 4,
    Zero = 5,
    Odd = 6,""", """    Fpcr = 0,
    /// Round to nearest with ties to even, as FCVTN* and FRINTN.
    NearestEven = 1,
    /// Round to nearest with ties away from zero, as FCVTA* and FRINTA.
    NearestAway = 2,
    /// Round toward plus infinity, as FCVTP* and FRINTP.
    PositiveInfinity = 3,
    /// Round toward minus infinity, as FCVTM* and FRINTM.
    NegativeInfinity = 4,
    /// Round toward zero, as FCVTZ*, FRINTZ, FRINT32Z and FRINT64Z.
    Zero = 5,
    /// Round to odd, as FCVTXN.
    Odd = 6,"""),
("""    pub registers: Effects,
    pub rounding: FpRounding,
    pub source_bits: u8,
    pub result_bits: u8,""", """    pub registers: Effects,
    /// Rounding rule of the result.
    pub rounding: FpRounding,
    /// Element width of the source Vn, in bits.
    pub source_bits: u8,
    /// Element width of the destination Vd, in bits.
    pub result_bits: u8,"""),
]
