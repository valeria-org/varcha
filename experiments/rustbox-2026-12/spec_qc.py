REP = [
("""    pub feature: u64,
    pub available: bool,
    pub registers: Effects,
    /// [FPSR_QC] if saturation is possible""", """    pub feature: u64,
    /// Whether the decoding profile provides the form, Advanced SIMD and
    /// [`Saturation::feature`].
    pub available: bool,
    /// Backing registers read and written.
    pub registers: Effects,
    /// [FPSR_QC] if saturation is possible"""),
("""    pub fpsr_may_set: u32,
    pub source_bits: u8,
    pub result_bits: u8,""", """    pub fpsr_may_set: u32,
    /// Element width of the first source, operand 1, in bits.
    pub source_bits: u8,
    /// Element width of the destination, in bits.
    pub result_bits: u8,"""),
]
