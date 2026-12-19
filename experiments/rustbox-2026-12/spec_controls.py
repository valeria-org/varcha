REP = [
("""pub mod fpmr {
    pub const F8S1: u64 = 7;
    pub const F8S2: u64 = 7 << 3;
    pub const F8D: u64 = 7 << 6;
    pub const OSM: u64 = 1 << 14;
    pub const OSC: u64 = 1 << 15;
    pub const LSCALE: u64 = 127 << 16;
    pub const NSCALE: u64 = 255 << 24;
    pub const LSCALE2: u64 = 63 << 32;
}""", """pub mod fpmr {
    /// F8S1, bits 2:0: FP8 format of the first source, or the only one.
    pub const F8S1: u64 = 7;
    /// F8S2, bits 5:3: FP8 format of the second source.
    pub const F8S2: u64 = 7 << 3;
    /// F8D, bits 8:6: FP8 format of the destination of a narrowing
    /// conversion.
    pub const F8D: u64 = 7 << 6;
    /// OSM, bit 14: saturate overflowing results of FP8 multiplications.
    pub const OSM: u64 = 1 << 14;
    /// OSC, bit 15: saturate overflowing results of conversions to FP8.
    pub const OSC: u64 = 1 << 15;
    /// LSCALE, bits 22:16: left-shift scaling of FP8 widening conversions
    /// from the first source and of FP8 products.
    pub const LSCALE: u64 = 127 << 16;
    /// NSCALE, bits 31:24: signed scaling of conversions to FP8.
    pub const NSCALE: u64 = 255 << 24;
    /// LSCALE2, bits 37:32: left-shift scaling of FP8 widening conversions
    /// from the second source format.
    pub const LSCALE2: u64 = 63 << 32;
}"""),
("""    pub extension: u64,
    pub available: bool,
    pub fpcr_read: FpcrRead,""", """    pub extension: u64,
    /// Whether the decoding profile supports this form, its FP and
    /// Advanced SIMD requirements and the bits above.
    pub available: bool,
    /// Use of FPCR by the operation.
    pub fpcr_read: FpcrRead,"""),
]
