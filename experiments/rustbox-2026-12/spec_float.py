REP = [
("""pub enum FpView {
    B,
    H,
    S,
    D,
    Q,
    V8B,
    V16B,
    V4H,
    V8H,
    V2S,
    V4S,
    V1D,
    V2D,
    V1Q,
    V2H,
}""", """pub enum FpView {
    /// Bn: the low 8 bits.
    B,
    /// Hn: the low 16 bits.
    H,
    /// Sn: the low 32 bits.
    S,
    /// Dn: the low 64 bits.
    D,
    /// Qn: all 128 bits.
    Q,
    /// Vn.8B: eight bytes in the low 64 bits.
    V8B,
    /// Vn.16B: sixteen bytes.
    V16B,
    /// Vn.4H: four halfwords in the low 64 bits.
    V4H,
    /// Vn.8H: eight halfwords.
    V8H,
    /// Vn.2S: two words in the low 64 bits.
    V2S,
    /// Vn.4S: four words.
    V4S,
    /// Vn.1D: one doubleword in the low 64 bits.
    V1D,
    /// Vn.2D: two doublewords.
    V2D,
    /// Vn.1Q: one 128-bit element, the PMULL and PMULL2 destination.
    V1Q,
    /// Vn.2H: two halfwords in the low 32 bits, as in FP16 scalar pairwise
    /// operations and the 64-bit FMLAL and FMLSL sources.
    V2H,
}"""),
]
