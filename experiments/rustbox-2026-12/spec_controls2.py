REP = [
("""    /// F8S1, bits 2:0: FP8 format of the first source, or the only one.""",
 """    /// F8S1, bits 2:0: FP8 format of the first source, also used by
    /// F1CVTL and BF1CVTL."""),
("""    /// F8S2, bits 5:3: FP8 format of the second source.""",
 """    /// F8S2, bits 5:3: FP8 format of the second source, also used by
    /// F2CVTL and BF2CVTL."""),
("""    /// LSCALE, bits 22:16: left-shift scaling of FP8 widening conversions
    /// from the first source and of FP8 products.""",
 """    /// LSCALE, bits 22:16: left-shift scaling of F1CVTL, BF1CVTL and FP8
    /// products."""),
("""    /// LSCALE2, bits 37:32: left-shift scaling of FP8 widening conversions
    /// from the second source format.""",
 """    /// LSCALE2, bits 37:32: left-shift scaling of F2CVTL and BF2CVTL."""),
("""    /// Whether the decoding profile supports this form, its FP and
    /// Advanced SIMD requirements and the bits above.""",
 """    /// Whether the decoding profile provides the form, including the bits
    /// above."""),
]
