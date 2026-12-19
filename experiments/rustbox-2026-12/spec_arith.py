REP = [
("""    pub registers: Effects,
    pub layout: FpLayout,
    pub element_bits: u8,""", """    pub registers: Effects,
    /// How result lanes relate to source lanes.
    pub layout: FpLayout,
    /// Element width of the sources and the result, 16, 32 or 64 bits.
    pub element_bits: u8,"""),
("""    pub source_lanes: u8,
    pub result_lanes: u8,""", """    pub source_lanes: u8,
    /// Number of result lanes. Lanes above them are cleared or, for a
    /// scalar result, possibly merged as `status.merge_operand` describes.
    pub result_lanes: u8,"""),
]
