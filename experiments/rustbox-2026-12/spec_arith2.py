REP = [
("""    /// Number of result lanes. Lanes above them are cleared or, for a
    /// scalar result, possibly merged as `status.merge_operand` describes.
    pub result_lanes: u8,""", """    /// Number of result lanes: one for a scalar form or an across-vector
    /// reduction.
    pub result_lanes: u8,"""),
]
