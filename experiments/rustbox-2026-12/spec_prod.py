REP = [
("""#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FpBf16 {
    pub status: Status,
    pub registers: Effects,
    pub operation: Bf16Op,""", """/// Nominal dependencies of a fixed-width BF16 product, from [`fp_bf16`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FpBf16 {
    /// Feature, availability, FPCR use and possible cumulative exceptions.
    pub status: Status,
    /// Backing registers read and written.
    pub registers: Effects,
    /// The kind of product.
    pub operation: Bf16Op,"""),
("""#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FpComplex {
    pub status: Status,
    pub registers: Effects,""", """/// Nominal dependencies of a fixed-width FCADD or FCMLA, from
/// [`fp_complex`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FpComplex {
    /// Feature, availability, FPCR use and possible cumulative exceptions.
    pub status: Status,
    /// Backing registers read and written.
    pub registers: Effects,"""),
]
