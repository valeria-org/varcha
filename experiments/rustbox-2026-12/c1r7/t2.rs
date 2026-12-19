pub fn g(c: bool, a: u8, b: u8) -> u8 { core::hint::select_unpredictable(c, a, b) }
