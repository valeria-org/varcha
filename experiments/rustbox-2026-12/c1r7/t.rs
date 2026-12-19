pub fn f(x: u32) -> u32 { if x == 3 { core::hint::cold_path(); return 1 } x }
