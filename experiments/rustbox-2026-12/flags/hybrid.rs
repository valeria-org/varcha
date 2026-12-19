use std::arch::x86_64::__cpuid_count;
fn main() { let r = __cpuid_count(0x1a, 0); println!("CPUID.1A EAX={:08x} core_type={:02x} native_model_id={:06x}", r.eax, r.eax >> 24, r.eax & 0xffffff); }
