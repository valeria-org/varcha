use std::arch::x86_64::{__cpuid, __cpuid_count};
fn bit(v: u32, b: u32) -> u8 { ((v >> b) & 1) as u8 }
fn main() {
    let max = __cpuid(0).eax;
    let l1 = __cpuid(1);
    let l7 = __cpuid_count(7, 0);
    let l71 = if __cpuid_count(7, 0).eax >= 1 { __cpuid_count(7, 1) } else { __cpuid_count(0, 0) };
    let ext = __cpuid(0x8000_0001);
    println!("max leaf {max:#x}; leaf1 eax {:08x} ecx {:08x}; leaf7.0 ebx {:08x} ecx {:08x} edx {:08x}; leaf7.1 eax {:08x} edx {:08x}; 80000001 ecx {:08x}",
        l1.eax, l1.ecx, l7.ebx, l7.ecx, l7.edx, l71.eax, l71.edx, ext.ecx);
    println!("SSE {} SSE2 {} SSE3 {} SSSE3 {} SSE4.1 {} SSE4.2 {} FMA {} AVX {} F16C {}",
        bit(l1.edx,25), bit(l1.edx,26), bit(l1.ecx,0), bit(l1.ecx,9), bit(l1.ecx,19), bit(l1.ecx,20), bit(l1.ecx,12), bit(l1.ecx,28), bit(l1.ecx,29));
    println!("AVX2 {} AVX512F {} AVX512ER {} AVX512PF {} AVX512_FP16 {} AVX512_BF16 {} AVX-VNNI {} AVX-IFMA {}",
        bit(l7.ebx,5), bit(l7.ebx,16), bit(l7.ebx,27), bit(l7.ebx,26), bit(l7.edx,23), bit(l71.eax,5), bit(l71.eax,4), bit(l71.eax,23));
    println!("AVX-VNNI-INT8 {} AVX-NE-CONVERT {} AVX-VNNI-INT16 {} AVX10 {} | XOP {} FMA4 {} SSE4A {}",
        bit(l71.edx,4), bit(l71.edx,5), bit(l71.edx,10), bit(l71.edx,19), bit(ext.ecx,11), bit(ext.ecx,16), bit(ext.ecx,6));
}
