// Standalone metadata checks against the C and C++ headers and library.
#include <varcha.hpp>
#include <cassert>
#include <cstring>

int main() {
    va_atomic_operator op{};
    assert(va_wasm_atomic(3,nullptr) == VA_ARGUMENT);
    assert(varcha::wasm_atomic(3,op) == VA_OK);
    assert(op.kind == VA_ATOMIC_FENCE && op.align == 255);
    assert(op.result == VA_NO_VALUE && op.inputs[0] == VA_NO_VALUE);
    assert(varcha::wasm_atomic(2,op) == VA_OK);
    assert(op.code == 0xfe02 && op.kind == VA_ATOMIC_WAIT64 && op.align == 3);
    assert(op.inputs[0] == VA_ADDRESS && op.inputs[1] == VA_I64 && op.inputs[2] == VA_I64);
    assert(op.result == VA_I32);
    assert(op.name.len == 20 && !std::memcmp(op.name.data,"memory.atomic.wait64",20));
    assert(varcha::wasm_atomic(4,op) == VA_UNSUPPORTED);
    assert(varcha::wasm_atomic(0x4e,op) == VA_OK);
    assert(op.kind == VA_ATOMIC_CMPXCHG && op.align == 2 && op.result == VA_I64);
    varcha::profile p{};
    assert(varcha::named_profile(VA_WASM,"wasm-threads",p) == VA_OK);
    varcha::instruction i;
    varcha::bytes raw{0xfe,0x4e,2,1};
    assert(varcha::decoder(p,raw).next(i) == VA_OK);
    assert(i.view().code == op.code && i.view().effects.pop == 3 && i.view().effects.push == 1);
    varcha::bytes out;
    assert(i.encode(0,out) == VA_OK && out == raw);
    return 0;
}
