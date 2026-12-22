// Standalone C ABI and C++ checks. Link against the Varcha library.
#include <varcha.hpp>
#include <cassert>
#include <cstring>

int main() {
    using namespace varcha;
    profile dialect{};
    assert(named_profile(VA_CPYTHON, "cpython311-adaptive", dialect) == VA_OK);
    assert(dialect.options == VA_PYTHON_ADAPTIVE);
    va_python_opcode info{};
    assert(python_opcode(dialect, 58, info) == VA_OK);
    assert(info.code == 58 && info.baseline == 160 && info.cache_words == 10);
    assert(info.cache_count == 5 && info.fields[4].words == 4);
    assert(info.fields[4].name.len == 5 && !std::memcmp(info.fields[4].name.data,"descr",5));
    assert(python_opcode(dialect, 256, info) == VA_RANGE);
    const bytes source{46,0,124,1,5,0,0xde,0xad,83,0};
    const bytes baseline{124,0,124,1,122,0,0,0,83,0};

    // Size probes and malformed input must leave the entire caller buffer intact.
    bytes dest(12,0xff);
    std::size_t n{};
    const va_span raw{source.data(),source.size()};
    assert(va_python_deoptimize_stream(dialect,raw,0,dest.data(),9,&n) == VA_CAPACITY);
    assert(n == 10 && dest == bytes(12,0xff));
    assert(va_python_deoptimize_stream(dialect,{raw.data,9},0,dest.data(),12,&n) == VA_TRUNCATED);
    assert(n == 0 && dest == bytes(12,0xff));
    assert(va_python_deoptimize_stream(dialect,raw,0,dest.data(),12,&n) == VA_OK);
    assert(n == 10 && dest[10] == 0xff && dest[11] == 0xff);
    dest.resize(n);
    assert(dest == baseline);

    instruction add;
    decoder d(dialect, source, 128);
    assert(d.next(add) == VA_OK && d.next(add) == VA_OK && d.next(add) == VA_OK);
    assert(add.view().code == 5 && add.view().origin.ip == 132);
    assert(va_python_deoptimize(&add.view(),nullptr,0,&n) == VA_CAPACITY && n == 4);
    assert(add.encode(132,dest) == VA_CONTEXT);
    instruction edited = add;
    edited.edit().operands[0].value = 1;
    assert(python_deoptimize(edited,edited) == VA_CONTEXT);
    assert(python_deoptimize(add,add) == VA_OK);
    assert(add.view().profile.options == 0 && add.view().code == 122);
    assert(add.view().origin.position == 4 && add.view().origin.ip == 132);
    std::string text;
    assert(add.format(text) == VA_OK && text == "BINARY_OP 0");
    assert(add.encode(200,dest) == VA_OK && dest == bytes({122,0,0,0}));

    assert(named_profile(VA_CPYTHON, "cpython312-adaptive", dialect) == VA_OK);
    assert(python_opcode(dialect, 254, info) == VA_UNSUPPORTED);
    python_code code{dialect,{62,1,255,254,9,0,4,0,83,0},{},{},12};
    python_metadata meta;
    assert(code.read(meta) == VA_OK && meta.instructions == 4);
    assert(code.remap(code.code,{{0,0},{10,10}},code) == VA_CONTEXT);
    assert(python_deoptimize_stream(dialect,code.code,dest) == VA_OK);
    assert(code.deoptimize(code) == VA_OK && code.dialect.options == 0);
    assert(code.first_line == 12 && code.code == dest);
    assert(dest == bytes({93,1,0,0,9,0,4,0,83,0}));

    assert(named_profile(VA_CPYTHON, "cpython312-monitored", dialect) == VA_OK);
    assert(dialect.options == (VA_PYTHON_ADAPTIVE | VA_PYTHON_MONITORING));
    std::uint32_t event{};
    assert(python_monitoring_event(dialect,240,0,event) == VA_OK && event == VA_PYTHON_PY_START);
    assert(python_monitoring_event(dialect,240,1,event) == VA_OK && event == VA_PYTHON_PY_RESUME);
    assert(python_monitoring_event(dialect,253,1,event) == VA_OK && event == VA_PYTHON_INSTRUCTION);
    assert(python_monitoring_event(dialect,254,1,event) == VA_OK && event == VA_PYTHON_LINE);
    assert(python_monitoring_event(dialect,255,1,event) == VA_UNSUPPORTED);
    assert(python_monitoring_event(dialect,240,256,event) == VA_RANGE);
    assert(python_opcode(dialect,253,info) == VA_OK && info.baseline == UINT32_MAX);
    assert(info.cache_words == SIZE_MAX && !info.cache_count && !info.baseline_name.len);
    assert(python_opcode(dialect,241,info) == VA_OK && info.baseline == 171);
    assert(info.cache_words == 3 && info.cache_count == 2);
    va_python_stack stack{};
    assert(python_stack_io(dialect,253,0,-1,stack) == VA_CONTEXT);
    assert(python_stack_io(dialect,241,2,-1,stack) == VA_OK && stack.pop==4 && stack.push==1);
    const bytes original{254,0,253,1,241,0,253,1,254,0,255,255,242,0};
    const bytes plain{124,0,100,1,171,0,0,0,0,0,0,0,83,0};
    const bytes resolved{124,0,100,1,241,0,253,1,254,0,255,255,242,0};
    code = python_code{dialect,original,{},{},12};
    assert(code.read(meta) == VA_CONTEXT);
    assert(code.deoptimize(code) == VA_CONTEXT);
    assert(code.remap(plain,{{0,0},{14,14}},code) == VA_CONTEXT);
    assert(code.code == original);
    bytes small(14,0xab);
    const va_span monitored{original.data(),original.size()};
    const va_span co_code{plain.data(),plain.size()};
    assert(va_python_resolve_monitoring(dialect,monitored,co_code,0,small.data(),13,&n) == VA_CAPACITY);
    assert(n==14 && small==bytes(14,0xab));
    assert(va_python_resolve_monitoring(dialect,monitored,{plain.data(),12},0,small.data(),14,&n)==VA_CONTEXT);
    assert(!n && small==bytes(14,0xab));
    assert(code.resolve_monitoring(plain,code)==VA_OK && code.code==resolved);
    assert(code.read(meta)==VA_OK && meta.instructions==4);
    assert(code.deoptimize(code)==VA_OK && code.code==plain && code.first_line==12);
    return 0;
}
