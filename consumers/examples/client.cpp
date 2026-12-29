#include <varcha.hpp>
#include <iostream>
#include <cstring>
#include "parity.h"
using namespace varcha;
static bool check_splits(profile p, const bytes &data) {
    for (std::size_t n=0; n<=data.size(); ++n) {
        decoder stream(p,bytes(data.begin(),data.begin()+n),UINT64_MAX-7,false);
        std::vector<instruction> decoded;
        for (auto item:stream) decoded.push_back(item);
        if (stream.last_status()!=VA_MORE || !stream.needed() ||
            stream.feed(bytes(data.begin()+n,data.end()),true)) return false;
        for (auto item:stream) decoded.push_back(item);
        if (stream.last_status()!=VA_END || stream.needed() ||
            stream.position()!=data.size()) return false;
        decoder whole(p,data,UINT64_MAX-7);
        std::size_t k=0;
        for (auto item:whole) {
            if (k>=decoded.size()) return false;
            const auto &a=item.view(), &b=decoded[k++].view();
            if (a.code!=b.code || a.len!=b.len || a.available!=b.available ||
                std::memcmp(a.bytes,b.bytes,a.len) || a.origin.ip!=b.origin.ip ||
                a.origin.position!=b.origin.position) return false;
        }
        if (k!=decoded.size() || whole.last_status()!=VA_END) return false;
    }
    return true;
}

static bool check_length_scan() {
    profile x{},a{};
    if (defaults(VA_X86,x) || defaults(VA_ARM,a)) return false;
    std::vector<std::uint8_t> lengths;
    decoder wrong(a,bytes(4096,0));
    if (wrong.scan_x86_lengths(lengths)!=VA_UNSUPPORTED || !lengths.empty() ||
        wrong.position()!=0) return false;
    decoder stream(x,{0xf0,0x0f,0x0d,8,0x62,0xf1,0x7d,0x48,0x70,0x40,0xfe},0x1000,false);
    if (stream.scan_x86_lengths(lengths)!=VA_MORE || stream.needed()!=1 ||
        lengths!=std::vector<std::uint8_t>{4} || stream.position()!=4 ||
        stream.feed({0xe4},true) || stream.scan_x86_lengths(lengths) ||
        lengths!=std::vector<std::uint8_t>{8} || stream.position()!=12 ||
        stream.ip()!=0x100c || stream.needed()) return false;
    return stream.scan_x86_lengths(lengths)==VA_END && lengths.empty();
}

static bool check_field_scan() {
    profile x{},a{};
    if (defaults(VA_X86,x) || defaults(VA_ARM,a)) return false;
    std::vector<x86_field_summary> rows;
    decoder wrong(a,bytes(4096,0));
    const auto old_capacity=rows.capacity();
    if (wrong.scan_x86_fields(rows,0)!=VA_UNSUPPORTED || !rows.empty() ||
        wrong.scan_x86_fields(rows,4096)!=VA_UNSUPPORTED || rows.capacity()!=old_capacity ||
        wrong.position()!=0) return false;
    {
        decoder stream(x,{0xf0,0x0f,0x0d,8,0x62,0xf1,0x7d,0x48,0x70,0x40,0xfe},0x1000,false);
        if (stream.scan_x86_fields(rows)!=VA_MORE || stream.needed()!=1 || rows.size()!=1 ||
            rows[0].available || rows[0].modrm!=3 || stream.position()!=4 ||
            stream.feed({0xe4},true) || stream.scan_x86_fields(rows) || rows.size()!=1 ||
            stream.position()!=12 || stream.ip()!=0x100c || stream.needed()) return false;
    }
    const auto &r=rows.front();
    return r.size==sizeof(r) && r.position==4 && r.ip==0x1004 && r.len==8 &&
           r.prefix_len==4 && r.opcode_offset==4 && r.modrm==5 && r.sib==255 &&
           r.displacement==6 && r.displacement_len==1 && r.immediate==7 && r.immediate_len==1;
}

static bool check_packed_records() {
    profile x{},a{};
    if (defaults(VA_X86,x) || defaults(VA_ARM,a)) return false;
    std::vector<x86_inst> rows;
    decoder wrong(a,bytes(16,0));
    if (wrong.decode_x86(rows)!=VA_UNSUPPORTED || !rows.empty()) return false;
    // mov rax,[rip+0x10]; add eax,ebx; ret 8 split across two chunks.
    decoder stream(x,{0x48,0x8b,0x05,0x10,0,0,0,0x01,0xd8,0xc2,0x08},0x1000,false);
    if (stream.decode_x86(rows)!=VA_MORE || rows.size()!=2 || stream.position()!=9 ||
        stream.needed()!=1) return false;
    x86_header h{};
    std::array<operand,5> ops{};
    if (x86::header(rows[0],h) || h.len!=7 || h.ip!=0x1000 || h.mode!=64 || h.operand_count!=2 ||
        x86::operands(rows[0],ops)!=2 || ops[1].kind!=VA_MEM || !ops[1].has_target ||
        ops[1].value!=0x1017 || x86::mnemonic(rows[1])!="add") return false;
    const std::uint8_t add[]={0x01,0xd8};
    va_instruction full{};
    if (x86::expand(x,rows[1],full,add,sizeof(add)) || full.effects.written==0 ||
        std::string_view(full.mnemonic)!="add" || full.bytes!=add) return false;
    if (stream.feed({0x00},true) || stream.decode_x86(rows) || rows.size()!=1 ||
        stream.position()!=12 || stream.ip()!=0x100c) return false;
    if (x86::operands(rows[0],ops)!=1 || ops[0].kind!=VA_IMM || ops[0].value!=8) return false;
    std::vector<arm_inst> arows;
    decoder a64(a,{0x20,0x04,0x00,0x91, 0x40,0x00,0x00,0x54},0x4000);
    if (a64.decode_arm(arows) || arows.size()!=2) return false;
    arm_header ah{};
    if (arm::header(arows[1],ah) || ah.word!=0x54000040u || ah.flow!=VA_CONDITIONAL ||
        arm::operands(arows[1],ops)!=1 || ops[0].value!=0x400c || arm::mnemonic(arows[0])!="add")
        return false;
    va_instruction full2{};
    std::string listing;
    arm_inst repacked{};
    instruction expanded{};
    decoder a64_one(a,{0x20,0x04,0x00,0x91},0x4000);
    if (arm::expand(a,arows[0],full2) || a64_one.next(expanded)) return false;
    if (arm::pack(expanded,repacked) || arm::header(repacked,ah) || ah.word!=0x91000420u) return false;
    expanded.edit().operands[2].value=2;
    if (arm::pack(expanded,repacked) || arm::header(repacked,ah) || ah.word!=0x91000820u) return false;
    decoder x_one(x,{0x90});
    instruction xinst{};
    if (x_one.next(xinst) || arm::pack(xinst,repacked)!=VA_UNSUPPORTED) return false;
    return !arm::expand(a,arows[0],full2) && std::string_view(full2.mnemonic)=="add" &&
           !arm::format(a,arows[0],listing) && listing=="add x0, x1, #1";
}

// Listing options for general and packed records.
static bool check_format_options() {
    profile x{};
    if (defaults(VA_X86,x)) return false;
    const bytes code{0x48,0x8b,0x05,0x10,0,0,0, 0x48,0x83,0xec,0x28, 0x74,0x02};
    decoder general(x,code,0x1000);
    std::vector<instruction> rows;
    instruction i;
    while (!general.next(i)) rows.push_back(i);
    std::vector<x86_inst> packed;
    decoder stream(x,code,0x1000);
    if (rows.size()!=3 || stream.decode_x86(packed) || packed.size()!=3) return false;
    std::string a,b;
    for (va_syntax s : {VA_DEFAULT,VA_INTEL,VA_GAS,VA_NASM,VA_MASM,VA_FAST}) {
        const auto options=x86::format_options(s);
        if (options.size!=sizeof(options)) return false;
        std::size_t at=0;
        for (std::size_t k=0;k<3;k++) {
            x86_header h{};
            if (x86::header(packed[k],h) || rows[k].format(a,s) || rows[k].format_with(b,options) || a!=b ||
                x86::format(packed[k],b,options,code.data()+at,h.len) || a!=b) return false;
            at+=h.len;
        }
    }
    auto upper=x86::format_options(VA_INTEL);
    upper.flags|=VA_X86_FMT_UPPERCASE_MNEMONICS|VA_X86_FMT_UPPERCASE_REGISTERS;
    upper.number_base=VA_X86_BASE_DECIMAL;
    if (rows[1].format_with(a,upper) || a!="SUB RSP, 40") return false;
    auto masm=x86::format_options(VA_MASM);
    const std::string prefix="0x";
    masm.hex_prefix=x86::text(prefix);
    masm.hex_suffix=x86::text("");
    if (rows[1].format_with(a,masm) || a!="sub rsp, 0x28") return false;
    // Without bytes the packed record lists like a constructed one.
    if (x86::format(packed[0],a,VA_INTEL) || a!="mov rax, qword ptr [rel 0x1017]") return false;
    upper.conditions[0]=9;
    // A failed call leaves the text unchanged.
    return rows[2].format_with(a,upper)==VA_ARGUMENT && a=="mov rax, qword ptr [rel 0x1017]";
}

static bool check_op_info() {
    profile x{},a{};
    if (defaults(VA_X86,x) || defaults(VA_ARM,a)) return false;
    instruction i;
    decoder stream(x,{0x62,0xf2,0x7d,0x48,0x50,0xc1});
    if (stream.next(i)) return false;
    x86::op_info_record info{}, again{};
    if (i.x86_op_info(info) || info.size!=sizeof(info) || info.code!=i.view().code ||
        info.encoding!=VA_X86_ENCODING_EVEX || info.map!=VA_X86_MAP_0F38 ||
        info.prefix!=VA_X86_PREFIX_66 || info.opcode!=0x50 || info.l!=VA_X86_L512 ||
        info.operand_count!=3 || info.operands[2].register_class!=VA_X86_CLASS_ZMM ||
        x86::mnemonic(info)!="vpdpbusd" || !(info.flags & VA_X86_OP_ZEROING)) return false;
    if (x86::op_info(x,info.code,again) || std::memcmp(&info,&again,sizeof(info)) ||
        x86::op_info(x,UINT32_MAX,again)!=VA_UNSUPPORTED || again.code!=info.code ||
        x86::op_info_for(i,again) || again.code!=info.code) return false;
    std::string text, notation;
    if (x86::op_code_string(info,text) || text!="EVEX.512.66.0F38.W0 50 /r" ||
        x86::instruction_string(info,notation) ||
        notation!="VPDPBUSD zmm1 {k1}{z}, zmm2, zmm3/m512/m32bcst") return false;
    std::vector<va_x86_cpuid_test> tests;
    if (x86::op_cpuid(info,tests) || tests.size()!=3 || tests[0].leaf!=7) return false;
    instruction rep;
    bytes wire;
    if (x86::representative(x,info.code,VA_X86_SHAPE_MEMORY,rep) || rep.view().code!=info.code ||
        rep.view().operands[2].kind!=VA_MEM || rep.encode(0,wire) || wire.size()!=6) return false;
    std::string_view name;
    if (x86::form_name(x,info.code,i.view().modifiers,name) || name!="vpdpbusd") return false;
    std::vector<std::uint32_t> codes{1,2,3};
    if (x86::forms(a,codes)!=VA_UNSUPPORTED || codes.size()!=3) return false;
    if (x86::forms(x,codes) || codes.size()<7000) return false;
    return std::find(codes.begin(),codes.end(),info.code)!=codes.end();
}

static bool check_arm_effects() {
    profile a{};
    if (defaults(VA_ARM,a)) return false;
    instruction i, made;
    bytes wire;
    decoder post(a,{0x20,0x04,0x41,0xf8}); // ldr x0, [x1], #16
    if (post.next(i)) return false;
    const auto &ops = i.view().operands;
    if (arm::select_with(a,"ldr",{ops[0],ops[1]},arm::post_index(),made) ||
        made.encode(0,wire) || wire!=bytes{0x20,0x04,0x41,0xf8}) return false;
    if (arm::select_with(a,"ldur",{ops[0],ops[1]},arm::pre_index(),made)!=VA_OPERAND ||
        arm::select_with(a,"ldr",{ops[0],ops[1]},arm::index(VA_ARM_EXTEND_SXTW,false),made)!=VA_OPERAND)
        return false;
    arm::assembler code(a);
    result image;
    if (code.emit_with("ldr",arm::pre_index(),{ops[0],ops[1]}) || code.assemble(0,image) ||
        image.output!=bytes{0x20,0x0c,0x41,0xf8}) return false;
    va_arm_effect_audit audit{};
    va_arm_streaming legality{};
    va_arm_fp_controls controls{};
    decoder fadd(a,{0x00,0xd4,0x20,0x4e});
    if (fadd.next(i) || i.arm_audit(audit) || !audit.complete ||
        audit.detail[VA_ARM_EFFECT_FP_STATUS]!=VA_ARM_SOURCE_FP_CONTROLS ||
        i.arm_streaming(legality) || legality!=VA_ARM_STREAMING_REQUIRES_FA64 ||
        i.arm_sve_fp_controls(controls)!=VA_UNSUPPORTED) return false;
    decoder sme(a,{0,0,0x80,0x80}); // fmopa za0.s, p0/m, p0/m, z0.s, z0.s
    if (sme.next(i) || i.arm_sme_fp_controls(controls) || controls.fpcr_read!=VA_ARM_FPCR_ALWAYS)
        return false;
    for (bytes word : {bytes{0x00,0xd8,0x21,0x5e}, bytes{0x00,0xb8,0x21,0x5e}}) {
        decoder conv(a,word);
        if (conv.next(i) || i.arm_streaming(legality) ||
            legality!=VA_ARM_STREAMING_REQUIRES_FA64_OR_FPRCVT ||
            i.arm_audit(audit) || !audit.complete ||
            audit.detail[VA_ARM_EFFECT_MATRIX]!=VA_ARM_SOURCE_STREAMING) return false;
    }
    va_arm_scalar64_info s64{};
    decoder chkfeat(a,{0x1f,0x25,0x03,0xd5});
    if (chkfeat.next(i) || i.arm_scalar64_info(s64) ||
        s64.x_read!=(1u<<16) || s64.x_written!=(1u<<16) ||
        i.arm_audit(audit) || audit.coverage[VA_ARM_EFFECT_REGISTERS]!=VA_ARM_COVERAGE_UNKNOWN ||
        audit.detail[VA_ARM_EFFECT_REGISTERS]!=VA_ARM_GAP_HINT) return false;
    decoder hole(a,{0x9f,0x44,0x01,0xd5});
    if (hole.next(i) || i.view().code!=VA_ARM_UNALLOCATED_PSTATE || i.view().available ||
        i.arm_audit(audit) || audit.coverage[VA_ARM_EFFECT_REGISTERS]!=VA_ARM_COVERAGE_UNKNOWN ||
        audit.detail[VA_ARM_EFFECT_REGISTERS]!=VA_ARM_GAP_EXCEPTION) return false;
    std::string text;
    return i.format(text)==VA_OK && text=="msr s0_1_c4_c4_4, xzr" && i.encode(0,wire)==VA_PROFILE;
}

static bool check_parity_additions() {
    profile x{},a{};
    if (defaults(VA_X86,x) || defaults(VA_ARM,a)) return false;
    instruction near, short_form, wide;
    decoder stream(x,{0xe9,0,0,0,0},0x1000);
    if (stream.next(near) || x86::shorten(near,short_form) || x86::promote(short_form,wide) ||
        wide.view().code!=near.view().code || x86::promote(near,wide)!=VA_UNSUPPORTED) return false;
    x86_inst packed{};
    x86_header h{};
    if (x86::pack(near,packed) || x86::header(packed,h) || h.code!=near.view().code) return false;
    x86::assembler code(x);
    result image;
    std::uint64_t offset{};
    if (code.append(item::emit(short_form)) || code.assemble(0x1000,image) ||
        image.output!=bytes{0xeb,0x03} || map_offset(image,0,0x1000,0x1000,5,offset) || offset!=2 ||
        stream_map_offset(image,x,{0xe9,0,0,0,0},0x1000,0x1000,0,0,offset) || offset) return false;
    va_arm_crypto_form crypto{};
    va_arm_integer_form integer{};
    va_arm_branch64_form branch{};
    instruction cond, example;
    std::uint32_t cc{};
    decoder arm_stream(a,{0x41,0x00,0x00,0x54});
    if (arm_stream.next(cond) || cond.arm_condition(cc) || cc!=1 ||
        arm_branch64_from_code(cond.view().code,branch) || !branch.uses_condition ||
        arm_branch64_example(cond.view().code,example) || example.view().code!=cond.view().code)
        return false;
    va_arm_hint hint{};
    decoder psb(a,{0x3f,0x22,0x03,0xd5});
    instruction hinted;
    if (arm_hint_at(17,hint) || !hint.assigned || psb.next(hinted) || hinted.arm_hint(hint) ||
        hint.selector!=17) return false;
    profile apple{};
    va_arm_amx_op op{};
    instruction amx;
    if (named_profile(VA_ARM,"apple-m1-max",apple) || arm_amx_make(apple,VA_AMX_LDX,3,amx) ||
        amx.arm_amx_operation(op) || op!=VA_AMX_LDX ||
        arm_amx_make(apple,VA_AMX_CLR,std::nullopt,amx) || arm_amx_make(apple,VA_AMX_SET,3,amx)!=VA_OPERAND)
        return false;
    return !arm_crypto_from_code(0x4e284800,crypto) && !arm_crypto_at(0,crypto) &&
           arm_integer_from_code(0x4e284800,integer)==VA_UNSUPPORTED;
}

// The C++17 wrappers of the closing parity exports. Returns the failing line.
static int check_closing_parity() {
    profile x{}, x32{}, knc{}, a{}, sve{};
    if (defaults(VA_X86,x) || named_profile(VA_X86,"x86-32",x32) ||
        named_profile(VA_X86,"x86-knc",knc) || defaults(VA_ARM,a) ||
        named_profile(VA_ARM,"a64-sve",sve)) return __LINE__;
    bytes wire;
    // Knights Corner by name, also through the assembler.
    operand z2{}, z6{}, z3{}, eax{}, ebx{};
    if (x86::zmm(2,z2) || x86::zmm(6,z6) || x86::zmm(3,z3) || x86::gpr(0,32,eax) ||
        x86::gpr(3,32,ebx)) return __LINE__;
    instruction made;
    if (x86::select_knc(knc,"vaddps",{z2,z6,z3},made,{3,VA_MVEX_CDAB,0,0}) || made.encode(0,wire) ||
        wire!=bytes{0x62,0xf1,0x48,0x1b,0x58,0xd3}) return __LINE__;
    {
        x86::assembler code(knc);
        result image;
        if (code.emit_knc("vaddps",{z2,z6,z3},{3,VA_MVEX_CDAB,0,0}) || code.emit("ret") ||
            code.emit_knc("undoc",{z2,z6})!=VA_UNSUPPORTED || code.size()!=2 ||
            code.assemble(0,image) || image.output!=bytes{0x62,0xf1,0x48,0x1b,0x58,0xd3,0xc3})
            return __LINE__;
    }
    // Rebuild a decoded record by name.
    std::string_view name;
    std::uint32_t flags{};
    instruction locked, rebuilt;
    decoder lock(x,{0xf0,0x48,0x0f,0xb1,0x0b});
    if (lock.next(locked) || x86::select_query(locked,name,flags) || name!="cmpxchg" ||
        flags!=VA_X86_LOCK) return __LINE__;
    const auto &ops = locked.view().operands;
    if (x86::select(x,name,{ops[0],ops[1]},rebuilt,flags) || rebuilt.view().code!=locked.view().code)
        return __LINE__;
    if (x86::select_query(made,name,flags)!=VA_UNSUPPORTED) return __LINE__;
    // Effects coverage, MXCSR and x87 state.
    instruction addps, fld, je, far, load;
    decoder simd(x,{0x0f,0x58,0xc1}), x87(x,{0xd9,0xc0}), branch(x,{0x74,0x00}),
        call(x32,{0x9a,0x78,0x56,0x34,0x12,0xcd,0xab}), rip(x,{0x48,0x8b,0x05,0x10,0,0,0});
    if (simd.next(addps) || x87.next(fld) || branch.next(je) || call.next(far) || rip.next(load))
        return __LINE__;
    va_x86_effect_audit audit{};
    va_x86_mxcsr m{};
    va_x87_state st{};
    if (addps.x86_audit(audit) || !audit.complete || audit.mxcsr.detail!=VA_X86_SOURCE_MXCSR ||
        addps.x86_mxcsr(m) || !m.rounding || !m.ftz || !(m.exceptions & VA_X86_MXCSR_PE) ||
        addps.x87_state(st)!=VA_UNSUPPORTED || fld.x87_state(st) || st.control!=VA_X86_READ ||
        fld.x86_mxcsr(m)!=VA_UNSUPPORTED) return __LINE__;
    // Classifiers, traits and registers.
    va_x86_traits t{};
    std::uint8_t bits{};
    if (far.x86_traits(t) || !t.far_pointer || t.far_selector!=0xabcd || t.far_offset!=0x12345678 ||
        je.x86_traits(t) || t.condition!=4 || x86::inverse(t.condition)!=5 || t.condition_reads!=0x40 ||
        je.x86_relative_target_bits(1,bits) || bits!=64) return __LINE__;
    instruction wrmsr;
    decoder msr(x,{0x0f,0x30});
    if (msr.next(wrmsr) || wrmsr.x86_operation(VA_X86_FAMILY_SYSTEM,name) || name!="wrmsr" ||
        wrmsr.x86_operation(VA_X86_FAMILY_STATE,name)!=VA_UNSUPPORTED) return __LINE__;
    va_x86_register r{};
    if (x86::register_info(static_cast<std::uint16_t>(ebx.value),r) || r.bits!=32 ||
        r.register_class!=VA_X86_CLASS_GPR32 || r.index!=3) return __LINE__;
    // Field-reporting encoding and spans with explicit listing options.
    x86_field_summary fields{};
    if (load.x86_encode_fields(0x1000,wire,fields) || wire.size()!=7 || fields.modrm!=2 ||
        fields.displacement!=3 || fields.displacement_len!=4 || fields.ip!=0x1000) return __LINE__;
    auto listing = x86::format_options(VA_INTEL);
    listing.flags |= VA_X86_FMT_UPPERCASE_MNEMONICS;
    formatted shown;
    std::string text;
    format_options names;
    names.names.emplace(0x17, address_name{"data"});
    if (load.render_with(shown,listing,names) || shown.text.rfind("MOV ",0)!=0 ||
        shown.text.find("data")==std::string::npos || shown.spelling(shown.tokens.at(0))!="MOV" ||
        load.format_with(text,listing) || text.rfind("MOV ",0)!=0) return __LINE__;
    // Replay keeps the original span at its original address.
    if (load.replay(0,wire) || wire!=bytes{0x48,0x8b,0x05,0x10,0,0,0} ||
        load.replay(1,wire)!=VA_CONTEXT || made.replay(0,wire)!=VA_CONTEXT) return __LINE__;
    // A64 selection by element arrangement.
    operand z0{}, z1{}, zz2{}, p1{};
    if (arm_z(0,z0) || arm_z(1,z1) || arm_z(2,zz2) || arm_p(1,p1)) return __LINE__;
    instruction sum;
    if (arm::select_arranged(sve,"add",{z0,z1,zz2},arm::uniform(32),sum) || sum.encode(0,wire) ||
        wire!=bytes{0x20,0x00,0xa2,0x04}) return __LINE__;
    arm::arrangement found{};
    instruction again;
    if (sum.arm_arrangement(found) || found.element_bits[1]!=32 ||
        arm::select_arranged(sve,"add",{z0,z1,zz2},found,again) || again.view().code!=sum.view().code)
        return __LINE__;
    auto shifted = arm::with_shift(arm::with_predicate(arm::elements(32),VA_SVE_MERGE),8);
    if (arm::select_arranged(sve,"cpy",{z0,p1,arm::signed_immediate(5)},arm::elements(32),again)!=VA_CONTEXT ||
        arm::select_arranged(sve,"cpy",{z0,p1,arm::signed_immediate(5)},shifted,again) ||
        again.encode(0,wire) || wire!=bytes{0xa0,0x60,0x91,0x05}) return __LINE__;
    std::vector<std::uint32_t> codes, adds;
    if (arm::scalable_forms(codes) || codes.size()<3000 || arm::scalable_forms("ADD",adds) ||
        adds.size()<5 || !std::is_sorted(adds.begin(),adds.end())) return __LINE__;
    {
        arm::assembler code(sve);
        result image;
        constexpr std::uint32_t datum = 3;
        if (code.emit_arranged("add",arm::uniform(32),{z0,z1,zz2}) ||
            code.literal("ldr",arm::x(1),datum) || code.literal("prfm",arm::immediate(0),datum) ||
            code.emit("ret") || code.bind(datum) || code.append(item::data({1,2,3,4,5,6,7,8})) ||
            code.assemble(0x1000,image) || image.output.size()!=24) return __LINE__;
        // LDR X1, #12 and PRFM PLDL1KEEP, #8 reach the datum at 0x1010.
        if (!std::equal(image.output.begin()+4,image.output.begin()+12,
                        bytes{0x61,0x00,0x00,0x58,0x40,0x00,0x00,0xd8}.begin())) return __LINE__;
    }
    {
        // Beyond 1 MiB a direct policy loads X1 through ADRP X1, #0x40000000
        // and LDR X1, [X1, #16]. A SIMD&FP load needs a veneer policy.
        constexpr std::uint32_t far = 4;
        const std::vector<va_symbol> symbols{{far, 0x40001010}};
        arm::assembler code(a), fp(a);
        result image;
        operand d2{};
        if (code.literal("ldr",arm::x(1),far) || code.assemble(0x1000,image,VA_DIRECT,symbols) ||
            image.output!=bytes{0x01,0x00,0x20,0x90,0x21,0x08,0x40,0xf9} ||
            image.records.size()!=4 || image.records[0].expansion!=VA_A64_LITERAL_PAGE) return __LINE__;
        if (arm_fp_register(VA_ARM_FP_D,2,d2) || fp.literal("ldr",d2,far) ||
            fp.assemble(0x1000,image,VA_DIRECT,symbols)!=VA_RANGE ||
            fp.assemble(0x1000,image,VA_A64_VENEER_IP1,symbols) ||
            image.output!=bytes{0x11,0x00,0x20,0x90,0x22,0x0a,0x40,0xfd} ||
            image.records[0].expansion!=VA_A64_LITERAL_IP1) return __LINE__;
    }
    // SME helpers.
    operand tile{};
    std::uint8_t index{};
    bool accepted{};
    instruction fmopa;
    decoder sme(a,{0,0,0x80,0x80});
    if (va_arm_sme_tile(5,&tile) || arm_sme_tile_index(static_cast<std::uint16_t>(tile.value),index) ||
        index!=5 || sme.next(fmopa) || fmopa.arm_sme_accepts_length(256,accepted) || !accepted ||
        fmopa.arm_sme_accepts_length(384,accepted) || accepted) return __LINE__;
    // One-call relocation.
    result moved, laid;
    if (relocate({{x,{0x90,0xeb,0x00,0xc3},0x1000,0x2000}},moved) || moved.output!=bytes{0x90,0xeb,0x00,0xc3} ||
        moved.map.size()!=3 || moved.map[1].ip!=0x2001 || moved.map[1].source_ip!=0x1001 ||
        moved.records.empty()) return __LINE__;
    decoder source(x,{0x90,0xeb,0x00,0xc3},0x1000);
    block items{0x2000,{}};
    for (const auto &i : source) items.items.push_back(item::emit(i));
    if (source.last_status()!=VA_END || assemble({items},laid) || laid.output!=moved.output ||
        laid.records.size()!=moved.records.size()) return __LINE__;
    if (relocate({{x,{0x90,0xff},0,0}},moved)!=VA_TRUNCATED || moved.details.statement!=1) return __LINE__;
    // Processor generations before CPUID.
    va_x86_generation_model m286{};
    va_x86_generation_info info{};
    va_x86_generation gen{};
    instruction lgdt;
    if (x86_generation_model("intel-80286",m286) || m286.generation!=VA_X86_GEN_80286 ||
        x86_profile_generation(m286.profile,gen) || gen!=VA_X86_GEN_80286 ||
        x86_generation_model("intel-8086",m286,32)!=VA_PROFILE ||
        x86_generation_info(VA_X86_GEN_80386,info) || info.excluded_by!=(1u<<13)) return __LINE__;
    // LGDT is an 80286 form. A 32-bit address needs the 80386.
    decoder table(m286.profile,{0x0f,0x01,0x10}), wide(x32,{0x0f,0x01,0x10});
    if (table.next(lgdt) || lgdt.x86_generation(gen) || gen!=VA_X86_GEN_80286 ||
        x86_form_generation(m286.profile,lgdt.view().code,gen) || gen!=VA_X86_GEN_80286 ||
        wide.next(lgdt) || lgdt.x86_generation(gen) || gen!=VA_X86_GEN_80386) return __LINE__;
    // Uses of a packed record equal those of its expansion.
    decoder records(x,{0x50,0xff,0x24,0x8e});
    std::vector<x86_inst> packed;
    if (records.decode_x86(packed) || packed.size()!=2) return __LINE__;
    for (const auto &row : packed) {
        va_instruction full{};
        va_x86_usage_info a{}, b{};
        std::vector<va_x86_use> ua, ub;
        instruction expanded;
        if (x86::usage(x,row,a,ua) || x86::expand(x,row,full)) return __LINE__;
        expanded.edit() = full;
        if (expanded.x86_usage(b,ub) || ua.size()!=ub.size() || a.unknown!=b.unknown ||
            a.effects.read!=b.effects.read || a.stack_delta!=b.stack_delta) return __LINE__;
    }
    return 0;
}
// Absolute data addresses, address immediates and far-pointer offsets as
// layout fields in 16-, 32- and 64-bit code, and data addresses in moved code.
static int check_absolute_references() {
    profile x{}, p16{}, p32{};
    if (defaults(VA_X86,x)) return __LINE__;
    p16 = p32 = x;
    p16.mode = 16;
    p32.mode = 32;
    // emit_reference binds the operand. The only fixup is absolute and holds
    // the label's address, which the output reads back from the same bytes.
    auto bind = [](profile p, std::string_view name, std::initializer_list<operand> args,
                   std::uint32_t slot, std::uint32_t flags, std::uint8_t kind, std::uint8_t len) {
        constexpr std::uint32_t label = 5;
        x86::assembler code(p);
        result image;
        if (code.emit_reference(name,args,slot,label,flags) || code.bind(label) || code.emit("nop") ||
            code.assemble(0x200,image)) return false;
        const va_record *field = nullptr;
        for (const auto &r : image.records) {
            if (r.kind < VA_FIELD_RELATIVE) continue;
            if (field) return false;
            field = &r;
        }
        const std::uint64_t mask = p.mode==64 ? ~std::uint64_t{0} : (std::uint64_t{1}<<p.mode)-1;
        if (!field || field->kind!=VA_FIELD_ABSOLUTE || !field->has_label || field->label!=label ||
            field->ip || field->address_bits || field->len!=len ||
            field->target!=(image.map[1].ip & mask)) return false;
        decoder output(p,image.output,0x200);
        instruction moved;
        x86::address_info found{};
        x86_field_summary fields{};
        bytes wire;
        std::uint8_t offset{}, n{};
        return !output.next(moved) && !x86::address_operand(moved,slot,found) &&
               found.field==kind && found.address==field->target &&
               !moved.x86_encode_fields(0x200,wire,fields) &&
               !x86::address_span(moved,fields,slot,offset,n) && offset==field->offset && n==len;
    };
    auto memory = [](std::uint16_t width) {
        operand m{};
        m.kind = VA_MEM;
        m.width = width;
        return m;
    };
    operand bx{}, ax{}, ebx{}, eax{}, rax{};
    if (x86::gpr(3,16,bx) || x86::gpr(0,16,ax) || x86::gpr(3,32,ebx) || x86::gpr(0,32,eax) ||
        x86::gpr(0,64,rax)) return __LINE__;
    const std::uint64_t selector = 0x1234;
    if (!bind(p16,"mov",{bx,memory(16)},1,0,VA_X86_ADDRESS_FIELD_MEMORY,2) ||
        !bind(p16,"mov",{ax,x86::immediate(0)},1,0,VA_X86_ADDRESS_FIELD_IMMEDIATE,2) ||
        !bind(p16,"ljmp",{x86::immediate(selector<<16)},0,VA_X86_BRANCH16,
              VA_X86_ADDRESS_FIELD_FAR_OFFSET,2) ||
        !bind(p32,"mov",{ebx,memory(32)},1,0,VA_X86_ADDRESS_FIELD_MEMORY,4) ||
        !bind(p32,"push",{x86::immediate(0)},0,VA_X86_FULL_IMMEDIATE,VA_X86_ADDRESS_FIELD_IMMEDIATE,4) ||
        !bind(p32,"lcall",{x86::immediate(selector<<32)},0,VA_X86_BRANCH32,
              VA_X86_ADDRESS_FIELD_FAR_OFFSET,4) ||
        !bind(x,"mov",{ebx,memory(32)},1,0,VA_X86_ADDRESS_FIELD_MEMORY,4) ||
        !bind(x,"mov",{rax,x86::immediate(0)},1,VA_X86_FULL_IMMEDIATE,VA_X86_ADDRESS_FIELD_IMMEDIATE,8))
        return __LINE__;
    {
        // Registers hold no address, and long mode has no direct far pointer.
        x86::assembler code(x);
        if (code.emit_reference("mov",{eax,ebx},1,5)!=VA_OPERAND || code.size() ||
            code.emit_reference("ljmp",{x86::immediate(selector<<32)},0,5,VA_X86_BRANCH32)==VA_OK ||
            code.size()) return __LINE__;
    }
    // Query, store and locate an address.
    bytes wire;
    instruction i, edited;
    x86::address_info a{};
    x86_field_summary fields{};
    std::uint8_t offset{}, len{};
    decoder load(p32,{0xa1,0x05,0x10,0x40,0},0x401000), far(p32,{0xea,0,0,0,0,0x34,0x12});
    if (load.next(i) || x86::address_operand(i,1,a) || a.field!=VA_X86_ADDRESS_FIELD_MEMORY ||
        a.address!=0x401005 || x86::set_address(i,1,0x500005,edited) || edited.view().len!=5 ||
        edited.view().origin.ip!=0x401000 || x86::address_operand(edited,1,a) ||
        a.address!=0x500005 || edited.encode(0x401000,wire) || wire!=bytes{0xa1,0x05,0,0x50,0} ||
        x86::set_address(i,1,0x100000000,edited)!=VA_RANGE || x86::address_operand(edited,1,a) ||
        a.address!=0x500005 || x86::address_operand(i,0,a)!=VA_OPERAND ||
        x86::set_address(i,0,0,edited)!=VA_OPERAND) return __LINE__;
    if (far.next(i) || x86::set_address(i,0,0x401000,edited) || edited.x86_encode_fields(0,wire,fields) ||
        wire!=bytes{0xea,0,0x10,0x40,0,0x34,0x12} || x86::address_span(edited,fields,0,offset,len) ||
        offset!=1 || len!=4 || x86::address_span(edited,fields,1,offset,len)!=VA_OPERAND ||
        offset!=1) return __LINE__;
    // In moved code an address in the code segment that names a moved
    // instruction start follows it, and so does a RIP-relative target, even
    // across a branch that widens. Immediates and far pointers stay. No
    // implicit move adds an absolute fixup.
    auto moved = [](profile p, bytes code, std::uint64_t ip, std::uint64_t base,
                    const bytes &expected) {
        result r;
        if (relocate({{p,std::move(code),ip,base}},r) || r.output!=expected) return false;
        for (const auto &record : r.records)
            if (record.kind==VA_FIELD_ABSOLUTE) return false;
        return true;
    };
    if (!moved(p16,{0x2e,0xa1,0x04,0x01,0x90},0x100,0x200,{0x2e,0xa1,0x04,0x02,0x90}) ||
        !moved(p16,{0x90,0xa1,0x04,0x01,0x90},0x100,0x200,{0x90,0xa1,0x04,0x01,0x90}) ||
        !moved(p16,{0xb8,0x03,0x01,0x90},0x100,0x200,{0xb8,0x03,0x01,0x90}) ||
        !moved(p32,{0xa1,0x05,0x10,0x40,0,0x90},0x401000,0x500000,{0xa1,0x05,0,0x50,0,0x90}) ||
        !moved(p32,{0x64,0xa1,0x06,0x10,0x40,0,0x90},0x401000,0x500000,
               {0x64,0xa1,0x06,0x10,0x40,0,0x90}) ||
        !moved(p32,{0xea,0x07,0x10,0x40,0,0x08,0,0x90},0x401000,0x500000,
               {0xea,0x07,0x10,0x40,0,0x08,0,0x90}) ||
        !moved(x,{0x8b,0x04,0x25,0x07,0x10,0,0,0x90},0x1000,0x2000,
               {0x8b,0x04,0x25,0x07,0x20,0,0,0x90}) ||
        !moved(x,{0x90,0xeb,0x7f,0x8b,0x05,0xf7,0xff,0xff,0xff,0x90},0x1000,0x2000,
               {0x90,0xe9,0x7c,0xf0,0xff,0xff,0x8b,0x05,0xf4,0xff,0xff,0xff,0x90}) ||
        !moved(x,{0x8b,0x05,0xfd,0xff,0xff,0xff,0x90},0x1000,0x2000,
               {0x8b,0x05,0xfd,0xef,0xff,0xff,0x90})) return __LINE__;
    result r;
    if (relocate({{x,{0x8b,0x04,0x25,0x07,0x10,0,0,0x90},0x1000,0x100000000}},r)!=VA_RANGE)
        return __LINE__;
    return 0;
}
static bool check_streaming() {
    profile x{}, a{};
    if (defaults(VA_X86,x) || defaults(VA_ARM,a)) return false;
    auto legacy=x;
    legacy.mode=16;
    if (!check_splits(legacy,{0x90,0xb8,0x33,0x22,0x66,0xb8,0x11,0x22,0x33,0x44,0xc3}))
        return false;
    legacy.mode=32;
    if (!check_splits(legacy,{0x90,0xb8,0x33,0x22,0x11,0x44,0x66,0xb8,0x22,0x33,0xc3}) ||
        !check_splits(x,{0x90,0xb8,0x33,0x22,0x11,0x44,0x66,0xb8,0x22,0x33,0xf0,0x0f,0x0d,0x08,0xc3}) ||
        !check_splits(a,{0x1f,0x20,0x03,0xd5,0xc0,0x03,0x5f,0xd6})) return false;

    instruction first, mov, nop, ret;
    std::vector<instruction> items;
    std::vector<summary> index;
    for (profile bad : {x, a}) {
        bad.mode = 24;
        decoder invalid(bad,{},0,false);
        if (invalid.profile_status()!=VA_PROFILE || invalid.last_status()!=VA_PROFILE ||
            invalid.batch(items,0)!=VA_PROFILE || invalid.scan(index)!=VA_PROFILE ||
            invalid.seek(0)!=VA_PROFILE || invalid.feed({1})!=VA_PROFILE ||
            invalid.next(first)!=VA_PROFILE || invalid.needed() || invalid.position())
            return false;
    }
    profile reserved{};
    reserved.target = 11;
    decoder unknown(reserved,{});
    if (unknown.profile_status()!=VA_UNSUPPORTED || unknown.next(first)!=VA_UNSUPPORTED)
        return false;

    std::size_t offset{};
    {
        decoder stream(x,{0x90,0xb8,0xaa},UINT64_MAX,false);
        if (stream.profile_status() || stream.last_status() || stream.final_input() ||
            stream.seek(2,&offset)!=VA_MORE || offset!=1 || stream.needed()!=3 ||
            stream.position() || stream.ip()!=UINT64_MAX ||
            stream.batch(items)!=VA_MORE || items.size()!=1 || stream.position()!=1 ||
            stream.ip() || stream.needed()!=3 || stream.last_status()!=VA_MORE)
            return false;
        const auto failure = stream.diagnose();
        if (failure.result!=VA_MORE || failure.at.ip || failure.at.position!=1 ||
            failure.needed!=3 || failure.evidence_len!=2 ||
            failure.evidence[0]!=0xb8 || failure.evidence[1]!=0xaa ||
            stream.last_status()!=VA_MORE || stream.needed()!=3 || stream.position()!=1)
            return false;
        first = items[0];
        items.clear();
        // Keep the old source alive across multiple feeds and failed reads.
        const auto *old = first.view().bytes;
        if (stream.feed({}) || stream.scan(index,0) || stream.position()!=1 ||
            stream.feed({0xbb}) || stream.needed() || stream.last_status() ||
            stream.next(first)!=VA_MORE || stream.needed()!=2 || stream.position()!=1 ||
            first.view().bytes!=old || first.view().bytes[0]!=0x90 ||
            stream.feed({0xcc}) || stream.scan(index)!=VA_MORE || !index.empty() ||
            stream.position()!=1 || stream.needed()!=1 || stream.feed({0xdd},true) ||
            !stream.final_input() || stream.needed() || stream.next(mov) ||
            stream.position()!=6 || stream.ip()!=5 || mov.view().origin.ip ||
            mov.view().operands[1].value!=0xddccbbaau || stream.next(mov)!=VA_END ||
            stream.diagnose().result!=VA_END || stream.last_status()!=VA_END ||
            failure.evidence[1]!=0xaa || failure.evidence_len!=2 ||
            stream.feed({1})!=VA_CONTEXT || stream.position()!=6 || stream.needed() ||
            stream.seek(0) || stream.scan(index) || index.size()!=2 ||
            index[0].position || index[1].position!=1 || index[1].ip ||
            index[1].code!=mov.view().code || first.view().bytes!=old)
            return false;
        decoder complete(x,{0xb8});
        if (!complete.final_input() || complete.feed({0})!=VA_CONTEXT ||
            complete.next(mov)!=VA_TRUNCATED || complete.needed() || complete.position())
            return false;
    }
    {
        decoder stream(a,{0x1f,0x20,0x03,0xd5,0xc0},0x1000,false);
        if (stream.scan(index)!=VA_MORE || index.size()!=1 || stream.needed()!=3 ||
            stream.position()!=4 || stream.ip()!=0x1004 || stream.seek(0))
            return false;
        // A copy must see the old bytes, finality and cursor independently.
        auto other = stream;
        if (stream.feed({0x03}) || other.seek(6,&offset)!=VA_RANGE || offset ||
            other.feed({},true) || !other.final_input() ||
            other.batch(items)!=VA_TRUNCATED || items.size()!=1 || other.position()!=4 ||
            other.needed() || other.feed({0x03,0x5f,0xd6})!=VA_CONTEXT)
            return false;
        items.clear();
        auto it = stream.begin();
        if (it==stream.end()) return false;
        nop = *it++;
        if (it!=stream.end() || stream.last_status()!=VA_MORE || stream.needed()!=2 ||
            stream.position()!=4 || stream.final_input() || stream.feed({0x5f}) ||
            stream.seek(7,&offset)!=VA_MORE || offset!=4 || stream.needed()!=1 ||
            stream.position()!=4 || stream.feed({0xd6}) || stream.batch(items) ||
            items.size()!=1 || stream.ip()!=0x1008 || stream.needed())
            return false;
        ret = items[0];
        items.clear();
        if (stream.next(ret)!=VA_MORE || stream.needed()!=1 || stream.position()!=8 ||
            stream.feed({},true) || stream.needed() || stream.next(ret)!=VA_END ||
            stream.seek(9,&offset)!=VA_RANGE || offset || stream.position()!=8 ||
            stream.seek(8) || stream.scan(index)!=VA_END || !index.empty())
            return false;
    }
    // Surviving views still own their exact source even after decoder destruction.
    std::string text;
    return !first.format(text) && text=="nop" && mov.view().len==5 &&
           !std::memcmp(mov.view().bytes,"\xb8\xaa\xbb\xcc\xdd",5) &&
           !nop.format(text) && text=="nop" && !ret.format(text) && text=="ret" &&
           ret.view().origin.ip==0x1004 && ret.view().len==4 &&
           !std::memcmp(ret.view().bytes,"\xc0\x03\x5f\xd6",4);
}

static bool check_normalized() {
    profile x{},a{};
    if (defaults(VA_X86,x) || defaults(VA_ARM,a)) return false;
    instruction placed;
    va_x86_detail fields{};
    {
        instruction load;
        decoder stream(x,{0x90,0x48,0x8b,0x43,1},0x1000);
        if (stream.next(load) || stream.next(load)) return false;
        load.edit().operands[1].displacement=0x4567;
        load.edit().effects={};
        // Byte-based queries still see the source until explicitly refreshed.
        if (load.x86_details(fields) || fields.displacement_len!=1 ||
            load.normalized(placed,0x2000) || placed.view().bytes==load.view().bytes ||
            placed.view().origin.ip!=0x2000 || placed.view().origin.position!=1 ||
            placed.view().effects.reads!=2 || placed.view().effects.writes!=1 ||
            placed.view().advance!=7 || load.view().advance!=4 || load.view().bytes[3]!=1)
            return false;
        x86::assembler build(x);
        result r;
        if (build.append(item::emit(load)) || build.append(item::emit(placed)) ||
            build.exact(placed) || build.assemble(0x3000,r) || r.map.size()!=3 ||
            r.map[0].source_ip!=0x1001 || r.map[0].source_len!=4 ||
            r.map[1].source_ip!=0x2000 || r.map[1].source_len!=7 ||
            r.map[2].source_len || r.output.size()!=21) return false;
    }
    std::string text;
    if (placed.view().len!=7 || std::memcmp(placed.view().bytes,"\x48\x8b\x83\x67\x45\0\0",7) ||
        placed.format(text) || text!="mov rax, qword ptr [rbx + 0x4567]" ||
        placed.x86_details(fields) || fields.displacement!=3 || fields.displacement_len!=4)
        return false;
    // Keep an existing output intact on encoder and decoder errors.
    const auto *old=placed.view().bytes;
    auto bad=placed;
    bad.edit().operands[0].value=0xffff;
    if (bad.normalized(placed)!=VA_OPERAND || placed.view().bytes!=old) return false;
    instruction jump;
    if (x86::select(x,"jmp",{x86::target(0x1030)},jump) || jump.view().len ||
        jump.normalized(placed)!=VA_RANGE || placed.view().bytes!=old ||
        jump.normalized(jump,0x1020) || jump.view().len!=2 || jump.view().bytes[1]!=0x0e ||
        jump.view().operands[0].value!=0x1030 || jump.view().origin.ip!=0x1020) return false;
    jump.edit().origin.position=SIZE_MAX;
    if (jump.normalized(placed)!=VA_OVERFLOW || placed.view().bytes!=old ||
        placed.view().bytes[3]!=0x67 || placed.view().origin.ip!=0x2000) return false;
    for (auto bits:{16,32}) {
        auto p=x;
        p.mode=bits;
        instruction legacy;
        if (decoder(p,{0xb8,1,0,0,0},0x4000).next(legacy)) return false;
        legacy.edit().operands[1]=x86::immediate(2);
        if (legacy.normalized(legacy) || legacy.view().len!=(bits==16 ? 3u : 5u) ||
            legacy.view().bytes[1]!=2 || legacy.view().origin.ip!=0x4000) return false;
    }
    instruction branch;
    decoder stream(a,{0x1f,0x20,3,0xd5,1,0,0,0x14},0x1000);
    if (stream.next(branch) || stream.next(branch)) return false;
    branch.edit().operands[0]=arm::target(0x1030);
    const auto saved=branch;
    if (branch.normalized(branch,0x1021)!=VA_ALIGNMENT || branch.view().bytes!=saved.view().bytes ||
        branch.view().operands[0].value!=0x1030 || branch.normalized(branch,0x1020) ||
        branch.view().origin.position!=4 || branch.view().origin.ip!=0x1020 ||
        branch.view().operands[0].value!=0x1030 || branch.view().len!=4 ||
        branch.view().bytes[0]!=4 || saved.view().bytes[0]!=1) return false;
    branch.edit().available=0;
    if (branch.normalized(placed)!=VA_PROFILE || placed.view().bytes!=old) return false;
    // A noncanonical DUP needs its encoded span for vector analysis.
    instruction dup;
    va_arm_vector masks{};
    return !decoder(a,{0x20,0x0c,3,0x0e}).next(dup) && !dup.exact(dup) &&
           dup.arm_vector_effects(masks)==VA_OPERAND && !dup.normalized(dup) &&
           !dup.arm_vector_effects(masks) && masks.gpr_read==2 && masks.vector_written==1;
}

static bool check_detached() {
    profile x{},a{};
    if (defaults(VA_X86,x) || defaults(VA_ARM,a)) return false;
    instruction load,branch;
    {
        decoder first(x,{0x48,0x8b,5,0,0,0,0},0x8000), second(a,{1,0,0,0x14},0x4000);
        if (first.next(load) || second.next(branch)) return false;
    }
    instruction staged=load;
    if (staged.exact(staged) || staged.view().bytes || staged.view().len ||
        staged.view().origin.ip || staged.view().code!=load.view().code) return false;
    auto bad=load;
    bad.edit().available=0;
    if (bad.exact(staged)!=VA_PROFILE || staged.view().code!=load.view().code ||
        !staged.view().available || staged.view().len) return false;

    x86::assembler copy(x);
    if (copy.exact(branch)!=VA_PROFILE || copy.append(item::align(0))!=VA_ALIGNMENT ||
        copy.align(3)!=VA_ALIGNMENT || copy.reference_exact(load,0,3)!=VA_OPERAND ||
        copy.append(item::reference(load,UINT32_MAX,3))!=VA_OPERAND ||
        copy.reference_exact(bad,0,3)!=VA_PROFILE || copy.size()) return false;
    if (copy.reference(load,1,3) || copy.reference_exact(load,1,3) || copy.align(8,0xcc) ||
        copy.bind(3) || copy.size()!=4) return false;
    result r;
    if (copy.assemble(0x1000,r) || r.map[0].source_ip!=0x8000 || r.map[0].source_len!=7 ||
        r.map[1].source_len || r.output!=bytes{0x48,0x8b,5,9,0,0,0,0x48,0x8b,5,2,0,0,0,0xcc,0xcc})
        return false;

    arm::assembler code(a);
    if (code.reference_exact(load,1,4)!=VA_PROFILE || code.align(0)!=VA_ALIGNMENT ||
        code.reference(branch,1,4)!=VA_OPERAND || code.size() ||
        code.reference(branch,0,4) || code.reference_exact(branch,0,4) || code.bind(4) ||
        code.assemble(0x1000,r) || r.output!=bytes{2,0,0,0x14,1,0,0,0x14} ||
        r.map[0].source_ip!=0x4000 || r.map[0].source_len!=4 || r.map[1].source_len) return false;
    arm::assembler reuse(a);
    block snapshot;
    return !reuse.exact(branch) && !reuse.exact(branch) && !reuse.snapshot(0x4000,snapshot) &&
           !snapshot.items[0].insn.view().len && !reuse.assemble(0x4000,r) &&
           r.output==bytes{1,0,0,0x14,0,0,0,0x14} && !r.map[0].source_len && !r.map[1].source_len;
}

static int check_arm32_assembler() {
    profile a32{}, t32{}, t32m{};
    if (named_profile(VA_ARM, "a32", a32) || named_profile(VA_ARM, "t32", t32) ||
        named_profile(VA_ARM, "t32-m", t32m)) return __LINE__;
    {
        arm::assembler code(a32);
        constexpr std::uint32_t top = 1, done = 2, msg = 3;
        if (code.bind(top) || code.branch32(VA_ARM_BRANCH32_B, done, 1) ||
            code.adr32(false, 0, msg) || code.branch32(VA_ARM_BRANCH32_BL, done) ||
            code.branch32(VA_ARM_BRANCH32_B, top) || code.bind(done) ||
            code.bind(msg) || code.append(item::data({1, 2, 3, 4}))) return __LINE__;
        const auto saved = code.size();
        if (code.adr32(true, 0, msg) != VA_PROFILE ||
            code.branch32(VA_ARM_BRANCH32_BX, done) != VA_OPERAND ||
            code.size() != saved) return __LINE__;
        result image;
        if (code.assemble(0x1000, image) || image.output.size() != 20) return __LINE__;
        instruction adr, bl, b;
        if (decoder(a32, bytes(image.output.begin() + 4, image.output.begin() + 8), 0x1004).next(adr) ||
            adr.view().operands[1].value != 0x1010 ||
            decoder(a32, bytes(image.output.begin() + 8, image.output.begin() + 12), 0x1008).next(bl) ||
            bl.view().operands[0].value != 0x1010 ||
            decoder(a32, bytes(image.output.begin() + 12, image.output.begin() + 16), 0x100c).next(b) ||
            b.view().operands[0].value != 0x1000) return __LINE__;
    }
    const bytes pad(2300, 0x00);
    for (profile p : {t32, t32m}) {
        arm::assembler code(p);
        constexpr std::uint32_t near = 1, lit = 2, far = 3;
        instruction bcond_narrow;
        if (arm_thumb16_make(p, 0xd000u, {arm::target(4)}, bcond_narrow, 1)) return __LINE__;
        if (code.thumb16(0xbf00u) ||
            code.thumb16(0x2000u, {arm::w(0), arm::immediate(5)}) ||
            code.thumb16_branch(0xb100u, {arm::w(0)}, near) ||
            code.thumb16_branch(0xb900u, {arm::w(1)}, near) ||
            code.thumb16_branch(0x4800u, {arm::w(2)}, lit) ||
            code.reference(bcond_narrow, 0, far) ||
            code.thumb16_branch(0xe000u, {}, far) ||
            code.adr32(false, 3, far) ||
            code.adr32(true, 4, far) ||
            code.branch32(VA_ARM_BRANCH32_BL_T, far) ||
            code.bind(near) ||
            code.append(item::align(4, 0)) ||
            code.bind(lit) ||
            code.append(item::data({0x11, 0x22, 0x33, 0x44})) ||
            code.append(item::data(pad)) ||
            code.bind(far) ||
            code.thumb16(0xbf00u)) return __LINE__;
        result image;
        if (code.assemble(0x2000, image)) return __LINE__;
        const auto far_ip = image.map[15].ip;
        const auto near_ip = image.map[10].ip;
        const auto lit_ip = image.map[12].ip;
        if (image.map[5].len != 4 || !image.map[5].widened ||
            image.map[6].len != 4 || !image.map[6].widened ||
            image.map[7].len != 4 || !image.map[7].widened) return __LINE__;
        decoder check(p, image.output, 0x2000);
        instruction nop, mov, cbz, cbnz, ldr, bne, bw, adrw, adrw2, blt;
        if (check.next(nop) || check.next(mov) || check.next(cbz) || check.next(cbnz) ||
            check.next(ldr) || check.next(bne) || check.next(bw) || check.next(adrw) ||
            check.next(adrw2) || check.next(blt)) return __LINE__;
        if (cbz.view().operands[1].value != near_ip ||
            cbnz.view().operands[1].value != near_ip ||
            ldr.view().operands[1].value != lit_ip ||
            bne.view().operands[0].value != far_ip ||
            bw.view().operands[0].value != far_ip ||
            adrw.view().operands[1].value != far_ip ||
            adrw2.view().operands[1].value != far_ip ||
            blt.view().operands[0].value != far_ip) return __LINE__;
    }
    return 0;
}

int main(int argc, char **argv) {
    static_assert(VA_ABI_VERSION==10 && sizeof(profile)==40 && offsetof(profile,extensions)==16 &&
                  offsetof(profile,extensions_1)==24 && offsetof(profile,extensions_2)==32);
    static_assert(!abi_info{VA_ABI_VERSION-1, sizeof(va_instruction)}.compatible());
    static_assert(!abi_info{VA_ABI_VERSION, sizeof(va_instruction)-1}.compatible());
    const auto loaded = runtime_abi();
    if (!loaded.compatible()) {
        std::cerr << "Expected ABI " << VA_ABI_VERSION << ", loaded " << loaded.version;
        if (loaded.version == VA_ABI_VERSION)
            std::cerr << ", expected instruction size " << sizeof(va_instruction)
                      << ", loaded " << loaded.instruction_size;
        std::cerr << '\n';
        return 1;
    }
    if (!compatible_abi() || !parity_active_profiles() || !check_detached()) return 1;
    profile p{};
    if (defaults(VA_X86,p)) return 1;
    {
        if (!check_streaming()) return 485;
        if (!check_field_scan()) return 486;
        if (!check_length_scan()) return 499;
        if (!check_packed_records()) return 488;
        if (!check_format_options()) return 487;
        if (!check_op_info()) return 489;
        if (!check_arm_effects()) return 490;
        if (!check_parity_additions()) return 491;
        if (int line = check_closing_parity()) {
            std::cerr << "closing parity check failed at line " << line << '\n';
            return 492;
        }
        if (int line = check_absolute_references()) {
            std::cerr << "absolute reference check failed at line " << line << '\n';
            return 493;
        }
        if (int line = check_arm32_assembler()) {
            std::cerr << "arm32 assembler check failed at line " << line << '\n';
            return 494;
        }
        if (!check_normalized()) return 487;
        decoder stream(p,{0x90,0x48,0x89,0xe5,0x0f},UINT64_MAX);
        std::size_t offset{};
        instruction saved;
        if (stream.seek(1) || stream.ip()!=0 || stream.position()!=1 ||
            stream.seek(2,&offset)!=VA_ALIGNMENT || offset!=1 || stream.ip()!=0 ||
            stream.next(saved) || saved.view().len!=3 || stream.position()!=4 ||
            stream.seek(5,&offset)!=VA_TRUNCATED || offset!=4 || stream.position()!=4 ||
            stream.seek(6)!=VA_RANGE || stream.last_status()!=VA_RANGE ||
            stream.seek(0) || stream.last_status()!=VA_OK || stream.ip()!=UINT64_MAX ||
            saved.view().bytes[0]!=0x48) return 484;
    }
    {
        std::string_view mnemonic;
        bool found=false;
        for (std::size_t k=0;;++k) {
            auto previous=mnemonic;
            auto rc=x86::mnemonic_at(k,mnemonic);
            if (rc==VA_END) {
                if (!found || mnemonic!=previous || k<791) return 482;
                break;
            }
            if (rc!=VA_OK || mnemonic.empty()) return 483;
            if (mnemonic=="add") found=true;
        }
    }
    {
        profile candidate{};
        if (defaults(VA_ARM,candidate) || check_profile(candidate)) return 1;
        candidate.extensions_1=1;
        if (check_profile(candidate)!=VA_PROFILE) return 1;
        candidate=p;
        candidate.mode=24;
        if (check_profile(candidate)!=VA_PROFILE) return 1;
    }
    {
        decoder inputs(p,{0xc4,0xe2,0x68,0xf2,0xc1},0);
        instruction andn;
        va_x86_result_observation observed{};
        const std::uint64_t low=1;
        if (inputs.next(andn) || andn.x86_observe_result(observed,VA_RYZEN_7700X) ||
            observed.from_result!=4 || observed.flags.cleared!=16 ||
            andn.x86_observe_result(observed,VA_RYZEN_7700X,&low) ||
            observed.from_result || observed.flags.cleared!=20) return 156;
    }
    {
        decoder inputs(p,{0xc4,0xe2,0x68,0xf7,0xc1},0);
        instruction bextr;
        va_x86_result_observation observed{};
        const std::uint64_t value=0x101;
        if (inputs.next(bextr) || bextr.x86_observe_result(observed,VA_RYZEN_3900X) ||
            observed.from_result!=4 || observed.flags.set!=16 || observed.flags.cleared!=128 ||
            bextr.x86_observe_result(observed,VA_RYZEN_3900X,&value) ||
            observed.from_result || observed.flags.set!=16 || observed.flags.cleared!=132) return 783;
    }
    {
        static_assert(offsetof(va_x86_operand_observation,carry_operand_mask)==
                      offsetof(va_x86_operand_observation,overflow_operand_mask)+11);
        decoder inputs(p,{0xc0,0xe4,8,0xd2,0xe9},0); // SHL AH,8 and SHR CL,CL
        decoder doubles(p,{0x0f,0xa4,0xc8,3,0x48,0x0f,0xad,0xc8});
        instruction shld;
        std::uint8_t of=42;
        if (doubles.next(shld) || shld.x86_double_shift_overflow(VA_RYZEN_3900X,1u<<29,0,of) ||
            of!=1 || shld.x86_double_shift_overflow(VA_INTEL_13900P,1u<<29,0,of) || of!=0) return 22;
        instruction shrd_cl;
        if (doubles.next(shrd_cl) || shrd_cl.x86_double_shift_overflow_cl(VA_RYZEN_3900X,0,4,4,of) ||
            of!=1 || shrd_cl.x86_double_shift_overflow_cl(VA_INTEL_13900P,0,4,68,of)!=VA_UNSUPPORTED ||
            of!=1 || shrd_cl.x86_double_shift_overflow_cl(VA_INTEL_13900P,0,4,4,of) || of!=0) return 22;
        decoder displaced(p,{0x48,0x0f,0xac,0x48,1,49,0x48,0x0f,0xad,0x48,1});
        instruction mem;
        const auto bit48=std::uint64_t{1}<<48;
        if (displaced.next(mem) || mem.x86_double_shift_overflow(VA_INTEL_13900E,0,bit48,of) || of!=1 ||
            mem.x86_double_shift_overflow(VA_RYZEN_7700X,0,bit48,of)!=VA_UNSUPPORTED || of!=1 ||
            displaced.next(mem) || mem.x86_double_shift_overflow_cl(VA_INTEL_13900P,0,4,4,of) || of!=0 ||
            mem.x86_double_shift_overflow_cl(VA_XEON_SILVER_4110,0,4,4,of)!=VA_UNSUPPORTED || of!=0) return 22;
        va_x86_operand_observation x{};
        instruction shift;
        const std::uint64_t original=1;
        if (inputs.next(shift) || shift.x86_observe_operand(x,VA_INTEL_13900E) ||
            x.carry_operand_mask!=1 || x.overflow_operand_mask!=1 ||
            shift.x86_observe_operand(x,VA_INTEL_13900E,&original) ||
            x.carry_operand_mask || x.overflow_operand_mask ||
            x.result.flags.set!=0x801 || x.result.flags.cleared!=16) return 781;
        if (inputs.next(shift) || shift.x86_observe_operand(x,VA_INTEL_13900P,nullptr,nullptr,136) ||
            x.carry_operand_mask || x.result.flags.set!=0x801) return 782;
    }
    {
        decoder inputs(p,{0xc0,0xdc,2,0x49,0xc1,0xdf,2,0x48,0xd3,0xc9},0);
        instruction rcr;
        va_x86_operand_observation x{};
        const std::uint64_t source=1;
        const std::uint32_t prior=0;
        if (inputs.next(rcr) || rcr.x86_observe_operand(x,VA_INTEL_13900P) ||
            x.overflow_operand_mask!=128 || !x.overflow_carry || x.overflow_invert ||
            rcr.x86_observe_operand(x,VA_INTEL_13900P,&source,&prior) ||
            x.result.flags.cleared!=0x800 || x.overflow_carry ||
            rcr.x86_observe_operand(x,VA_INTEL_13900E,&source,&prior) ||
            x.result.flags.set!=0x800) return 369;
        const std::uint64_t sign=std::uint64_t(1)<<63;
        if (inputs.next(rcr) || rcr.x86_observe_operand(x,VA_INTEL_13900P) ||
            x.overflow_operand_mask!=sign || !x.overflow_carry ||
            rcr.x86_observe_operand(x,VA_INTEL_13900P,&sign,&prior) ||
            x.result.flags.set!=0x800 || x.overflow_carry) return 370;
        if (inputs.next(rcr) || rcr.x86_observe_operand(x,VA_INTEL_13900E,nullptr,nullptr,3) ||
            x.result.flags.set!=0x800 || x.overflow_operand_mask ||
            rcr.x86_observe_operand(x,VA_INTEL_13900P,nullptr,nullptr,3) ||
            x.overflow_operand_mask!=sign || !x.overflow_invert) return 770;
    }
    {
        profile phi{};
        if (named_profile(VA_X86,"x86-knc",phi)) return 1;
        operand a{}, b{}, c{}, k{};
        if (x86::zmm(2,a) || x86::zmm(6,b) || x86::zmm(3,c) ||
            x86::opmask(5,k) || k.value!=234 || x86::bnd(3,k) || k.value!=344) return 1;
        x86::knc_info f{};
        std::size_t n=0;
        while (x86::knc_at(n++ , f)==VA_OK &&
               !(f.mvex && f.opcode_map==1 && f.opcode==0x58 && f.pp==0)) {}
        f.options={3,VA_MVEX_CDAB,0,0};
        instruction v;
        if (x86::knc_make(phi,f,{a,b,c},v)) return 1;
        bytes actual;
        if (v.encode(0,actual) || actual!=bytes{0x62,0xf1,0x48,0x1b,0x58,0xd3}) return 1;
        x86::knc_info q{};
        if (x86::knc_query(v,q) || q.code!=f.code || q.options.mask!=3 ||
            q.options.transform!=VA_MVEX_CDAB) return 1;
        decoder masks(phi,{0x62,0xf2,0x49,0x0d,0x36,0x50,1, 0x62,0xf2,0x78,0x4b,0xd4,0x50,1});
        std::array<std::uint32_t,16> indices{};
        indices[15]=0xfffffffe;
        va_x86_use memory{};
        std::uint8_t bits=0;
        std::uint64_t active=0;
        if (masks.next(v) ||
            v.x86_masked_memory_use(0x8001,mvex_memory_context::permute_indices(indices),
                                    memory,bits,active) || bits!=32 || active!=0x4001) return 1;
        if (masks.next(v) || v.x86_masked_memory_use(0x81,mvex_memory_context::stream_origin(63),
                                                    memory,bits,active) ||
            memory.location.displacement!=-63 || bits!=8 || active!=2) return 1;
    }
    instruction branch,ret;
    {
        decoder d(p,{0xeb,0,0xc3},0x1000);
        if (d.next(branch)!=VA_OK) return 2;
        for (const auto &i:d) ret=i;
        if (d.last_status()!=VA_END) return 3;
    }
    std::string text;
    if (ret.format(text) || text!="ret") return 4;
    bytes encoded;
    if (branch.encode(0x1000,encoded) || encoded!=bytes{0xeb,0}) return 5;
    format_options options;
    options.names.emplace(0x1002, address_name{"entry",4});
    options.flags = VA_UPPER_MNEMONICS;
    formatted display;
    if (branch.render(display,options) || display.text!="JMP entry+4" ||
        display.tokens.at(2).operand!=0 || display.tokens[2].role!=VA_T_SYMBOL ||
        display.spelling(display.tokens[2])!="entry") return 49;
    options.names.at(0x1002).name.clear();
    if (branch.render(display,options)!=VA_ARGUMENT || display.text!="JMP entry+4") return 50;
    result moved;
    if (assemble({{0x2000,{item::emit(branch)}},{0x3000,{item::emit(ret)}}},moved)) return 6;
    if (moved.output!=bytes{0xe9,0xfb,0x0f,0,0,0xc3} ||
        !moved.map[0].widened || moved.map[1].offset!=5) return 7;
    if (moved.records.size()!=3 || moved.records[1].target!=0x3000) return 8;
    {
        decoder near_stream(p,{0x0f,0x84,0,0,0,0},0);
        instruction near_jcc;
        result compact;
        if (near_stream.next(near_jcc) ||
            assemble({{0,{item::emit(near_jcc)}}},compact,VA_RELAX_DIRECT) ||
            compact.output!=bytes{0x74,4} || compact.map.at(0).source_len!=6 ||
            compact.records.at(1).target!=6) return 371;
        decoder memory(p,{0xf0,0x48,0x83,5,0,0,0,0,1},0);
        instruction add;
        if (memory.next(add) ||
            assemble({{UINT64_C(1)<<60,{item::emit(add)}}},compact,VA_RELAX_DIRECT) ||
            compact.output!=bytes{0xf0,0x67,0x48,0x83,5,0xff,0xff,0xff,0xff,1} ||
            compact.records.at(1).target!=9 || compact.records.at(1).offset!=5 ||
            compact.records.at(1).address_bits!=32) return 891;
    }
    result far_result;
    if (assemble({{0,{item::reference(branch,0,42)}}},far_result,VA_ALLOW_INDIRECT,
                 {{42,0x1122334455667788ULL}})) return 9;
    if (far_result.output.size()!=14 || far_result.records.size()!=4 ||
        far_result.records[3].kind!=VA_FIELD_ABSOLUTE ||
        far_result.records[3].label!=42 || far_result.records[3].offset!=6) return 10;
    instruction add;
    {
        profile a64{};
        if (defaults(VA_ARM,a64)) return 391;
        decoder code(a64,{0,0,0,0x54,0x9f,0x24,3,0xd5},0);
        instruction eq,bti;
        if (code.next(eq) || code.next(bti)) return 392;
        const std::uint64_t far_ip=0x123456789abcde00ULL;
        const std::vector<block> inputs={{0x200000,{item::reference(eq,0,5)}},
                                        {far_ip,{item::bind(5),item::emit(bti)}}};
        result image;
        if (assemble(inputs,image,VA_A64_BTI_IP1) || image.output.size()!=28 ||
            image.records.size()!=12 || image.records[0].expansion!=VA_A64_WIDE_IP1 ||
            image.records[1].target!=0x200018 || image.records[1].has_label ||
            image.records[3].target!=far_ip || image.records[3].label!=5 ||
            image.records[10].offset!=20 || image.output[0]!=0xc1) return 393;
        va_a64_veneer info{};
        if (a64_veneer_info(eq,image.map[0].ip,image.records[0].expansion,info) ||
            info.scratch!=17 || info.btype!=1 || info.return_ip || info.gpr_written!=0x20000 ||
            info.guard_words!=1 || info.address_words!=4) return 394;
        if (assemble({inputs[0]},image,VA_A64_BTI_IP0,{{5,far_ip}})!=VA_CONTEXT ||
            image.details.statement!=0 || image.output.size()!=28) return 395;
    }
    {
        profile a64{};
        if (defaults(VA_ARM,a64)) return 381;
        decoder code(a64,{3,0,0,0x90,0x65,0,0x80,0x3d},0);
        instruction page, store;
        if (code.next(page) || code.next(store)) return 382;
        const std::vector<block> inputs={{0xffc,{item::emit(page),item::emit(store)}}};
        result linked;
        if (assemble_with_pairs(inputs,linked,{page_pair::label(0,7,-16)},VA_WIDEN,{{7,0x1030}}) ||
            linked.output!=bytes{3,0,0,0xb0,0x65,8,0x80,0x3d} ||
            linked.map[1].group_index!=1 || linked.records.size()!=4 ||
            linked.records[1].target!=0x1020 || linked.records[3].label!=7) return 383;
        const auto expected=linked.output;
        if (assemble_with_pairs(inputs,linked,{page_pair::absolute(0,0x1028)})!=VA_ALIGNMENT ||
            linked.details.statement!=1 || linked.output!=expected) return 384;
        if (assemble_with_pairs(inputs,linked,{page_pair::source(0,0,36)}) ||
            linked.output!=expected || linked.records[3].has_label) return 385;
    }
    if (defaults(VA_X86,p)) return 20;
    decoder imul(p,{0x0f,0xaf,0xc3},0);
    va_x86_observation obs{};
    if (imul.next(add) || add.x86_observe(obs,VA_INTEL_13900E) ||
        obs.width!=32 || obs.from_product!=0xc4 || obs.cleared!=16) return 21;
    const std::uint64_t product = 1ULL << 32;
    if (add.x86_observe(obs,VA_INTEL_13900E,-1,nullptr,&product) ||
        obs.set!=0x44 || obs.cleared!=0x90 || obs.from_product!=0) return 22;
    va_x87_stack_effect effect{};
    decoder fp_stack(p,{0xde,0xd9},0);
    if (fp_stack.next(add) || add.x87_stack(effect) || effect!=VA_X87_POP_TWICE) return 23;
    va_x87_condition_info fsw{};
    if (add.x87_condition(fsw) || fsw.written!=(VA_X87_C0|VA_X87_C2|VA_X87_C3) ||
        fsw.cleared!=VA_X87_C1 || fsw.if_complete || fsw.c1!=VA_X87_C1_NONE) return 23;
    if (defaults(VA_X86,p)) return 28;
    operand r18{}, rax{}, rbx{}, rcx{};
    if (x86::gpr(18,64,r18) || x86::gpr(0,64,rax) ||
        x86::gpr(3,64,rbx) || x86::gpr(1,64,rcx)) return 29;
    x86::assembler a(p);
    if (a.emit("add",{r18,rax,rbx},VA_X86_NF) ||
        a.emit("mov",{rcx})!=VA_OPERAND || a.size()!=1 ||
        a.branch("jz",7) || a.emit("mov",{rcx,r18})) return 30;
    if (a.bind(7)) return 33;
    result made;
    if (a.emit("ret") || a.assemble(0x1000,made) ||
        made.output!=bytes{0x62,0xf4,0xec,0x14,1,0xd8,0x74,4,0xd5,0x48,0x89,0xd1,0xc3}) return 31;
    if (x86::select(p,"mov",{rax,x86::signed_immediate(-1)},add) ||
        add.encode(0,encoded) || encoded!=bytes{0x48,0xc7,0xc0,0xff,0xff,0xff,0xff}) return 32;
    auto other = p;
    {
        other.mode = 16;
        instruction choice;
        if (x86::select(other, "jne", {x86::target(16)}, choice,
                        VA_X86_BRANCH32 | VA_X86_NEAR | VA_X86_HINT_NOT_TAKEN) ||
            choice.encode(0,encoded) || encoded!=bytes{0x2e,0x66,0x0f,0x85,8,0,0,0}) return 442;
        if (x86::select(p,"call",{rax},choice, VA_X86_NOTRACK|VA_X86_BRANCH64) ||
            choice.encode(0,encoded) || encoded!=bytes{0x3e,0xff,0xd0}) return 443;
    }
    {
        va_x86_string_info info{};
        if (add.x86_string_info(info,0)!=VA_UNSUPPORTED ||
            x86::select(p,"scasw",{},add,VA_X86_REPNE) || add.x86_string_info(info,9,1024) ||
            info.operation!=VA_X86_SCAS || info.repeat!=VA_REPEAT_REPNE || info.step!=-2 ||
            info.source_index || info.destination_index!=104 || info.counter!=98 ||
            !info.known_bounds || info.minimum!=1 || info.maximum!=9) return 80;
    }
    other.mode = 32;
    operand eax{};
    if (x86::gpr(0,32,eax) || x86::select(other,"inc",{eax},add) ||
        a.append(item::emit(add))!=VA_PROFILE || a.size()!=5) return 34;
    if (defaults(VA_ARM,other)) return 35;
    x86::assembler invalid(other);
    if (invalid.profile_status()!=VA_UNSUPPORTED || invalid.assemble(0,made)!=VA_UNSUPPORTED) return 36;
    {
        static_assert(arm::w(31).value==31 && arm::x(31).value==63 &&
                      arm::sp().value==64 && arm::wsp().value==65);
        arm::assembler code(other);
        arm::assembler wrong(p);
        instruction selected;
        bytes encoded;
        if (code.profile_status() || wrong.profile_status()!=VA_UNSUPPORTED ||
            wrong.bind(1)!=VA_UNSUPPORTED || wrong.size() ||
            arm::select(other,"B",{arm::target(0x1014)},selected,1,0x1000) ||
            selected.view().origin.ip!=0x1000 || selected.view().len!=0 ||
            arm::select(other,"ret",{arm::x(256)},selected)!=VA_OPERAND ||
            arm::select(other,"ret",{},selected,16)!=VA_OPERAND ||
            selected.encode(0x1000,encoded) || encoded!=bytes{0xa1,0,0,0x54}) return 821;
        {
            instruction load;
            constexpr auto address = arm::mem(arm::x(1),64,-8);
            constexpr auto offset = arm::indexed(arm::x(1),0,arm::w(0),8);
            if (arm::select(other,"ldr",{arm::x(0),address},load) ||
                load.encode(0,encoded) || encoded!=bytes{0x20,0x80,0x5f,0xf8} ||
                arm::select(other,"prfm",{arm::immediate(0),offset},load) ||
                arm::select(other,"ldr",{arm::x(0),arm::mem(arm::x(31),64)},load)!=VA_OPERAND ||
                arm::select(other,"ldr",{arm::x(0),arm::indexed(arm::sp(),64,arm::w(0),0)},load)!=VA_OPERAND ||
                load.encode(0,encoded) || encoded!=bytes{0x20,0x58,0xa0,0xf8}) return 840;
        }
        if (code.emit("add",{arm::x(0),arm::x(1),arm::immediate(4096)}) ||
            code.emit("add",{arm::x(0),arm::x(1),arm::immediate(4097)})!=VA_RANGE ||
            code.branch("br",7)!=VA_OPERAND ||
            code.branch("cbz",7,{arm::w(32)})!=VA_OPERAND ||
            code.append(item::emit(add))!=VA_PROFILE ||
            code.append(item::reference(selected,1,7))!=VA_OPERAND || code.size()!=1) return 822;
        if (code.branch("b",7,{},1) || code.branch("cbz",7,{arm::w(2)}) ||
            code.branch("tbnz",7,{arm::x(3),arm::immediate(40)}) ||
            code.emit("nop")) return 823;
        block first{}, last{};
        result image;
        if (code.snapshot(0x1000,first) || code.assemble(0x1000,image)!=VA_UNBOUND ||
            code.size()!=5 || code.bind(7) || code.emit("ret") ||
            code.assemble(0x1000,image) ||
            image.output!=bytes{0x20,4,0x40,0x91,0x81,0,0,0x54,0x62,0,0,0x34,
                                0x43,0,0x40,0xb7,0x1f,0x20,3,0xd5,0xc0,3,0x5f,0xd6}) return 824;
        arm::assembler tail(other);
        result linked;
        if (tail.bind(7) || tail.emit("ret") || tail.snapshot(0x1014,last) ||
            first.items.size()!=5 || assemble({first,last},linked) ||
            linked.output!=image.output || linked.map.size()!=7) return 825;
    }
    {
        arm::assembler aliases(other);
        instruction choice;
        bytes encoded;
        result image;
        if (arm::select(other,"mov",{arm::w(1),arm::signed_immediate(-1)},choice) ||
            arm::select(other,"mov",{arm::w(1),arm::immediate(UINT64_MAX)},choice)!=VA_RANGE ||
            choice.encode(0,encoded) || encoded!=bytes{1,0,0x80,0x12}) return 837;
        if (aliases.emit("mov",{arm::sp(),arm::immediate(1)}) ||
            aliases.emit("mov",{arm::sp(),arm::x(31)})!=VA_OPERAND ||
            aliases.emit("mov",{arm::x(1),arm::immediate(UINT64_C(0x00ff00ff00ff00ff))}) ||
            aliases.emit("cset",{arm::w(2)},1) ||
            aliases.emit("cset",{arm::w(2)},14)!=VA_OPERAND || aliases.size()!=3 ||
            aliases.assemble(0x1000,image) ||
            image.output!=bytes{0xff,3,0x40,0xb2,0xe1,0x9f,0,0xb2,0xe2,7,0x9f,0x1a}) return 838;
    }
    {
        arm::assembler simd(other);
        operand d{},n{},m{},s{};
        result image;
        if (arm_fp_register(VA_ARM_FP_V4S,1,d) || arm_fp_register(VA_ARM_FP_V4S,2,n) ||
            arm_fp_register(VA_ARM_FP_V4S,3,m) || arm_fp_register(VA_ARM_FP_V2S,1,s) ||
            simd.emit("fadd",{d,n,m}) ||
            simd.emit("uzp1",{d,n,m}) ||
            simd.emit("mov",{d,arm::w(2),arm::immediate(2)}) ||
            simd.emit("add",{d,n,arm::w(3)})!=VA_OPERAND ||
            simd.emit("movi",{s,arm::immediate(18),arm::immediate(8)})!=VA_CONTEXT ||
            simd.size()!=3 || simd.assemble(0x1000,image) ||
            image.output!=bytes{0x41,0xd4,0x23,0x4e,0x41,0x18,0x83,0x4e,0x41,0x1c,0x14,0x4e})
            return 839;
    }
    std::vector<instruction> prefix;
    std::vector<summary> index;
    {
        decoder stream(p,{0x90,0xc3,0xe9},0x1000);
        if (stream.scan(index,1) || index.size()!=1 || index[0].ip!=0x1000 ||
            stream.batch(prefix)!=VA_TRUNCATED || prefix.size()!=1 ||
            prefix[0].view().origin.position!=1 || stream.cursor().position!=2) return 37;
    }
    if (prefix[0].format(text) || text!="ret") return 38;
    {
        profile p{};
        instruction item;
        bytes code, encoded;
        result moved;
        operand mem{}, x = arm::w(0);
        std::size_t n = 0;
    {
        static_assert(sizeof(va_arm_mcp_info)==12);
        instruction item;
        va_arm_mcp_info info{};
        std::uint32_t key{};
        bytes code;
        for (std::size_t k=0;k<46;++k) {
            if (arm_mcp_at(k,item) || item.arm_mcp_info(info) ||
                arm_mcp_select(info.kind,info.second!=0,info.long_transfer!=0,info.address,key) ||
                item.view().code!=key || item.encode(0,code) || code.size()!=4) return 371;
        }
        profile mainline{};
        if (arm_mcp_at(46,item)!=VA_END || named_profile(VA_ARM,"t32-m",mainline) ||
            arm_mcp_select(VA_ARM_MCP_LDC,true,true,VA_ARM_MCP_LITERAL,key)) return 372;
        operand cp{},crd{},literal{};
        cp.kind=crd.kind=VA_INDEX;
        cp.value=2; crd.value=13;
        literal.kind=VA_MEM; literal.base=15; literal.width=32;
        literal.has_target=1; literal.value=8;
        if (arm_mcp_make(mainline,key,{cp,crd,literal},item) || item.arm_mcp_info(info) ||
            info.gpr_read!=0x8000 || !info.long_transfer || info.writeback ||
            item.encode(8,code) || code!=bytes{0x5f,0xfd,0x01,0xd2}) return 373;
    }
    {
        static_assert(sizeof(va_arm_cde_info)==24);
        instruction item;
        va_arm_cde_info info{};
        std::uint32_t key{};
        bytes code;
        for (std::size_t k=0;k<30;++k) {
            if (arm_cde_at(k,item) || item.arm_cde_info(info) ||
                arm_cde_select(info.bank,info.class_id,info.accumulate!=0,key) ||
                item.view().code!=key || item.encode(0,code) || code.size()!=4) return 361;
        }
        profile mainline{};
        if (arm_cde_at(30,item)!=VA_END || named_profile(VA_ARM,"t32-m",mainline) ||
            extension_1_bit(VA_ARM,"cdecp7",mainline.extensions_1) ||
            arm_cde_select(VA_ARM_CDE_PAIR,3,true,key)) return 362;
        operand cp{},lo{},rn{},flags{},imm{};
        cp.kind=VA_INDEX; cp.value=7;
        lo.kind=rn.kind=flags.kind=VA_REG;
        lo.value=10; rn.value=5; flags.value=VA_ARM_APSR_NZCV;
        imm.kind=VA_IMM; imm.value=63;
        if (arm_cde_make(mainline,key,{cp,lo,rn,flags,imm},item) || item.arm_cde_info(info) ||
            info.gpr_read!=0xc20 || info.gpr_written!=0xc00 || item.view().effects.read!=15 ||
            item.encode(0,code) || code!=bytes{0xf5,0xfe,0xfa,0xf7}) return 363;
    }

    if (defaults(VA_CIL,p)) return 40;
    cil_method method{p,{0x0e,0x2b,0,0x2a}}, edited;
    cil_metadata info;
    if (method.read(info) || info.method.instructions!=2 || info.method.max_stack!=8 ||
        method.replace_code({0x2b,0,0,0x2a},{{0,0},{2,3}},edited,VA_CIL_REMAP) ||
        edited.data!=bytes{0x12,0x2b,1,0,0x2a}) return 41;
    if (method.replace_code({0x2b,0xff}, {},edited)!=VA_ALIGNMENT ||
        edited.data!=bytes{0x12,0x2b,1,0,0x2a}) return 42;

    {
        if (defaults(VA_CIL,p)) return 68;
        cil_method body{p,{0x22,0x17,0x28,1,0,0,6,0x26,0x2a}};
        {
            std::vector<va_cil_token_site> sites;
            auto copy=body;
            if (copy.token_sites(sites) || sites.size()!=1 || sites[0].offset!=3 ||
                copy.replace_tokens({0x0a000009},copy) || copy.data[3]!=9 || body.data[3]!=1 ||
                copy.replace_tokens({0x02000001},copy)!=VA_INVALID || copy.data[3]!=9) return 417;
            instruction item;
            bytes wire;
            for (std::size_t j=0;j<sizeof(cil_modes)/sizeof(cil_modes[0]);++j) {
                auto raw=p;
                raw.mode=cil_modes[j];
                raw.options=1;
                std::vector<va_cil_operator> ops;
                if (cil::operators(raw,ops) || ops.size()!=219+cil_private[j]) return 418;
                for (const auto &op:ops) {
                    std::vector<operand> args(2);
                    args.resize(parity_cil_args(&op,args.data()));
                    std::string_view name(reinterpret_cast<const char*>(op.name.data),op.name.len);
                    if (cil::select(raw,name,args,item,19) || item.view().code!=op.code ||
                        item.encode(19,wire) || wire.size()!=item.view().advance) return 419;
                }
            }
            if (decoder(p,{0xfe,0x16,1,0,0,2,0x6f,1,0,0,6}).next(item) ||
                item.with_cil_tokens({0x01000005,0x0a000002},item) ||
                item.with_cil_tokens({0},item)!=VA_INVALID || item.cil_token_sites(sites) ||
                sites.size()!=2 || sites[0].offset!=2 || sites[1].offset!=7 ||
                item.view().bytes[2]!=1 || item.encode(0,wire) ||
                wire!=bytes{0xfe,0x16,5,0,0,1,0x6f,2,0,0,10}) return 420;
        }
        va_cil_signature owner{},callee{};
        std::vector<va_cil_token> refs;
        cil_stack heights;
        if (cil_parse_signature({0,1,8,8},callee) || body.tokens(refs) ||
            refs.size()!=1 || refs[0].kind!=VA_CIL_METHOD || refs[0].value!=0x06000001 ||
            body.analyze_stack(owner,heights,{{refs[0].value,callee}}) ||
            heights.maximum!=1 || heights.entries.size()!=4 || heights.entries[2].offset!=6 ||
            heights.entries[2].height!=1 || body.analyze_stack(owner,heights)!=VA_CONTEXT ||
            heights.entries.size()!=4) return 69;
        decoder call(p,{0x28,1,0,0,6});
        instruction item;
        va_effects fx{};
        if (call.next(item) || item.cil_tokens(refs) || refs.size()!=1 ||
            item.cil_effects(fx,&callee,&owner,1) || fx.pop!=1 || fx.push!=1) return 70;
        item.edit().operands[0].value=0x06000002;
        if (item.cil_tokens(refs) || refs.size()!=1 || refs[0].value!=0x06000002) return 73;
        {
            std::uint16_t locals=0;
            if (cil::parse_local_signature({0x07,0x02,0x08,0x45,0x08},locals) || locals!=2) return 421;
            cil_method fat{p,{0x03,0x30,0x04,0x00,0x07,0x00,0x00,0x00,0x01,0x00,0x00,0x11,
                              0x16,0x13,0x01,0x11,0x01,0x26,0x2a}};
            if (fat.analyze_stack(owner,heights,{},1)!=VA_RANGE ||
                fat.analyze_stack(owner,heights,{},2) || heights.entries.size()!=5) return 422;
            instruction sw, detached;
            bytes wire;
            if (cil::switch_table(p,0,{9,9},sw) || sw.exact(detached) ||
                detached.view().bytes || detached.view().len ||
                detached.encode(0,wire) || wire.size()!=13) return 423;
            cil::assembler asm_cil(p);
            const std::uint32_t skip=0, done=1;
            if (asm_cil.variable(VA_CIL_LDARG,0) ||
                asm_cil.branch(VA_CIL_BRFALSE,skip) ||
                asm_cil.constant(VA_CIL_I4,42) ||
                asm_cil.branch(VA_CIL_BR,done) ||
                asm_cil.bind(skip)) return 424;
            for (int k=0;k<130;++k) if (asm_cil.simple(0x00)) return 424;
            if (asm_cil.constant(VA_CIL_I4,7) || asm_cil.bind(done) || asm_cil.simple(0x2a)) return 424;
            result built;
            if (asm_cil.assemble(0,built) || built.output[0]!=0x02 || built.output[1]!=0x2c ||
                built.output[5]!=0x38 || built.output.back()!=0x2a) return 425;
            cil_pe bad{{0,1,2,3}};
            std::vector<cil_method_info> infos;
            cil_stack vstack;
            if (bad.methods(infos)!=VA_INVALID || bad.verify_method(p,1,vstack)!=VA_INVALID) return 426;
            bytes cil_wire{0xfe,0x13,0x4a, 0x45,0,0,0,0};
            decoder cdec(p,cil_wire,0);
            std::vector<cil_inst> cinsts;
            if (cdec.decode_cil(cinsts)!=VA_UNSUPPORTED || cinsts.size()!=1) return 427;
            cil_header ch{};
            instruction cfull;
            cil_inst cpacked{};
            std::string ctext;
            bytes cenc;
            if (cil::header(cinsts[0],ch) || ch.len!=3 || ch.opcode_offset!=2 ||
                cil::mnemonic(cinsts[0])!="ldind.i4" || cil::format(cinsts[0],ctext) ||
                cil::encode(cinsts[0],0,cenc) || cenc!=bytes{0xfe,0x13,0x4a} ||
                cil::expand(p,cinsts[0],cfull.edit(),cil_wire.data(),3)) return 428;
            if (cil::pack(cfull,cpacked)) return 429;
            profile t32{};
            bytes th16{0x01,0x20, 0x70,0x47};
            std::vector<arm_inst> tinsts;
            if (named_profile(VA_ARM,"t32",t32)) return 430;
            decoder tdec(t32,th16,0);
            if (tdec.decode_arm(tinsts) || tinsts.size()!=2) return 431;
            va_instruction tex{};
            std::string tfmt;
            if (arm::expand(t32,tinsts[0],tex,th16.data(),2) || tex.len!=2 ||
                arm::format(t32,tinsts[0],tfmt) || tfmt.empty()) return 432;
        }
    }

        if (arm_coprocessor_at(32,0,item) || named_profile(VA_ARM,"a32",p)) return 285;
        auto cp_args=item.view().operands;
        if (arm_coprocessor_make(p,item.view().code,
                {cp_args[0],cp_args[1],cp_args[2],cp_args[3],cp_args[4]},item,1) ||
            item.encode(0,code) || code!=bytes{0xd5,0x3e,0x44,0x1e}) return 286;
        va_arm_vfp_info fp{};
        n=0;
        while (arm_vfp_at(32,n,item)==VA_OK) {
            if (item.arm_vfp_info(fp) || item.encode(0,code) || code.size()!=4) return 231;
            ++n;
        }
        operand s{};
        if (n!=240 || arm_vfp_register(32,0,s) || named_profile(VA_ARM,"a32",p) ||
            arm_vfp_make(p,0x0e300a00,{s,s,s},item) || item.encode(0,code) ||
            code!=bytes{0,0x0a,0x30,0xee}) return 232;
        va_arm_mve_info vec_pred{};
        n=0;
        while (arm_mve_at(n,item)==VA_OK) {
            if (item.arm_mve_info(vec_pred) || item.encode(0,code) || code.size()!=4) return 250;
            ++n;
        }
        profile mve{};
        if (n!=846 || named_profile(VA_ARM,"t32-mve",mve) ||
            arm_mve_make(mve,0xfe710f4d,{},item) || item.arm_mve_info(vec_pred) ||
            !vec_pred.p0_read || !vec_pred.p0_written || item.encode(0,code) ||
            code!=bytes{0x31,0xfe,0x4d,0x0f}) return 251;
        {
            va_arm_loop_info loop{};
            if (item.arm_loop_info(loop)!=VA_UNSUPPORTED) return 252;
            n=0;
            while (arm_loop_at(n,item)==VA_OK) {
                if (item.arm_loop_info(loop) || loop.constrained || item.encode(0,code) ||
                    code.size()!=4) return 253;
                ++n;
            }
            operand point{},rn{};
            point.kind=VA_TARGET; point.value=8;
            rn.kind=VA_REG; rn.value=14;
            if (n!=19 || arm_loop_at(n,item)!=VA_END ||
                arm_loop_make(mve,0xf0f0e001,{point,rn},item) || item.arm_loop_info(loop) ||
                loop.cache!=VA_ARM_LOOP_FUTURE || loop.link_bytes!=2 || !loop.set_bti ||
                loop.gpr_read!=(1u<<14) || loop.gpr_written || item.encode(0,code) ||
                code!=bytes{0x7e,0xf1,1,0xe0}) return 254;
        }
        {
            profile thumb{};
            instruction head,member;
            va_arm_predicate_info info{};
            operand cc{},mask{},dest{};
            cc.kind=mask.kind=VA_IMM; cc.value=1; mask.value=8;
            dest.kind=VA_TARGET; dest.value=0x100;
            if (named_profile(VA_ARM,"t32",thumb) ||
                arm_thumb16_make(thumb,0xbf01,{cc,mask},head) || head.arm_predicate(info) ||
                info.kind!=VA_ARM_PRED_IT || info.next.a!=0x18 || info.next.ip!=2 ||
                arm_branch32_make(thumb,VA_ARM_BRANCH32_B_W,dest,member,14,info.next) ||
                member.arm_predicate(info) || info.condition!=1 || info.slots_after ||
                arm_predicate_encode_group({head,member},0,code) ||
                code!=bytes{0x18,0xbf,0,0xf0,0x7d,0xb8} ||
                member.with_arm_predicate(8,0,member) ||
                arm_predicate_encode_group({head,member},0,code)!=VA_CONTEXT ||
                code!=bytes{0x18,0xbf,0,0xf0,0x7d,0xb8}) return 255;
            head.edit().operands[0].value=0;
            if (arm_predicate_encode_group({head,member},0,code) || code.front()!=8) return 255;
        }
        {
            profile thumb_base{};
            if (named_profile(VA_ARM,"t32-m",thumb_base) ||
                extension_1_bit(VA_ARM,"m-baseline",thumb_base.extensions_1)) return 255;
            n=0;
            while (arm_thumb16_at(thumb_base,n,item)==VA_OK) {
                if (item.encode(0,code) || code.size()!=2) return 255;
                ++n;
            }
            operand dest{};
            dest.kind=VA_TARGET; dest.value=8;
            if (n!=79 || arm_thumb16_at(thumb_base,n,item)!=VA_END ||
                arm_thumb16_make(thumb_base,0xd000,{dest},item,1) ||
                arm_thumb16_make(thumb_base,0xd000,{dest},item)!=VA_OPERAND ||
                item.encode(0,code) || code!=bytes{2,0xd1}) return 255;
        }
        va_arm_neon_info neon{};
        n=0;
        while (arm_neon_at(32,n,item)==VA_OK) {
            if (item.arm_neon_info(neon) || neon.a32_code!=item.view().code ||
                item.encode(0,code) || code.size()!=4) return 246;
            ++n;
        }
        operand q{};
        if (n!=1048 || arm_neon_at(32,n,item)!=VA_END || arm_neon_register(128,2,q) ||
            arm_neon_make(p,0xf3b601c0,{q,q},item) || item.arm_neon_info(neon) ||
            neon.undefined_registers!=0x30 || item.encode(0,code) ||
            code!=bytes{0xc4,0x41,0xb6,0xf3}) return 247;
        if (arm_neon_make(p,neon.a32_code,{q,s},item)!=VA_OPERAND ||
            item.view().code!=neon.a32_code) return 248;
        va_arm_structure_info transfer{};
        n=0;
        while (arm_structure_at(32,n,item)==VA_OK) {
            if (item.arm_structure_info(transfer) || transfer.a32_code!=item.view().code ||
                item.encode(0,code) || code.size()!=4) return 249;
            ++n;
        }
        const va_arm_structure_form whole{64,VA_ARM_STRUCTURE_MULTIPLE,VA_ARM_STRUCTURE_IMMEDIATE,
                                           1,2,16,4,1,{}};
        std::uint32_t key=0;
        operand first{},count{};
        count.kind=VA_IMM;
        count.value=4;
        if (n!=978 || arm_structure_select(32,whole,key) || arm_neon_register(64,8,first) ||
            arm_structure_memory(key,1,mem) || mem.displacement!=32 ||
            arm_structure_make(p,key,{first,count,mem},item) || item.arm_structure_info(transfer) ||
            transfer.register_mask!=0xf00 || item.encode(0,code) ||
            code!=bytes{0x5d,0x83,0x21,0xf4}) return 250;
        va_arm_status_form psr{};
        n=0;
        while (arm_status_at(p,n,psr)==VA_OK) ++n;
        operand status_register{},constant{};
        status_register.kind=VA_REG;
        status_register.value=744;
        constant.kind=VA_IMM;
        constant.value=0x80000000u;
        if (n!=128 || arm_status_make(p,0x0328f000,{status_register,constant},item,1) ||
            item.arm_status_info(psr) || psr.mask!=8 || psr.action!=VA_ARM_STATUS_IMMEDIATE ||
            psr.bank!=VA_ARM_STATUS_CURRENT || item.view().effects.set!=8 ||
            item.encode(0,code) || code!=bytes{0x02,0xf1,0x28,0x13}) return 252;
        va_arm_thumb_imm_form wide{};
        n=0;
        while (arm_thumb_imm_at(n,wide)==VA_OK) ++n;
        operand reg{},value{};
        reg.kind=VA_REG;
        reg.value=4;
        value.kind=VA_IMM;
        value.value=0xbeef;
        if (n!=33 || named_profile(VA_ARM,"t32",p) ||
            arm_thumb_imm_make(p,0xf2c00000,{reg,value},item,{2,0x18,0,0}) ||
            item.view().origin.a!=0x18 || item.view().effects.reads!=1 ||
            item.encode(2,code) || code!=bytes{0xcb,0xf6,0xef,0x64} ||
            item.encode(4,code)!=VA_CONTEXT) return 251;
        va_arm_thumb_mem_op access{};
        va_arm_thumb_mem_info meta{};
        access.kind=VA_ARM_TM_LDRD;
        access.address=VA_ARM_TM_LITERAL;
        access.rt=8;
        access.rt2=4;
        access.target=0x101c;
        if (arm_thumb_mem_make(p,access,item,{0x1000,0,0,0}) || item.arm_thumb_mem_info(meta) ||
            meta.gpr_read!=0x8000 || meta.gpr_written!=0x110 || meta.updates_base || meta.bytes!=8 ||
            !meta.load || meta.constrained || item.encode(0x1020,code) ||
            code!=bytes{0x5f,0xe9,2,0x84}) return 383;
        access.rt2=8;
        if (arm_thumb_mem_make(p,access,item,{0x1000,0,0,0})!=VA_OPERAND ||
            item.arm_thumb_mem_info(meta) || meta.op.rt2!=4) return 384;
        va_arm_media_form form{};
        n=0;
        while (arm_media_at(n,form)==VA_OK) ++n;
        if (n!=123 || named_profile(VA_ARM,"a32",p)) return 228;
        operand a=x,b=x,c=x;
        a.value=1;
        b.value=2;
        c.value=3;
        if (arm_media_make(p,0x01000050,{a,b,c},item,1) || item.encode(0,code) ||
            code!=bytes{0x52,0x10,3,0x11} || item.view().effects.written!=VA_ARM_Q) return 229;

    {
        va_arm_control32_form form{};
        va_arm_r_barrier effect{};
        instruction item;
        bytes code;
        std::uint64_t bit=0;
        if (named_profile(VA_ARM,"t32-r",p) || extension_1_bit(VA_ARM,"r-profile",bit) ||
            p.extensions_1!=bit || arm_control32_named(p,"dfb",0,form) || !form.allows_predicate ||
            arm_control32_make(p,form.code,{},item,14,{2,8,0,0}) || item.encode(2,code) ||
            code!=bytes{0xbf,0xf3,0x4c,0x8f} || item.arm_r_barrier(2,3,true,effect) ||
            effect.kind!=VA_ARM_R_DFB || effect.scope!=VA_ARM_R_ALL_LEVELS ||
            item.arm_r_barrier(1,0,false,effect) || effect.scope!=VA_ARM_R_SAME_VMID ||
            extension_1_bit(VA_ARM,"r-sp-only",bit) || !bit) return 252;
    }
    {
        va_arm_control32_form form{},found{};
        va_arm_prefetch_info hint{};
        instruction item;
        bytes code;
        std::uint32_t key=0;
        if (named_profile(VA_ARM,"t32",p)) return 252;
        for (std::size_t k=0;k<41;++k) {
            if (arm_control32_at(p,k,form) || arm_control32_from_code(p,form.code,found) ||
                form.arity!=found.arity) return 252;
        }
        if (arm_control32_at(p,41,form)!=VA_END || arm_control32_named(p,"wfi.w",0,form) ||
            !form.allows_predicate || arm_control32_make(p,form.code,{},item,14,{2,8,0,0}) ||
            item.arm_control32_form(found) || found.code!=form.code ||
            item.encode(2,code) || code!=bytes{0xaf,0xf3,3,0x80}) return 252;
        auto literal=arm_prefetch_literal(VA_ARM_PLD,0xfe4);
        if (arm_prefetch_select(p,literal,key) || key!=0xf81ff000 ||
            arm_prefetch_make(p,literal,item,{0x1002,0,0,0}) || item.arm_prefetch_info(hint) ||
            hint.gpr_read!=0x8000 || hint.op.target!=literal.target || item.encode(0x1006,code) ||
            code!=bytes{0x1f,0xf8,0x24,0xf0} ||
            arm_prefetch_make(p,arm_prefetch_immediate(VA_ARM_PLI,2,-256),item)!=VA_RANGE ||
            item.view().code!=key || named_profile(VA_ARM,"a32",p)) return 253;
        auto rrx=arm_prefetch_register(VA_ARM_PLD,2,0,true,VA_ARM_ROR);
        if (arm_prefetch_make(p,rrx,item) || item.arm_prefetch_info(hint) || hint.gpr_read!=5 ||
            arm_adr32(p,1,0x1014,item,1,{0x1000,0,0,0}) || item.encode(0x1000,code) ||
            code!=bytes{0x0c,0x10,0x8f,0x12}) return 254;
    }

    {
        if (named_profile(VA_ARM,"t32",p)) return 131;
        decoder transfers(p,{0x2d,0xe8,0x13,0xc0,0xd4,0xe8,0x13,0xf0},0x1000);
        instruction item;
        va_arm_transfer_info info{};
        std::uint32_t target{};
        if (transfers.next(item) || item.arm_transfer_info(info) || info.banked_sp!=19 ||
            info.addressing!=VA_ARM_DECREMENT_BEFORE || info.writeback!=-8 || !info.reads_spsr ||
            info.gpr_read!=0x4000 || !(item.view().modifiers & VA_ARM_BANKED_SP)) return 132;
        if (transfers.next(item) || item.arm_transfer_info(info)!=VA_UNSUPPORTED ||
            item.arm_table_target(0x8000,target) || target!=0x11008) return 133;
    }

    {
        if (defaults(VA_CIL,p)) return 110;
        profile mono;
        va_cil_mono_info private_op{};
        if (named_profile(VA_CIL,"mono900",mono) ||
            cil::mono_operator(mono,15,private_op) || private_op.flow!=VA_CALL ||
            private_op.declared_flow!=VA_NEXT || private_op.pop!=2 || private_op.push ||
            private_op.declared_pop || private_op.declared_push!=1 ||
            cil::mono_operator(mono,0,private_op) || private_op.pop!=-1 ||
            private_op.push!=-1 || private_op.width!=4) return 178;
        instruction value,call,prefixed,table,edited,done;
        if (cil::simple(p,0x2a,done) || cil::variable(p,VA_CIL_LDLOC,3,value) ||
            value.view().code!=9 || cil::constant(p,VA_CIL_R4,0x7fc00123,value) ||
            value.encode(0,encoded) || encoded!=bytes{0x22,0x23,1,0xc0,0x7f}) return 111;
        if (cil::branch(p,VA_CIL_LEAVE,VA_CIL_LONG,42,value) || value.view().code!=0xdd ||
            cil::token(p,VA_CIL_CALLVIRT,0x06000001,call)) return 112;
        if (call.with_cil_prefixes({{VA_CIL_CONSTRAINED,0x02000001},{VA_CIL_TAIL,0}},prefixed))
            return 113;
        auto saved=prefixed;
        if (prefixed.with_cil_prefixes({{VA_CIL_TAIL,0}},prefixed) ||
            prefixed.with_cil_prefixes({{VA_CIL_UNALIGNED,2}},prefixed)!=VA_INVALID) return 114;
        std::vector<va_cil_prefix> prefixes;
        if (saved.cil_prefixes(prefixes) || prefixes.size()!=2 || prefixes[0].value!=0x02000001 ||
            prefixed.cil_prefixes(prefixes) || prefixes.size()!=1 || prefixes[0].code!=VA_CIL_TAIL)
            return 115;
        std::vector<std::uint64_t> targets(64,0x1020),actual;
        if (cil::switch_table(p,0x1000,targets,table)) return 116;
        targets.clear();
        if (table.cil_switch_targets(actual) || actual.size()!=64 || actual[63]!=0x1020 ||
            table.encode(0x1000,encoded) || encoded.size()!=261) return 117;
        if (assemble({{0x1000,{item::emit(table)}}},moved)!=VA_CONTEXT ||
            assemble({{0x2000,{item::emit(table)}}},moved) || moved.output.size()!=261) return 117;
        {
            decoder source(p,{0x45,1,0,0,0,0,0,0,0,0x2a},0x1000);
            if (source.next(edited) || source.next(done) ||
                edited.with_cil_switch_targets({0x1009,0x1009},edited)) return 118;
        }
        block program{0x2000,{item::emit(edited),item::emit(done)}};
        edited=instruction{};
        done=instruction{};
        if (assemble({program},moved) || moved.output!=bytes{0x45,2,0,0,0,0,0,0,0,0,0,0,0,0x2a} ||
            moved.map[0].source_len!=9 || moved.map[0].len!=13 || moved.records.size()!=4 ||
            moved.records[1].target!=0x200d || moved.records[2].target!=0x200d) return 119;
        p.options=1;
        if (cil::raw_prefix(p,{VA_CIL_READONLY,0},value) || value.cil_prefixes(prefixes) ||
            prefixes.size()!=1 || prefixes.front().code!=VA_CIL_READONLY) return 120;
    }

    }
    if (argc > 1 && parity_check(argv[1])) return 39;
    if (argc > 2 && parity_bits(argv[2])) return 39;
    va_arm_vector masks{};
    va_arm_system system_reg{};
    std::uint16_t system_id{};
    if (named_profile(VA_ARM,"a64-simd-ext",p) ||
        decoder(p,{32,148,130,78}).next(add) || add.arm_vector_effects(masks) ||
        masks.vector_read!=7 || masks.vector_written!=1 ||
        arm_system_id(3,3,4,2,0,system_id) || arm_system_register(system_id,true,system_reg) ||
        system_id!=0xda10 || system_reg.name.len!=4) return 58;
    if (arm_system_register_named(p,true,"PMEVCNTR30_EL0",system_reg) ||
        system_reg.id!=0xdf5e || arm_system_pair_register(system_reg.id,system_reg) ||
        system_reg.name.len || arm_system_pair_register(0xe108,system_reg) ||
        system_reg.name.len!=9 || std::memcmp(system_reg.name.data,"vttbr_el2",9)) return 58;
    {
        profile apple{};
        if (named_profile(VA_ARM,"apple-m1-max",apple) ||
            arm_system_register_named(apple,true,"E_MMU_ERR_STS",system_reg) ||
            system_reg.id!=0xf790 || system_reg.name.len!=13 ||
            arm_system_register_named(apple,false,"e_mmu_err_sts",system_reg)!=VA_OPERAND ||
            system_reg.id!=0xf790 || arm_system_register_for(apple,system_reg.id,false,system_reg) ||
            system_reg.name.len || arm_system_register_named(apple,false,"ACC_OVRD",system_reg) ||
            system_reg.id!=0xefb0 || arm_system_register_named(p,true,"acc_ovrd",system_reg)!=VA_OPERAND)
            return 58;
    }
    {
        static_assert(sizeof(va_arm_fp_info)==52);
        va_arm_fp_info info{};
        instruction item;
        operand d{},a{},b{},k{};
        std::uint64_t fp16{};
        bytes code;
        if (named_profile(VA_ARM,"a64",p) || option_bit(VA_ARM,"fp16",fp16) ||
            arm_fp_register(VA_ARM_FP_S,3,d) || arm_fp_register(VA_ARM_FP_S,5,a) ||
            arm_fp_register(VA_ARM_FP_S,7,b) ||
            arm_fp_assemble(p,"FCSEL",{d,a,b},item,0,0x240) ||
            item.encode(0x240,code) || code!=bytes{0xa3,0x0c,0x27,0x1e}) return 810;
        if (item.arm_fp_info(info) || info.condition || info.condition_known ||
            info.registers.vector_read!=160 || info.registers.vector_written!=8 ||
            item.arm_fp_info(info,0) || !info.condition_known || info.condition_passed ||
            info.registers.vector_read!=128 || info.effects.reads!=4 ||
            item.arm_fp_info(info,4) || !info.condition_passed || info.registers.vector_read!=32 ||
            item.arm_fp_info(info,256)!=VA_RANGE || info.registers.vector_read!=32) return 811;
        static_assert(sizeof(va_arm_fp_status)==16);
        va_arm_fp_status fpstate{};
        if (item.arm_fp_status(fpstate) || fpstate.fpcr_read!=VA_ARM_FPCR_NONE ||
            fpstate.fpsr_may_set || fpstate.merge_operand!=UINT8_MAX ||
            item.arm_fp_status(fpstate,256)!=VA_RANGE || !fpstate.available) return 815;
        instruction chosen;
        if (arm::select(p,"FCSEL",{d,a,b},chosen,15,0x240) ||
            arm::select(p,"fcsel",{d,a,b},chosen)!=VA_OPERAND ||
            chosen.view().effects.reads!=2 || chosen.arm_fp_info(info) ||
            !info.condition_passed || info.registers.vector_read!=32 ||
            chosen.encode(0x240,code) || code!=bytes{0xa3,0xfc,0x27,0x1e}) return 826;
        arm::assembler conversion(p);
        result image;
        operand source{};
        if (arm_fp_register(VA_ARM_FP_D,1,source) ||
            conversion.emit("fcvtzs",{arm::x(4),source,arm::immediate(12)}) ||
            conversion.emit("fcvtzs",{arm::w(4),source,arm::immediate(33)})!=VA_RANGE ||
            conversion.size()!=1 || conversion.assemble(0x240,image) ||
            image.output!=bytes{0x24,0xd0,0x58,0x9e}) return 827;
        if (arm_fp_assemble(p,"fcsel",{d,a,b},item)!=VA_OPERAND ||
            arm_fp_register(VA_ARM_FP_H,3,d) || arm_fp_constant(VA_ARM_FP_H,1.5,k) ||
            arm_fp_assemble(p,"fmov",{d,k},item)!=VA_PROFILE ||
            item.view().origin.ip!=0x240) return 812;
        p.options|=fp16;
        if (arm_fp_assemble(p,"fmov",{d,k},item) || item.encode(0,code) ||
            code!=bytes{3,0x10,0xef,0x1e} || item.arm_fp_info(info) ||
            info.condition!=UINT8_MAX || info.condition_known) return 813;
        if (item.arm_fp_status(fpstate,4) || fpstate.options!=fp16 || !fpstate.available ||
            arm_fp_assemble(p,"fdiv",{d,d,d},item) || item.arm_fp_status(fpstate) ||
            fpstate.merge_operand!=1 || fpstate.fpcr_read!=VA_ARM_FPCR_ALWAYS ||
            fpstate.fpsr_may_set!=(VA_ARM_FPSR_IOC|VA_ARM_FPSR_DZC|VA_ARM_FPSR_OFC|
                                   VA_ARM_FPSR_UFC|VA_ARM_FPSR_IXC)) return 816;
        a.kind=VA_REG; a.value=38;
        k.kind=VA_IMM; k.value=1;
        if (arm_fp_register(VA_ARM_FP_V2D,4,d) ||
            arm_fp_assemble(p,"fmov",{d,a,k},item) || item.encode(0,code) ||
            code!=bytes{0xc4,0,0xaf,0x9e} || item.arm_fp_info(info) ||
            info.registers.vector_read!=16 || info.registers.vector_written!=16 ||
            info.registers.gpr_read!=64) return 814;
    }
    {
        static_assert(sizeof(va_arm_saturation)==40);
        profile base{};
        instruction item;
        va_arm_saturation sat{};
        operand dst{},src{},shift{};
        bytes code;
        shift.kind=VA_IMM;
        shift.value=16;
        if (named_profile(VA_ARM,"a64",base) || arm_fp_register(VA_ARM_FP_V8H,0,dst) ||
            arm_fp_register(VA_ARM_FP_V4S,1,src) ||
            arm_saturation_make(base,0x6f109400,{dst,src,shift},item) ||
            item.arm_saturation(sat) || sat.fpsr_may_set || !sat.available ||
            sat.result_start!=4 || sat.lanes!=4 || sat.accumulator ||
            sat.indexed_lane!=UINT8_MAX || sat.registers.vector_read!=3 ||
            item.encode(0,code) || code!=bytes{0x20,0x94,0x10,0x6f}) return 816;
        shift.value=17;
        if (arm_saturation_make(base,0x6f109400,{dst,src,shift},item)!=VA_RANGE ||
            item.arm_saturation(sat) || sat.fpsr_may_set ||
            decoder(base,{0x20,0x9c,0x10,0x4f}).next(item) ||
            item.arm_saturation(sat) || sat.fpsr_may_set!=VA_ARM_FPSR_QC) return 817;
    }
    {
        static_assert(sizeof(va_arm_fp_controls)==32);
        profile base{};
        instruction item;
        va_arm_fp_controls info{};
        if (named_profile(VA_ARM,"a64",base) ||
            decoder(base,{0x2a,0x04,0x62,0x1e}).next(item) || item.arm_fp_controls(info) ||
            info.fpcr_read!=VA_ARM_FPCR_CONDITIONAL || !info.fpsr_known || !info.fpsr_may_set ||
            item.arm_fp_controls(info,0) || info.fpcr_read!=VA_ARM_FPCR_NONE ||
            info.fpsr_may_set || item.arm_fp_controls(info,4) ||
            info.fpcr_read!=VA_ARM_FPCR_ALWAYS || item.arm_fp_controls(info,16)!=VA_RANGE ||
            info.fpcr_read!=VA_ARM_FPCR_ALWAYS) return 888;
        if (decoder(base,{0x20,0xf4,0x02,0x4e}).next(item) || item.arm_fp_controls(info) ||
            info.available || !info.fpsr_known || info.fpsr_may_set!=29 ||
            info.fpmr_read!=(VA_ARM_FPMR_F8D|VA_ARM_FPMR_NSCALE|VA_ARM_FPMR_OSC) ||
            decoder(base,{0,0xf4,0,0x0f}).next(item) || item.arm_fp_controls(info) ||
            !info.available || !info.fpsr_known || info.fpsr_may_set || info.fpmr_read ||
            info.fpcr_read!=VA_ARM_FPCR_NONE) return 889;
        if (decoder(base,{0x20,0x98,0x62,0x4f}).next(item) || item.arm_fp_controls(info) ||
            info.available || !info.extensions || info.fpmr_read || !info.fpsr_known ||
            info.fpsr_may_set!=0x9d || info.fpcr_read!=VA_ARM_FPCR_ALWAYS) return 889;
        base.extensions|=info.extensions;
        if (decoder(base,{0x20,0xfc,0x82,0x0e}).next(item) || item.arm_fp_controls(info) ||
            !info.available || !info.fpsr_known || info.fpsr_may_set!=0x9d) return 889;
    }
    {
        static_assert(sizeof(va_arm_fp_bf16)==48 && sizeof(va_arm_fp_complex)==64);
        profile base{};
        instruction item;
        va_arm_fp_bf16 bf{};
        va_arm_fp_complex fc{};
        if (named_profile(VA_ARM,"a64",base) ||
            decoder(base,{0x20,0xec,0x42,0x6e}).next(item) || item.arm_fp_bf16(bf) ||
            bf.status.available || bf.operation!=VA_ARM_BF16_MATRIX || bf.status.fpsr_may_set ||
            bf.inputs[2].vn!=240 || bf.inputs[2].vm!=15 ||
            item.arm_fp_complex(fc)!=VA_UNSUPPORTED) return 885;
        base.options|=bf.status.options;
        operand dst{},n{},m{};
        if (arm_fp_register(VA_ARM_FP_V4S,0,dst) || arm_fp_register(VA_ARM_FP_V8H,1,n) ||
            arm_fp_register(VA_ARM_FP_V8H,2,m) ||
            arm_simd_make(base,0x6ec0fc00,{dst,n,m},item) || item.arm_fp_bf16(bf) ||
            !bf.status.available || bf.operation!=VA_ARM_BF16_TOP || bf.inputs[3].vm!=128 ||
            bf.inputs[0].vn!=2 || bf.status.fpsr_may_set!=157) return 886;
        if (decoder(base,{0x20,0xe4,0x42,0x2e}).next(item) || item.arm_fp_complex(fc) ||
            fc.accumulator || fc.rotation!=90 || fc.inputs[0].vm!=2 ||
            fc.inputs[0].vd || fc.indexed_lane!=UINT8_MAX ||
            item.arm_fp_bf16(bf)!=VA_UNSUPPORTED || bf.operation!=VA_ARM_BF16_TOP) return 887;
    }
    {
        static_assert(sizeof(va_arm_fp_arithmetic)==40);
        profile base{};
        instruction item;
        va_arm_fp_arithmetic info{};
        operand dst{},src{};
        bytes code;
        if (named_profile(VA_ARM,"a64",base) || arm_fp_register(VA_ARM_FP_D,0,dst) ||
            arm_fp_register(VA_ARM_FP_V2D,1,src) ||
            arm_simd_make(base,0x7e70c800,{dst,src},item) ||
            item.arm_fp_arithmetic(info) || !info.status.available ||
            info.status.fpsr_may_set!=153 || info.status.merge_operand!=UINT8_MAX ||
            info.layout!=VA_ARM_FP_PAIRWISE || info.source_lanes!=2 || info.result_lanes!=1 ||
            info.registers.vector_read!=2 || item.encode(0,code) ||
            code!=bytes{0x20,0xc8,0x70,0x7e}) return 853;
        if (decoder(base,{0x20,0xf8,0x30,0x4e}).next(item) || item.arm_fp_arithmetic(info) ||
            info.status.available || info.layout!=VA_ARM_FP_ACROSS || info.source_lanes!=8 ||
            decoder(base,{0x20,0x68,0xa1,0x4e}).next(item) ||
            item.arm_fp_arithmetic(info)!=VA_UNSUPPORTED || info.source_lanes!=8) return 854;
    }
    {
        static_assert(sizeof(va_arm_fp_conversion)==48);
        profile base{};
        instruction item;
        va_arm_fp_conversion info{};
        operand dst{},src{};
        bytes code;
        if (named_profile(VA_ARM,"a64",base) || arm_fp_register(VA_ARM_FP_V4S,0,dst) ||
            arm_fp_register(VA_ARM_FP_V8H,1,src) ||
            arm_fp_conversion_make(base,0x4e217800,{dst,src},item) ||
            item.arm_fp_conversion(info) || !info.status.available ||
            info.status.fpsr_may_set!=VA_ARM_FPSR_IOC || info.status.merge_operand!=UINT8_MAX ||
            info.rounding!=VA_ARM_FP_ROUND_FPCR || info.source_start!=4 || info.lanes!=4 ||
            info.registers.vector_read!=2 || item.encode(0,code) ||
            code!=bytes{0x20,0x78,0x21,0x4e}) return 818;
        if (arm_fp_conversion_make(base,0x4e217800,{src,dst},item)!=VA_OPERAND ||
            item.arm_fp_conversion(info) || info.source_start!=4 ||
            decoder(base,{0x20,0x68,0xa1,0x4e}).next(item) || item.arm_fp_conversion(info) ||
            info.status.available || info.rounding!=VA_ARM_FP_ROUND_BFLOAT ||
            info.result_start!=4 || info.registers.vector_read!=3) return 819;
    }
    {
        profile base{},crypto{};
        instruction item;
        va_arm_vector masks{};
        operand first{},count{},address{},dst{},src{};
        bytes code;
        count.kind=VA_IMM; count.value=2;
        address.kind=VA_MEM; address.base=35; address.width=256; address.displacement=32;
        if (named_profile(VA_ARM,"a64",base) || named_profile(VA_ARM,"a64-crypto",crypto) ||
            arm_fp_register(VA_ARM_FP_V16B,31,first) ||
            arm_simd_make(base,0x4cc0a000,{first,count,address},item,8) ||
            item.arm_vector_effects(masks) || masks.vector_written!=0x80000001u ||
            masks.gpr_read!=8 || masks.gpr_written!=8 || item.encode(8,code) ||
            code!=bytes{0x7f,0xa0,0xdf,0x4c}) return 820;
        if (arm_simd_make(base,0x4cc0a000,{first,count},item)!=VA_OPERAND ||
            item.arm_vector_effects(masks) || masks.vector_written!=0x80000001u) return 821;
        if (arm_fp_register(VA_ARM_FP_V16B,0,dst) || arm_fp_register(VA_ARM_FP_V16B,1,src) ||
            arm_crypto_make(crypto,0x4e284800,{dst,src},item) ||
            item.arm_vector_effects(masks) || masks.vector_read!=3 || masks.vector_written!=1 ||
            item.encode(0,code) || code!=bytes{0x20,0x48,0x28,0x4e}) return 822;
        if (arm_crypto_make(base,0x4e284800,{dst,src},item)!=VA_PROFILE ||
            arm_crypto_make(crypto,0x4e284820,{dst,src},item)!=VA_UNSUPPORTED ||
            item.encode(0,code) || code!=bytes{0x20,0x48,0x28,0x4e}) return 823;
    }
    {
        instruction item;
        va_arm_mixed_form f{},selected{};
        va_arm_fp_ref ref{};
        bytes code;
        std::size_t n=0;
        while (arm_mixed_at(n,f)==VA_OK) {
            std::uint64_t extensions{};
            if (arm_mixed_extensions(f.code,extensions) || !(f.options || extensions)) return 319;
            ++n;
        }
        if (n!=107 || arm_mixed_at(n,f)!=VA_END || defaults(VA_ARM,p) ||
            arm_mixed_select(VA_ARM_MIXED_FDOT,VA_ARM_FP_V8H,VA_ARM_FP_V16B,true,f) ||
            f.element_bytes!=2 || f.destination!=VA_ARM_MIXED_ACCUMULATE ||
            !f.uses_fpcr || !f.uses_fpmr) return 319;
        p.options=f.options;
        if (arm_mixed_assemble(p,f.code,arm_mixed_indexed(0,1,15,7),item,0x1000) ||
            item.arm_mixed_form(selected) || selected.code!=f.code ||
            item.encode(0x2000,code) || code!=bytes{0x20,0x08,0x7f,0x4f} ||
            item.arm_vector_effects(masks) || masks.vector_read!=0x8003 ||
            arm_mixed_assemble(p,f.code,arm_mixed_indexed(0,1,16,0),item)!=VA_OPERAND ||
            item.view().origin.ip!=0x1000) return 320;
        operand d{},src{};
        if (arm_mixed_from_code(0x1eea0000,f) || f.operation!=VA_ARM_MIXED_FCVTNS ||
            arm_fp_register(VA_ARM_FP_S,31,d) || arm_fp_register(VA_ARM_FP_H,2,src) ||
            arm_fp_identify(static_cast<std::uint16_t>(src.value),ref) ||
            ref.view!=VA_ARM_FP_H || ref.index!=2) return 321;
        p.options=f.options;
        if (arm_mixed_make(p,f.code,{d,src},item) || item.encode(0,code) ||
            code!=bytes{0x5f,0,0xea,0x1e} || arm_mixed_assemble(p,f.code,arm_mixed_pair(31,2),item) ||
            item.arm_mixed_form(selected) || selected.destination!=VA_ARM_MIXED_MERGE_IF_ENABLED ||
            arm_mixed_assemble(p,f.code,arm_mixed_three(1,2,3),item)!=VA_OPERAND ||
            arm_mixed_assemble(p,f.code,arm_mixed_lookup(1,2,3,0),item)!=VA_OPERAND) return 322;
    }
    va_effects path{};
    if (defaults(VA_X86,p) ||
        decoder(p,{0x62,0xec,0xfc,0x0c,0x44,0x13}).next(add) ||
        add.x86_conditional_move(0,path) || path.writes ||
        add.x86_conditional_move(64,path) || path.writes!=1) return 60;
    {
        va_x86_processor cpu{};
        if (x86_processor("unknown",cpu)!=VA_PROFILE || x86_processor("intel-i7-9750h",cpu)
            || !cpu.archive.len || cpu.flags!=VA_ARCHITECTURAL) return 66;
        decoder push(cpu.profile,{0x50,0x90});
        instruction saved;
        va_x86_usage_info info{};
        std::vector<va_x86_use> uses;
        if (push.next(saved) || saved.x86_usage(info,uses) || info.unknown ||
            !info.has_stack_delta || info.stack_delta!=-8 || uses.size()!=3 ||
            uses.back().role!=VA_X86_USE_STACK || uses.back().access!=VA_X86_WRITE ||
            uses.back().location.kind!=VA_MEM || uses.back().location.width!=64 ||
            push.next(saved) || saved.x86_usage(info,uses) || !uses.empty()) return 153;
        if (saved.x86_usage(info,uses,32)!=VA_PROFILE) return 153;
        decoder copy(cpu.profile,{0xf3,0xa4});
        if (copy.next(saved) || saved.x86_usage_with_repeat(info,uses,0) || info.unknown ||
            uses.size()!=1 || uses.front().access!=VA_X86_READ || info.effects.read ||
            saved.x86_usage_with_repeat(info,uses,2,64) || info.unknown ||
            uses.size()!=5 || uses.back().access!=VA_X86_READ_WRITE ||
            info.effects.read!=1024 || info.effects.writes!=1) return 153;
        auto code16=cpu.profile;
        code16.mode=16;
        decoder legacy_push(code16,{0x50});
        if (legacy_push.next(saved) || saved.x86_usage(info,uses,32) ||
            !info.has_stack_delta || info.stack_delta!=-2 || uses.empty() ||
            uses.back().role!=VA_X86_USE_STACK || uses.back().address_bits!=32 ||
            uses.back().location.width!=16) return 153;
        std::uint64_t address=7;
        if (x86_virtual_address(uses.back(),{},address)!=VA_CONTEXT || address!=7 ||
            x86_virtual_address(uses.back(),{{uses.back().location.base,0,0,0,1},
                                            {uses.back().segment,0,0,0,0x10000}},address) ||
            address!=UINT64_C(0x10000ffff)) return 892;
        decoder far_return(cpu.profile,{0x48,0xcb});
        operand code_segment{};
        if (x86::segment(1,code_segment) || far_return.next(saved) || saved.x86_usage(info,uses) ||
            !info.has_stack_delta || info.stack_delta!=16 || uses.empty() ||
            uses.front().role!=VA_X86_USE_IMPLICIT || uses.front().access!=VA_X86_WRITE ||
            uses.front().location.value!=code_segment.value) return 153;
        decoder bit_stream(cpu.profile,{0x48,0x0f,0xab,8});
        va_x86_use word{};
        std::uint8_t bit=0;
        if (bit_stream.next(saved) || saved.x86_bit_string_use(UINT64_MAX,word,bit) ||
            bit!=63 || word.location.displacement!=-8 || word.location.width!=64 ||
            x86_virtual_address(word,{{word.location.base,0,0,0,0x103},
                                      {word.segment,0,0,0,0}},address) ||
            address!=0xfb) return 893;
        std::vector<va_x86_cpuid_test> tests;
        decoder gather_stream(p,{0x62,0xf2,0xfd,0x0b,0x90,0x54,0xa1,1});
        std::uint64_t active=0;
        std::uint8_t element_bits=0;
        if (gather_stream.next(saved) || saved.x86_masked_memory_use(6,word,element_bits,active) ||
            active!=2 || word.vsib_bits!=32 || element_bits!=64 ||
            x86_virtual_address(word,{{word.location.base,0,0,0,0x100},
                                      {word.location.index,1,32,0,0xfffffffe},
                                      {word.segment,0,0,0,0}},address,1) ||
            address!=0x100) return 893;
        decoder promoted(cpu.profile,{0x62,0xe4,0xfc,0x14,0x03,0x0d,0,0,0,0});
        if (promoted.next(saved) || saved.x86_cpuid(tests) || tests.size()!=2 ||
            tests[0].reg!=VA_X86_CPUID_EDX || tests[0].mask!=(1u<<21) ||
            tests[1].leaf!=0x29 || tests[1].reg!=VA_X86_CPUID_EBX || tests[1].mask!=1) return 893;
        decoder bf16(cpu.profile,{0x62,0xd2,0x4e,0x0b,0x52,0x50,1});
        if (bf16.next(saved) || saved.x86_cpuid(tests) || tests.size()!=4 ||
            tests[0].reg!=VA_X86_CPUID_EAX || tests[0].mask!=(1u<<5) ||
            tests[1].reg!=VA_X86_CPUID_EBX || tests[1].mask!=(1u<<31) ||
            tests[2].group!=1 || tests[3].leaf!=0x24 || !tests[3].at_least) return 893;
        decoder prefetch(cpu.profile,{0x0f,0x0d,8});
        if (prefetch.next(saved) || saved.x86_cpuid(VA_X86_VENDOR_AMD,tests) ||
            tests.size()!=3 || tests[1].group!=1 || tests[1].mask!=(1u<<29) ||
            saved.x86_cpuid(VA_X86_VENDOR_INTEL,tests) || tests.size()!=1 ||
            tests[0].reg!=VA_X86_CPUID_ECX || tests[0].mask!=(1u<<8)) return 893;
        decoder stream(cpu.profile,{0xf0,0x0f,0x0d,8,0xf4});
        instruction sample;
        va_x86_diagnostics d{};
        if (stream.next(sample) || sample.x86_diagnostics(d) ||
            d.lock!=VA_LOCK_FORBIDDEN || d.fault!=VA_FAULT_UD || stream.next(sample) ||
            sample.x86_diagnostics(d,3) || d.fault!=VA_FAULT_GP) return 67;
        if (x86_processor("amd-ryzen-9-3900x",cpu)) return 74;
        va_profile generic{};
        if (defaults(VA_X86,generic)) return 67;
        decoder rsm(generic,{0x0f,0xaa});
        va_x86_privilege_state state{};
        state.in_smm=VA_X86_FALSE;
        if (rsm.next(sample) || sample.x86_diagnostics(d,3,state) || d.fault!=VA_FAULT_UD) return 67;
        decoder division(cpu.profile,{0xf7,0xf3});
        va_x86_detail detail{};
        va_x86_observation observed{};
        if (division.next(sample) || sample.x86_details(detail,cpu.flags) ||
            detail.undefined_flags!=0x8d5 || sample.x86_observe(observed,cpu.flags) ||
            observed.set!=0x10 || observed.cleared!=0xc4 || observed.from_prior!=0x801) return 75;
        va_x86_processor legacy{};
        if (x86_processor("amd-ryzen-9-3900x",legacy,32) || legacy.profile.mode!=32 ||
            legacy.flags!=cpu.flags || legacy.profile.extensions==cpu.profile.extensions ||
            !legacy.profile.extensions_1 || legacy.profile.extensions_1!=cpu.profile.extensions_1)
            return 121;
        decoder enter32(legacy.profile,{0x0f,0x34});
        decoder enter64(cpu.profile,{0x0f,0x34});
        if (enter32.next(sample) || !sample.view().available ||
            enter64.next(sample) || sample.view().available ||
            x86_processor("amd-ryzen-9-3900x",legacy,8)!=VA_PROFILE || legacy.profile.mode!=32)
            return 122;
    }
    {
        va_arm_mops_form f{}, next{};
        va_arm_mops_info info{};
        arm_mops_group group;
        arm_mops_stream stream;
        instruction item;
        bytes code;
        std::size_t n=0;
        while (arm_mops_at(n,item)==VA_OK) {
            if (item.arm_mops_info(info) || arm_mops_from_code(item.view().code,f) ||
                f.code!=info.form.code || item.encode(0,code) || code.size()!=4 ||
                arm_mops_build(item.view().profile,f.code,info.registers,item)) return 350;
            ++n;
        }
        if (n!=132 || defaults(VA_ARM,p) || arm_mops_named("SETGOP",f) ||
            arm_mops_select(VA_ARM_MOPS_SET_TAGS,VA_ARM_MOPS_PROLOGUE,
                            VA_ARM_MOPS_NO_READ,VA_ARM_MOPS_NORMAL,next) ||
            f.code!=next.code || !f.extensions || !f.options) return 351;
        p.options|=f.options;
        p.extensions|=f.extensions;
        const va_arm_mops_registers regs{3,2,VA_ARM_MOPS_NO_SOURCE,0};
        if (arm_mops_sequence(p,f.code,regs,group,0x800) || arm_mops_check_group(group) ||
            arm_mops_make(p,f.code,{group[0].view().operands[0],group[0].view().operands[1]},item) ||
            item.arm_mops_info(info) || !info.writes_tags || info.reads_data || info.writes_data ||
            info.granule!=16 || info.registers.source!=VA_ARM_MOPS_NO_SOURCE) return 352;
        if (arm_mops_encode_group(group,0x1800,code) ||
            code!=bytes{0x43,0,0xdf,0x1d,0x43,0x40,0xdf,0x1d,0x43,0x80,0xdf,0x1d} ||
            arm_mops_decode_group(p,{0x43},group,0,false,&n)!=VA_MORE || n!=11 ||
            group[0].view().origin.ip!=0x800 || arm_mops_decode_group(p,code,group,0x1800)) return 353;
        std::uint64_t ip{};
        std::uint32_t expected{};
        if (arm_mops_scan({group[0],group[1]},false,ip,expected) || ip!=0x1808 ||
            expected!=group[2].view().code) return 357;
        if (stream.advance(group[0]) || stream.finish()!=VA_CONTEXT ||
            stream.advance(group[2])!=VA_CONTEXT || stream.next(ip,next) ||
            ip!=0x1804 || next.code!=group[1].view().code || stream.advance(group[1]) ||
            stream.advance(group[2]) || stream.finish() || stream.next(ip,next)!=VA_END) return 354;
        {
            result placed;
            instruction call;
            if (arm::select(p,"bl",{arm::target(0x3000)},call)) return 531;
            const std::vector<block> inputs={
                {0x3000,{varcha::item::emit(group[0]),varcha::item::emit(group[1]),
                         varcha::item::emit(group[2])}},
                {0x4000,{varcha::item::reference(call,0,9)}}};
            if (assemble(inputs,placed,VA_WIDEN,{{9,0x3000}}) || placed.output.size()!=16 ||
                placed.map[2].group_index!=2) return 532;
            const auto prior=placed.output;
            if (assemble(inputs,placed,VA_WIDEN,{{9,0x3008}})!=VA_CONTEXT ||
                placed.details.statement!=3 || placed.output!=prior) return 533;
        }
        item=group[1];
        group[1].edit().operands[1].value=37;
        if (arm_mops_check_group(group)!=VA_CONTEXT ||
            arm_mops_encode_group(group,0,code)!=VA_CONTEXT || code.size()!=12) return 355;
        group={};
        if (item.arm_mops_info(info) || info.option_b_only!=8 || item.view().bytes[1]!=0x40) return 356;
    }
    {
        va_arm_mte_form f{};
        va_arm_mte_info info{};
        instruction item;
        bytes code;
        std::size_t n=0;
        while (arm_mte_at(n,item)==VA_OK) {
            if (item.arm_mte_info(info) || item.encode(0,code) || code.size()!=4 ||
                arm_mte_from_code(item.view().code,f) || f.code!=info.form.code ||
                f.options!=item.view().profile.options) return 330;
            ++n;
        }
        if (n!=25 || arm_mte_at(n,item)!=VA_END || defaults(VA_ARM,p) ||
            arm_mte_select(VA_ARM_MTE_STZGM,VA_ARM_MTE_NO_OFFSET,f)) return 331;
        operand x{}, mem{};
        x.kind=VA_REG;
        x.value=32;
        p.options|=f.options;
        if (arm_mte_memory(f.code,33,0,mem) || mem.width ||
            arm_mte_make(p,f.code,{x,mem},item) || item.encode(0,code) ||
            code!=bytes{0x20,0,0x20,0xd9} || item.arm_mte_info(info) ||
            !info.privileged || info.gpr_read!=3 || info.gpr_written ||
            info.tags!=VA_ARM_MTE_TAG_STORE_LOW_NIBBLE || info.block!=VA_ARM_MTE_BLOCK_DCZID ||
            info.data_write!=VA_ARM_MTE_DATA_ZERO || info.granules!=VA_ARM_MTE_DYNAMIC ||
            info.written_bytes!=VA_ARM_MTE_DYNAMIC) return 332;
        va_arm_mte_resolved_address resolved{};
        if (item.arm_mte_address(resolved,0x3fff)!=VA_CONTEXT ||
            item.arm_mte_address(resolved,0x3fff,9) || resolved.address!=0x3800 ||
            resolved.granules!=128 || resolved.written_bytes!=2048 || resolved.writeback_reg ||
            item.arm_mte_address(resolved,0,10)!=VA_RANGE || resolved.address!=0x3800) return 332;
        if (arm_mte_make(p,f.code,{x},item)!=VA_OPERAND || item.view().code!=f.code ||
            arm_mte_memory(f.code,33,16,mem)!=VA_OPERAND ||
            arm_mte_select(VA_ARM_MTE_STZGM,VA_ARM_MTE_OFFSET,f)!=VA_OPERAND) return 333;
    }
    {
        va_arm_system name{};
        va_arm_amx effect{};
        va_arm_amx_memory transfer{};
        if (named_profile(VA_ARM,"apple-m1-max",p) ||
            arm_system_register_for(p,53120,true,name) || name.name.len!=9) return 71;
        decoder load(p,{3,0x10,0x20,0});
        instruction item;
        if (load.next(item) || item.arm_amx_effects(effect) || effect.writes!=VA_AMX_X ||
            item.arm_amx_transfer(0x1000,transfer) || transfer.address!=0x1000 ||
            transfer.bytes!=64 || transfer.access!=VA_AMX_LOAD) return 72;
        instruction detached;
        if (item.exact(detached) || detached.view().len || detached.arm_amx_effects(effect) ||
            effect.writes!=VA_AMX_X) return 72;
        detached.edit().operands[0].value=63;
        if (detached.arm_amx_transfer(0x1000,transfer) || transfer.address) return 72;
        detached.edit().operands[0].value=64;
        if (detached.arm_amx_effects(effect)!=VA_OPERAND || effect.writes!=VA_AMX_X) return 72;
    }
    {
        va_arm_pauth_form form{},by_code{};
        va_arm_pauth_info info{};
        va_arm_pauth_hint hint{};
        instruction item;
        bytes code;
        std::size_t n=0;
        while (arm_pauth_at(n,form)==VA_OK) {
            if (arm_pauth_from_code(form.code,by_code) || by_code.options!=form.options ||
                arm_pauth_example(form.code,item) || item.arm_pauth_info(info) ||
                item.encode(item.view().origin.ip,code) || code.size()!=4) return 300;
            ++n;
        }
        if (n!=51 || named_profile(VA_ARM,"a64",p) || arm_pauth_named("ldrab",form,true) ||
            !form.is_load || !form.writeback || form.options!=(UINT64_C(1)<<62)) return 301;
        operand dst{},mem{};
        dst.kind=VA_REG;
        dst.value=63;
        mem.kind=VA_MEM;
        mem.base=64;
        mem.width=64;
        mem.displacement=-4096;
        p.options=form.options;
        if (arm_pauth_make(p,form.code,{dst,mem},item) || item.arm_pauth_info(info) ||
            info.read_bytes!=8 || info.gpr_read!=(UINT32_C(1)<<31) ||
            info.gpr_written!=info.gpr_read || item.encode(0,code) ||
            code!=bytes{0xff,0x0f,0xe0,0xf8}) return 302;
        mem.displacement=1;
        if (arm_pauth_make(p,form.code,{dst,mem},item)!=VA_ALIGNMENT ||
            item.view().code!=form.code) return 303;
        n=0;
        while (arm_pauth_hint_at(n,hint)==VA_OK) {
            if (arm_hint_make(p,hint.selector,item) || item.arm_pauth_info(info) ||
                bool(info.inactive_hint)!=(hint.selector==39)) return 304;
            ++n;
        }
        if (n!=14) return 305;
        for (const auto& raw : {bytes{0,0,0xe0,0xad},bytes{0,0x0c,0x20,0xf8}}) {
            va_arm_load_info access{};
            if (decoder(p,raw).next(item) || item.view().available ||
                item.arm_load_info(access) || !access.constrained || access.gpr_read!=1 ||
                access.gpr_written!=1 || access.read_bytes!=(raw[3]==0xad?32:8) ||
                item.encode(0,code)!=VA_PROFILE || item.view().len!=4 ||
                bytes(item.view().bytes,item.view().bytes+4)!=raw) return 305;
        }
    }
    {
        va_arm_branch64_form branch{};
        if (named_profile(VA_ARM,"a64",p)) return 287;
        std::size_t br_index=0;
        do {
            if (arm_branch64_at(br_index++,branch)) return 288;
        } while (branch.code!=0x54000010);
        p.options|=branch.options;
        instruction consistent;
        operand branch_dest{};
        branch_dest.kind=VA_TARGET;
        branch_dest.value=0x24;
        bytes br_code;
        if (!branch.uses_condition || arm_branch64_make(p,branch.code,{branch_dest},consistent,2) ||
            consistent.encode(0,br_code) || br_code!=bytes{0x32,1,0,0x54}) return 289;
        va_arm_integer_form f{};
        if (named_profile(VA_ARM,"a64",p)) return 223;
        std::size_t n=0;
        while (arm_integer_at(n,f)==VA_OK) ++n;
        if (n!=159 || arm_integer_at(n,f)!=VA_END) return 224;
        instruction item;
        operand x{};
        x.kind=VA_REG;
        x.value=32;
        bytes code;
        if (arm_integer_make(p,0x9a800000,{x,x,x},item,1) || item.encode(0,code) ||
            code!=bytes{0,0x10,0x80,0x9a} ||
            arm_integer_make(p,0x9a800000,{x,x,x},item)!=VA_OPERAND) return 225;
        {
            operand value{},shift{};
            value.kind=shift.kind=VA_IMM;
            value.value=65535;
            shift.value=48;
            if (arm_integer_make(p,0xf2800000,{x,value,shift},item) ||
                item.encode(0,code) || code!=bytes{0xe0,0xff,0xff,0xf2}) return 820;
            shift.value=49;
            if (arm_integer_make(p,0xf2800000,{x,value,shift},item)!=VA_RANGE ||
                item.view().operands[2].value!=48 || item.view().len!=0) return 821;
        }
        p.options=UINT64_C(1)<<44; // FLAGM2
        if (decoder(p,{0x5f,0x4f,0,0xd5}).next(item) || item.view().available ||
            item.view().modifiers!=VA_ARM_SYSTEM_SBZ || item.view().code!=0xd500405f ||
            item.view().len!=4 || item.view().bytes[1]!=0x4f ||
            item.encode(0,code)!=VA_PROFILE) return 225;
        item.edit().available=1;
        if (item.encode(0,code)!=VA_OPERAND || arm_integer_make(p,0xd500405f,{},item) ||
            item.encode(0,code) || code!=bytes{0x5f,0x40,0,0xd5}) return 225;
        p.options=0;
        if (decoder(p,{0x20,0,0xc2,0x9b}).next(item) || item.view().available ||
            item.view().modifiers!=VA_ARM_INTEGER_SBO || item.view().code!=0x9bc07c00 ||
            item.encode(0,code)!=VA_PROFILE) return 225;
        if (decoder(p,{0x78,0x20,0x61,0x1e}).next(item) || item.view().available ||
            item.view().modifiers!=VA_ARM_FP_SBZ || item.view().code!=0x1e602018 ||
            item.encode(0,code)!=VA_PROFILE) return 225;
        item.edit().available=1;
        if (item.encode(0,code)!=VA_OPERAND) return 225;
        for (std::size_t k=0;k<36;++k) {
            if (arm_system64_at(k,item) || item.encode(0,code) || code.size()!=4) return 312;
        }
        if (arm_system64_at(36,item)!=VA_END) return 313;
        {
            auto sys=p;
            if (extension_bit(VA_ARM,"sysinstr128",sys.extensions)) return 313;
            va_arm_system_op op{};
            if (arm_system_op_at(444,op)!=VA_END ||
                arm_system_op_make(sys,0xd5489720,4,item) || item.arm_system_op(op) ||
                op.code!=0xd5489720 || op.arguments!=VA_ARM_SYS_PAIR || !op.nxs ||
                arm_system_op_make(sys,op.code,3,item)!=VA_OPERAND ||
                item.encode(0,code) || code!=bytes{0x24,0x97,0x48,0xd5}) return 313;
        }
        std::uint64_t xs{};
        auto system_profile=p;
        if (extension_bit(VA_ARM,"xs",xs)) return 314;
        system_profile.extensions=xs;
        operand ish{};
        ish.kind=VA_IMM;
        ish.value=10;
        if (arm_system64_make(system_profile,0xd503323f,{ish},item) || item.encode(0,code) ||
            code!=bytes{0x3f,0x3a,3,0xd5}) return 315;
        va_arm_load_info transfer_info{};
        va_arm_resolved_address transfer_address{};
        va_arm_ordered_info ordered{};
        for (std::size_t k=0;k<27;++k) {
            if (arm_ordered_at(k,item) || item.arm_ordered_info(ordered) ||
                ordered.constrained || !ordered.element_bits ||
                item.arm_load_info(transfer_info) || transfer_info.gpr_read!=ordered.gpr_read ||
                transfer_info.gpr_written!=ordered.gpr_written ||
                item.arm_load_address(transfer_address,48) ||
                bool(transfer_address.writeback_reg)!=bool(ordered.writeback)) return 320;
            if (item.view().code==0xd9400800) {
                const auto &a=item.view().operands;
                if (arm_ordered_make(item.view().profile,item.view().code,{a[0],a[1],a[2]},item) ||
                    item.encode(0,code) || code!=bytes{0x40,8,0x41,0xd9} ||
                    !ordered.writeback || ordered.gpr_written!=7) return 321;
            }
        }
        {
            static_assert(sizeof(va_arm_lsui_info)==40);
            va_arm_lsui_info meta{};
            std::uint32_t selected{};
            std::uint64_t extension{};
            if (extension_bit(VA_ARM,"lsui",extension)) return 350;
            for (std::size_t k=0;k<64;++k) {
                if (arm_lsui_at(k,item) || item.arm_lsui_info(meta) || meta.constrained ||
                    meta.extensions!=extension ||
                    arm_lsui_select(meta.operation,meta.order,meta.element_bits,meta.elements,
                                    meta.address,selected) || selected!=item.view().code) return 351;
            }
            if (arm_lsui_at(64,item)!=VA_END ||
                arm_lsui_select(VA_ARM_ATOMIC_LOAD,VA_ARM_RELAXED,128,2,VA_ARM_LSUI_PRE_INDEX,
                                selected) || selected!=0xedc00000) return 352;
            auto profile=p;
            profile.extensions=extension;
            decoder pair(profile,{0xff,0x07,0xe0,0xed});
            if (pair.next(item) || item.arm_lsui_info(meta) || !meta.writeback || !meta.vector ||
                !meta.tagchecked || meta.read_bytes!=32 || meta.written_bytes ||
                meta.gpr_written!=0x80000000 || meta.vector_written!=0x80000002) return 353;
            const auto &a=item.view().operands;
            if (arm_lsui_make(p,selected,{a[0],a[1],a[2]},item)!=VA_PROFILE ||
                arm_lsui_make(profile,selected,{a[0],a[0],a[2]},item)!=VA_OPERAND ||
                arm_lsui_make(profile,selected,{a[0],a[1],a[2]},item,0x400) ||
                item.encode(0x800,code) || code!=bytes{0xff,0x07,0xe0,0xed}) return 354;
        }
        va_arm_rcw_info rcw{};
        for (std::size_t k=0;k<64;++k) {
            if (arm_rcw_at(k,item) || item.arm_rcw_info(rcw) ||
                rcw.extensions!=item.view().profile.extensions ||
                item.arm_load_info(transfer_info) || transfer_info.gpr_read!=rcw.gpr_read ||
                transfer_info.gpr_written!=rcw.gpr_written ||
                transfer_info.read_bytes!=8*rcw.elements ||
                transfer_info.read_bytes!=transfer_info.written_bytes ||
                item.arm_load_address(transfer_address,48) ||
                transfer_address.address!=48 || transfer_address.writeback_reg) return 316;
        }
        std::uint64_t the{},d128{};
        if (extension_bit(VA_ARM,"the",the) || extension_bit(VA_ARM,"d128",d128)) return 317;
        auto pair_profile=p;
        pair_profile.extensions=the|d128;
        if (arm_rcw_registers(pair_profile,0x19e00c00,30,4,31,item) ||
            item.arm_rcw_info(rcw) || rcw.gpr_read!=0xc0000030 || rcw.gpr_written!=0x40000000 ||
            rcw.tagchecked || rcw.order!=VA_ARM_ACQ_REL ||
            item.encode(0,code) || code!=bytes{0xe4,15,0xfe,0x19}) return 318;
        const auto &ops=item.view().operands;
        if (arm_rcw_make(pair_profile,0x19e00c00,{ops[0],ops[1],ops[2],ops[3],ops[4]},item) ||
            arm_rcw_registers(pair_profile,0x19e00c00,31,4,31,item)!=VA_OPERAND ||
            item.encode(0,code) || code!=bytes{0xe4,15,0xfe,0x19}) return 319;
        {
            va_arm_fpatomic_info meta{};
            profile lsfe{};
            std::uint32_t selected{};
            if (defaults(VA_ARM,lsfe) || extension_bit(VA_ARM,"lsfe",lsfe.extensions) ||
                arm_fpatomic_at(119,item) || arm_fpatomic_at(120,item)!=VA_END ||
                item.arm_fpatomic_info(meta) || meta.extensions!=lsfe.extensions) return 340;
            if (arm_fpatomic_select(VA_ARM_FPATOMIC_ADD,VA_ARM_FPATOMIC_F16,
                                     VA_ARM_FPATOMIC_LOAD_ACQUIRE,selected) ||
                arm_fpatomic_registers(lsfe,selected,0,31,2,item) ||
                item.arm_fpatomic_info(meta) || meta.order!=VA_ARM_ACQUIRE ||
                meta.v_written!=0x80000000u || !meta.returns_old ||
                item.encode(4,code) || code!=bytes{0x5f,0,0xa0,0x7c}) return 341;
            const auto &args=item.view().operands;
            if (arm_fpatomic_make(lsfe,selected,{args[0],args[1],args[2]},item,0x1000) ||
                arm_fpatomic_registers(lsfe,selected,0,std::nullopt,2,item)!=VA_OPERAND ||
                arm_fpatomic_registers(lsfe,selected,0,256,2,item)!=VA_OPERAND ||
                item.encode(8,code) || code!=bytes{0x5f,0,0xa0,0x7c}) return 342;
            if (arm_fpatomic_select(VA_ARM_FPATOMIC_MAX_NUM,VA_ARM_FPATOMIC_BF16,
                                     VA_ARM_FPATOMIC_STORE_RELEASE,selected) ||
                arm_fpatomic_registers(lsfe,selected,31,std::nullopt,31,item) ||
                item.arm_fpatomic_info(meta) || meta.returns_old || meta.tagchecked ||
                item.encode(0,code) || code!=bytes{0xff,0xe3,0x7f,0x3c}) return 343;
        }
        va_arm_load_info m{};
        n=0;
        while (arm_load_at(n,item)==VA_OK) {
            if (item.arm_load_info(m) || item.encode(0,code) || code.size()!=4) return 226;
            if (item.view().code==0xf83fd000 && (m.gpr_written!=255 || m.read_bytes!=64)) return 322;
            ++n;
        }
        operand mem{};
        mem.kind=VA_MEM;
        mem.base=66;
        mem.width=64;
        mem.has_target=1;
        mem.value=0x1008;
        if (n!=209 || arm_load_make(p,0x58000000,{x,mem},item,0x1000) ||
            item.encode(0x1004,code) || code!=bytes{0x20,0,0,0x58} ||
            item.arm_load_info(m) || m.read_bytes!=8 || m.gpr_written!=1) return 227;
        va_arm_resolved_address literal{};
        if (item.arm_load_address(literal) || literal.address!=0x1008 ||
            literal.writeback_reg || literal.writeback) return 227;
        va_arm_resolved_address structure{};
        if (decoder(p,{0xff,0x5b,0xff,0x4d}).next(item) || item.arm_load_info(m) ||
            m.read_bytes!=4 || m.gpr_read!=(UINT32_C(1)<<31) || m.gpr_written!=m.gpr_read ||
            item.arm_load_address(structure,12) || structure.address!=12 ||
            structure.writeback_reg!=64 || structure.writeback!=16) return 227;
        if (decoder(p,{0x3f,0x20,0xc0,0x4c}).next(item) ||
            item.arm_load_address(structure,12)!=VA_CONTEXT ||
            item.arm_load_address(structure,12,37) || structure.address!=12 ||
            structure.writeback_reg!=33 || structure.writeback!=49) return 227;
        if (arm_hint_make(p,34,item) || item.encode(0,code) ||
            code!=bytes{0x5f,0x24,0x03,0xd5} || arm_hint_make(p,128,item)!=VA_RANGE) return 230;
    }
    {
        static_assert(VA_SME_FPSR_RESET==(VA_ARM_FPSR_QC|0x9f) && VA_SME_FPMR_RESET==0);
        va_arm_sme_info m{};
        va_arm_sme_change change{};
        instruction item;
        operand tile{}, state{};
        state.kind=VA_IMM;
        state.value=VA_SME_SM | VA_SME_ZA_ENABLED;
        if (named_profile(VA_ARM,"a64-sme2",p) || arm_sme_tile(3,tile) || tile.value!=675 ||
            arm_sme_make(p,VA_SME_SMSTOP,{state},item) || item.arm_sme_info(m) ||
            m.state_written!=3 || item.arm_sme_transition(3,change) || !change.invalidate_za ||
            !change.reset_sve || change.zero_za || change.state) return 221;
        decoder stream(p,{0x40,0x20,0x83,0xa0});
        if (stream.next(item) || item.arm_sme_info(m) || m.za_written!=0x1111 ||
            m.predicate_read!=3 || item.arm_sme_transition(1,change)!=VA_CONTEXT ||
            item.arm_sme_transition(3,change) || change.state!=3) return 222;
    }
    {
        const bytes raw{0x8f,0x7f,0xa5,0xc1};
        va_arm_sme_info_ex details{};
        std::uint64_t half{};
        instruction item;
        if (named_profile(VA_ARM,"a64-sme2",p) ||
            extension_bit(VA_ARM,"sme-f8f16",p.extensions) ||
            option_bit(VA_ARM,"sme-f16f16",half)) return 865;
        decoder stream(p,raw);
        if (stream.next(item) || !item.view().available || item.arm_sme_info_ex(details) ||
            details.info.options!=p.options || details.extensions!=p.extensions) return 866;
        p.options|=half;
        decoder both(p,raw);
        if (both.next(item) || item.arm_sme_info_ex(details) ||
            details.info.options!=p.options || details.extensions) return 867;
    }
    {
        std::uint64_t rev{},lut{};
        std::uint16_t min_svl{};
        va_arm_sme_info_ex details{};
        va_arm_sme_change change{};
        instruction item;
        bytes code;
        operand first{},tile{},w{},offset{};
        w.kind=VA_REG; w.value=15; offset.kind=VA_IMM;
        if (named_profile(VA_ARM,"a64-sme2",p) || extension_bit(VA_ARM,"sme2p3",rev) ||
            extension_bit(VA_ARM,"sme-lutv2",lut) || arm_z(28,first) || arm_sme_tile(7,tile))
            return 237;
        p.extensions=rev;
        if (arm_sme_make(p,0xc0c68600,{first,tile,w,offset},item) ||
            item.arm_sme_info_ex(details) || item.arm_sme_minimum_svl(min_svl) || min_svl!=256 ||
            details.extensions!=(UINT64_C(1)<<34) || details.info.za_written!=0x8080 ||
            item.arm_sme_transition(VA_SME_SM,change)!=VA_CONTEXT ||
            item.encode(4096,code) || code!=bytes{0xfc,0xe6,0xc6,0xc0}) return 238;
        operand table{};
        table.kind=VA_REG; table.value=VA_SME_ZT0;
        offset.value=2;
        if (arm_sme_make(p,0xc04f03e0,{table,offset,first},item)!=VA_PROFILE ||
            item.arm_sme_minimum_svl(min_svl) || min_svl!=256) return 239;
        p.extensions=lut;
        if (arm_sme_make(p,0xc04f03e0,{table,offset,first},item) || item.arm_sme_info_ex(details) ||
            !details.info.zt0_read || !details.info.zt0_written ||
            item.arm_sme_minimum_svl(min_svl) || min_svl!=128 ||
            item.encode(0,code) || code!=bytes{0xfc,0x23,0x4f,0xc0}) return 240;
    }
    {
        va_arm_sme_tile_form f{},queried{};
        instruction sample,built;
        bytes code;
        if (named_profile(VA_ARM,"a64-sme2",p) ||
            arm_sme_tile_select("LdR",0,VA_SME_HORIZONTAL,1,VA_SME_TILE_LOAD,f) ||
            f.code!=0xe1000000u || arm_sme_tile_example(f.code,sample) || sample.view().len ||
            sample.arm_sme_tile_form(queried) || queried.code!=f.code) return 551;
        operand za=sample.view().operands[0],mem=sample.view().operands[3];
        mem.base=45; mem.displacement=12;
        if (arm_sme_make(p,f.code,{za,arm::w(15),arm::immediate(12),mem},built,4096) ||
            built.arm_sme_tile_form(queried) || queried.code!=f.code ||
            built.encode(0,code) || code!=bytes{0xac,0x61,0,0xe1}) return 552;
        if (arm_sme_tile_select("ldr",65536,1,1,1,f)!=VA_OPERAND ||
            arm_sme_tile_select("ldr",0,257,1,1,f)!=VA_OPERAND ||
            arm_sme_tile_select("ldr",0,1,257,1,f)!=VA_OPERAND ||
            arm_sme_tile_select("ldr",0,1,1,257,f)!=VA_OPERAND ||
            arm_sme_tile_example(f.code|1u,built)!=VA_UNSUPPORTED ||
            arm_sme_make(p,f.code,{za,arm::w(15),arm::immediate(0),mem},built)!=VA_OPERAND ||
            built.view().origin.ip!=4096) return 553;
        for (std::size_t k=0;k<110;++k) {
            if (arm_sme_tile_at(k,f) || arm_sme_tile_from_code(f.code,queried) ||
                queried.code!=f.code || arm_sme_tile_example(f.code,sample) ||
                sample.arm_sme_tile_form(queried) || queried.code!=f.code) return 554;
        }
        if (arm_sme_tile_at(110,queried)!=VA_END || queried.code!=f.code) return 555;
    }
    {
        va_arm_sme_array_form f{},queried{};
        operand z1{},z2{};
        instruction built;
        bytes code;
        if (named_profile(VA_ARM,"a64-sme2",p) || arm_z(1,z1) || arm_z(2,z2) ||
            arm_sme_array_select("SmLaLl",32,8,4,VA_SME_ARRAY_VECTOR,f) ||
            f.code!=0xc1300000u || f.slices!=4 || f.left_count!=4 || f.right_count!=1 ||
            f.left_aligned || f.lanes ||
            arm_sme_make(p,f.code,{arm::w(8),arm::immediate(0),z1,z2},built,4096) ||
            built.arm_sme_array_form(queried) || queried.code!=f.code ||
            built.encode(0,code) || code!=bytes{0x20,0,0x32,0xc1}) return 541;
        if (arm_sme_array_select("smlall",65568,8,4,VA_SME_ARRAY_VECTOR,f)!=VA_OPERAND ||
            arm_sme_array_select("smlall",32,8,260,VA_SME_ARRAY_VECTOR,f)!=VA_OPERAND ||
            arm_sme_array_select("smlall",32,8,4,257,f)!=VA_OPERAND ||
            arm_sme_make(p,f.code,{arm::w(8),arm::immediate(1),z1,z2},built)!=VA_ALIGNMENT ||
            built.view().origin.ip!=4096) return 542;
        for (std::size_t k=0;k<328;++k) {
            if (arm_sme_array_at(k,f) || arm_sme_array_from_code(f.code,queried) ||
                queried.code!=f.code) return 543;
            std::string_view name{reinterpret_cast<const char *>(f.name.data),f.name.len};
            if (arm_sme_array_select(name,f.za_bits,f.source_bits,f.vgx,f.shape,queried) ||
                queried.code!=f.code) return 544;
        }
        if (arm_sme_array_at(328,queried)!=VA_END || queried.code!=f.code) return 545;
    }
    {
        va_arm_sme_transfer_form f{},queried{};
        va_arm_sme_info_ex info{};
        operand mem{};
        instruction item;
        bytes code;
        if (named_profile(VA_ARM,"a64-sme2",p) ||
            arm_sme_transfer_select("StNt1D",4,1,VA_SME_TRANSFER_SCALED,f) ||
            f.code!=0xa060e001 || !f.non_temporal || !f.store || f.element_bits!=64 ||
            arm_sme_transfer_memory(f.code,64,0,-32,mem) ||
            arm_sme_transfer_build(p,f.code,28,15,mem,item,4096)) return 521;
        if (arm_sme_transfer_select("StNt1D",260,1,VA_SME_TRANSFER_SCALED,f)!=VA_OPERAND ||
            arm_sme_transfer_memory(f.code,64,0,-31,mem)!=VA_ALIGNMENT ||
            arm_sme_transfer_memory(f.code,64,65536,-32,mem)!=VA_OPERAND ||
            arm_sme_transfer_build(p,f.code,28,271,mem,item)!=VA_OPERAND ||
            arm_sme_transfer_build(p,f.code,30,15,mem,item)!=VA_OPERAND ||
            item.view().origin.ip!=4096 || item.arm_sme_transfer_form(queried) ||
            queried.code!=f.code || item.encode(0,code) ||
            code!=bytes{0xfd,0xff,0x68,0xa0}) return 522;
        if (item.arm_sme_info_ex(info,256) || info.info.vector_read!=0xf0000000u ||
            info.info.transfer_bytes!=128 || info.info.byte_offset!=-1024) return 523;
        for (std::size_t k=0;k<128;++k) {
            if (arm_sme_transfer_at(k,f) || arm_sme_transfer_from_code(f.code,queried) ||
                queried.code!=f.code) return 524;
            std::string_view name{reinterpret_cast<const char *>(f.name.data),f.name.len};
            if (arm_sme_transfer_select(name,f.count,f.stride,f.address,queried) ||
                queried.code!=f.code ||
                arm_sme_transfer_memory(f.code,64,f.address==VA_SME_TRANSFER_INDEX ? 63 : 0,
                                        0,mem) ||
                arm_sme_transfer_build(p,f.code,16,15,mem,item) ||
                item.arm_sme_transfer_form(queried) || queried.code!=f.code ||
                item.encode(0,code) || code.size()!=4) return 525;
        }
        if (arm_sme_transfer_at(128,queried)!=VA_END || queried.code!=f.code) return 526;
    }
    {
        va_arm_sme_outer_form f{},queried{};
        va_arm_sme_info_ex info{};
        instruction item;
        bytes code;
        std::uint64_t mop4{};
        if (named_profile(VA_ARM,"a64-sme2",p) || extension_bit(VA_ARM,"sme-mop4",mop4) ||
            arm_sme_outer_from_code(0x80100200,f) || f.extensions!=mop4) return 270;
        constexpr auto pair=arm_sme_outer_quarter(3,14,30);
        if (arm_sme_outer_make(p,f.code,pair,item)!=VA_PROFILE) return 271;
        p.extensions=mop4;
        if (arm_sme_outer_make(p,f.code,pair,item,4096) || item.arm_sme_info_ex(info) ||
            info.extensions!=mop4 || info.info.za_read!=0x8888 || info.info.state_required!=3 ||
            item.arm_sme_outer_form(queried) || queried.code!=f.code || item.encode(0,code) ||
            code!=bytes{0xc3,3,0x1e,0x80}) return 272;
        if (arm_sme_outer_make(p,f.code,arm_sme_outer_sparse(0,2,7,30,2),item)!=VA_OPERAND ||
            item.view().origin.ip!=4096) return 273;
        for (std::size_t k=0;k<185;++k) {
            if (arm_sme_outer_at(k,f)) return 274;
            p.options=f.options;
            p.extensions=f.extensions;
            auto args=f.layout==VA_SME_OUTER_QUARTER ? pair :
                      f.layout==VA_SME_OUTER_SPARSE ? arm_sme_outer_sparse(0,30,31,31,3) :
                      arm_sme_outer_predicated(0,30,31,7,6);
            args.za=static_cast<std::uint8_t>(f.tile_bits/8-1);
            if (arm_sme_outer_make(p,f.code,args,item) || item.arm_sme_outer_form(queried) ||
                queried.code!=f.code || item.encode(0,code) || code.size()!=4) return 275;
        }
        if (arm_sme_outer_at(185,f)!=VA_END) return 276;
    }
    {
        va_arm_sve_fp_form f{},found{};
        va_arm_sve_info_ex detail{};
        instruction item;
        bytes raw;
        if (named_profile(VA_ARM,"a64-sve2",p) || arm_sve_fp_at(330,f)!=VA_END ||
            arm_sve_fp_from_code(0x650a3c00,f) || f.fields[1]!=VA_SVE_FP_PAIR ||
            f.element_bits[1]!=32 || !f.reads_fpmr) return 412;
        p.options=f.options;
        if (arm_sve_fp_make(p,f.code,{3,30},item,4096) || item.arm_sve_fp_form(found) ||
            found.code!=f.code || item.arm_sve_info_ex(detail) ||
            detail.info.vector_read!=0xc0000008u) return 413;
        instruction prefix;
        va_arm_movprfx_info info{};
        if (arm_movprfx_make(p,{},3,7,prefix,4092) || arm_movprfx_query(prefix,item,info) ||
            info.verdict!=VA_ARM_MOVPRFX_REJECTED || info.violation!=VA_ARM_MOVPRFX_FOLLOWER ||
            arm_movprfx_encode_pair(prefix,item,raw)!=VA_CONTEXT || !raw.empty()) return 413;
        if (arm_sve_fp_make(p,f.code,{3,31},item)!=VA_OPERAND || item.encode(0,raw) ||
            raw!=bytes{0xc3,0x3f,0x0a,0x65}) return 414;
    }
    {
        va_arm_sve_info info{};
        std::uint64_t sve2{};
        if (named_profile(VA_ARM,"a64-sve2",p) || option_bit(VA_ARM,"sve2",sve2)) return 191;
        decoder stream(p,{0x5f,4,0xc3,0x45,0x3e,0xf1,0xf8,0xe4});
        instruction item;
        if (stream.next(item) || !item.view().available || item.arm_sve_info(info) ||
            info.options!=sve2 || info.element_bits[0]!=64 || info.vector_read!=12 ||
            info.vector_written!=0x80000000u || info.address!=VA_SVE_NO_ADDRESS) return 192;
        if (stream.next(item) || item.arm_sve_info(info,128) || info.registers!=4 ||
            info.vector_read!=0xc0000003u || info.footprint!=64 || info.byte_offset!=-512) return 193;
        operand z7{},p5{},z10{};
        if (arm_z(7,z7) || arm_p(5,p5) || arm_z(10,z10) ||
            arm_sve_make(p,VA_SVE_ADD_MERGE,32,{z7,p5,z7,z10},item) ||
            item.arm_sve_info(info) || info.policy!=VA_SVE_MERGE ||
            info.vector_read!=1152 || info.predicate_read!=32) return 194;
        if (arm_sve_make(p,item.view().code,{z7,p5,z10,z10},item)!=VA_OPERAND ||
            item.arm_sve_info(info) || info.vector_written!=128) return 195;
        operand p6{},p15{},p2{},z8{},p9{};
        if (arm_p(6,p6) || arm_p(15,p15) || arm_p(2,p2) ||
            arm_sve_make(p,VA_SVE_BRKB_ZERO,8,{p6,p15,p2},item) ||
            item.arm_sve_info(info) || info.policy!=VA_SVE_ZERO ||
            info.predicate_read!=0x8004 || info.predicate_written!=64) return 195;
        if (arm_z(8,z8) || arm_p(9,p9) ||
            arm_sve_make(p,VA_SVE_CPY_IMM_MERGE_LSL8,16,{z8,p9,arm::signed_immediate(-7)},item) ||
            item.arm_sve_info(info) || info.policy!=VA_SVE_MERGE ||
            info.vector_read!=256 || info.vector_written!=256) return 195;
        decoder gather(p,{0xe6,0x24,0xe8,0xc4});
        if (gather.next(item) || item.arm_sve_info(info,512) || info.footprint ||
            info.address!=VA_SVE_VECTOR_OFFSET || info.extend!=VA_SVE_SXTW ||
            !info.first_fault || !info.signed_load || info.transfer_bytes!=16) return 196;
    }
    {
        const bytes expected{0x3f,0xb8,0x60,4};
        va_arm_sve_info_ex info{};
        operand z31{},z1{};
        instruction item;
        if (named_profile(VA_ARM,"a64-sme2",p) || arm_z(31,z31) || arm_z(1,z1)) return 862;
        decoder stream(p,expected);
        if (stream.next(item) || item.view().available || item.arm_sve_info_ex(info) ||
            info.streaming_options!=p.options ||
            arm_sve_make(p,VA_SVE_FEXPA,16,{z31,z1},item)!=VA_PROFILE) return 863;
        bytes out;
        if (extension_bit(VA_ARM,"ssve-fexpa",p.extensions) ||
            info.streaming_extensions!=p.extensions ||
            arm_sve_make(p,VA_SVE_FEXPA,8,{z31,z1},item)!=VA_OPERAND ||
            arm_sve_make(p,VA_SVE_FEXPA,16,{z31,z1},item) ||
            item.encode(0,out) || out!=expected) return 864;
    }
    {
        static_assert(sizeof(va_arm_movprfx_kind)==4 && sizeof(va_arm_movprfx_info)==4);
        const va_arm_movprfx_kind zero{32,VA_SVE_ZERO,3};
        const bytes expected{0xe4,0x2c,0x90,4,4,0x0d,0x80,4};
        arm_movprfx_pair pair;
        va_arm_movprfx_info info{};
        bytes code;
        if (named_profile(VA_ARM,"a64-sve2",p)) return 789;
        {
            instruction add;
            decoder stream(p,{4,0x0d,0x80,4},0x104);
            if (stream.next(add) || arm_movprfx_prepend(zero,7,add,pair)) return 790;
        }
        if (pair[0].view().origin.ip!=0x100 || pair[1].view().bytes[1]!=0x0d ||
            arm_movprfx_query(pair,info) || info.verdict!=VA_ARM_MOVPRFX_COMPATIBLE ||
            arm_movprfx_encode_pair(pair,code) || code!=expected) return 791;
        if (arm_movprfx_prepend({16,VA_SVE_ZERO,3},1,pair[1],pair)!=VA_CONTEXT ||
            arm_movprfx_make(p,{32,VA_SVE_FILTER,3},4,1,pair[0])!=VA_OPERAND ||
            arm_movprfx_encode_pair(pair,code) || code!=expected) return 792;
        if (arm_movprfx_make(p,{32,VA_SVE_MERGE,2},4,7,pair[0],0x100) ||
            arm_movprfx_query(pair[0],pair[1],info) || info.verdict!=VA_ARM_MOVPRFX_REJECTED ||
            info.violation!=VA_ARM_MOVPRFX_PREDICATE || info.operand!=UINT8_MAX ||
            arm_movprfx_encode_pair(pair,code)!=VA_CONTEXT || code!=expected) return 793;
        if (arm_movprfx_prepend({},7,pair[1],pair) ||
            arm_movprfx_encode_pair(pair[0],pair[1],code) ||
            code!=bytes{0xe4,0xbc,0x20,4,4,0x0d,0x80,4}) return 794;
    }
    {
        va_arm_sve_arithmetic form{};
        va_arm_sve_info info{};
        instruction item;
        std::size_t count=0;
        while (arm_sve_arithmetic_at(count,item)==VA_OK) {
            if (arm_sve_arithmetic_info(item.view().code,form) ||
                item.arm_sve_info(info) || form.policy!=info.policy ||
                form.element_bits!=info.element_bits[0]) return 1030;
            ++count;
        }
        std::uint32_t code{};
        operand dst{},gov{},src{};
        bytes raw;
        if (count!=309 || arm_sve_arithmetic_at(count,item)!=VA_END ||
            named_profile(VA_ARM,"a64-sve",p) || arm_z(7,dst) || arm_p(5,gov) || arm_z(10,src) ||
            arm_sve_arithmetic_select("lsl",32,VA_SVE_ARITH_WIDE,code) ||
            arm_sve_arithmetic_info(code,form) || form.shape!=VA_SVE_ARITH_WIDE ||
            !form.tied || form.policy!=VA_SVE_MERGE ||
            arm_sve_make(p,code,{dst,gov,dst,src},item) || item.encode(0,raw) ||
            raw!=bytes{0x47,0x95,0x9b,4}) return 1031;
        if (arm_sve_make(p,code,{dst,gov,src,src},item)!=VA_OPERAND ||
            arm_sve_arithmetic_at(count,item)!=VA_END ||
            item.encode(0,raw) || raw!=bytes{0x47,0x95,0x9b,4}) return 1032;
    }
    {
        va_arm_sve_perm form{};
        va_arm_sve_info info{};
        instruction item;
        bytes raw;
        std::size_t k=0;
        while (arm_sve_perm_at(k,item)==VA_OK) {
            if (arm_sve_perm_info(item.view().code,form) ||
                item.arm_sve_info(info,form.minimum_vl_bits) ||
                item.encode(4,raw) || raw.size()!=4) return 400;
            ++k;
        }
        std::uint32_t code{};
        operand dst{},a{},b{};
        if (k!=90 || arm_sve_perm_at(k,item)!=VA_END || named_profile(VA_ARM,"a64-sve",p) ||
            arm_sve_perm_select("trn2",128,VA_SVE_PERM_PLAIN,code) ||
            arm_sve_perm_info(code,form) || form.minimum_vl_bits!=256 ||
            !form.alternative_extensions || arm_z(31,dst) || arm_z(4,a) || arm_z(30,b) ||
            arm_sve_make(p,code,{dst,a,b},item)!=VA_PROFILE) return 401;
        p.extensions|=form.alternative_extensions;
        if (arm_sve_make(p,code,{dst,a,b},item) || item.arm_sve_info(info,128)!=VA_OPERAND ||
            item.arm_sve_info(info,256) || item.encode(0,raw) ||
            raw!=bytes{0x9f,0x1c,0xbe,0x05}) return 402;
    }
    {
        va_arm_sve_info_ex info{};
        instruction item;
        operand addr{};
        bytes raw;
        std::size_t k=0;
        while (arm_sve_extra_at(k,item)==VA_OK) {
            if (item.arm_sve_info_ex(info,512) || info.minimum_vl<128 ||
                item.encode(4,raw) || raw.size()!=4) return 386;
            ++k;
        }
        if (k!=144 || arm_sve_extra_at(k,item)!=VA_END) return 387;
        k=0;
        while (arm_sve_unary_at(k,item)==VA_OK) {
            if (item.arm_sve_info_ex(info,256) || item.encode(4,raw) || raw.size()!=4) return 384;
            ++k;
        }
        std::uint32_t unary{};
        if (k!=301 || arm_sve_unary_at(k,item)!=VA_END ||
            arm_sve_unary_select("FABS",64,64,VA_SVE_ZERO,unary) || unary!=0x04cca000) return 385;
        k=0;
        while (arm_sve_transfer_at(k,item)==VA_OK) {
            if (item.arm_sve_info_ex(info,256) || item.encode(4,raw) || raw.size()!=4) return 380;
            ++k;
        }
        if (k!=427 || arm_sve_transfer_at(k,item)!=VA_END || named_profile(VA_ARM,"a64-sve",p)) return 381;
        std::uint32_t code{};
        va_arm_sve_shape shape{0,VA_SVE_VECTOR_OFFSET,64,VA_SVE_SXTW,4,0,0};
        if (arm_sve_transfer_select("prfw",shape,code) || arm_sve_memory(code,61,118,0,addr) ||
            arm_sve_transfer_build(p,code,9,7,addr,item) || item.arm_sve_info_ex(info,512) ||
            info.prefetch!=9 || info.info.vector_read!=1u<<22 || info.info.transfer_bytes ||
            item.encode(0,raw) || raw!=bytes{0xa9,0x5f,0x76,0xc4}) return 382;
        if (arm_sve_transfer_build(p,code,16,7,addr,item)!=VA_RANGE ||
            item.arm_sve_info_ex(info) || info.prefetch!=9) return 383;
    }
    {
        va_arm_sve_info_ex info{};
        instruction item;
        bytes raw;
        std::uint32_t code{};
        std::size_t k=0;
        while (arm_sve_intx_at(k,item)==VA_OK) {
            if (item.arm_sve_info_ex(info) || item.encode(4,raw) || raw.size()!=4) return 408;
            ++k;
        }
        if (k!=441 || arm_sve_intx_at(k,item)!=VA_END || named_profile(VA_ARM,"a64-sve2",p)) return 409;
        operand d{},n{},m{},index{},rotation{};
        index.kind=rotation.kind=VA_IMM;
        index.value=3;
        rotation.value=270;
        if (arm_sve_intx_select("sqrdcmlah",16,16,true,code) ||
            arm_z(3,d) || arm_z(31,n) || arm_z(7,m) ||
            arm_sve_make(p,code,{d,n,m,index,rotation},item) || item.arm_sve_info_ex(info) ||
            info.info.vector_read!=0x80000088u || info.info.vector_written!=8 ||
            item.encode(0,raw) || raw!=bytes{0xe3,0x7f,0xbf,0x44}) return 410;
        rotation.value=45;
        if (arm_sve_make(p,code,{d,n,m,index,rotation},item)!=VA_OPERAND ||
            item.view().code!=code) return 411;
    }
    {
        va_arm_scalar64_info q{};
        instruction item;
        operand target{};
        target.kind=VA_TARGET;
        target.value=0x1020;
        if (defaults(VA_ARM,p) || arm_branch64_make(p,0x94000000,{target},item,-1,0x1000) ||
            item.arm_scalar64_info(q) || !q.has_link || q.link!=0x1004 || q.flow!=VA_CALL ||
            !q.pc_read || !q.pc_relative || q.gpr_written!=0x40000000 ||
            q.implicit_x_written!=q.gpr_written || q.effects.writes) return 461;
        if (decoder(p,{0x20,0,0x82,0x9a}).next(item) || item.arm_scalar64_info(q) ||
            q.condition_known || q.x_read!=6 || q.x_written!=1 || q.effects.read!=4 ||
            item.arm_scalar64_info(q,4) || !q.condition_known || !q.condition_passed ||
            q.x_read!=2 || q.effects.reads!=2 || item.arm_scalar64_info(q,0) ||
            q.condition_passed || q.x_read!=4 || q.effects.reads!=4) return 462;
        if (item.arm_scalar64_info(q,16)!=VA_RANGE || q.x_read!=4) return 463;
        bool passed=false;
        if (arm_condition_holds(0,4,passed) || !passed ||
            arm_condition_holds(16,0,passed)!=VA_RANGE || !passed) return 464;
        if (decoder(p,{0x80,0,0,0x54}).next(item) || item.arm_scalar64_info(q) ||
            q.flow!=VA_CONDITIONAL || item.arm_scalar64_info(q,4) || q.flow!=VA_BRANCH ||
            !q.pc_read || item.arm_scalar64_info(q,0) || q.flow!=VA_NEXT || q.pc_read ||
            !q.pc_relative) return 465;
        if (decoder(p,{0x20,0x5c,0xc2,0x9a}).next(item) || item.arm_scalar64_info(q) ||
            q.w_read!=2 || q.x_read!=4 || q.w_written!=1 || q.x_written) return 465;
        if (decoder(p,{7,0x42,0x3b,0xd5}).next(item) || item.arm_scalar64_info(q) ||
            q.gpr_read || q.x_written!=128 || q.effects.read!=15) return 465;
        if (decoder(p,{0xfd,0x7b,0xc1,0xa8}).next(item) || item.arm_scalar64_info(q) ||
            q.x_read!=0x80000000u || q.x_written!=0xe0000000u || q.implicit_x_written ||
            q.w_read || q.w_written || q.pc_read) return 465; // LDP X29,X30,[SP],#16
        if (decoder(p,{0xe1,0xff,0xff,0x18}).next(item) || item.arm_scalar64_info(q) ||
            !q.pc_read || !q.pc_relative || q.gpr_read || q.w_written!=2 ||
            q.x_written) return 465; // LDR W1,#-4
    }
    {
        va_arm_atomic_info info{};
        std::uint64_t lse{};
        if (named_profile(VA_ARM,"a64-atomics",p) || option_bit(VA_ARM,"lse",lse)) return 81;
        decoder discard(p,{0xff,3,0xe3,0xf8});
        instruction item;
        if (discard.next(item) || !item.view().available || item.arm_atomic_info(info) ||
            info.operation!=VA_ARM_ATOMIC_ADD || info.options!=lse || info.elements!=1 ||
            info.element_bits!=64 || info.conditional_write || info.order!=VA_ARM_ACQ_REL ||
            info.effective_order!=VA_ARM_RELEASE) return 82;
        {
            instruction made;
            std::uint32_t code{};
            const auto &args = item.view().operands;
            if (arm_atomic_select(info.operation,info.order,info.element_bits,info.elements,code) ||
                code!=item.view().code || arm_atomic_make(p,code,{args[0],args[1],args[2]},made,0x400) ||
                made.view().len || made.view().origin.ip!=0x400 || made.arm_atomic_info(info) ||
                info.effective_order!=VA_ARM_RELEASE ||
                arm_atomic_make(p,code,{args[0]},made)!=VA_OPERAND || made.view().code!=code ||
                arm_atomic_at(237,made)!=VA_END || made.view().origin.ip!=0x400) return 480;
            for (std::size_t k=0;k<237;++k) {
                if (arm_atomic_at(k,made) || made.arm_atomic_info(info) || info.constrained ||
                    arm_atomic_select(info.operation,info.order,info.element_bits,info.elements,code) ||
                    code!=made.view().code) return 481;
            }
        }
        decoder load_zero(p,{0x5f,0xfc,0x5f,0x08});
        if (load_zero.next(item) || item.arm_atomic_info(info) ||
            info.effective_order!=VA_ARM_ACQUIRE) return 355;
    }
    {
        instruction item;
        va_x86_padlock_info pk{};
        va_x86_d3now_info op{};
        operand a{},b{};
        if (defaults(VA_ARM,p) || decoder(p,{0x1f,0x20,3,0xd5}).next(item) ||
            item.x86_d3now_info(op)!=VA_UNSUPPORTED) return 138;
        if (defaults(VA_X86,p) || x86::st(1,a) || a.value!=238 || x86::st(8,a)!=VA_OPERAND ||
            x86::select(p,"faddp",{a},item) || item.x87_stack(effect) || effect!=VA_X87_POP ||
            item.x87_condition(fsw) || fsw.c1!=VA_X87_C1_ROUNDING || fsw.written!=VA_X87_C1 ||
            item.encode(0,encoded) || encoded!=bytes{0xde,0xc1}) return 139;
        if (x86::select(p,"faddp",{a},item,VA_X86_FS)!=VA_OPERAND ||
            x86::select(p,"cpuid",{},item) || item.encode(0,encoded) ||
            encoded!=bytes{15,0xa2}) return 139;
        if (x86::mm(1,a) || x86::mm(5,b) ||
            x86::select(p,"pfadd",{a,b},item) || item.x86_d3now_info(op) || op.selector!=0x9e ||
            item.encode(0,encoded) || encoded!=bytes{15,15,0xcd,0x9e}) return 141;
        va_x86_legacy38_info implicit{};
        if (item.x86_legacy38_implicit(implicit)!=VA_UNSUPPORTED ||
            x86::tmm(0,a) || a.kind!=VA_REG || a.value!=261 ||
            x86::tmm(8,a)!=VA_OPERAND || a.value!=261 ||
            x86::gpr(2,32,a) || x86::gpr(3,32,b) ||
            x86::select(p,"encodekey256",{a,b},item) || item.x86_legacy38_implicit(implicit) ||
            implicit.reads_eax || implicit.xmm_reads!=3 || implicit.xmm_writes!=0x7f)
            return 151;
        if (x86::select(p,"xsha256",{},item) || item.x86_padlock_info(pk) ||
            !pk.known_access || pk.operation!=VA_XSHA256 || pk.memory_written!=0x80 ||
            item.encode(0,encoded) || encoded!=bytes{0xf3,15,0xa6,0xd0}) return 142;
    }
    {
        operand rcx{},cr0{},dr2{},rdi{},invalid{};
        instruction item;
        if (defaults(VA_X86,p) || x86::gpr(1,64,rcx) || x86::cr(0,64,cr0) ||
            x86::dr(2,64,dr2) || x86::gpr(7,64,rdi) ||
            x86::select(p,"mov",{rcx,cr0},item) || item.encode(0,encoded) ||
            encoded!=bytes{0x0f,0x20,0xc1}) return 161;
        if (x86::select(p,"mov",{dr2,rdi},item) || item.encode(0,encoded) ||
            encoded!=bytes{0x0f,0x23,0xd7}) return 162;
        if (x86::cr(15,32,invalid) || invalid.value!=284 ||
            x86::dr(15,32,invalid) || invalid.value!=300 ||
            x86::cr(0,8,invalid)!=VA_OPERAND || x86::dr(16,32,invalid)!=VA_OPERAND ||
            x86::dr(32,64,invalid)!=VA_OPERAND ||
            invalid.value!=300) return 163;
        if (x86::dr(31,64,invalid) || invalid.value!=388) return 163;
        decoder reserved(p,{0x0f,0x20,0xc9});
        va_x86_diagnostics d{};
        if (x86::cr(1,64,invalid) || reserved.next(item) || item.view().available ||
            item.view().operands[1].value!=invalid.value || item.x86_diagnostics(d) ||
            !d.invalid_operand || d.fault!=VA_FAULT_UD ||
            x86::select(p,"mov",{rcx,invalid},item)!=VA_PROFILE) return 164;
    }
    {
        operand gs{};
        instruction item;
        if (defaults(VA_X86,p) || x86::segment(6,gs)!=VA_OPERAND || x86::segment(5,gs) ||
            x86::select(p,"pop",{gs},item) || item.encode(0,encoded) ||
            encoded!=bytes{0x0f,0xa9}) return 88;
        decoder enter(p,{0xc8,0x34,0x12,5});
        va_x86_detail fields{};
        if (enter.next(item) || item.x86_details(fields) ||
            fields.immediate!=1 || fields.immediate_len!=2 ||
            fields.immediate2!=3 || fields.immediate2_len!=1) return 89;
    }
    {
        std::uint64_t rtm{},hle{},ace2{},lkgs{},unknown=0x5a5a;
        if (extension_bit(VA_X86,"rtm",rtm) || rtm!=1 ||
            extension_bit(VA_X86,"hle",hle) || hle!=2 ||
            extension_bit(VA_X86,"padlock-ace2",ace2) || ace2!=(UINT64_C(1)<<16) ||
            extension_bit(VA_X86,"unknown",unknown)!=VA_PROFILE || unknown!=0x5a5a ||
            extension_1_bit(VA_X86,"lkgs",lkgs) || lkgs!=1 ||
            extension_1_bit(VA_X86,"rtm",unknown)!=VA_PROFILE ||
            extension_1_bit(VA_ARM,"lkgs",unknown)!=VA_PROFILE || unknown!=0x5a5a ||
            named_profile(VA_X86,"x86-64",p) || (p.extensions&(rtm|hle))!=(rtm|hle))
            return 90;
        const bytes begin{0xc7,0xf8,0xfa,0xff,0xff,0xff};
        const bytes test{0x0f,0x01,0xd6};
        if (p.reserved || !(p.extensions&ace2) || !(p.extensions_1&lkgs)) return 90;
        std::uint64_t ace_v2=0;
        if (extension_2_bit(VA_X86,"ace-2",ace_v2) || ace_v2!=1 || !(p.extensions_2 & ace_v2)) return 90;
        p.extensions_2=UINT64_C(1)<<63;
        if (x86::assembler(p).profile_status()!=VA_PROFILE) return 90;
        p.extensions_2=ace_v2;
        p.extensions_1=lkgs;
        p.reserved=0x8000;
        if (x86::assembler(p).profile_status()!=VA_PROFILE) return 90;
        p.reserved=0;
        p.extensions=UINT64_C(1)<<63;
        if (x86::assembler(p).profile_status()!=VA_PROFILE) return 90;
        p.extensions=ace2;
        va_x86_padlock_info feature{};
        instruction ctr;
        if (x86::select(p,"xcryptctr",{},ctr) || ctr.x86_padlock_info(feature) ||
            feature.extensions!=ace2 || ctr.encode(0,encoded) || encoded!=bytes{0xf3,0x0f,0xa7,0xd8})
            return 90;
        if (ctr.view().profile.extensions_1!=lkgs || ctr.view().profile.extensions_2!=ace_v2) return 90;
        ctr.edit().profile.extensions_1=0;
        if (x86::assembler(p).append(item::emit(ctr))!=VA_PROFILE) return 90;
        ctr.edit().profile.extensions_1=lkgs;
        ctr.edit().profile.reserved=1;
        if (x86::assembler(p).append(item::emit(ctr))!=VA_PROFILE) return 90;
        const std::uint64_t profiles[]{0,hle,rtm,rtm|hle,ace2,rtm|ace2};
        for (auto features:profiles) {
            p.extensions=features;
            p.extensions_1=features&hle ? lkgs : 0;
            decoder txn(p,begin,0x1000),probe(p,test);
            instruction item;
            va_x86_diagnostics d{};
            if (txn.next(item) || item.view().profile.extensions!=features ||
                item.view().profile.extensions_1!=p.extensions_1 ||
                item.view().flow!=VA_CONDITIONAL || item.view().operands[0].kind!=VA_TARGET ||
                item.view().operands[0].value!=0x1000 || item.view().available!=(features&rtm?1:0) ||
                item.x86_diagnostics(d) || d.fault!=(features&rtm?VA_FAULT_UNKNOWN:VA_FAULT_UD))
                return 91;
            if (x86::select(p,"xbegin",{x86::target(0x1000)},item)!=(features&rtm?VA_OK:VA_PROFILE))
                return 92;
            if ((features&rtm) && (item.encode(0x1000,encoded) || encoded!=begin)) return 93;
            if (probe.next(item) || item.view().available!=(features&(rtm|hle)?1:0) ||
                item.view().effects.written!=0x40 || item.view().effects.cleared!=0x895 ||
                x86::select(p,"xtest",{},item)!=(features&(rtm|hle)?VA_OK:VA_PROFILE)) return 94;
            if ((features&(rtm|hle)) && (item.encode(0,encoded) || encoded!=test)) return 95;
        }
    }
    {
        if (named_profile(VA_X86,"x86-32",p)) return 96;
        const bytes wire{0xea,0x12,0x34,0x56,0x78,0x9a,0xbc};
        const auto pointer=x86::immediate(0xbc9a78563412ULL);
        decoder far_jump(p,wire,0x4000);
        instruction item;
        va_x86_detail fields{};
        if (far_jump.next(item) || !item.view().available || item.view().flow!=VA_BRANCH ||
            item.view().operands[0].kind!=VA_IMM || item.view().operands[0].value!=pointer.value ||
            item.view().operands[1].kind!=VA_NONE || item.x86_details(fields) ||
            fields.immediate!=1 || fields.immediate_len!=4 ||
            fields.immediate2!=5 || fields.immediate2_len!=2) return 97;
        if (x86::select(p,"ljmp",{pointer},item) || item.encode(0x8000,encoded) || encoded!=wire ||
            x86::select(p,"ljmp",{x86::target(42)},item)!=VA_OPERAND) return 98;
        item.edit().operands[0].value|=1ULL<<48;
        if (item.encode(0,encoded)!=VA_RANGE || encoded!=wire) return 99;
    }
    {
        if (defaults(VA_X86,p)) return 121;
        x86::vector_info f{},q{};
        std::size_t k=0;
        while (x86::vector_at(k++,f)==VA_OK &&
               std::string_view(reinterpret_cast<const char*>(f.name.data),f.name.len)!="top1pd") {}
        instruction made;
        operand tile{},a{},b{};
        if (x86::tmm(3,tile) || x86::zmm(26,a) || x86::zmm(28,b)) return 122;
        f.options.rounding=VA_EVEX_RZ;
        if (x86::vector_make(p,f,{tile,a,b},made) || x86::vector_query(made,q) ||
            q.source_pair[0]!=a.value || q.source_pair[1]!=a.value+1 ||
            q.mxcsr_read!=0x8040 || q.mxcsr_written || q.options.rounding!=VA_EVEX_RZ) return 123;
        bytes actual;
        if (made.encode(0,actual) || actual!=bytes{0x62,0x92,0x9f,0x70,0x48,0xda}) return 124;
        std::vector<x86::vector_candidate> candidates;
        if (x86::vector_candidates(candidates) || candidates.size()!=3614) return 233;
        operand d{};
        if (x86::ymm(2,d) || x86::ymm(3,a) || x86::ymm(4,b)) return 234;
        x86::vector_options opts{};
        opts.evex.mask=2;
        opts.evex.zeroing=1;
        x86::vector_options recovered{};
        if (x86::select_vector(p,"vaddps",{d,a,b},made,opts) ||
            x86::vector_options_of(made,recovered) || recovered.prefix!=VA_VECTOR_EVEX ||
            recovered.bits!=256 || recovered.evex.mask!=2 || !recovered.evex.zeroing) return 236;
        x86::assembler as(p);
        result res;
        if (as.emit_vector("VADDPS",{d,a,b},opts) || as.emit("ret") || as.assemble(0,res) ||
            res.output!=bytes{0x62,0xf1,0x64,0xaa,0x58,0xd4,0xc3}) return 235;
    }
    {
        instruction made;
        bytes wire;
        std::optional<std::uint8_t> control;
        std::vector<x86::vector_candidate> choices;
        operand a{},b{},c{};
        if (defaults(VA_X86,p) || x86::vector_lookup("vcmptrue_uspd",choices,control) ||
            choices.empty() || !control || *control!=31) return 241;
        if (x86::vector_lookup("bad-alias",choices,control)!=VA_UNSUPPORTED ||
            choices.empty() || !control || *control!=31) return 242;
        if (x86::vector_lookup("vcvtpd2psy",choices,control) || control || choices.empty()) return 243;
        for (const auto &candidate : choices) if (candidate.bits!=256) return 244;
        if (x86::xmm(2,a) || x86::xmm(3,b) || x86::xmm(4,c)) return 245;
        x86::assembler as(p);
        result res;
        if (as.emit_vector("vcmpeq_osps",{a,b,c}) || as.zero_bytes() || as.emit("ret") ||
            as.assemble(0,res) || res.output!=bytes{0xc5,0xe0,0xc2,0xd4,0x10,0xc3} ||
            res.map.size()!=3 || res.map[1].len!=0 || res.map[1].ip!=res.map[2].ip) return 246;
        x86::assembler frame(p);
        if (frame.emit("push",{x86::immediate(0xffff)},VA_X86_STACK16) ||
            frame.emit("popf",{},VA_X86_STACK32)!=VA_PROFILE ||
            frame.emit("popf",{},VA_X86_STACK16) || frame.emit("leave",{},VA_X86_STACK64) ||
            frame.assemble(0,res) || res.output!=bytes{0x66,0x6a,0xff,0x66,0x9d,0xc9}) return 252;
        if (x86::high8(3,a) || x86::high8(4,a)!=VA_OPERAND ||
            x86::select(p,"mov",{a,x86::immediate(0x7f)},made) ||
            made.encode(0,wire) || wire!=bytes{0xb7,0x7f}) return 253;
        if (x86::push_flags(p,64,made) || x86::pop_flags(p,16,made) ||
            x86::push_flags(p,32,made)!=VA_PROFILE || made.encode(0,wire) ||
            wire!=bytes{0x66,0x9d}) return 247;
        if (x86::retf(p,64,made) || made.encode(0,wire) || wire!=bytes{0x48,0xcb} ||
            x86::retf(p,64,made,0) || made.encode(0,wire) || wire!=bytes{0x48,0xca,0,0}) return 248;
        operand m{};
        m.kind=VA_MEM; m.width=32; m.displacement=0x1234;
        if (x86::gpr(0,32,a) || x86::gpr(3,32,b) || x86::mov_moffs(p,m,a,32,made) ||
            made.encode(0,wire) || wire!=bytes{0x67,0xa3,0x34,0x12,0,0}) return 249;
        std::uint64_t bit{};
        {
            operand al{};
            auto legacy=p;
            legacy.mode=32;
            if (x86::gpr(0,8,al) || x86::select(legacy,"add_82",{al,x86::immediate(1)},made) ||
                x86::select(p,"add_82",{al,x86::immediate(1)},made)!=VA_PROFILE ||
                made.encode(0,wire) || wire!=bytes{0x82,0xc0,1}) return 620;
            if (x86::select(p,"test_r1",{al,x86::immediate(1)},made) ||
                made.encode(0,wire) || wire!=bytes{0xf6,0xc8,1}) return 621;
            if (x86::select(p,"sal_r6",{a,x86::immediate(1)},made,VA_X86_EVEX|VA_X86_FULL_IMMEDIATE) ||
                x86::select(p,"test_r1",{al,x86::immediate(1)},made,VA_X86_EVEX)!=VA_OPERAND ||
                made.encode(0,wire) || wire!=bytes{0x62,0xf4,0x7c,0x08,0xc1,0xf0,1}) return 622;
            // EVEX promotes any operation with an APX form, as {evex} does.
            if (x86::select(p,"add",{a,b},made,VA_X86_EVEX) || made.encode(0,wire) ||
                wire!=bytes{0x62,0xf4,0x7c,0x08,0x01,0xd8}) return 623;
        }
        if (x86::select(p,"RESERVEDNOP_0F1F",{a,b},made,VA_X86_REPNE) ||
            x86::select(p,"reservednop_0f1f",{a,a},made)!=VA_OPERAND ||
            x86::select(p,"reservednop",{a,b},made)!=VA_UNSUPPORTED ||
            made.encode(0,wire) || wire!=bytes{0xf2,0xf,0x1f,0xd8}) return 618;
        auto cyrix=p;
        cyrix.mode=32;
        if (extension_1_bit(VA_X86,"cyrix-fpu",cyrix.extensions_1) ||
            x86::select(cyrix,"undoc_d9d7",{},made) ||
            x86::select(cyrix,"undoc",{},made)!=VA_UNSUPPORTED ||
            made.encode(0,wire) || wire!=bytes{0xd9,0xd7}) return 619;
        if (x86::reserved_nop(p,0x1e,a,b,made)!=VA_PROFILE ||
            extension_1_bit(VA_X86,"force-reserved-nop",bit)) return 250;
        p.extensions_1|=bit;
        if (x86::reserved_nop(p,0x1e,a,b,made) || made.encode(0,wire) ||
            wire!=bytes{0xf,0x1e,0xd8}) return 251;
    }
    {
        profile a32{}, t32{};
        if (named_profile(VA_ARM,"a32",a32) || named_profile(VA_ARM,"t32",t32)) return 630;
        instruction made;
        bytes wire;
        operand r0{}, r1{}, lr{}, imm3{};
        r0.kind=VA_REG; r0.value=0;
        r1.kind=VA_REG; r1.value=1;
        lr.kind=VA_REG; lr.value=14;
        imm3.kind=VA_IMM; imm3.value=3;
        if (arm::select(a32,"add",{r0,r1,imm3},made) || made.view().effects.written ||
            made.encode(0x1000,wire) || wire.size()!=4) return 631;
        if (arm::select(t32,"add",{r0,r1,imm3},made) || made.view().effects.written ||
            made.encode(0x1000,wire) || wire.size()!=4) return 632;
        if (arm::select(t32,"adds",{r0,r1,imm3},made) || !made.view().effects.written ||
            made.encode(0x1000,wire) || wire.size()!=2) return 633;
        arm::assembler a(t32);
        result image;
        if (a.emit("add",{r0,r1,imm3}) || a.emit("adds",{r0,r1,imm3}) ||
            a.emit("b.eq",{arm::target(0x1010)},-1,0x1006) ||
            a.assemble(0x1000,image) || image.output.size()!=8) return 634;
        arm::assembler a_arm(a32);
        if (a_arm.emit("movw",{r0,arm::immediate(0x1234)}) ||
            a_arm.emit("bx",{lr}) ||
            a_arm.assemble(0x1000,image) || image.output.size()!=8) return 635;
    }
    {
        profile rp{}, ep{}, lp{}, cp{}, wp{};
        if (named_profile(VA_RISCV, "rv64gc", rp) || named_profile(VA_EVM, "cancun", ep) ||
            named_profile(VA_LUA, "lua54", lp) || named_profile(VA_CPYTHON, "cpython312", cp) ||
            named_profile(VA_WASM, "core", wp)) return 700;
        instruction p0, p1;
        if (riscv::auipc_addi(rp, 0x1000, 10, 0x12345, p0, p1)) return 701;
        std::string_view rn, cn;
        if (riscv::reg_name(1, true, rn) || rn != "ra") return 702;
        if (riscv::csr_name(0x300, cn) || cn != "mstatus") return 703;
        bytes rvb{0x93, 0x00, 0x10, 0x00};
        decoder rd(rp, rvb, 0x1000);
        std::vector<riscv_inst> rrows;
        if (rd.decode_riscv(rrows, 4) || rrows.size() != 1) return 704;
        std::array<std::uint64_t, 4> bits{};
        riscv_inst rr{};
        va_riscv_fields rf{};
        va_riscv_effect re{};
        std::string text;
        if (riscv::to_bits(rrows[0], bits) || riscv::from_bits(bits, rr) ||
            riscv::fields(rrows[0], rf) || !rf.has_rd || riscv::inst_effects(rrows[0], re) ||
            riscv::format(rrows[0], text) || text.empty()) return 705;
        bytes evmb{0x60, 0x04, 0x56, 0x00, 0x5b, 0x00};
        decoder ed(ep, evmb, 0);
        std::vector<evm_inst> erows;
        if (ed.decode_evm(erows, 8) || erows.size() != 5) return 706;
        bytes jd;
        std::vector<va_evm_static_jump> sj;
        va_evm_stack_analysis esa{};
        std::vector<va_evm_block_state> ebs;
        if (evm::build_jumpdests(evmb, jd) || evm::validate_jumps(ep, evmb, sj) ||
            evm::analyze_stack(ep, evmb, esa, ebs) || sj.size() != 1) return 707;
        bytes eofb{0xef, 0x00, 0x01, 0x01, 0x00, 0x04, 0x02, 0x00, 0x01, 0x00, 0x01,
                   0x04, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00};
        evm::eof_parsed eof;
        std::uint32_t ecode{};
        std::size_t edet{};
        if (evm::parse_eof(eofb, eof) || eof.codes.size() != 1 || evm::validate_eof(eofb, ecode, edet)) return 708;
        bytes luab{0x00, 0x00, 0x00, 0x00};
        decoder ld(lp, luab, 0);
        std::vector<lua_inst> lrows;
        if (ld.decode_lua(lrows, 2) || lrows.size() != 1) return 709;
        if (lua::verify(luab, 0) == VA_OK || jit::verify(luab, 0) == VA_OK) return 710;
        bytes pyb{0x97, 0x00, 0x79, 0x00};
        decoder pd(cp, pyb, 0);
        std::vector<cpython_inst> pyrows;
        if (pd.decode_cpython(pyrows, 4) || pyrows.size() != 2) return 711;
        va_python_code pc{};
        pc.profile = cp;
        pc.code = {pyb.data(), pyb.size()};
        va_python_stack_summary pss{};
        std::vector<va_python_stack_entry> pse;
        if (cpython::analyze_stack(pc, 4, pss, pse) || pse.empty()) return 712;
        va_python_pyc_info pinfo{};
        if (cpython::pyc_header(pyb, pinfo) == VA_OK) return 713;
        bytes wb{0x41, 0x2a, 0x0b};
        decoder wd(wp, wb, 0);
        std::vector<wasm_inst> wrows;
        if (wd.decode_wasm(wrows, 4) || wrows.size() != 2) return 714;
        std::array<operand, 5> wops{};
        std::size_t woc{};
        bytes wstore;
        if (wasm::operands(wrows[0], wops, woc, wstore) || woc != 1) return 715;
    }
    {
        profile p{};
        instruction add, item;
        bytes encoded;
    va_power_vector effects{};
    if (named_profile(VA_POWER,"ppc64-vsx",p) ||
        decoder(p,{0xf0,0x22,0x1b,7}).next(add) || add.power_vector_effects(effects) ||
        effects.vsr_read!=(UINT64_C(3)<<34) || !effects.fpscr_written) return 48;
    va_mips_fp fp_masks{};
    va_mips_register mreg{};
    std::uint16_t fpr_id{};
    if (named_profile(VA_MIPS,"micromips32-fp64",p) ||
        mips_fpr(p,2,64,fpr_id) || mips_fp_register(fpr_id,mreg) ||
        mreg.kind!=VA_MIPS_DOUBLE || mreg.index!=2 ||
        decoder(p,{0xc4,0x54,0x30,0x11}).next(add) || add.mips_fp_effects(fp_masks) ||
        fp_masks.fpr_read!=80 || fp_masks.fpr_written!=4) return 59;
    {
        va_mips_fcsr fields{};
        if (add.mips_fcsr_effects(fields) || fields.written!=VA_MIPS_FCSR_CAUSE ||
            fields.rounding!=VA_MIPS_ROUND_CURRENT || (fields.exceptions & VA_MIPS_DIV_ZERO) ||
            !(fields.exceptions & VA_MIPS_OVERFLOW)) return 59;
        instruction alias;
        if (decoder(p,{0x59,0x54,0x3b,0x10}).next(alias) || alias.mips_fcsr_effects(fields) ||
            fields.read!=VA_MIPS_FCSR_FCC || fields.written || fields.conditional) return 59;
        bytes out;
        instruction paired;
        if (decoder(p,{0xc4,0x54,0x30,0x12}).next(paired) || paired.view().available ||
            paired.mips_fcsr_effects(fields) || fields.rounding!=VA_MIPS_ROUND_CURRENT ||
            paired.encode(0,out)!=VA_PROFILE ||
            decoder(p,{0x42,0x54,0x3b,0x10}).next(alias)!=VA_UNSUPPORTED) return 59;
    }
    {
        va_mips_bank bank{};
        std::uint16_t id{};
        std::uint8_t index{};
        instruction material,rebuilt;
        bytes wire;
        if (named_profile(VA_MIPS,"mips32r6",p) ||
            mips_bank_id(VA_MIPS_CP0,4,id) || mips_bank_register(id,bank,index) ||
            index!=4 || bank!=VA_MIPS_CP0 ||
            mips_pc_relative(p,VA_MIPS_ADDIUPC,7,0xf8c,material,0x1004)) return 291;
        const auto &v=material.view();
        if (mips_standard_make(p,v.code,{v.operands[0],v.operands[1]},rebuilt,0x1004) ||
            rebuilt.encode(0x1008,wire) || wire!=bytes{0xe1,0xff,0xe7,0xec} ||
            mips_pc_relative(p,VA_MIPS_ADDIUPC,7,1,rebuilt)!=VA_ALIGNMENT ||
            rebuilt.view().code!=VA_MIPS_ADDIUPC) return 292;
        va_mips_standard_access scalar{};
        if (rebuilt.mips_standard_effects(scalar) || scalar.gpr_read ||
            scalar.gpr_written!=128 || scalar.memory_bits ||
            rebuilt.mips_micro_effects(scalar)!=VA_UNSUPPORTED) return 292;
        va_mips_micro_access micro{};
        if (named_profile(VA_MIPS,"micromips64r6",p) ||
            mips_micro_multiple(p,0x2000f000,0x80030000,6,-12,material)) return 310;
        const auto &list=material.view();
        if (mips_micro_make(p,list.code,{list.operands[0],list.operands[1]},rebuilt) ||
            rebuilt.mips_micro_effects(micro) || !micro.memory_written || micro.memory_read ||
            micro.gpr_read!=0x80030040 || micro.gpr_written || micro.count!=3 ||
            micro.memory_bits!=192 || micro.element_bits!=64 ||
            rebuilt.encode(0,wire) || wire!=bytes{0x46,0x22,0xf4,0xff} ||
            mips_micro_multiple(p,list.code,3,6,0,rebuilt)!=VA_OPERAND ||
            rebuilt.view().code!=list.code) return 311;
    }
    {
        va_mips16_form_info catalog{};
        va_mips16_access access{};
        instruction made,head,slot;
        bytes code;
        operand r{},imm{},address{};
        r.kind=VA_REG; r.value=2;
        imm.kind=VA_IMM; imm.value=0x1234;
        address.kind=VA_TARGET; address.value=0x1008;
        if (named_profile(VA_MIPS,"mips16",p) || mips16_form_at(0,catalog) ||
            catalog.code!=VA_MIPS16_ADDIU_SP || mips16_form_at(66,catalog)!=VA_END ||
            mips16_make(p,VA_MIPS16_LI|VA_MIPS16_EXTEND,{r,imm},made) ||
            made.encode(0,code) || code!=bytes{0x22,0xf2,0x14,0x6a}) return 241;
        if (mips16_stack(p,{0x30,0xc0ff00c0,128,0},true,true,made) ||
            made.mips16_effects(access) || !access.has_frame || access.transfers[0].reg!=31 ||
            access.transfers[0].offset!=124 || access.transfer_count!=12 ||
            access.memory_read!=48 || access.stack_adjustment!=128) return 242;
        if (mips16_branch(p,0,VA_MIPS16_T_ZERO,0,false,made) ||
            made.mips16_effects(access) || access.gpr_read!=(1u<<24) ||
            mips16_register_jump(p,2,true,true,made) || made.mips16_effects(access) ||
            !access.has_link || access.link!=3 || !access.mode_from_register) return 243;
        if (mips16_jump(p,0x2000,true,made,0x1000) ||
            mips16_with_slot(made,VA_MIPS16_ADDIU_PC,{r,address},head,slot) ||
            head.view().len || slot.view().len || head.mips16_effects(access) ||
            !access.exchange || access.link!=0x1007 || slot.mips16_effects(access) ||
            !access.has_slot_origin || access.slot_origin!=0x1000) return 244;
        result pair;
        if (assemble({{0x1004,{item::emit(head),item::emit(slot)}}},pair) ||
            pair.output!=bytes{0,0x1c,0,8,1,0x0a} || pair.map[0].group_len!=2 ||
            pair.map[1].source_len ||
            mips16_with_slot(made,VA_MIPS16_ADDIU_PC,{r,address},head,head)!=VA_ARGUMENT ||
            mips16_make(p,VA_MIPS16_LI,{r,imm},made)!=VA_RANGE ||
            made.view().code!=VA_MIPS16_JALX) return 245;
    }
    {
        profile mt{};
        va_mips16e2_form_info form{};
        va_mips16e2_detail detail{};
        va_mips16_access access{};
        instruction made;
        bytes code;
        if (named_profile(VA_MIPS,"mips16e2",p) || named_profile(VA_MIPS,"mips16e2-mt",mt)) return 246;
        std::size_t count=0;
        while (mips16e2_form_at(count,form)==VA_OK) {
            if (mips16e2_example(form.requires_mt?mt:p,form.code,made) ||
                made.view().len || made.view().advance!=4 || made.mips16e2_effects(detail) ||
                made.mips16_effects(access) || made.encode(0,code) || code.size()!=4) return 247;
            ++count;
        }
        operand dst{},source{};
        dst.kind=source.kind=VA_REG;
        dst.value=2; source.value=3;
        if (count!=50 || mips16_make(p,VA_MIPS16E2_MOVTN,{dst,source},made) ||
            made.mips16e2_effects(detail) || detail.condition!=VA_MIPS16E2_NONZERO ||
            detail.condition_register!=24 || detail.conditional_gpr!=4 ||
            made.mips16_effects(access) || access.gpr_read!=((1u<<24)|8)) return 248;
        if (mips16_make(p,VA_MIPS16E2_DMT_REG,{dst},made)!=VA_UNSUPPORTED ||
            made.view().code!=VA_MIPS16E2_MOVTN ||
            mips16_make(mt,VA_MIPS16E2_DMT_REG,{dst},made) || made.mips16e2_effects(detail) ||
            detail.control!=VA_MIPS16E2_UPDATE_CP0 || detail.register_id!=1 || detail.select!=1 ||
            made.encode(2,code) || code!=bytes{0x22,0xf0,0x41,0x67}) return 249;
    }
    {
        instruction item;
        va_power_vle_context transfer{};
        formatted printed;
        if (named_profile(VA_POWER,"vle",p) ||
            varcha::power::vle_branch(p,0x1000,0x1006,VA_POWER_VLE_LONG,VA_POWER_VLE_COUNTER_ZERO,0,true,item) ||
            item.render(printed) || printed.text!="e_bdzl 0x1006" || item.view().flow!=VA_CALL ||
            item.power_vle_context(transfer)!=VA_UNSUPPORTED) return 210;
        if (varcha::power::vle_branch(p,0,256,VA_POWER_VLE_SHORT,VA_POWER_VLE_ALWAYS,0,false,item)!=VA_RANGE ||
            item.encode(0x1002,encoded) || encoded!=bytes{0x7a,0x30,0,5}) return 211;
        if (decoder(p,{0x18,0xe1,0x11,0}).next(item) || item.power_vle_context(transfer) ||
            transfer.group!=VA_POWER_VLE_MCSRR || transfer.load ||
            varcha::power::vle_make(p,0,item.view().code,{item.view().operands[0]},item) ||
            item.power_vle_context(transfer) || transfer.load || item.view().len ||
            item.view().operands[0].width!=64) return 212;
        if (varcha::power::vle_make(p,0,item.view().code,{},item)!=VA_OPERAND ||
            item.encode(0,encoded) || encoded!=bytes{0x18,0xe1,0x11,0}) return 213;
    }
    {
        instruction item;
        va_power_atomic_info atomic{};
        va_power_mma_info mma{};
        va_power_vector vector{};
        va_power_integer integer{};
        const varcha::power::masks mask{9,2,0,0};
        {
            std::uint32_t code=0;
            va_power_system_info detail{};
            varcha::power::spr s{};
            if (named_profile(VA_POWER,"power10",p) ||
                varcha::power::system_at(41,item) || varcha::power::system_at(42,item)!=VA_END ||
                varcha::power::system_select("rfscv",code) ||
                varcha::power::system_make(p,0,code,{},item) ||
                item.power_system_info(detail) || detail.privilege!=VA_POWER_SUPERVISOR ||
                detail.special_read!=(VA_POWER_MSR|VA_POWER_CTR|VA_POWER_LR) ||
                item.encode(0,encoded) || encoded!=bytes{0x4c,0,0,0xa4}) return 240;
            if (varcha::power::spr_at(123,s) || varcha::power::spr_at(124,s)!=VA_END ||
                varcha::power::spr_query(136,s) || s.write_privilege ||
                varcha::power::spr_select("tar",false,s) || s.number!=815 ||
                varcha::power::spr_make(p,0,s.number,false,4,item) ||
                item.power_system_info(detail) || detail.spr!=815 || !detail.spr_read ||
                detail.special_read!=VA_POWER_TAR ||
                item.encode(0,encoded) || encoded!=bytes{0x7c,0x8f,0xca,0xa6}) return 241;
        }
        {
            operand dst{},a{},b{};
            dst.kind=a.kind=b.kind=VA_REG;
            dst.value=99; a.value=103; b.value=105;
            std::uint32_t code=0;
            va_power_extended_info detail{};
            if (named_profile(VA_POWER,"power9",p) ||
                varcha::power::extended_at(155,item) || varcha::power::extended_at(156,item)!=VA_END ||
                varcha::power::extended_select("XSMADDQPO",code) ||
                varcha::power::extended_make(p,0,code,{dst,a,b},item) ||
                item.power_extended_info(detail) || !detail.round_to_odd ||
                detail.family!=VA_POWER_BINARY_QUAD || detail.vsr_read!=(UINT64_C(0x288)<<32) ||
                item.encode(0,encoded) || encoded!=bytes{0xfc,0x67,0x4b,0x09}) return 208;
            if (decoder(p,{0x44,0,0,1}).next(item) || item.power_extended_info(detail) ||
                detail.special_written!=(VA_POWER_CTR|VA_POWER_LR|VA_POWER_MSR) ||
                detail.ctr_undefined!=0x783f0000) return 209;
        }
        {
            static_assert(sizeof(va_power_branch_info)==16);
            va_power_branch_info detail{};
            operand dst{},memory{};
            dst.kind=VA_REG; dst.value=4;
            memory.kind=VA_MEM; memory.width=64; memory.base=32;
            memory.has_target=1; memory.value=0x1020;
            std::uint32_t code=0;
            if (named_profile(VA_POWER,"power10",p) ||
                varcha::power::classic_at(75,item) || varcha::power::classic_at(76,item)!=VA_END ||
                varcha::power::classic_select("PLD",true,code) ||
                varcha::power::classic_make(p,0x1000,code,{dst,memory},item) ||
                item.power_branch_info(detail)!=VA_UNSUPPORTED ||
                varcha::power::classic_make(p,60,code,{dst,memory},item)!=VA_ALIGNMENT ||
                item.encode(0x1010,encoded) || encoded!=bytes{4,0x10,0,0,0xe4,0x80,0,16}) return 386;
            if (decoder(p,{0x4e,0x80,8,0x20}).next(item) || item.power_branch_info(detail) ||
                detail.destination!=VA_POWER_BRANCH_LR || detail.bh!=1 || detail.return_hint ||
                detail.reserved_hint || detail.link) return 387;
        }
        {
            operand dst{},target{};
            dst.kind=VA_REG; dst.value=3;
            target.kind=VA_TARGET; target.value=0x1004;
            std::uint32_t code=0;
            va_power_alu_info detail{};
            if (named_profile(VA_POWER,"power9",p) ||
                varcha::power::alu_at(179,item) || varcha::power::alu_at(180,item)!=VA_END ||
                varcha::power::alu_select("ADDPCIS",code) ||
                varcha::power::alu_make(p,0x1000,code,{dst,target},item) ||
                item.power_alu_info(detail) || detail.record || detail.xer_read || detail.xer_written ||
                varcha::power::alu_make(p,0x1004,code,{dst,target},item)!=VA_ALIGNMENT ||
                item.encode(0x11000,encoded) || encoded!=bytes{0x4c,0x7f,0xff,0xc5}) return 207;
        }
        if (named_profile(VA_POWER,"power10",p) ||
            varcha::power::ger(p,0,VA_POWER_XVF64GER,3,60,33,item,&mask) ||
            item.power_mma_info(mma) || mma.is_move || mma.operation!=VA_POWER_XVF64GER ||
            !mma.masked || mma.masks.y!=2 || mma.masks.has_products ||
            mma.rank!=1 || mma.columns!=2 || !mma.floating_point || mma.acc_written!=8 ||
            mma.vsr_read!=((UINT64_C(3)<<60)|(UINT64_C(1)<<33))) return 201;
        if (item.power_vector_effects(vector) || vector.vsr_read!=mma.vsr_read ||
            !vector.fpscr_written || item.power_atomic_info(atomic)!=VA_UNSUPPORTED ||
            varcha::power::ger(p,60,VA_POWER_XVF64GER,3,60,33,item,&mask)!=VA_ALIGNMENT ||
            item.encode(0,encoded) || encoded!=bytes{7,0x90,0,0x98,0xed,0x9c,9,0xde}) return 202;
        formatted printed;
        if (item.render(printed) || printed.text!="pmxvf64ger acc3, vs60, vs33, 9, 2" ||
            varcha::power::move_acc(p,0,VA_POWER_XXMFACC,3,item) ||
            item.power_mma_info(mma) || !mma.is_move || mma.acc_undefined!=8 ||
            mma.vsr_written!=0xf000 || mma.vsr_undefined) return 203;
        if (varcha::power::atomic(p,0,VA_POWER_LDAT,31,4,VA_POWER_ATOMIC_DECREMENT_BOUNDED,item) ||
            item.power_atomic_info(atomic) || atomic.read_offset!=-8 || atomic.read_bytes!=16 ||
            atomic.write_bytes!=8 || !atomic.returns_value || atomic.fc!=28 ||
            item.power_integer_effects(integer) || integer.gpr_read!=16 ||
            item.encode(0,encoded) || encoded!=bytes{0x7f,0xe4,0xe4,0xcc}) return 204;
        if (decoder(p,{0x7c,0x64,0xc5,0x8c}).next(item) || item.power_atomic_info(atomic) ||
            atomic.function!=VA_POWER_ATOMIC_STORE_TWIN || atomic.fc!=24 ||
            atomic.returns_value || atomic.write_bytes!=8) return 205;
    }
        va_power_integer integer{};
        if (defaults(VA_POWER,p) || decoder(p,{0x7c,0x64,0x28,0x2e}).next(item) ||
            item.power_integer_effects(integer) || integer.gpr_read!=48 ||
            integer.gpr_written!=8 ) return 140;
        /* ABI 10: MIPS and Power Inst/select/decode_state/assembler. */
        {
            profile mp{}, pp{}, out_p{};
            if (named_profile(VA_MIPS, "mips32r2", mp) || named_profile(VA_POWER, "power10", pp)) return 800;
            bytes mb{0x00, 0x00, 0x00, 0x08, 0x01, 0x00, 0x42, 0x24};
            decoder md(mp, mb, 0x1000);
            mips_inst m0{}, m1{}, mround{};
            std::size_t mneed = 0;
            if (md.decode_mips_state(m0, &mneed) || md.decode_mips_state(m1, &mneed)) return 801;
            mips_header mh{};
            std::array<std::uint64_t, 4> bits{};
            std::string text;
            bytes enc;
            if (mips::header(m1, mh) || !mh.mips_state_a || mips::profile_of(m1, out_p) ||
                out_p.target != VA_MIPS || mips::to_bits(m1, bits) || mips::from_bits(bits, mround) ||
                mips::format(m1, text) || text.empty() || mips::encode(m1, 0x1004, enc) || enc.size() != 4) return 802;
            operand r2{}, r3{}, imm{};
            r2.kind = VA_REG; r2.value = 2;
            r3.kind = VA_REG; r3.value = 3;
            imm.kind = VA_SIGNED; imm.value = 1;
            instruction sel;
            mips_inst mpacked{};
            if (mips::select(mp, 0x1000, "addiu", {r2, r3, imm}, sel) || mips::pack(sel, mpacked)) return 803;
            bytes pb{0x60, 0x00, 0x00, 0x00};
            decoder pd(pp, pb, 0);
            std::vector<power_inst> prows;
            power_header ph{};
            power_inst pround{}, ppacked{};
            if (pd.decode_power(prows, 2) || prows.size() != 1 || power::header(prows[0], ph) ||
                ph.power_len != 4 || power::to_bits(prows[0], bits) || power::from_bits(bits, pround) ||
                power::format(prows[0], text) || text.empty() || power::encode(prows[0], 0, enc) ||
                enc != pb || power::select(pp, 0, "nop", {}, sel) || power::pack(sel, ppacked)) return 804;
            profile xp{};
            bytes xb{0x14, 0x81, 0x14, 0x1d};
            std::vector<power_inst> xrows;
            if (named_profile(VA_POWER, "ppc64-vmx128", xp) || decoder(xp, xb, 0x1000).decode_power(xrows, 2) ||
                xrows.size() != 1 || power::format(xrows[0], text) || text != "vaddfp128 v100, v65, v34" ||
                power::encode(xrows[0], 0x1000, enc) || enc != xb) return 805;
        }
        /* Overloaded decode_records / varcha::pack parity across all 10 targets. */
        {
            auto check_overloads = [](profile prof, const bytes &code, auto &recs, auto &packed) -> bool {
                decoder d(prof, code, 0x1000);
                if (d.decode_records(recs, 4) || recs.empty()) return false;
                instruction inst;
                return !decoder(prof, code, 0x1000).next(inst) && !varcha::pack(inst, packed) && !inst.pack(packed);
            };
            profile px{}, pa{}, pm{}, pp{}, pc{}, pe{}, pl{}, py{}, pw{}, pr{};
            if (defaults(VA_X86, px) || defaults(VA_ARM, pa) || named_profile(VA_MIPS, "mips32r2", pm) ||
                named_profile(VA_POWER, "power10", pp) || defaults(VA_CIL, pc) || defaults(VA_EVM, pe) ||
                defaults(VA_LUA, pl) || named_profile(VA_CPYTHON, "cpython312", py) ||
                defaults(VA_WASM, pw) || named_profile(VA_RISCV, "rv64gc", pr)) return 810;
            std::vector<x86_inst> rx; x86_inst px_rec{};
            std::vector<arm_inst> ra; arm_inst pa_rec{};
            std::vector<mips_inst> rm; mips_inst pm_rec{};
            std::vector<power_inst> rp; power_inst pp_rec{};
            std::vector<cil_inst> rc; cil_inst pc_rec{};
            std::vector<evm_inst> re; evm_inst pe_rec{};
            std::vector<lua_inst> rl; lua_inst pl_rec{};
            std::vector<cpython_inst> ry; cpython_inst py_rec{};
            std::vector<wasm_inst> rw; wasm_inst pw_rec{};
            std::vector<riscv_inst> rr; riscv_inst pr_rec{};
            if (!check_overloads(px, {0x90}, rx, px_rec) ||
                !check_overloads(pa, {0x1f, 0x20, 0x03, 0xd5}, ra, pa_rec) ||
                !check_overloads(pm, {0x00, 0x00, 0x00, 0x00}, rm, pm_rec) ||
                !check_overloads(pp, {0x60, 0x00, 0x00, 0x00}, rp, pp_rec) ||
                !check_overloads(pc, {0x00}, rc, pc_rec) ||
                !check_overloads(pe, {0x00}, re, pe_rec) ||
                !check_overloads(pl, {0x00, 0x00, 0x00, 0x00}, rl, pl_rec) ||
                !check_overloads(py, {0x09, 0x00}, ry, py_rec) ||
                !check_overloads(pw, {0x01}, rw, pw_rec) ||
                !check_overloads(pr, {0x13, 0x00, 0x00, 0x00}, rr, pr_rec)) return 811;
        }
    }
    std::cout << "Varcha C++17 passed\n";
}
