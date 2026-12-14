#include <varcha.hpp>
#include <iostream>
#include <cstring>
#include "parity.h"
using namespace varcha;
int main(int argc, char **argv) {
    static_assert(VA_ABI_VERSION==4 && sizeof(profile)==40 && offsetof(profile,extensions)==16 &&
                  offsetof(profile,extensions_hi)==24 && offsetof(profile,extensions_2)==32);
    if (!compatible_abi()) return 1;
    profile p{};
    if (defaults(VA_X86,p)) return 1;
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
            extension_hi_bit(VA_ARM,"cdecp7",mainline.extensions_hi) ||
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
    }
    result far_result;
    if (assemble({{0,{item::reference(branch,0,42)}}},far_result,VA_ALLOW_INDIRECT,
                 {{42,0x1122334455667788ULL}})) return 9;
    if (far_result.output.size()!=14 || far_result.records.size()!=4 ||
        far_result.records[3].kind!=VA_FIELD_ABSOLUTE ||
        far_result.records[3].label!=42 || far_result.records[3].offset!=6) return 10;
    {
        if (named_profile(VA_POWER,"ppc64",p)) return 153;
        decoder inputs(p,{0x40,0x1f,0,0},0);
        instruction bc;
        if (inputs.next(bc) ||
            assemble({{0,{item::reference(bc,2,7)}}},moved,VA_DIRECT,{{7,0x8000}})) return 154;
        if (moved.output!=bytes{0x40,0x1f,0,8,0x48,0,0,8,0x48,0,0x7f,0xf8} ||
            moved.records.size()!=6 || moved.records[0].expansion!=VA_COUNTED_DIRECT ||
            moved.records[1].target!=8 || moved.records[3].target!=12 ||
            moved.records[5].target!=0x8000 || moved.records[5].label!=7) return 155;
    }
    if (named_profile(VA_MIPS, "mips32r2", p)!=VA_OK || p.mode!=32) return 11;
    std::uint64_t big_endian=0;
    if (option_bit(VA_MIPS, "big-endian", big_endian)!=VA_OK || !big_endian) return 12;
    p.options |= big_endian;
    decoder fp(p,{0x46,0x05,0x18,0x40},0);
    instruction add;
    if (fp.next(add) || add.format(text) || text!="add.s $f1, $f3, $f5") return 13;
    if (named_profile(VA_MIPS, "unknown", p)!=VA_PROFILE || p.options!=big_endian) return 14;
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
    if (named_profile(VA_ARM, "t32", p)) return 15;
    {
        decoder inputs(p,{0x03,0xb1},0);
        instruction cbz;
        if (inputs.next(cbz) ||
            assemble({{0,{item::reference(cbz,1,7)}}},moved,VA_DIRECT,{{7,0x200000}})) return 151;
        if (moved.output!=bytes{0x0b,0xb9,0xff,0xf1,0xfd,0xbf} || moved.records.size()!=4 ||
            moved.records[0].expansion!=VA_CONDITIONAL_DIRECT ||
            moved.records[1].target!=6 || moved.records[1].has_label ||
            moved.records[3].target!=0x200000 || moved.records[3].label!=7) return 152;
    }
    decoder thumb(p,{0x14,0xbf,8,0x46,0x41,0xf2,0x34,0x23},0x100);
    block group{0x200,{}};
    for (const auto &i:thumb) group.items.push_back(item::emit(i));
    if (assemble({group},moved) || moved.map.size()!=3 || moved.map[2].group_len!=3 ||
        moved.map[2].group_index!=2 || moved.output.size()!=8) return 16;
    va_simd_operator op{};
    if (wasm_simd(0xae,op) || op.inputs[0]!=VA_V128 || op.result!=VA_V128) return 17;
    if (named_profile(VA_POWER,"ppc64",p)) return 18;
    decoder power(p,{0xff,0xe0,0x28,0x2a},0);
    va_power_fp details{};
    if (power.next(add) || add.power_fp_effects(details) || details.fpr_read!=33 ||
        details.fpr_written!=(1u<<31)) return 19;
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
    if (named_profile(VA_CPYTHON, "cpython312", p)) return 24;
    python_code original{p,{9,0,121,0},{0x80,1,1,0},{0x81,1},10};
    python_metadata meta;
    if (original.read(meta) || meta.instructions!=2 || meta.handlers.size()!=1 ||
        meta.positions.size()!=1 || meta.positions[0].line!=10 || meta.positions[0].end!=4) return 25;
    python_code updated;
    if (original.remap({9,0,9,0,121,0},{{0,0},{2,4},{4,6}},updated) ||
        updated.read(meta) || meta.instructions!=3 || meta.handlers.at(0).target!=4 ||
        meta.positions.at(0).end!=6) return 26;
    {
        python_code loop{p,{93,0,0,0,4,0,121,0},{},{0x83,1},10};
        if (loop.splice(4,4,{9,0},loop) || loop.code!=bytes{93,1,0,0,9,0,4,0,121,0} ||
            loop.read(meta) || meta.positions.size()!=3 || meta.positions[1].line!=-1 ||
            loop.splice(6,8,{9,0},loop)!=VA_INVALID || loop.code.at(6)!=4) return 26;
    }
    if (original.remap(updated.code,{{0,0},{4,6}},updated)!=VA_CONTEXT ||
        updated.code.size()!=6) return 27;
    {
        instruction branch,lookup,cmp;
        bytes wire;
        std::string spelling;
        va_python_stack io{};
        if (python_make(p,140,VA_PYTHON_TARGET,4096,branch) ||
            branch.format(spelling) || spelling!="JUMP_BACKWARD 0x1000" ||
            python_make(p,140,VA_PYTHON_TARGET,1,branch)!=VA_ALIGNMENT ||
            branch.encode(8192,wire) || wire!=bytes{144,8,140,2} ||
            python_compare(p,VA_PYTHON_EQ,cmp) || cmp.encode(0,wire) || wire!=bytes{107,40,0,0} ||
            python_load_attr(p,256,true,VA_PYTHON_EXPLICIT_SUPER,lookup) ||
            lookup.view().opcode_offset!=2 || lookup.encode(0,wire) || wire!=bytes{144,4,141,3,0,0} ||
            python_stack_io(p,93,0,1,io) || io.pop!=0 || io.push!=1) return 165;
        operand predicate{};
        predicate.kind=VA_IMM;
        predicate.value=2;
        va_python_operands shape{};
        va_python_window window{};
        if (python_select(p,"COMPARE_OP",{predicate},cmp) || cmp.encode(0,wire) ||
            wire!=bytes{107,40,0,0} || python_operand_spec(p,107,shape) ||
            shape.kind!=VA_PYTHON_IMMEDIATE || !shape.comparison_mask ||
            python_select(p,"COMPARE_OP",{predicate,predicate},cmp)!=VA_OPERAND ||
            cmp.view().operands[1].value!=8 || python_compiler_window(p,120,7,window) ||
            window.inputs!=7 || window.outputs!=8) return 165;
        if (decoder(p,{144,0,124,3},12).next(lookup) || python_canonical(lookup,lookup) ||
            lookup.view().len || lookup.view().origin.ip!=12 || lookup.encode(12,wire) ||
            wire!=bytes{124,3}) return 165;
        python_code reduced{p,{9,0,9,0,121,0},{},{0xe8,0,0xe8,20,0xe8,5},10};
        if (reduced.remap({9,0,121,0},{{0,0},{2,2},{4,2},{6,4}},reduced) ||
            reduced.read(meta) || meta.positions.size()!=2 || meta.positions[1].line!=18)
            return 166;
    }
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
    if (defaults(VA_EVM,other)) return 35;
    x86::assembler invalid(other);
    if (invalid.profile_status()!=VA_PROFILE || invalid.assemble(0,made)!=VA_PROFILE) return 36;
    std::vector<instruction> prefix;
    std::vector<summary> index;
    {
        decoder stream(p,{0x90,0xc3,0xe9},0x1000);
        if (stream.scan(index,1) || index.size()!=1 || index[0].ip!=0x1000 ||
            stream.batch(prefix)!=VA_TRUNCATED || prefix.size()!=1 ||
            prefix[0].view().origin.position!=1 || stream.cursor().position!=2) return 37;
    }
    if (prefix[0].format(text) || text!="ret") return 38;
    if (defaults(VA_CIL,p)) return 40;
    cil_method method{p,{0x0e,0x2b,0,0x2a}}, edited;
    cil_metadata info;
    if (method.read(info) || info.method.instructions!=2 || info.method.max_stack!=8 ||
        method.replace_code({0x2b,0,0,0x2a},{{0,0},{2,3}},edited,VA_CIL_REMAP) ||
        edited.data!=bytes{0x12,0x2b,1,0,0x2a}) return 41;
    if (method.replace_code({0x2b,0xff}, {},edited)!=VA_ALIGNMENT ||
        edited.data!=bytes{0x12,0x2b,1,0,0x2a}) return 42;
    if (named_profile(VA_WASM,"mvp",p)) return 43;
    wasm_module m{p,{0,97,115,109,1,0,0,0,1,4,1,96,0,0,3,2,1,0,10,4,1,2,0,11}}, grown;
    wasm_metadata md;
    va_wasm_diagnostic diagnostic{};
    if (m.read(md) || md.bodies.size()!=1 || m.check_body(0) || m.validate(&diagnostic) ||
        m.replace_checked(0,{1,11},grown,&diagnostic) || grown.data.size()!=25 ||
        grown.replace_checked(0,{65,0,11},grown,&diagnostic)!=VA_OPERAND ||
        !diagnostic.replacement || diagnostic.offset!=2 || grown.data.size()!=25) return 44;
    if (named_profile(VA_WASM,"core",p)) return 55;
    {
        auto all=p;
        all.options=511;
        std::vector<va_wasm_operator> ops;
        if (wasm::operators(all,ops) || ops.size()!=566) return 412;
        for (const auto &op:ops) {
            std::vector<operand> args(op.count);
            parity_wasm_args(&op,args.data());
            instruction item;
            std::string_view name(reinterpret_cast<const char*>(op.name.data),op.name.len);
            bytes wire;
            if (!op.available || wasm::select(all,name,args,item,static_cast<std::int32_t>(op.code)) ||
                item.view().code!=op.code || item.view().len || item.encode(0,wire) ||
                wire.size()!=item.view().advance) return 413;
        }
        instruction item;
        operand vec{},depth{};
        depth.kind=VA_DEPTH;
        {
            bytes src{0,1};
            vec.kind=VA_BYTES;
            vec.data=src.data();
            vec.len=src.size();
            if (wasm::select(p,"br_table",{vec,depth},item)) return 414;
            src[0]=127;
        }
        bytes wire;
        if (item.encode(0,wire) || wire!=bytes{14,2,0,1,0} ||
            item.with_wasm_labels({10,20,30},{10,20,30},item) ||
            item.with_wasm_labels({10,20},{30},item)!=VA_UNBOUND ||
            item.encode(0,wire) || wire!=bytes{14,2,2,1,0}) return 415;
    }
    wasm_module vectors{p,m.data};
    bytes vector_body(18,0);
    vector_body[0]=0xfd;
    vector_body[1]=0x0c;
    vector_body.push_back(0x1a);
    vector_body.push_back(0x0b);
    if (vectors.replace_checked(0,vector_body,grown,&diagnostic) || grown.validate()) return 56;
    vector_body.erase(vector_body.end()-2);
    if (vectors.replace_checked(0,vector_body,grown,&diagnostic)!=VA_OPERAND ||
        !diagnostic.replacement || grown.validate()) return 57;
    {
        profile eh{};
        if (named_profile(VA_WASM,"wasm-exceptions",eh)) return 120;
        wasm_module tagged{eh,{0,97,115,109,1,0,0,0,1,4,1,96,0,0,3,2,1,0,13,3,1,0,0,
                               10,6,1,4,0,8,0,11}};
        std::vector<std::uint32_t> tags;
        if (tagged.validate() || tagged.tag_types(tags) || tags!=std::vector<std::uint32_t>{0} ||
            tagged.replace_tags_checked(std::vector<std::uint32_t>(130),tagged) ||
            tagged.validate() || tagged.tag_types(tags) || tags.size()!=130 ||
            tagged.replace_tags_checked({},tagged,&diagnostic)==VA_OK ||
            !diagnostic.valid || diagnostic.section!=10 || tagged.validate()) return 121;
        instruction table,emit,ref;
        std::vector<va_wasm_catch> clauses;
        bytes wire;
        if (wasm::try_table(eh,-64,{{VA_WASM_CATCH,129,0},{VA_WASM_CATCH_ALL,0,0}},table) ||
            table.wasm_catches(clauses) || clauses.size()!=2 || clauses[0].tag!=129 ||
            clauses[1].kind!=VA_WASM_CATCH_ALL || table.encode(0,wire) ||
            wire!=bytes{31,64,2,0,129,1,0,2,0} ||
            wasm::throw_tag(eh,129,emit) || emit.encode(0,wire) || wire!=bytes{8,129,1} ||
            wasm::throw_ref(eh,ref) || ref.encode(0,wire) || wire!=bytes{10}) return 122;
        result packed;
        formatted shown;
        if (table.view().len || emit.view().len || ref.view().len ||
            table.render(shown) || shown.tokens.empty() ||
            assemble({{64,{item::emit(table),item::emit(emit),item::emit(ref)}}},packed) ||
            packed.output!=bytes{31,64,2,0,129,1,0,2,0,8,129,1,10} ||
            packed.map[0].source_len || packed.map[1].source_len || packed.map[2].source_len) return 224;
        std::vector<std::uint32_t> depths;
        if (table.wasm_remap({{VA_WASM_TAG,129,4}},table) ||
            table.with_wasm_depths({128,2},table) || table.wasm_depths(depths) ||
            depths!=std::vector<std::uint32_t>{128,2} || table.wasm_catches(clauses) ||
            clauses.size()!=2 || clauses[0].tag!=4 || clauses[0].depth!=128 ||
            table.encode(0,wire) || wire!=bytes{31,64,2,0,4,128,1,2,2}) return 226;
        if (wasm::br_table(eh,{0,128},3,emit) || emit.wasm_depths(depths) ||
            depths!=std::vector<std::uint32_t>{0,128,3} ||
            emit.with_wasm_depths({2},ref) || ref.with_wasm_depths({},ref)!=VA_OPERAND ||
            assemble({{64,{item::emit(emit),item::emit(ref)}}},packed) ||
            packed.output!=bytes{14,2,0,128,1,3,14,0,2} || packed.map[1].source_len) return 227;
        if (decoder(eh,{14,1,128,0,3},512).next(emit) ||
            emit.with_wasm_depths({128,2,4},emit) || emit.wasm_remap({},emit) ||
            emit.view().origin.ip!=512 || emit.view().len!=5 ||
            bytes(emit.view().bytes,emit.view().bytes+5)!=bytes{14,1,128,0,3} ||
            emit.encode(0,wire) || wire!=bytes{14,2,128,1,2,4} ||
            assemble({{64,{item::emit(emit),item::emit(ref)}}},packed) ||
            packed.map[0].source_len!=5 || packed.map[1].source_len) return 228;
    }
    instruction lua_return;
    {
        bytes chunk{27,76,117,97,81,0,1,4,4,4,8,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
                    0,0,0,2, 1,0,0,0, 30,0,128,0};
        chunk.resize(56);
        lua_chunk lua(std::move(chunk));
        lua_prototype main;
        if (lua.read(0,main) || main.rows.size()!=1 || main.info.profile.mode!=51) return 45;
        lua_return = main.rows[0].value;
        if (lua.splice(0,0,0,{30,0,128,0},lua) || lua.data().size()!=60) return 46;
    }
    if (lua_return.encode(0,encoded) || encoded!=bytes{30,0,128,0}) return 47;
    {
        /* Big-endian Lua 5.4, numeric loop and an ADDI/MMBINI subtraction pair. */
        lua_chunk lua({27,76,117,97,84,0,25,147,13,10,26,10,4,8,8,0,0,0,0,0,0,86,120,
                       64,119,40,0,0,0,0,0,0,128,128,128,0,0,4,133,0,1,0,74,124,0,0,149,
                       7,130,0,47,0,1,128,73,0,0,0,71,128,128,128,128,128,128,128});
        va_lua_arithmetic_info pair{};
        va_lua_for_loop_info loop{};
        if (lua.arithmetic(0,4,pair) || pair.event!=VA_LUA_SUB || pair.destination!=1 ||
            pair.left.kind!=VA_REG || pair.left.value!=0 || pair.right.kind!=VA_SIGNED ||
            pair.right.value!=3 || lua.arithmetic(0,5,pair)!=VA_ALIGNMENT ||
            pair.event!=VA_LUA_SUB) return 167;
        if (lua.for_loop(0,0,loop) || loop.mode!=54 || loop.results || loop.base ||
            loop.register_end!=4 || loop.prep || loop.body!=4 || loop.step!=12 ||
            loop.exit!=16 || lua.for_loop(0,4,loop)!=VA_OPERAND || loop.step!=12) return 168;
        std::vector<std::size_t> lines{999};
        if (lua.word_lines(0,lines) || !lines.empty()) return 169;
        const bytes code(lua.data().begin()+39,lua.data().begin()+59);
        const std::uint8_t name='i';
        va_lua_local local{{&name,1},4,12};
        if (lua.rewrite_with_debug(0,code,{1,2,2,256,3},{local},lua) ||
            lua.splice_with_debug(0,4,4,{0,0,0,0},{},lua)!=VA_CONTEXT ||
            lua.splice_with_debug(0,4,4,{0,0,0,0},{128},lua) ||
            lua.word_lines(0,lines) || lines!=std::vector<std::size_t>{1,128,2,2,256,3}) return 170;
        lua_prototype main;
        if (lua.read(0,main) || main.locals.size()!=1 || main.locals[0].start!=4 ||
            main.locals[0].end!=16 || main.locals[0].name.len!=1 ||
            main.locals[0].name.data[0]!='i' || lua.for_loop(0,0,loop) || loop.step!=16) return 171;
    }
    instruction jit_return;
    {
        jit_chunk jit({27,76,74,2,10,11,2,0,1,0,0,0,1,75,0,1,0,0});
        jit_prototype root;
        if (jit.root(root) || root.info.index || root.info.profile.mode!=210 ||
            root.rows.size()!=1 || root.rows[0].has_line) return 51;
        jit_return = root.rows[0].value;
        bytes snapshot{92,1,0,0,87,3,7,0}, recovered{17};
        const std::vector<va_jit_trace_start> starts{{1,7,0x1004b}};
        va_jit_patch_info patch{};
        if (jit_patch(root.info.profile,0x70357,patch) || patch.trace!=7 ||
            jit_recover_snapshot(root.info.profile,true,snapshot,{},recovered)!=VA_CONTEXT ||
            recovered!=bytes{17} || jit.recover_snapshot(0,root.info.profile,snapshot,starts,recovered) ||
            recovered!=bytes{75,0,1,0} ||
            jit_recover_snapshot(root.info.profile,true,snapshot,starts,snapshot) ||
            snapshot!=recovered) return 51;
        if (jit.splice(0,0,0,{18,0,0,0},jit) || jit.data().size()!=22 ||
            jit.root(root) || root.rows.size()!=2 || root.rows[1].value.view().origin.ip!=4) return 52;
        if (jit.splice(0,1,4,{},jit)!=VA_ALIGNMENT || jit.data().size()!=22) return 53;
    }
    if (jit_return.encode(0,encoded) || encoded!=bytes{75,0,1,0}) return 54;
    {
        jit_chunk jit({27,76,74,2,1,0,24,0,0,4,0,0,0,4,0,
                       128,2,0,77,0,0,0,18,127,254,0,79,0,1,0,75,0});
        const bytes code(jit.data().begin()+15,jit.data().begin()+31);
        va_jit_for_loop_info loop{};
        jit_debug_info debug{1,65536,{1,2,3,65537},{},{{{'i'},2,3,false}}};
        if (jit.debug_info(0,debug)!=VA_CONTEXT || jit.rewrite_with_debug(SIZE_MAX,code,debug,jit) ||
            jit.for_loop(0,8,loop) || loop.body!=4 || loop.step!=8 || loop.exit!=12) return 175;
        jit_debug_info saved;
        if (jit.debug_info(0,saved) || saved.lines!=debug.lines || saved.locals.size()!=1 ||
            jit.splice_with_debug(0,4,8,{},{},jit) || jit.for_loop(0,0,loop) || loop.step!=4 ||
            saved.locals[0].name!=bytes{'i'} || saved.locals[0].end_pc!=3) return 176;
        if (jit.splice_with_debug(0,4,4,{0,0,0,18},{2},jit) || jit.debug_info(SIZE_MAX,debug) ||
            debug.lines!=saved.lines || debug.locals.size()!=1 || debug.locals[0].end_pc!=3 ||
            debug.locals[0].start_pc!=2 || debug.locals[0].name!=saved.locals[0].name) return 177;
    }
    va_power_vector effects{};
    if (named_profile(VA_POWER,"ppc64-vsx",p) ||
        decoder(p,{0xf0,0x22,0x1b,7}).next(add) || add.power_vector_effects(effects) ||
        effects.vsr_read!=(UINT64_C(3)<<34) || !effects.fpscr_written) return 48;
    if (argc > 1 && parity_check(argv[1])) return 39;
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
        instruction item;
        va_arm_mixed_form f{},selected{};
        va_arm_fp_ref ref{};
        bytes code;
        std::size_t n=0;
        while (arm_mixed_at(n,f)==VA_OK) {
            std::uint64_t extensions{};
            if (arm_mixed_extensions(f.code,extensions) || !(f.feature || extensions)) return 319;
            ++n;
        }
        if (n!=107 || arm_mixed_at(n,f)!=VA_END || defaults(VA_ARM,p) ||
            arm_mixed_select(VA_ARM_MIXED_FDOT,VA_ARM_FP_V8H,VA_ARM_FP_V16B,true,f) ||
            f.element_bytes!=2 || f.destination!=VA_ARM_MIXED_ACCUMULATE ||
            !f.uses_fpcr || !f.uses_fpmr) return 319;
        p.options=f.feature;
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
        p.options=f.feature;
        if (arm_mixed_make(p,f.code,{d,src},item) || item.encode(0,code) ||
            code!=bytes{0x5f,0,0xea,0x1e} || arm_mixed_assemble(p,f.code,arm_mixed_pair(31,2),item) ||
            item.arm_mixed_form(selected) || selected.destination!=VA_ARM_MIXED_MERGE_IF_ENABLED ||
            arm_mixed_assemble(p,f.code,arm_mixed_three(1,2,3),item)!=VA_OPERAND ||
            arm_mixed_assemble(p,f.code,arm_mixed_lookup(1,2,3,0),item)!=VA_OPERAND) return 322;
    }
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
    va_effects path{};
    if (defaults(VA_X86,p) ||
        decoder(p,{0x62,0xec,0xfc,0x0c,0x44,0x13}).next(add) ||
        add.x86_conditional_move(0,path) || path.writes ||
        add.x86_conditional_move(64,path) || path.writes!=1) return 60;
    if (defaults(VA_EVM,p)) return 61;
    instruction payload;
    {
        instruction original;
        if (evm::push(p,{0,0x5b},original)) return 62;
        payload=original;
    }
    std::uint8_t value[32]{};
    if (payload.evm_value(value) || value[31]!=0x5b ||
        payload.encode(0,encoded) || encoded!=bytes{0x61,0,0x5b} ||
        evm::is_jumpdest(encoded,2)) return 63;
    instruction addr;
    if (evm::make(p,VA_EVM_ADDRESS,0,addr)) return 64;
    result bound;
    if (assemble({block{254,{item::reference(addr,0,1),item::bind(1)}}},bound) ||
        bound.output!=bytes{0x61,1,1} || bound.records.size()!=2) return 65;
    {
        instruction marked,jump,dest;
        std::uint8_t dependency{};
        {
            decoder source(p,{0x61,0,4,0x56,0x5b});
            instruction literal;
            if (source.next(literal) || source.next(jump) || source.next(dest) ||
                evm::declare_jump(literal,marked,true)) return 65;
        }
        if (evm::dependency(marked,dependency) || dependency!=VA_EVM_DECLARED_JUMP_ADDRESS ||
            assemble({{12,{item::emit(marked),item::emit(jump)}},{255,{item::emit(dest)}}},bound) ||
            bound.output!=bytes{0x60,255,0x56,0x5b} || bound.map[0].source_len!=3 ||
            bound.records.size()!=4 || bound.records[1].kind!=VA_FIELD_BIG_ENDIAN ||
            bound.records[1].target!=255 || bound.records[1].has_label) return 65;
        if (evm::make(p,VA_EVM_JUMP_ADDRESS,0,marked) ||
            assemble({{12,{item::reference(marked,0,1),item::emit(jump)}},
                      {256,{item::bind(1),item::emit(dest)}}},bound) ||
            bound.output!=bytes{0x61,1,0,0x56,0x5b}) return 65;
        if (assemble({{12,{item::reference(marked,0,1),item::emit(jump),item::bind(1)}}},bound)
            !=VA_CONTEXT) return 65;
    }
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
        decoder stream(cpu.profile,{0xf0,0x0f,0x0d,8,0xf4});
        instruction sample;
        va_x86_diagnostics d{};
        if (stream.next(sample) || sample.x86_diagnostics(d) ||
            d.lock!=VA_LOCK_FORBIDDEN || d.fault!=VA_FAULT_UD || stream.next(sample) ||
            sample.x86_diagnostics(d,3) || d.fault!=VA_FAULT_GP) return 67;
        if (x86_processor("amd-ryzen-9-3900x",cpu)) return 74;
        decoder rsm(cpu.profile,{0x0f,0xaa});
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
            !legacy.profile.extensions_hi || legacy.profile.extensions_hi!=cpu.profile.extensions_hi)
            return 121;
        decoder enter32(legacy.profile,{0x0f,0x34});
        decoder enter64(cpu.profile,{0x0f,0x34});
        if (enter32.next(sample) || !sample.view().available ||
            enter64.next(sample) || sample.view().available ||
            x86_processor("amd-ryzen-9-3900x",legacy,8)!=VA_PROFILE || legacy.profile.mode!=32)
            return 122;
    }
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
            f.code!=next.code || !f.extension || !f.option) return 351;
        p.options|=f.option;
        p.extensions|=f.extension;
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
                f.feature!=item.view().profile.options) return 330;
            ++n;
        }
        if (n!=25 || arm_mte_at(n,item)!=VA_END || defaults(VA_ARM,p) ||
            arm_mte_select(VA_ARM_MTE_STZGM,VA_ARM_MTE_NO_OFFSET,f)) return 331;
        operand x{}, mem{};
        x.kind=VA_REG;
        x.value=32;
        p.options|=f.feature;
        if (arm_mte_memory(f.code,33,0,mem) || mem.width ||
            arm_mte_make(p,f.code,{x,mem},item) || item.encode(0,code) ||
            code!=bytes{0x20,0,0x20,0xd9} || item.arm_mte_info(info) ||
            !info.privileged || info.gpr_read!=3 || info.gpr_written ||
            info.tags!=VA_ARM_MTE_TAG_STORE_LOW_NIBBLE || info.block!=VA_ARM_MTE_BLOCK_DCZID ||
            info.data_write!=VA_ARM_MTE_DATA_ZERO || info.granules!=VA_ARM_MTE_DYNAMIC ||
            info.written_bytes!=VA_ARM_MTE_DYNAMIC) return 332;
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
    }
    {
        va_arm_pauth_form form{},by_code{};
        va_arm_pauth_info info{};
        va_arm_pauth_hint hint{};
        instruction item;
        bytes code;
        std::size_t n=0;
        while (arm_pauth_at(n,form)==VA_OK) {
            if (arm_pauth_from_code(form.code,by_code) || by_code.feature!=form.feature ||
                arm_pauth_example(form.code,item) || item.arm_pauth_info(info) ||
                item.encode(item.view().origin.ip,code) || code.size()!=4) return 300;
            ++n;
        }
        if (n!=51 || named_profile(VA_ARM,"a64",p) || arm_pauth_named("ldrab",form,true) ||
            !form.is_load || !form.writeback || form.feature!=(UINT64_C(1)<<62)) return 301;
        operand dst{},mem{};
        dst.kind=VA_REG;
        dst.value=63;
        mem.kind=VA_MEM;
        mem.base=64;
        mem.width=64;
        mem.displacement=-4096;
        p.options=form.feature;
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
    }
    {
        va_arm_branch64_form branch{};
        if (named_profile(VA_ARM,"a64",p)) return 287;
        std::size_t br_index=0;
        do {
            if (arm_branch64_at(br_index++,branch)) return 288;
        } while (branch.code!=0x54000010);
        p.options|=branch.feature;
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
        if (n!=74 || arm_integer_at(n,f)!=VA_END) return 224;
        instruction item;
        operand x{};
        x.kind=VA_REG;
        x.value=32;
        bytes code;
        if (arm_integer_make(p,0x9a800000,{x,x,x},item,1) || item.encode(0,code) ||
            code!=bytes{0,0x10,0x80,0x9a} ||
            arm_integer_make(p,0x9a800000,{x,x,x},item)!=VA_OPERAND) return 225;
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
        va_arm_ordered_info ordered{};
        for (std::size_t k=0;k<27;++k) {
            if (arm_ordered_at(k,item) || item.arm_ordered_info(ordered) ||
                ordered.constrained || !ordered.element_bits) return 320;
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
                rcw.extensions!=item.view().profile.extensions) return 316;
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
        if (arm_hint_make(p,34,item) || item.encode(0,code) ||
            code!=bytes{0x5f,0x24,0x03,0xd5} || arm_hint_make(p,128,item)!=VA_RANGE) return 230;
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
            profile thumb_base{};
            if (named_profile(VA_ARM,"t32-m",thumb_base) ||
                extension_hi_bit(VA_ARM,"m-baseline",thumb_base.extensions_hi)) return 255;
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
    }
    {
        va_arm_control32_form form{};
        va_arm_r_barrier effect{};
        instruction item;
        bytes code;
        std::uint64_t bit=0;
        if (named_profile(VA_ARM,"t32-r",p) || extension_hi_bit(VA_ARM,"r-profile",bit) ||
            p.extensions_hi!=bit || arm_control32_named(p,"dfb",0,form) || !form.allows_predicate ||
            arm_control32_make(p,form.code,{},item,14,{2,8,0,0}) || item.encode(2,code) ||
            code!=bytes{0xbf,0xf3,0x4c,0x8f} || item.arm_r_barrier(2,3,true,effect) ||
            effect.kind!=VA_ARM_R_DFB || effect.scope!=VA_ARM_R_ALL_LEVELS ||
            item.arm_r_barrier(1,0,false,effect) || effect.scope!=VA_ARM_R_SAME_VMID ||
            extension_hi_bit(VA_ARM,"r-sp-only",bit) || !bit) return 252;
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
            p.options=f.feature;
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
        p.options=f.feature;
        if (arm_sve_fp_make(p,f.code,{3,30},item,4096) || item.arm_sve_fp_form(found) ||
            found.code!=f.code || item.arm_sve_info_ex(detail) ||
            detail.info.vector_read!=0xc0000008u) return 413;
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
            info.feature!=sve2 || info.element_bits[0]!=64 || info.vector_read!=12 ||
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
        decoder gather(p,{0xe6,0x24,0xe8,0xc4});
        if (gather.next(item) || item.arm_sve_info(info,512) || info.footprint ||
            info.address!=VA_SVE_VECTOR_OFFSET || info.extend!=VA_SVE_SXTW ||
            !info.first_fault || !info.signed_load || info.transfer_bytes!=16) return 196;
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
        va_arm_atomic_info info{};
        std::uint64_t lse{};
        if (named_profile(VA_ARM,"a64-atomics",p) || option_bit(VA_ARM,"lse",lse)) return 81;
        decoder discard(p,{0xff,3,0xe3,0xf8});
        instruction item;
        if (discard.next(item) || !item.view().available || item.arm_atomic_info(info) ||
            info.operation!=VA_ARM_ATOMIC_ADD || info.feature!=lse || info.elements!=1 ||
            info.element_bits!=64 || info.conditional_write || info.order!=VA_ARM_ACQ_REL ||
            info.effective_order!=VA_ARM_RELEASE) return 82;
        decoder load_zero(p,{0x5f,0xfc,0x5f,0x08});
        if (load_zero.next(item) || item.arm_atomic_info(info) ||
            info.effective_order!=VA_ARM_ACQUIRE) return 355;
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
        va_python_opcode op{};
        if (named_profile(VA_CPYTHON,"cpython312-adaptive",p) || python_opcode(p,62,op) ||
            op.baseline!=93 || op.cache_words!=1) return 83;
        python_code snapshot{p,{62,1,0xff,0xfe,9,0,4,0,83,0},{},{},3}, plain;
        decoder stream(p,snapshot.code);
        instruction item,baseline;
        if (stream.next(item) || python_deoptimize(item,baseline) || baseline.view().profile.options ||
            baseline.encode(0,encoded) || encoded!=bytes{93,1,0,0}) return 84;
        if (snapshot.deoptimize(plain) || plain.code!=bytes{93,1,0,0,9,0,4,0,83,0} ||
            plain.dialect.options || plain.first_line!=3) return 85;
    }
    {
        va_wasm_gc_operator op{};
        va_wasm_gc_immediate arg{},readback{};
        instruction item;
        if (named_profile(VA_WASM,"wasm-gc",p) || wasm_gc(25,op) || op.shape!=VA_GC_BRANCH ||
            op.code!=0xfb19 || op.pop!=1 || op.push!=-1) return 221;
        arg.shape=VA_GC_BRANCH;
        arg.source=wasm::heap(VA_WASM_ANYREF,true);
        arg.target=wasm::type_heap(64);
        if (wasm::gc(p,25,arg,item) || item.wasm_gc_immediate(readback) ||
            readback.target.index!=64 || readback.source.abstract_type!=VA_WASM_ANYREF ||
            item.encode(0,encoded) || encoded!=bytes{0xfb,25,1,0,0x6e,0xc0,0}) return 222;
        instruction first,last;
        result packed;
        if (item.view().len || wasm::gc(p,28,{},first) || wasm::gc(p,29,{},last) ||
            assemble({{64,{varcha::item::emit(first),varcha::item::emit(last)}}},packed) ||
            packed.output!=bytes{0xfb,28,0xfb,29} || packed.map[1].source_len) return 225;
        arg.shape=VA_GC_FIELD;
        if (wasm::gc(p,25,arg,item)!=VA_OPERAND || item.view().code!=op.code ||
            wasm::ref_eq(p,item) || item.view().code!=0xd3 || item.view().effects.pop!=2 ||
            item.wasm_gc_immediate(readback)!=VA_UNSUPPORTED) return 223;
    }
    {
        va_atomic_operator op{};
        if (named_profile(VA_WASM,"wasm-threads",p) || wasm_atomic(0x4e,op) ||
            op.kind!=VA_ATOMIC_CMPXCHG || op.align!=2 || op.inputs[0]!=VA_ADDRESS ||
            op.inputs[1]!=VA_I64 || op.inputs[2]!=VA_I64 || op.result!=VA_I64) return 86;
        const bytes wire{0xfe,0x4e,2,5};
        decoder compare(p,wire);
        instruction item;
        if (compare.next(item) || !item.view().available || item.view().code!=op.code ||
            item.view().effects.pop!=3 || item.view().effects.push!=1 ||
            item.encode(0,encoded) || encoded!=wire) return 87;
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
    {
        instruction item;
        va_power_integer integer{};
        va_x86_padlock_info pk{};
        va_x86_d3now_info op{};
        operand a{},b{};
        if (defaults(VA_POWER,p) || decoder(p,{0x7c,0x64,0x28,0x2e}).next(item) ||
            item.power_integer_effects(integer) || integer.gpr_read!=48 ||
            integer.gpr_written!=8 || item.x86_d3now_info(op)!=VA_UNSUPPORTED) return 140;
        if (defaults(VA_X86,p) || x86::st(1,a) || a.value!=238 || x86::st(8,a)!=VA_OPERAND ||
            x86::select(p,"faddp",{a},item) || item.x87_stack(effect) || effect!=VA_X87_POP ||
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
            extension_hi_bit(VA_X86,"lkgs",lkgs) || lkgs!=1 ||
            extension_hi_bit(VA_X86,"rtm",unknown)!=VA_PROFILE ||
            extension_hi_bit(VA_POWER,"lkgs",unknown)!=VA_PROFILE || unknown!=0x5a5a ||
            named_profile(VA_X86,"x86-64",p) || (p.extensions&(rtm|hle))!=(rtm|hle))
            return 90;
        const bytes begin{0xc7,0xf8,0xfa,0xff,0xff,0xff};
        const bytes test{0x0f,0x01,0xd6};
        if (p.reserved || !(p.extensions&ace2) || !(p.extensions_hi&lkgs)) return 90;
        std::uint64_t ace_v2=0;
        if (extension_2_bit(VA_X86,"ace-2",ace_v2) || ace_v2!=1 || !(p.extensions_2 & ace_v2)) return 90;
        p.extensions_2=UINT64_C(1)<<63;
        if (x86::assembler(p).profile_status()!=VA_PROFILE) return 90;
        p.extensions_2=ace_v2;
        p.extensions_hi=lkgs;
        p.reserved=0x8000;
        if (x86::assembler(p).profile_status()!=VA_PROFILE) return 90;
        p.reserved=0;
        p.extensions=UINT64_C(1)<<63;
        if (x86::assembler(p).profile_status()!=VA_PROFILE) return 90;
        p.extensions=ace2;
        va_x86_padlock_info feature{};
        instruction ctr;
        if (x86::select(p,"xcryptctr",{},ctr) || ctr.x86_padlock_info(feature) ||
            feature.extension!=ace2 || ctr.encode(0,encoded) || encoded!=bytes{0xf3,0x0f,0xa7,0xd8})
            return 90;
        if (ctr.view().profile.extensions_hi!=lkgs || ctr.view().profile.extensions_2!=ace_v2) return 90;
        ctr.edit().profile.extensions_hi=0;
        if (x86::assembler(p).append(item::emit(ctr))!=VA_PROFILE) return 90;
        ctr.edit().profile.extensions_hi=lkgs;
        ctr.edit().profile.reserved=1;
        if (x86::assembler(p).append(item::emit(ctr))!=VA_PROFILE) return 90;
        const std::uint64_t profiles[]{0,hle,rtm,rtm|hle,ace2,rtm|ace2};
        for (auto features:profiles) {
            p.extensions=features;
            p.extensions_hi=features&hle ? lkgs : 0;
            decoder txn(p,begin,0x1000),probe(p,test);
            instruction item;
            va_x86_diagnostics d{};
            if (txn.next(item) || item.view().profile.extensions!=features ||
                item.view().profile.extensions_hi!=p.extensions_hi ||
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
            profile py;
            instruction jump,op;
            if (defaults(VA_CPYTHON,py) || decoder(py,{110,1}).next(jump) ||
                decoder(py,{122,0,0,0},100).next(op) ||
                assemble({{0,{item::emit(jump)}},{2,{item::emit(op)}}},moved)!=VA_CONTEXT ||
                assemble({{0,{item::emit(jump)}},{4,{item::emit(op)}}},moved)) return 117;
        }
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
    std::cout << "Varcha C++17 passed\n";
}
