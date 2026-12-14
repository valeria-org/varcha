// Dormant portions of consumers/examples/client.cpp. Preserve source order for future integration.

// Former lines 12..58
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

// Former lines 157..172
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

// Former lines 174..175
    if (fp.next(add) || add.format(text) || text!="add.s $f1, $f3, $f5") return 13;
    if (named_profile(VA_MIPS, "unknown", p)!=VA_PROFILE || p.options!=big_endian) return 14;

// Former lines 216..238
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

// Former lines 250..298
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

// Former lines 338..523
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

// Former lines 626..741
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

// Former lines 747..783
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

// Former lines 864..912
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

// Former lines 1225..1385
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

// Former lines 1387..1427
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

// Former lines 1722..1897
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

// Former lines 1900..1900
        va_power_integer integer{};

// Former lines 1904..1906
        if (defaults(VA_POWER,p) || decoder(p,{0x7c,0x64,0x28,0x2e}).next(item) ||
            item.power_integer_effects(integer) || integer.gpr_read!=48 ||
            integer.gpr_written!=8 || item.x86_d3now_info(op)!=VA_UNSUPPORTED) return 140;

// Former lines 2038..2092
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
