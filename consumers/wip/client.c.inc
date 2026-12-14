// Dormant portions of consumers/examples/client.c. Preserve source order for future integration.

// Former lines 20..78
    {
        va_instruction cp={0};
        va_arm_mcp_info info={0};
        va_profile mainline={0};
        va_operand args[5]={{0}};
        uint32_t key=0;
        size_t k;
        cp.size=sizeof(cp);
        CHECK(sizeof(info)==12 && parity_profile(VA_ARM,"t32-m",&mainline)==VA_OK);
        for (k=0;k<46;++k) {
            CHECK(va_arm_mcp_at(k,&cp)==VA_OK && cp.available);
            CHECK(va_arm_mcp_query(&cp,&info)==VA_OK && !info.coprocessor);
            CHECK(va_arm_mcp_select(info.kind,info.second,info.long_transfer,info.address,&key)==VA_OK);
            CHECK(key==cp.code && va_encode(&cp,0,out,sizeof(out),&n)==VA_OK && n==4);
        }
        CHECK(va_arm_mcp_at(46,&cp)==VA_END);
        CHECK(va_arm_mcp_select(VA_ARM_MCP_MRC,0,0,VA_ARM_MCP_REGISTERS,&key)==VA_OK);
        args[0].kind=VA_INDEX;
        args[1].kind=VA_IMM; args[1].value=2;
        args[2].kind=VA_REG; args[2].value=VA_ARM_APSR_NZCV;
        args[3].kind=VA_INDEX; args[3].value=0x56;
        args[4].kind=VA_IMM; args[4].value=7;
        CHECK(va_arm_mcp_make(mainline,c,key,args,5,&cp)==VA_OK && cp.effects.written==15);
        CHECK(va_arm_mcp_query(&cp,&info)==VA_OK && !info.gpr_written && !info.constrained);
        CHECK(va_encode(&cp,0,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x55\xee\xf6\xf0",4));
        mainline.extensions_hi|=UINT64_C(1)<<8;
        CHECK(va_arm_mcp_make(mainline,c,key,args,5,&cp)==VA_PROFILE);
    }
    {
        va_instruction custom={0};
        va_profile mainline={0};
        va_cursor slot={0};
        va_arm_cde_info info={0};
        va_operand args[3]={{0}};
        uint32_t key=0;
        size_t k;
        custom.size=sizeof(custom);
        CHECK(sizeof(info)==24 && parity_profile(VA_ARM,"t32-mve",&mainline)==VA_OK);
        for (k=0;k<30;++k) {
            CHECK(va_arm_cde_at(k,&custom)==VA_OK && custom.available);
            CHECK(va_arm_cde_query(&custom,&info)==VA_OK && !info.coprocessor);
            CHECK(va_arm_cde_select(info.bank,info.class_id,info.accumulate,&key)==VA_OK &&
                  key==custom.code && va_encode(&custom,0,out,sizeof(out),&n)==VA_OK && n==4);
        }
        CHECK(va_arm_cde_at(30,&custom)==VA_END);
        CHECK(va_arm_cde_select(VA_ARM_CDE_Q,1,0,&key)==VA_OK);
        args[0].kind=VA_INDEX;
        args[1].kind=VA_REG; args[1].value=163;
        args[2].kind=VA_IMM; args[2].value=4;
        slot.b=8;
        CHECK(va_arm_cde_make(mainline,slot,key,args,3,&custom)==VA_PROFILE);
        mainline.extensions_hi|=UINT64_C(1)<<8;
        CHECK(va_arm_cde_make(mainline,slot,key,args,3,&custom)==VA_OK);
        CHECK(va_arm_cde_query(&custom,&info)==VA_OK && info.p0_read &&
              info.mask_before==8 && !info.mask_after && info.s_read==0xf000 && info.s_written==0xf000);
        CHECK(va_encode(&custom,0,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x20\xec\x44\x60",4));
    }

// Former lines 337..344
    CHECK(va_default(VA_EVM,&p)==VA_OK);
    uint8_t short_push[]={0x61,0xab};
    CHECK(va_step(p,short_push,2,1,&c,&i,&n)==VA_OK && i.advance==3 && i.len==2);
    CHECK(va_encode(&i,0,out,2,&n)==VA_CAPACITY && n==3 && out[0]==0x62);
    CHECK(va_encode(&i,0,out,3,&n)==VA_OK && out[2]==0);
    CHECK(va_default(VA_CIL,&p)==VA_OK);
    va_instruction j={0};
    j.size=sizeof(j); j.code=0x2b; j.profile=p; j.available=1; j.operands[0].kind=VA_TARGET;

// Former lines 488..494
    CHECK(va_preset_at(VA_EVM,10,&entry,&p)==VA_OK);
    CHECK(entry.len==5 && !memcmp(entry.data,"osaka",5) && p.mode==10);
    CHECK(va_preset_at(VA_EVM,11,&entry,&p)==VA_END);
    uint64_t option=0;
    CHECK(va_option_at(VA_EVM,0,&entry,&option)==VA_END);
    CHECK(va_option_at(VA_CIL,0,&entry,&option)==VA_OK && option==1);
    CHECK(entry.len==12 && !memcmp(entry.data,"raw-prefixes",12));

// Former lines 504..534
    uint8_t cpy[]={9,0,83,0}, ex[]={0x80,1,1,0}, loc[]={0x81,1};
    CHECK(va_default(VA_CPYTHON,&p)==VA_OK);
    va_python_code co={p,{cpy,4},{ex,4},{loc,2},10};
    va_python_counts counts={0};
    va_python_handler handler={0};
    va_python_position pos={0};
    CHECK(va_python_read(&co,&handler,1,NULL,0,&counts)==VA_CAPACITY);
    CHECK(counts.instructions==2 && counts.handlers==1 && counts.positions==1 && handler.end==0);
    CHECK(va_python_read(&co,&handler,1,&pos,1,&counts)==VA_OK);
    CHECK(handler.end==2 && handler.target==2 && pos.line==10 && pos.end==4);
    uint8_t replace[]={9,0,9,0,83,0};
    va_span replacement={replace,6};
    va_offset offsets[]={{0,0},{2,4},{4,6}};
    va_python_sizes sizes={0};
    out[0]=0xaa;
    CHECK(va_python_remap(&co,replacement,offsets,3,out,4,NULL,0,&sizes)==VA_CAPACITY);
    CHECK(out[0]==0xaa && sizes.exceptions==4 && sizes.locations==2);
    CHECK(va_python_remap(&co,replacement,offsets,3,out,4,out+4,2,&sizes)==VA_OK);
    CHECK(out[0]==0x80 && out[1]==2 && out[2]==2 && out[3]==0 && out[4]==0x82 && out[5]==1);
    offsets[1].new_offset=3;
    CHECK(va_python_remap(&co,replacement,offsets,3,out,4,out+4,2,&sizes)==VA_ALIGNMENT);
    {
        va_python_splice_sizes required={0};
        va_span nop={cpy,2};
        memset(out,0xcc,15);
        CHECK(va_python_splice(&co,2,2,nop,out,6,out+6,4,out+10,4,&required)==VA_CAPACITY);
        CHECK(required.code==6 && required.exceptions==4 && required.locations==5);
        CHECK(out[0]==0xcc && out[6]==0xcc && out[10]==0xcc);
        CHECK(va_python_splice(&co,2,2,nop,out,6,out+6,4,out+10,5,&required)==VA_OK);
        CHECK(!memcmp(out,replace,6) && out[7]==1 && out[8]==2 && out[12]==0xf8);
    }

// Former lines 578..806
    uint8_t tiny[]={0x0e,0x2b,0,0x2a,0xff}, new_il[]={0x2b,0,0,0x2a};
    va_span method={tiny,sizeof(tiny)},code={new_il,sizeof(new_il)};
    va_cil_method meta={0};
    meta.size=sizeof(meta);
    CHECK(va_default(VA_CIL,&p)==VA_OK);
    CHECK(va_cil_read(p,method,&meta,NULL,0,NULL,0)==VA_OK);
    CHECK(meta.len==4 && meta.code_offset==1 && meta.instructions==2 && !meta.fat);
    va_offset il_map[]={{0,0},{2,3}};
    out[0]=0xaa;
    CHECK(va_cil_replace(p,method,code,il_map,2,VA_CIL_REMAP,out,4,&n)==VA_CAPACITY);
    CHECK(n==5 && out[0]==0xaa);
    CHECK(va_cil_replace(p,method,code,il_map,2,VA_CIL_REMAP,out,5,&n)==VA_OK);
    CHECK(n==5 && out[0]==0x12 && out[2]==1 && out[4]==0x2a);
    uint8_t wasm[]={0,97,115,109,1,0,0,0,1,4,1,96,0,0,3,2,1,0,10,4,1,2,0,11};
    uint8_t expr[]={1,11}, bad_expr[]={65,0,11};
    va_profile mvp={VA_WASM,0,1,0,0,0,0};
    va_span src={wasm,sizeof(wasm)}, good={expr,2}, bad={bad_expr,3};
    va_wasm_diagnostic diag={0};
    CHECK(va_wasm_validate(mvp,src,&diag)==VA_OK);
    va_profile core={VA_WASM,0,2,0,0,0,0};
    {
        va_profile all={VA_WASM,0,2,511,0,0,0};
        va_wasm_operator ops[566];
        va_instruction item={0};
        uint8_t storage[16];
        item.size=sizeof(item);
        ops[0].code=99;
        CHECK(va_wasm_operators(all,ops,565,&n)==VA_CAPACITY && n==566 && ops[0].code==99);
        CHECK(va_wasm_operators(all,ops,566,&n)==VA_OK && n==566);
        for (size_t j=0;j<566;++j) {
            va_operand args[4]={{0}};
            va_wasm_operator *op=&ops[j];
            CHECK(op->available && op->count<=4 && (!j || op->code>ops[j-1].code));
            parity_wasm_args(op,args);
            CHECK(va_wasm_select(all,op->name,(int32_t)op->code,args,op->count,storage,
                                 sizeof(storage),&n,&item)==VA_OK);
            CHECK(item.code==op->code && !item.len && item.effects.reads==(1u<<op->count)-1 &&
                  va_encode(&item,0,out,sizeof(out),&n)==VA_OK && item.advance==n);
        }
        {
            const uint32_t scope[]={88,42,19}, targets[]={88,19,42}, unknown[]={97};
            const va_name key={(const uint8_t*)"br",2};
            va_operand arg={0};
            va_instruction edited={0};
            edited.size=sizeof(edited);
            arg.kind=VA_DEPTH;
            CHECK(va_wasm_select(mvp,key,-1,&arg,1,NULL,0,&n,&item)==VA_OK && !n);
            CHECK(va_wasm_with_labels(&item,scope,3,unknown,1,NULL,0,&n,&edited)==VA_UNBOUND);
            CHECK(va_wasm_with_labels(&item,scope,3,targets,1,NULL,0,&n,&edited)==VA_OK &&
                  !n && edited.operands[0].value==2);
            CHECK(va_wasm_br_table(mvp,NULL,0,0,NULL,0,&n,&item)==VA_OK);
            storage[0]=91;
            CHECK(va_wasm_with_labels(&item,scope,3,targets,3,storage,1,&n,&edited)==VA_CAPACITY &&
                  n==2 && storage[0]==91 && edited.code==12);
            CHECK(va_wasm_with_labels(&item,scope,3,targets,3,storage,2,&n,&edited)==VA_OK &&
                  n==2 && storage[0]==2 && !storage[1] && edited.operands[1].value==1);
        }
    }
    uint8_t vconst[20]={0xfd,0x0c};
    vconst[18]=0x1a;
    vconst[19]=0x0b;
    va_span vector_expr={vconst,sizeof(vconst)};
    uint8_t module[64];
    CHECK(va_wasm_replace(core,src,0,vector_expr,VA_WASM_MVP,module,sizeof(module),&n,&diag)==VA_PROFILE);
    CHECK(va_wasm_replace(core,src,0,vector_expr,VA_WASM_TYPED,module,sizeof(module),&n,&diag)==VA_OK);
    va_span typed={module,n};
    CHECK(va_wasm_validate(core,typed,&diag)==VA_OK);
    CHECK(va_wasm_replace(mvp,src,0,good,VA_WASM_MVP,out,sizeof(out),&n,&diag)==VA_OK);
    CHECK(n==25 && out[19]==5 && out[21]==3 && out[23]==1);
    CHECK(va_wasm_replace(mvp,src,0,bad,VA_WASM_MVP,out,sizeof(out),&n,&diag)==VA_OPERAND);
    CHECK(diag.valid && diag.replacement && diag.offset==2 && diag.section==10 && out[23]==1);
    {
        va_profile eh={0};
        CHECK(parity_profile(VA_WASM,"wasm-exceptions",&eh)==VA_OK);
        const uint8_t bytes[]={0,97,115,109,1,0,0,0,1,4,1,96,0,0,3,2,1,0,13,3,1,0,0,
                               10,6,1,4,0,8,0,11};
        va_span tagged={bytes,sizeof(bytes)};
        uint32_t types[2]={0,0};
        CHECK(va_wasm_tag_types(eh,tagged,NULL,0,&n)==VA_CAPACITY && n==1);
        CHECK(va_wasm_replace_tags(eh,tagged,types,2,module,sizeof(module),&n,&diag)==VA_OK);
        va_span expanded={module,n};
        CHECK(va_wasm_tag_types(eh,expanded,types,2,&n)==VA_OK && n==2 && !types[1]);
        types[1]=1;
        module[0]=0xfc;
        CHECK(va_wasm_replace_tags(eh,tagged,types,2,module,sizeof(module),&n,&diag)!=VA_OK);
        CHECK(diag.valid && diag.replacement && diag.section==13 && module[0]==0xfc);
        va_operand block={0};
        block.kind=VA_SIGNED; block.value=(uint64_t)-64;
        va_wasm_catch clauses[]={{VA_WASM_CATCH,0,0},{VA_WASM_CATCH_ALL,0,0}};
        CHECK(va_wasm_exception(eh,31,block,clauses,2,module,7,&n)==VA_CAPACITY && n==8);
        CHECK(module[0]==0xfc);
        CHECK(va_wasm_exception(eh,31,block,clauses,2,module,sizeof(module),&n)==VA_OK && n==8);
        va_cursor ptr={0};
        va_instruction table={0}; table.size=sizeof(table);
        CHECK(va_step(eh,module,8,1,&ptr,&table,&n)==VA_OK);
        clauses[0].tag=42;
        CHECK(va_wasm_catches(&table,clauses,1,&n)==VA_CAPACITY && n==2 && clauses[0].tag==42);
        CHECK(va_wasm_catches(&table,clauses,2,&n)==VA_OK && n==2 && !clauses[0].tag);
        clauses[1].tag=42;
        CHECK(va_wasm_exception(eh,31,block,clauses,2,NULL,0,&n)==VA_OPERAND);
    }
    uint8_t lua[56]={27,76,117,97,81,0,1,4,4,4,8,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
                     0,0,0,2, 1,0,0,0, 30,0,128,0};
    va_span chunk={lua,sizeof(lua)}, word={lua+32,4};
    va_lua_proto proto={0};
    proto.size=sizeof(proto);
    va_lua_tables tables={0};
    CHECK(va_lua_read(chunk,0,&proto,&tables)==VA_CAPACITY && proto.rows==1);
    va_lua_row row;
    tables.rows=&row;
    tables.row_capacity=1;
    CHECK(va_lua_read(chunk,0,&proto,&tables)==VA_OK && !row.has_line);
    CHECK(proto.profile.mode==51 && proto.code_offset==32 && row.instruction.len==4);
    CHECK(va_lua_splice(chunk,0,0,0,word,VA_LUA_PRESERVE,out,sizeof(out),&n)==VA_OK);
    CHECK(n==60 && out[28]==2 && out[36]==30);
    {
        uint8_t named[100]={0}, inserted[100]={0}, local_name='x';
        size_t lines[2]={25,99};
        va_lua_local local={{&local_name,1},0,4};
        CHECK(va_lua_word_lines(chunk,0,NULL,0,&n)==VA_OK && n==0);
        CHECK(va_lua_rewrite_with_debug(chunk,0,word,NULL,1,&local,1,named,100,&n)==VA_ARGUMENT);
        CHECK(va_lua_rewrite_with_debug(chunk,0,word,lines,1,&local,1,named,73,&n)==VA_CAPACITY);
        CHECK(n==74 && !named[0]);
        CHECK(va_lua_rewrite_with_debug(chunk,0,word,lines,1,&local,1,named,100,&n)==VA_OK);
        va_span debug={named,n};
        CHECK(va_lua_word_lines(debug,0,NULL,0,&n)==VA_CAPACITY && n==1);
        CHECK(va_lua_splice_with_debug(debug,0,0,0,word,NULL,0,inserted,100,&n)==VA_CONTEXT);
        CHECK(va_lua_splice_with_debug(debug,0,0,0,word,lines+1,1,inserted,81,&n)==VA_CAPACITY);
        CHECK(n==82 && !inserted[0]);
        CHECK(va_lua_splice_with_debug(debug,0,0,0,word,lines+1,1,inserted,100,&n)==VA_OK);
        va_span edited={inserted,n};
        CHECK(va_lua_word_lines(edited,0,lines,1,&n)==VA_CAPACITY && n==2 && lines[0]==25);
        CHECK(va_lua_word_lines(edited,0,lines,2,&n)==VA_OK && lines[0]==99 && lines[1]==25);
        va_lua_row rows[2];
        va_lua_tables updated={0};
        updated.rows=rows; updated.row_capacity=2;
        updated.locals=&local; updated.local_capacity=1;
        CHECK(va_lua_read(edited,0,&proto,&updated)==VA_OK && local.start==0 && local.end==8);
        CHECK(local.name.len==1 && local.name.data[0]=='x' && rows[0].line==99 && rows[1].line==25);
    }
    {
        /* Lua 5.4 numeric loop with a subtraction lowered to ADDI -3 and MMBINI +3. */
        uint8_t sample[]={27,76,117,97,84,0,25,147,13,10,26,10,4,8,8,120,86,0,0,0,0,0,0,
                         0,0,0,0,0,40,119,64,0,128,128,128,0,0,4,133,74,0,1,0,149,0,0,124,
                         47,0,130,7,73,128,1,0,71,0,0,0,128,128,128,128,128,128,128};
        va_span input54={sample,sizeof(sample)};
        va_lua_arithmetic_info pair={0};
        va_lua_for_loop_info loop={0};
        CHECK(va_lua_arithmetic(input54,0,4,&pair)==VA_OK);
        CHECK(pair.event==VA_LUA_SUB && pair.destination==1 && pair.left.kind==VA_REG &&
              pair.left.value==0 && pair.right.kind==VA_SIGNED && pair.right.value==3);
        CHECK(pair.metamethod.len==5 && !memcmp(pair.metamethod.data,"__sub",5));
        CHECK(va_lua_for_loop(input54,0,12,&loop)==VA_OK && loop.mode==54 && !loop.results);
        CHECK(loop.prep==0 && loop.body==4 && loop.step==12 && loop.exit==16 &&
              loop.base==0 && loop.register_end==4);
        CHECK(va_lua_for_loop(input54,0,1,&loop)==VA_ALIGNMENT && loop.step==12);
        CHECK(va_lua_arithmetic(chunk,0,0,&pair)==VA_PROFILE && pair.event==VA_LUA_SUB);
        CHECK(va_lua_arithmetic(input54,0,4,NULL)==VA_ARGUMENT);
        CHECK(va_lua_for_loop(input54,0,0,NULL)==VA_ARGUMENT);
        sample[50]=VA_LUA_DIV;
        CHECK(va_lua_for_loop(input54,0,0,&loop)==VA_CONTEXT && loop.step==12);
    }
    uint8_t dump[]={27,76,74,2,10,11,2,0,1,0,0,0,1,75,0,1,0,0}, mov[]={18,0,0,0};
    va_span jit={dump,sizeof(dump)}, insert={mov,4};
    va_jit_proto root={0};
    root.size=sizeof(root);
    va_jit_tables arrays={0};
    CHECK(va_jit_read(jit,SIZE_MAX,&root,&arrays)==VA_CAPACITY && root.rows==1);
    va_jit_row jit_row;
    arrays.rows=&jit_row;
    arrays.row_capacity=1;
    CHECK(va_jit_read(jit,0,&root,&arrays)==VA_OK && root.parent==SIZE_MAX);
    CHECK(root.flags==(VA_JIT_STRIP|VA_JIT_FR2) && jit_row.instruction.bytes==dump+13);
    {
        uint8_t sample[]={92,1,0,0,87,3,7,0};
        va_span snapshot={sample,sizeof(sample)};
        va_jit_trace_start trace={1,7,0x1004b};
        va_jit_patch_info patch={0};
        CHECK(va_jit_patch(root.profile,0x70357,&patch)==VA_OK && patch.kind==VA_JIT_TRACE &&
              patch.trace==7 && !patch.original && !patch.header);
        out[0]=0xaa;
        CHECK(va_jit_recover_snapshot(root.profile,1,snapshot,NULL,0,out,4,&n)==VA_CONTEXT &&
              !n && out[0]==0xaa);
        CHECK(va_jit_snapshot_for(root.profile,jit,SIZE_MAX,snapshot,&trace,1,out,3,&n)==VA_CAPACITY &&
              n==4 && out[0]==0xaa);
        CHECK(va_jit_snapshot_for(root.profile,jit,0,snapshot,&trace,1,out,4,&n)==VA_OK &&
              n==4 && !memcmp(out,dump+13,4));
        CHECK(va_jit_recover_snapshot(root.profile,2,snapshot,&trace,1,out,4,&n)==VA_ARGUMENT);
        CHECK(va_jit_recover_snapshot(root.profile,1,snapshot,NULL,1,out,4,&n)==VA_ARGUMENT);
        CHECK(va_jit_patch(root.profile,0x70357,NULL)==VA_ARGUMENT);
    }
    out[0]=0xaa;
    CHECK(va_jit_splice(jit,0,0,0,insert,VA_LUA_PRESERVE,out,21,&n)==VA_CAPACITY && n==22 && out[0]==0xaa);
    CHECK(va_jit_splice(jit,0,0,0,insert,VA_LUA_PRESERVE,out,22,&n)==VA_OK && out[13]==18 && out[17]==75);
    {
        uint8_t sample[]={27,76,74,2,0,0,24,0,0,4,0,0,0,4,0,
                          77,0,2,128,18,0,0,0,79,0,254,127,75,0,1,0,0};
        uint8_t name='i', named[64]={0}, changed[64]={0};
        va_span source={sample,sizeof(sample)}, code={sample+15,16};
        va_jit_debug_local local={{&name,1},2,3,0};
        size_t lines[]={1,2,3,4};
        va_jit_debug_info debug={1,4,lines,4,NULL,0,&local,1};
        va_jit_for_loop_info loop={0};
        CHECK(va_jit_for_loop(source,SIZE_MAX,8,&loop)==VA_OK && loop.body==4 &&
              loop.step==8 && loop.exit==12 && loop.register_end==4 && !loop.results);
        CHECK(va_jit_for_loop(source,SIZE_MAX,1,&loop)==VA_ALIGNMENT && loop.step==8);
        CHECK(va_jit_debug_locals(source,SIZE_MAX,NULL,0,&n)==VA_OK && !n);
        local.special=2;
        CHECK(va_jit_rewrite_with_debug(source,0,code,&debug,named,64,&n)==VA_ARGUMENT);
        local.special=0;
        CHECK(va_jit_rewrite_with_debug(source,0,code,&debug,named,42,&n)==VA_CAPACITY && n==43 && !named[0]);
        CHECK(va_jit_rewrite_with_debug(source,SIZE_MAX,code,&debug,named,64,&n)==VA_OK);
        va_span with_names={named,n};
        CHECK(va_jit_splice_with_debug(with_names,0,4,4,insert,NULL,1,changed,64,&n)==VA_ARGUMENT);
        CHECK(va_jit_splice_with_debug(with_names,0,4,4,insert,NULL,0,changed,64,&n)==VA_CONTEXT);
        CHECK(va_jit_splice_with_debug(with_names,0,4,4,insert,lines,1,changed,47,&n)==VA_CAPACITY && n==48 && !changed[0]);
        CHECK(va_jit_splice_with_debug(with_names,SIZE_MAX,4,4,insert,lines,1,changed,64,&n)==VA_OK);
        va_span grown={changed,n};
        CHECK(va_jit_debug_locals(grown,0,&local,0,&n)==VA_CAPACITY && n==1 && local.end_pc==3);
        CHECK(va_jit_debug_locals(grown,0,&local,1,&n)==VA_OK && local.start_pc==2 && local.end_pc==4);
        CHECK(!local.special && local.name.len==1 && local.name.data[0]=='i');
        CHECK(va_jit_for_loop(grown,SIZE_MAX,0,&loop)==VA_OK && loop.body==4 && loop.step==12);
    }
    va_power_vector vector;
    uint8_t addv[]={16,34,24,0};
    CHECK(va_preset_at(VA_POWER,2,&entry,&p)==VA_OK);
    va_cursor vector_cursor={0};
    CHECK(va_step(p,addv,4,1,&vector_cursor,&i,&n)==VA_OK);
    CHECK(va_power_vector_effects(&i,&vector)==VA_OK && vector.vsr_written==(UINT64_C(1)<<33));

// Former lines 812..815
    uint8_t sw[]={0x45,2,0,0,0,0,0,0,0,1,0,0,0};
    va_cursor switch_cursor={0};
    CHECK(va_default(VA_CIL,&p)==VA_OK);
    CHECK(va_step(p,sw,sizeof(sw),1,&switch_cursor,&i,&n)==VA_OK);

// Former lines 840..845
    va_cursor arm_cursor={0};
    uint8_t aes[]={2,3,176,243};
    CHECK(parity_profile(VA_ARM,"a32-crypto",&p)==VA_OK);
    CHECK(va_step(p,aes,4,1,&arm_cursor,&i,&n)==VA_OK);
    CHECK(va_arm_vector_effects(&i,&arm_detail)==VA_OK && arm_detail.vector_read==15 &&
          arm_detail.vector_written==3);

// Former lines 970..1130
    va_mips_fp fp_masks;
    va_mips_register mreg;
    va_cursor fp_cursor={0};
    uint8_t add_d[]={0xc4,0x54,0x30,0x11};
    uint16_t fpr_id=0;
    CHECK(parity_profile(VA_MIPS,"micromips32",&p)==VA_OK);
    CHECK(va_mips_fpr(p,2,64,&fpr_id)==VA_OK);
    CHECK(va_mips_fp_register(fpr_id,&mreg)==VA_OK && mreg.kind==VA_MIPS_PAIR && mreg.index==2);
    CHECK(va_step(p,add_d,4,1,&fp_cursor,&i,&n)==VA_OK);
    CHECK(va_mips_fp_effects(&i,&fp_masks)==VA_OK && fp_masks.fpr_read==240 && fp_masks.fpr_written==12);
    {
        va_mips_fcsr fields={0};
        CHECK(va_mips_fcsr_effects(&i,&fields)==VA_OK && fields.rounding==VA_MIPS_ROUND_CURRENT);
        CHECK(fields.written==VA_MIPS_FCSR_CAUSE && (fields.read & VA_MIPS_FCSR_RM)==3);
        CHECK(fields.exceptions==(VA_MIPS_INEXACT|VA_MIPS_UNDERFLOW|VA_MIPS_OVERFLOW|VA_MIPS_INVALID));
        CHECK(fields.conditional==(uint32_t)fields.exceptions<<2);
        CHECK(va_mips_fcsr_effects(&i,NULL)==VA_ARGUMENT);
    }
    {
        uint8_t index=0;
        uint16_t bank=0,id=0;
        va_instruction material={0},reconstructed={0};
        material.size=reconstructed.size=sizeof(material);
        CHECK(parity_profile(VA_MIPS,"mips64r6",&p)==VA_OK);
        CHECK(va_mips_bank_id(VA_MIPS_CP2_CONDITION,7,&id)==VA_OK);
        CHECK(va_mips_bank_register(id,&bank,&index)==VA_OK && bank==VA_MIPS_CP2_CONDITION && index==7);
        CHECK(va_mips_bank_id(bank,8,&id)==VA_OPERAND);
        CHECK(va_mips_pc_relative(p,0x1004,VA_MIPS_LDPC,7,0xf88,&material)==VA_OK);
        CHECK(va_mips_standard_make(p,0x1004,material.code,material.operands,2,&reconstructed)==VA_OK);
        CHECK(va_encode(&reconstructed,0x1004,out,sizeof(out),&n)==VA_OK &&
              n==4 && !memcmp(out,"\xf1\xff\xfb\xec",4));
        CHECK(va_mips_standard_make(p,0x1004,material.code,material.operands,5,&reconstructed)==VA_OPERAND);
        CHECK(reconstructed.code==VA_MIPS_LDPC);
        va_mips_standard_access scalar={0};
        CHECK(va_mips_standard_effects(&reconstructed,&scalar)==VA_OK);
        CHECK(!scalar.gpr_read && scalar.gpr_written==128 && scalar.count==1 &&
              scalar.element_bits==64 && scalar.memory_read && !scalar.memory_written);
        CHECK(va_mips_micro_effects(&reconstructed,&scalar)==VA_UNSUPPORTED);
        va_mips_micro_access micro={0};
        CHECK(parity_profile(VA_MIPS,"micromips64r6",&p)==VA_OK);
        p.options|=VA_MIPS_TLBINV|VA_MIPS_XPA|VA_MIPS_COP2;
        CHECK(va_mips_micro_multiple(p,0,UINT32_C(0x20005000),UINT32_C(0x80030000),
                                     6,-12,&material)==VA_OK);
        CHECK(va_mips_micro_make(p,0,material.code,material.operands,2,&reconstructed)==VA_OK);
        CHECK(reconstructed.profile.options==p.options && va_mips_micro_effects(&reconstructed,&micro)==VA_OK);
        CHECK(micro.register_mask==UINT32_C(0x80030000) && micro.gpr_written==micro.register_mask &&
              micro.gpr_read==64 && micro.count==3 && micro.memory_bits==96 && micro.element_bits==32 &&
              micro.memory_read && !micro.memory_written && !micro.unpredictable);
        CHECK(va_encode(&reconstructed,0,out,sizeof(out),&n)==VA_OK &&
              n==4 && !memcmp(out,"\x46\x22\xf4\x5f",4));
        CHECK(va_mips_micro_multiple(p,0,material.code,UINT32_C(0x80030000),16,0,&reconstructed)==VA_OPERAND);
        CHECK(reconstructed.code==material.code);
        CHECK(va_mips_pc_relative(p,0x1006,VA_MIPS_LDPC,7,0x1008,&material)==VA_OK &&
              va_encode(&material,0x1006,out,sizeof(out),&n)==VA_OK &&
              n==4 && !memcmp(out,"\xf8\x78\x01\x00",4));
        CHECK(parity_profile(VA_MIPS,"mips32r5-ufr",&p)==VA_OK);
        p.options|=VA_MIPS_LLB|VA_MIPS_COP2;
        CHECK(va_mips_standard_make(p,0,UINT32_C(0x42000058),NULL,0,&material)==VA_OK);
        CHECK(material.profile.options==p.options && material.available==1);
        CHECK(va_encode(&material,0,out,sizeof(out),&n)==VA_OK &&
              n==4 && !memcmp(out,"\x58\0\0\x42",4));
    }
    {
        va_mips16_form_info form;
        size_t forms=0,extended=0;
        while (va_mips16_form_at(forms,&form)==VA_OK) {
            CHECK(form.name.len && (form.size==2 || form.size==4));
            if (form.extended_code) {
                CHECK(form.extended_code==(form.code|VA_MIPS16_EXTEND));
                ++extended;
            }
            ++forms;
        }
        CHECK(forms==66 && extended==31 && va_mips16_form_at(forms,&form)==VA_END);
        CHECK(parity_profile(VA_MIPS,"mips16",&p)==VA_OK);
        va_instruction made={0},head={0},slot={0};
        made.size=head.size=slot.size=sizeof(made);
        va_mips16_access access;
        va_mips16_frame frame={0x30,UINT32_C(0xc0ff00c0),128,0};
        CHECK(va_mips16_stack(p,0,frame,0,1,&made)==VA_OK && !made.len && !made.bytes);
        CHECK(va_encode(&made,0,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,"\x1a\xf7\xf0\x64",4));
        CHECK(va_mips16_effects(&made,&access)==VA_OK && access.has_frame && access.frame.bytes==128 &&
              access.transfer_count==14 && access.stack_adjustment==-128 && access.memory_written==56 &&
              access.transfers[13].reg==6 && access.transfers[13].offset==-48);
        frame.reserved=1;
        CHECK(va_mips16_stack(p,0,frame,0,1,&made)==VA_OPERAND && made.code==(VA_MIPS16_SAVE|VA_MIPS16_EXTEND));
        va_operand operands[2]={{0}};
        operands[0].kind=VA_REG; operands[0].value=2;
        operands[1].kind=VA_IMM; operands[1].value=0x1234;
        CHECK(va_mips16_make(p,0,VA_MIPS16_LI|VA_MIPS16_EXTEND,operands,2,&made)==VA_OK);
        CHECK(va_encode(&made,0,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,"\x22\xf2\x14\x6a",4));
        CHECK(va_mips16_branch(p,0,0,VA_MIPS16_ZERO,2,0,&made)==VA_OK && made.code==VA_MIPS16_BEQZ);
        CHECK(va_mips16_branch(p,0,0,VA_MIPS16_ALWAYS,2,0,&made)==VA_OPERAND);
        CHECK(va_mips16_register_jump(p,0,31,0,1,&made)==VA_OK && made.flow==VA_RETURN);
        CHECK(va_mips16_jump(p,0x1000,0x2000,0,&made)==VA_OK);
        operands[1].kind=VA_TARGET; operands[1].value=0x1008;
        CHECK(va_mips16_with_slot(&made,VA_MIPS16_ADDIU_PC,operands,2,&head,&slot)==VA_OK);
        CHECK(!head.len && !slot.len && slot.origin.ip==0x1004 && head.advance==4 && slot.advance==2);
        CHECK(va_mips16_effects(&head,&access)==VA_OK && access.has_link && access.link==0x1007);
        CHECK(va_mips16_effects(&slot,&access)==VA_OK && access.has_slot_origin && access.slot_origin==0x1000);
        CHECK(va_format(&slot,VA_DEFAULT,out,sizeof(out),&n)==VA_OK && n==21 && !memcmp(out,"addiu $2, $pc, 0x1008",21));
        va_item pair[2]={{0}};
        pair[0].instruction=&head; pair[1].instruction=&slot;
        va_block group={0x1004,pair,2};
        va_mapping mapping[2];
        va_result result={0};
        CHECK(va_layout(&group,1,mapping,2,out,sizeof(out),&result)==VA_OK && result.size==6 &&
              !memcmp(out,"\x00\x18\x00\x08\x01\x0a",6) && mapping[0].group_len==2 && !mapping[1].source_len);
        CHECK(va_mips16_with_slot(&made,VA_MIPS16_JR_RA,NULL,0,&head,&head)==VA_ARGUMENT);
        CHECK(va_mips16_with_slot(&made,VA_MIPS16_ADDIU_PC|VA_MIPS16_EXTEND,operands,2,&head,&slot)==VA_CONTEXT);
        slot.origin.b++;
        CHECK(va_mips16_effects(&slot,&access)==VA_CONTEXT && access.slot_origin==0x1000);
    }
    {
        va_profile mt;
        va_mips16e2_form_info form;
        va_mips16e2_detail detail;
        va_mips16_access access;
        va_instruction made={0},fresh={0};
        size_t forms=0,optional=0;
        made.size=fresh.size=sizeof(made);
        CHECK(parity_profile(VA_MIPS,"mips16e2",&p)==VA_OK);
        CHECK(parity_profile(VA_MIPS,"mips16e2-mt",&mt)==VA_OK);
        while (va_mips16e2_form_at(forms,&form)==VA_OK) {
            size_t count=0;
            va_profile active=form.requires_mt ? mt : p;
            CHECK(va_mips16e2_example(active,2,form.code,&made)==VA_OK &&
                  made.advance==4 && !made.len && !made.bytes && form.name.len);
            while (count<5 && made.operands[count].kind) ++count;
            CHECK(va_mips16_make(active,2,form.code,made.operands,count,&fresh)==VA_OK);
            CHECK(va_mips16_effects(&fresh,&access)==VA_OK && va_mips16e2_effects(&fresh,&detail)==VA_OK);
            CHECK(va_encode(&fresh,2,out,sizeof(out),&n)==VA_OK && n==4);
            CHECK(out[0]==(uint8_t)(form.code>>16) && out[1]==(uint8_t)(form.code>>24) &&
                  out[2]==(uint8_t)form.code && out[3]==(uint8_t)(form.code>>8));
            if (form.requires_mt) {
                CHECK(va_mips16e2_example(p,2,form.code,&made)==VA_UNSUPPORTED);
                ++optional;
            }
            ++forms;
        }
        CHECK(forms==50 && optional==8 && va_mips16e2_form_at(forms,&form)==VA_END);
        va_operand operands[4]={{0}};
        operands[0].kind=VA_REG; operands[0].value=2;
        operands[1].kind=VA_REG; operands[1].value=3;
        operands[2].kind=VA_IMM;
        operands[3].kind=VA_IMM; operands[3].value=32;
        CHECK(va_mips16_make(p,0,VA_MIPS16E2_EXT,operands,4,&made)==VA_OK);
        CHECK(va_encode(&made,0,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,"\x3f\xf0\x48\x33",4));
        operands[2].value=1;
        CHECK(va_mips16_make(p,0,VA_MIPS16E2_EXT,operands,4,&made)==VA_RANGE && made.code==VA_MIPS16E2_EXT);
        operands[1].kind=VA_INDEX; operands[1].value=13; operands[2].value=3;
        CHECK(va_mips16_make(p,0,VA_MIPS16E2_MFC0,operands,3,&made)==VA_OK);
        CHECK(va_mips16e2_effects(&made,&detail)==VA_OK &&
              detail.control==VA_MIPS16E2_READ_CP0 && detail.register_id==13 && detail.select==3);
        CHECK(va_mips16e2_example(p,0,VA_MIPS16E2_LWR,&made)==VA_OK &&
              va_mips16e2_effects(&made,&detail)==VA_OK && detail.merge==VA_MIPS16E2_RIGHT &&
              detail.merge_bytes[0]==4 && detail.merge_bytes[3]==1 && detail.minimum_read==1);
        CHECK(va_mips16e2_example(p,0,VA_MIPS16E2_SC,&made)==VA_OK &&
              va_mips16e2_effects(&made,&detail)==VA_OK && detail.reservation==VA_MIPS16E2_CONDITIONAL &&
              detail.minimum_written==0 && va_mips16_effects(&made,&access)==VA_OK && access.memory_written==4);
    }

// Former lines 1138..1173
    uint8_t evm_value[32],evm_data[]={0,0x5b},evm_dest=1;
    va_evm_op evm_op;
    CHECK(va_default(VA_EVM,&p)==VA_OK);
    CHECK(va_evm_opcode(p,0x9f,&evm_op)==VA_OK && evm_op.depth==17 && evm_op.available);
    CHECK(va_evm_push(p,evm_data,2,1,&i)==VA_OK && i.operands[0].data==evm_data+1);
    CHECK(va_evm_value(&i,evm_value)==VA_OK && evm_value[31]==0x5b);
    CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==2 && out[0]==0x60);
    CHECK(va_evm_is_jumpdest(out,n,1,&evm_dest)==VA_OK && !evm_dest);
    CHECK(va_evm_make(p,VA_EVM_ADDRESS,256,1,&i)==VA_RANGE && i.code==0x60);
    CHECK(va_evm_make(p,VA_EVM_ADDRESS,256,0,&i)==VA_OK && i.code==0x61);
    {
        uint8_t src[]={0x61,0,4,0x57,0x5b},dependency=0;
        va_cursor at={0};
        va_instruction decoded[3]={{0}};
        va_item pair[3]={{0}};
        va_block blocks[]={{100,pair,2},{255,pair+2,1}};
        va_mapping mapping[3];
        for (size_t t=0;t<3;++t) {
            size_t pos=t?2+t:0;
            decoded[t].size=sizeof(va_instruction);
            CHECK(va_step(p,src+pos,sizeof(src)-pos,1,&at,decoded+t,&n)==VA_OK);
            pair[t].instruction=decoded+t;
        }
        CHECK(va_layout(blocks,2,mapping,3,NULL,0,&result)==VA_CONTEXT);
        CHECK(va_evm_declare_jump(decoded,1,decoded)==VA_OK && decoded[0].bytes==src);
        CHECK(va_evm_dependency(decoded,&dependency)==VA_OK && dependency==VA_EVM_DECLARED_JUMP_ADDRESS);
        CHECK(va_evm_dependency(decoded+1,&dependency)==VA_OK && dependency==VA_EVM_JUMPI);
        CHECK(va_layout(blocks,2,mapping,3,NULL,0,&result)==VA_CAPACITY && result.size==4);
        CHECK(va_layout(blocks,2,mapping,3,out,sizeof(out),&result)==VA_OK &&
              mapping[0].source_len==3 && mapping[0].len==2 && out[0]==0x60 && out[1]==255 &&
              out[2]==0x57 && out[3]==0x5b);
        CHECK(va_evm_make(p,VA_EVM_JUMP_ADDRESS,255,1,decoded)==VA_OK);
        CHECK(va_layout(blocks,2,mapping,3,out,sizeof(out),&result)==VA_OK);
        blocks[1].base=256;
        CHECK(va_layout(blocks,2,mapping,3,NULL,0,&result)==VA_CONTEXT);
    }

// Former lines 1232..1265
    {
        uint8_t raw[]={0x22,0x17,0x28,1,0,0,6,0x26,0x2a};
        uint8_t signature[]={0,1,8,8};
        va_span body={raw,sizeof(raw)}, blob={signature,sizeof(signature)};
        va_cil_signature owner={0};
        va_cil_resolution rows[2]={{0}};
        va_cil_entry entries[4]={{99,99}};
        va_cil_stack stack={0};
        va_cil_token token={0};
        va_cursor at={0};
        va_effects effect={0};
        CHECK(va_default(VA_CIL,&p)==VA_OK);
        CHECK(va_cil_parse_signature(blob,&rows[0].signature)==VA_OK);
        CHECK(rows[0].signature.parameters==1 && rows[0].signature.returns_value);
        CHECK(va_cil_method_tokens(p,body,&token,1,&n)==VA_OK && n==1 &&
              token.kind==VA_CIL_METHOD && token.value==0x06000001);
        rows[0].token=token.value;
        rows[1]=rows[0];
        CHECK(va_cil_analyze_stack(p,body,&owner,NULL,0,NULL,0,&stack)==VA_CONTEXT);
        CHECK(va_cil_analyze_stack(p,body,&owner,rows,2,NULL,0,&stack)==VA_ARGUMENT);
        CHECK(va_cil_analyze_stack(p,body,&owner,rows,1,entries,3,&stack)==VA_CAPACITY);
        CHECK(stack.maximum==1 && stack.reachable==4 && entries[0].offset==99);
        CHECK(va_cil_analyze_stack(p,body,&owner,rows,1,entries,4,&stack)==VA_OK);
        CHECK(entries[2].offset==6 && entries[2].height==1 && entries[3].height==0);
        CHECK(va_step(p,raw+2,5,1,&at,&i,&n)==VA_OK);
        CHECK(va_cil_tokens(&i,&token,1,&n)==VA_OK && n==1 && token.value==rows[0].token);
        CHECK(va_cil_effects(&i,&rows[0].signature,&owner,1,&effect)==VA_OK &&
              effect.pop==1 && effect.push==1);
        i.operands[0].value=0x06000002;
        CHECK(va_cil_tokens(&i,&token,1,&n)==VA_OK && token.value==0x06000002);
        i.len=0;
        i.bytes=NULL;
        CHECK(va_cil_tokens(&i,&token,1,&n)==VA_OK && token.value==0x06000002);
    }

// Former lines 1655..1881
        va_arm_media_form form;
        va_operand regs[3]={{0}};
        va_cursor pred={0};
        for (k=0;k<3;++k) {
            regs[k].kind=VA_REG;
            regs[k].value=k+1;
        }
        k=0;
        do {
            CHECK(va_arm_media_at(k++,&form)==VA_OK);
        } while(form.name.len!=6 || memcmp(form.name.data,"sadd16",6));
        CHECK(form.requires_dsp && form.a32_code && form.t32_code);
        pred.ip=2;
        pred.a=8;
        CHECK(parity_profile(VA_ARM,"t32-m",&p)==VA_OK);
        CHECK(va_arm_media_make(p,pred,form.t32_code,14,regs,3,&i)==VA_UNSUPPORTED);
        CHECK(parity_profile(VA_ARM,"t32-dsp",&p)==VA_OK);
        CHECK(va_arm_media_make(p,pred,form.t32_code,14,regs,3,&i)==VA_OK &&
              i.effects.written==VA_ARM_GE && i.origin.a==8);
        CHECK(va_encode(&i,2,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x92\xfa\x03\xf1",4));
        CHECK(va_encode(&i,4,out,sizeof(out),&n)==VA_CONTEXT);
        CHECK(parity_profile(VA_ARM,"t32",&p)==VA_OK);
        for (k=0;k<13;++k) CHECK(va_arm_coprocessor_at(16,k,&i)==VA_OK);
        CHECK(va_arm_coprocessor_at(16,13,&i)==VA_END);
        CHECK(va_arm_coprocessor_at(16,0,&i)==VA_OK && i.code==0xee000e10);
        va_operand cp_args[5];
        memcpy(cp_args,i.operands,sizeof(cp_args));
        CHECK(va_arm_coprocessor_make(p,pred,i.code,14,cp_args,5,&i)==VA_OK);
        CHECK(va_encode(&i,2,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x44\xee\xd5\x3e",4));
        va_arm_vfp_info vf;
        CHECK(parity_profile(VA_ARM,"t32-m-fp",&p)==VA_OK);
        CHECK(va_arm_vfp_register(32,0,&regs[0])==VA_OK);
        CHECK(va_arm_vfp_register(32,4,&regs[1])==VA_OK);
        CHECK(va_arm_vfp_register(32,1,&regs[2])==VA_OK);
        CHECK(va_arm_vfp_make(p,pred,0xee300a00,14,regs,3,&i)==VA_OK);
        CHECK(va_arm_vfp_query(&i,&vf)==VA_OK && vf.predicable && !vf.has_immediate &&
              !vf.has_list && i.effects.written==VA_ARM_FPSCR_EXCEPTIONS);
        CHECK(va_encode(&i,2,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x32\xee\x20\x0a",4));
        va_arm_mve_info vec_pred={0};
        va_profile mve={0};
        va_cursor vect={0};
        CHECK(va_arm_mve_query(&i,&vec_pred)==VA_UNSUPPORTED);
        for (k=0;k<846;++k) {
            CHECK(va_arm_mve_at(k,&i)==VA_OK && !i.len && i.available);
            CHECK(va_arm_mve_query(&i,&vec_pred)==VA_OK && !vec_pred.mask_before);
            CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4);
        }
        CHECK(va_arm_mve_at(k,&i)==VA_END && parity_profile(VA_ARM,"t32-mve",&mve)==VA_OK);
        {
            va_arm_loop_info loop={0};
            va_operand operands[3]={0};
            for (k=0;k<19;++k) {
                CHECK(va_arm_loop_at(k,&i)==VA_OK && !i.len && i.advance==4);
                CHECK(va_arm_loop_query(&i,&loop)==VA_OK && !loop.constrained);
                CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4);
            }
            CHECK(va_arm_loop_at(k,&i)==VA_END);
            operands[0].kind=VA_REG; operands[0].value=14;
            operands[1].kind=VA_REG; operands[1].value=2;
            operands[2].kind=VA_TARGET; operands[2].value=12;
            CHECK(va_arm_loop_make(mve,vect,0xf020c001,operands,3,&i)==VA_OK);
            CHECK(va_arm_loop_query(&i,&loop)==VA_OK && loop.gpr_read==4 &&
                  loop.conditional_gpr_write==(1u<<14) && loop.ltpsize_write==2 &&
                  loop.element_bits==32 && loop.needs_mve && !loop.allows_it);
            CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 &&
                  !memcmp(out,"\x22\xf0\x05\xc0",4));
            i.operands[1].value=13;
            CHECK(va_arm_loop_query(&i,&loop)==VA_OPERAND && loop.gpr_read==4);
        }
        {
            va_instruction group[2]={{0}};
            va_arm_predicate_info info={0};
            va_operand fields[2]={{0}},branch={0};
            va_cursor start={0};
            va_profile thumb={0};
            group[0].size=group[1].size=sizeof(va_instruction);
            fields[0].kind=fields[1].kind=VA_IMM;
            fields[0].value=1; fields[1].value=8;
            branch.kind=VA_TARGET; branch.value=0x100;
            CHECK(parity_profile(VA_ARM,"t32",&thumb)==VA_OK);
            CHECK(va_arm_thumb16_make(thumb,start,0xbf01,14,fields,2,group)==VA_OK);
            CHECK(va_arm_predicate_query(group,&info)==VA_OK && info.kind==VA_ARM_PRED_IT &&
                  info.slots_after==1 && info.next.a==0x18 && info.next.ip==2 && info.next.position==2);
            CHECK(va_arm_branch32_make(thumb,info.next,VA_ARM_BRANCH32_B_W,14,&branch,1,&group[1])==VA_OK);
            CHECK(va_arm_predicate_query(&group[1],&info)==VA_OK && info.kind==VA_ARM_PRED_SCALAR &&
                  info.condition==1 && !info.slots_after && info.next.position==6);
            CHECK(va_arm_predicate_encode_group(group,2,0,NULL,0,&n)==VA_CAPACITY && n==6);
            CHECK(va_arm_predicate_encode_group(group,2,0,out,sizeof(out),&n)==VA_OK &&
                  n==6 && !memcmp(out,"\x18\xbf\x00\xf0\x7d\xb8",6));
            CHECK(va_arm_predicate_with_state(&group[1],8,0,&group[1])==VA_OK);
            CHECK(va_arm_predicate_encode_group(group,2,0,out,sizeof(out),&n)==VA_CONTEXT && n==0);
            group[0].operands[0].value=0;
            CHECK(va_arm_predicate_encode_group(group,2,0,out,sizeof(out),&n)==VA_OK && out[0]==8);
        }
        {
            va_profile thumb_base={0};
            va_operand destination={0};
            CHECK(parity_profile(VA_ARM,"t32-m",&thumb_base)==VA_OK);
            thumb_base.extensions_hi=UINT64_C(1)<<4;
            for (k=0;k<79;++k) {
                CHECK(va_arm_thumb16_at(thumb_base,k,&i)==VA_OK && !i.len && i.advance==2);
                CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==2);
            }
            CHECK(va_arm_thumb16_at(thumb_base,k,&i)==VA_END);
            destination.kind=VA_TARGET; destination.value=8;
            CHECK(va_arm_thumb16_make(thumb_base,vect,0xd000,1,&destination,1,&i)==VA_OK);
            CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==2 &&
                  out[0]==2 && out[1]==0xd1);
            CHECK(va_arm_thumb16_make(thumb_base,vect,0xd000,14,&destination,1,&i)==VA_OPERAND);
            CHECK(va_arm_thumb16_make(thumb_base,vect,0xbf01,14,NULL,0,&i)==VA_PROFILE);
            CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==2 && out[1]==0xd1);
        }
        CHECK(va_arm_mve_make(mve,vect,0xfe710f4d,NULL,0,&i)==VA_OK);
        CHECK(va_arm_mve_query(&i,&vec_pred)==VA_OK && vec_pred.p0_read && vec_pred.p0_written);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x31\xfe\x4d\x0f",4));
        va_arm_neon_info neon;
        va_arm_vector masks;
        CHECK(va_arm_neon_query(&i,&neon)==VA_UNSUPPORTED);
        for (k=0;k<1048;++k) {
            CHECK(va_arm_neon_at(16,k,&i)==VA_OK && !i.len && i.available);
            CHECK(va_arm_neon_query(&i,&neon)==VA_OK && neon.t32_code==i.code &&
                  !neon.undefined_registers && !(neon.feature & ~i.profile.options));
            CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4);
        }
        CHECK(va_arm_neon_at(16,k,&i)==VA_END && i.code==neon.t32_code);
        CHECK(va_arm_neon_at(64,0,&i)==VA_PROFILE && va_arm_neon_at(16,0,NULL)==VA_ARGUMENT);
        CHECK(va_arm_neon_register(128,16,&regs[0])==VA_OPERAND);
        for (k=0;k<3;++k) CHECK(va_arm_neon_register(128,(uint8_t)k,&regs[k])==VA_OK);
        CHECK(parity_profile(VA_ARM,"t32",&p)==VA_OK);
        CHECK(va_arm_neon_make(p,pred,0xef200840,regs,3,&i)==VA_OK);
        CHECK(va_arm_neon_query(&i,&neon)==VA_OK && neon.a32_code==0xf2200840 &&
              neon.allows_it && !neon.feature && neon.suffix.len==3 &&
              !memcmp(neon.suffix.data,"i32",3) && i.origin.a==8);
        CHECK(va_arm_vector_effects(&i,&masks)==VA_OK && masks.vector_read==60 &&
              masks.vector_written==3);
        CHECK(va_encode(&i,2,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x22\xef\x44\x08",4));
        CHECK(va_encode(&i,4,out,sizeof(out),&n)==VA_CONTEXT);
        CHECK(va_arm_neon_make(p,pred,neon.a32_code,regs,3,&i)==VA_UNSUPPORTED);
        CHECK(va_arm_neon_make(p,pred,neon.t32_code,NULL,3,&i)==VA_ARGUMENT);
        CHECK(va_arm_neon_make(p,pred,neon.t32_code,regs,2,&i)==VA_OPERAND);
        CHECK(i.code==neon.t32_code && i.origin.a==8);
        va_arm_structure_info transfer;
        uint32_t selector=0;
        CHECK(va_arm_structure_query(&i,&transfer)==VA_UNSUPPORTED);
        for (k=0;k<978;++k) {
            CHECK(va_arm_structure_at(16,k,&i)==VA_OK && !i.len && i.available);
            CHECK(va_arm_structure_query(&i,&transfer)==VA_OK && transfer.t32_code==i.code);
            CHECK(va_arm_structure_select(16,&transfer.form,&selector)==VA_OK && selector==i.code);
            CHECK(transfer.transfer_bytes*8==i.operands[2].width);
            CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4);
        }
        CHECK(va_arm_structure_at(16,k,&i)==VA_END && i.code==selector);
        CHECK(va_arm_structure_at(64,0,&i)==VA_PROFILE && va_arm_structure_at(16,0,NULL)==VA_ARGUMENT);
        va_arm_structure_form lane={128,VA_ARM_STRUCTURE_LANE,VA_ARM_STRUCTURE_REGISTER,1,4,32,4,2,{0}};
        CHECK(va_arm_structure_select(16,&lane,&selector)==VA_OK);
        va_operand operands[4]={{0}};
        CHECK(va_arm_neon_register(64,8,&operands[0])==VA_OK);
        operands[1].kind=operands[3].kind=VA_IMM;
        operands[1].value=4;
        operands[3].value=1;
        CHECK(va_arm_structure_memory(selector,1,-1,&operands[2])==VA_OPERAND);
        CHECK(va_arm_structure_memory(selector,1,0,&operands[2])==VA_OK &&
              operands[2].scale==1 && !operands[2].index);
        CHECK(va_arm_structure_make(p,pred,selector,operands,4,&i)==VA_OK);
        CHECK(va_arm_structure_query(&i,&transfer)==VA_OK && transfer.register_mask==0x5500 &&
              transfer.transfer_bytes==16 && transfer.form.stride==2 && i.origin.a==8);
        CHECK(va_encode(&i,2,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\xa1\xf9\xe0\x8b",4));
        CHECK(va_encode(&i,4,out,sizeof(out),&n)==VA_CONTEXT);
        lane.reserved[2]=1;
        CHECK(va_arm_structure_select(16,&lane,&selector)==VA_OPERAND && i.code==selector);
        operands[3].value=2;
        CHECK(va_arm_structure_make(p,pred,selector,operands,4,&i)==VA_RANGE && i.code==selector);
        va_arm_status_form psr;
        CHECK(va_arm_status_query(&i,&psr)==VA_UNSUPPORTED);
        for (k=0;k<98;++k) CHECK(va_arm_status_at(p,k,&psr)==VA_OK && psr.name.len);
        CHECK(va_arm_status_at(p,k,&psr)==VA_END && va_arm_status_at(p,0,NULL)==VA_ARGUMENT);
        va_operand bank[2]={{0}};
        bank[0].kind=bank[1].kind=VA_REG;
        bank[0].value=4;
        bank[1].value=770;
        CHECK(va_arm_status_make(p,pred,0xf3e08020u|(2u<<16),14,bank,2,&i)==VA_OK);
        CHECK(va_arm_status_query(&i,&psr)==VA_OK && psr.bank==VA_ARM_STATUS_BANKED &&
              psr.action==VA_ARM_STATUS_READ && psr.register_id==770 && psr.selector==2);
        CHECK(va_encode(&i,2,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\xe2\xf3\x20\x84",4));
        bank[1].value=769;
        CHECK(va_arm_status_make(p,pred,psr.code,14,bank,2,&i)==VA_OPERAND && i.code==psr.code);
        va_arm_thumb_imm_form wide;
        for (k=0;k<33;++k) CHECK(va_arm_thumb_imm_at(k,&wide)==VA_OK && wide.name.len);
        CHECK(va_arm_thumb_imm_at(k,&wide)==VA_END && va_arm_thumb_imm_at(0,NULL)==VA_ARGUMENT);
        regs[0].value=3;
        regs[1].kind=VA_TARGET;
        regs[1].value=0x1210;
        pred.ip=0x1002;
        pred.a=0;
        CHECK(va_arm_thumb_imm_make(p,pred,0xf20f0000,regs,2,&i)==VA_OK);
        CHECK(va_encode(&i,0x1110,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x0f\xf2\xfc\x03",4));
        regs[1].kind=VA_IMM;
        CHECK(va_arm_thumb_imm_make(p,pred,i.code,regs,2,&i)==VA_OPERAND);
        va_arm_thumb_mem_op access={0};
        va_arm_thumb_mem_info meminfo={0};
        CHECK(sizeof(access)==16 && sizeof(meminfo)==32);
        CHECK(va_arm_thumb_mem_query(&i,&meminfo)==VA_UNSUPPORTED);
        access.kind=VA_ARM_TM_LDR;
        access.address=VA_ARM_TM_POST;
        access.rt=15;
        access.base=13;
        access.displacement=4;
        CHECK(va_arm_thumb_mem_make(p,pred,&access,&i)==VA_OK && i.flow==VA_RETURN);
        CHECK(va_arm_thumb_mem_query(&i,&meminfo)==VA_OK && !meminfo.constrained &&
              meminfo.gpr_read==0x2000 && meminfo.gpr_written==0xa000 && meminfo.bytes==4 &&
              meminfo.stack==VA_ARM_TM_POP && meminfo.updates_base && meminfo.writeback==4);
        CHECK(va_encode(&i,0x1004,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x5d\xf8\x04\xfb",4));
        access.rt=13;
        CHECK(va_arm_thumb_mem_make(p,pred,&access,&i)==VA_OPERAND && i.flow==VA_RETURN);
        access.reserved=1;
        CHECK(va_arm_thumb_mem_make(p,pred,&access,&i)==VA_OPERAND);
        CHECK(va_arm_thumb_mem_make(p,pred,NULL,&i)==VA_ARGUMENT);
        CHECK(va_arm_thumb_mem_query(&i,NULL)==VA_ARGUMENT);

// Former lines 1883..1950
    {
        va_cursor at={0};
        va_arm_control32_form form={0};
        va_arm_r_barrier effect={0};
        va_name dfb={(const uint8_t *)"dfb",3};
        CHECK(parity_profile(VA_ARM,"a32-r",&p)==VA_OK);
        CHECK(va_arm_control32_named(p,dfb,0,&form)==VA_OK && form.available && !form.allows_predicate);
        CHECK(va_arm_control32_make(p,at,form.code,14,NULL,0,&i)==VA_OK);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,"\x4c\xf0\x7f\xf5",4));
        CHECK(va_arm_r_barrier_query(&i,2,0,0,&effect)==VA_OK && effect.kind==VA_ARM_R_DFB &&
              effect.domain==VA_ARM_R_SY && effect.scope==VA_ARM_R_ALL_LEVELS && effect.option==12);
        CHECK(va_arm_r_barrier_query(&i,3,0,1,&effect)==VA_RANGE && effect.scope==VA_ARM_R_ALL_LEVELS);
        CHECK(va_arm_r_barrier_query(&i,0,1,1,&effect)==VA_OK && effect.scope==VA_ARM_R_SAME_VMID);
        CHECK(va_arm_r_barrier_query(&i,0,0,1,NULL)==VA_ARGUMENT);
    }
    {
        va_cursor at={0};
        va_arm_control32_form form={0},found={0};
        va_arm_prefetch_op op={0};
        va_arm_prefetch_info hint={0};
        va_name name={(const uint8_t *)"CPSIE",5};
        const char adr_text[]="adrne r1, 0x1014";
        va_operand args[2]={{0}};
        uint32_t key=0;
        size_t k;
        CHECK(sizeof(op)==16 && sizeof(hint)==20 && parity_profile(VA_ARM,"a32",&p)==VA_OK);
        for (k=0;k<29;k++) {
            CHECK(va_arm_control32_at(p,k,&form)==VA_OK && form.name.len);
            CHECK(va_arm_control32_from_code(p,form.code,&found)==VA_OK && form.arity==found.arity);
            CHECK(va_arm_control32_named(p,form.name,form.arity,&found)==VA_OK && form.code==found.code);
        }
        CHECK(va_arm_control32_at(p,k,&form)==VA_END && va_arm_control32_at(p,0,NULL)==VA_ARGUMENT);
        CHECK(va_arm_control32_from_code(p,0,&found)==VA_UNSUPPORTED);
        CHECK(va_arm_control32_named(p,name,2,&form)==VA_OK && form.arity==2 && !form.allows_predicate);
        name.data=NULL;
        CHECK(va_arm_control32_named(p,name,2,&found)==VA_ARGUMENT);
        args[0].kind=args[1].kind=VA_IMM;
        args[0].value=3;
        args[1].value=19;
        CHECK(va_arm_control32_make(p,at,form.code,14,args,2,&i)==VA_OK && !i.len);
        CHECK(va_arm_control32_query(&i,&found)==VA_OK && found.code==form.code);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,"\xd3\x00\x0a\xf1",4));
        CHECK(va_arm_control32_make(p,at,form.code,1,args,2,&i)!=VA_OK && i.code==found.code);
        CHECK(va_arm_control32_make(p,at,form.code,14,NULL,2,&i)==VA_ARGUMENT);
        CHECK(va_arm_prefetch_query(&i,&hint)==VA_UNSUPPORTED);
        op.hint=VA_ARM_PLD;
        op.address=VA_ARM_PREFETCH_REGISTER;
        op.base=2;
        op.subtract=1;
        op.shift=VA_ARM_ROR;
        CHECK(va_arm_prefetch_select(p,&op,&key)==VA_OK && key==0xf750f000);
        CHECK(va_arm_prefetch_make(p,at,&op,&i)==VA_OK && !i.len && i.code==key);
        CHECK(va_arm_prefetch_query(&i,&hint)==VA_OK && hint.gpr_read==5 && !hint.negative_zero &&
              hint.op.subtract==1 && hint.op.index==0 && hint.op.shift==VA_ARM_ROR);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,"\x60\xf0\x52\xf7",4));
        op.reserved=1;
        CHECK(va_arm_prefetch_make(p,at,&op,&i)==VA_OPERAND && i.code==key);
        CHECK(va_arm_prefetch_query(NULL,&hint)==VA_ARGUMENT);
        CHECK(va_arm_control32_query(&i,&form)==VA_UNSUPPORTED);
        at.ip=0x1000;
        CHECK(va_arm_adr32(p,at,1,1,0x1014,&i)==VA_OK && !i.len && i.operands[1].value==0x1014);
        CHECK(va_format(&i,VA_DEFAULT,out,sizeof(out),&n)==VA_OK &&
              n==sizeof(adr_text)-1 && !memcmp(out,adr_text,n));
        CHECK(va_encode(&i,at.ip,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,"\x0c\x10\x8f\x12",4));
        CHECK(va_arm_adr32(p,at,14,15,0x1014,&i)==VA_OPERAND && i.operands[1].value==0x1014);
        i.operands[2].kind=VA_IMM;
        CHECK(va_format(&i,VA_DEFAULT,out,sizeof(out),&n)==VA_OPERAND);
    }

// Former lines 2354..2504
    {
        const uint8_t transfers[]={3,0xb5,0xdf,0xe8,3,0xf0};
        va_cursor at={0};
        va_arm_transfer_info info={0};
        uint32_t target=0;
        CHECK(parity_profile(VA_ARM,"t32",&p)==VA_OK);
        CHECK(va_step(p,transfers,sizeof(transfers),1,&at,&i,&n)==VA_OK);
        CHECK(va_arm_transfer_query(&i,&info)==VA_OK && info.base==13 && info.banked_sp==UINT8_MAX &&
              info.addressing==VA_ARM_DECREMENT_BEFORE && info.first_offset==-12 && info.writeback==-12 &&
              info.gpr_read==0x6003 && info.gpr_written==0x2000 && !info.load);
        CHECK(va_arm_table_target(&i,0,&target)==VA_UNSUPPORTED);
        CHECK(va_step(p,transfers+2,sizeof(transfers)-2,1,&at,&i,&n)==VA_OK);
        CHECK(va_arm_table_target(&i,5,&target)==VA_OK && target==16);
        CHECK(va_arm_table_target(&i,256,&target)==VA_RANGE && target==16);
    }
    {
        const uint8_t snapshot[]={62,1,0xff,0xfe,9,0,4,0,83,0};
        const uint8_t baseline[]={93,1,0,0,9,0,4,0,83,0};
        va_span stream={snapshot,sizeof(snapshot)};
        va_python_opcode op={0};
        va_cursor at={0};
        CHECK(parity_profile(VA_CPYTHON,"cpython312-adaptive",&p)==VA_OK);
        CHECK(va_python_opcode_info(p,62,&op)==VA_OK && op.baseline==93 && op.cache_words==1);
        CHECK(va_step(p,snapshot,sizeof(snapshot),1,&at,&i,&n)==VA_OK && at.position==4);
        CHECK(va_python_deoptimize(&i,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,baseline,n));
        CHECK(va_python_deoptimize_stream(p,stream,0,NULL,0,&n)==VA_CAPACITY && n==sizeof(snapshot));
        CHECK(va_python_deoptimize_stream(p,stream,0,out,sizeof(out),&n)==VA_OK &&
              n==sizeof(baseline) && !memcmp(out,baseline,n));
        va_python_stack io={0};
        CHECK(va_python_stack_io(p,62,1,1,&io)==VA_OK && !io.pop && io.push==1);
        va_python_window window={0};
        va_python_operands shape={0};
        CHECK(va_python_compiler_window(p,62,1,&window)==VA_OK && window.inputs==1 && window.outputs==2);
        CHECK(va_python_operand_spec(p,62,&shape)==VA_OK && shape.kind==VA_PYTHON_DESTINATION);
        CHECK(va_python_canonical(&i,&i)==VA_CONTEXT && i.len==4);
        CHECK(parity_profile(VA_CPYTHON,"cpython312",&p)==VA_OK);
        va_name attr={(const uint8_t *)"load_super_attr",15};
        va_operand operands[3]={{0}};
        operands[0].kind=VA_INDEX; operands[0].value=256;
        operands[1].kind=VA_IMM; operands[1].value=1;
        operands[2]=operands[1];
        CHECK(va_python_select(p,attr,operands,3,&i)==VA_OK && i.code==141 && !i.len);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==6 &&
              out[0]==144 && out[1]==4 && out[2]==141 && out[3]==3);
        CHECK(va_python_operand_spec(p,i.code,&shape)==VA_OK && shape.kind==VA_PYTHON_NAME &&
              shape.flags==2 && !shape.comparison_mask);
        i.modifiers=3;
        CHECK(va_python_canonical(&i,&i)==VA_OK && !i.modifiers && i.advance==6);
        CHECK(va_python_select(p,attr,operands,2,&i)==VA_OPERAND && i.code==141);
        CHECK(va_python_select(p,attr,NULL,2,&i)==VA_ARGUMENT);
        CHECK(va_python_select(p,attr,operands,3,NULL)==VA_ARGUMENT);
        CHECK(va_python_compiler_window(p,105,0x7fffffff,&window)==VA_OK &&
              window.inputs==0xfffffffeu && window.outputs==1);
        CHECK(parity_profile(VA_CPYTHON,"cpython312-adaptive",&p)==VA_OK);
        CHECK(va_python_compare(p,VA_PYTHON_LT,&i)==VA_CONTEXT);
        CHECK(parity_profile(VA_CPYTHON,"cpython311",&p)==VA_OK);
        CHECK(va_python_make(p,110,VA_PYTHON_TARGET,3,&i)==VA_ALIGNMENT);
        CHECK(va_python_make(p,110,VA_PYTHON_TARGET,516,&i)==VA_OK && !i.len);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 &&
              out[0]==144 && out[1]==1 && out[2]==110 && !out[3]);
        CHECK(va_python_compare(p,VA_PYTHON_NE,&i)==VA_OK && i.operands[0].value==3);
        CHECK(va_python_load_attr(p,256,1,VA_PYTHON_OBJECT,&i)==VA_OK && i.code==160);
        CHECK(i.opcode_offset==2 && i.advance==24 && !i.bytes);
        CHECK(va_python_load_attr(p,1,2,VA_PYTHON_OBJECT,&i)==VA_ARGUMENT && i.code==160);
        CHECK(va_python_make(p,100,VA_PYTHON_OPARG,UINT64_MAX,&i)==VA_RANGE && i.code==160);
        CHECK(va_python_make(p,100,VA_PYTHON_OPARG,0,NULL)==VA_ARGUMENT);
        CHECK(va_python_stack_io(p,93,1,-1,&io)==VA_CONTEXT);
        CHECK(va_python_stack_io(p,93,1,1,&io)==VA_OK && io.pop==1 && !io.push);
        CHECK(va_python_stack_io(p,93,1,0,&io)==VA_OK && !io.pop && io.push==1);
        CHECK(va_python_stack_io(p,93,1,2,&io)==VA_ARGUMENT);
        CHECK(va_python_stack_io(p,93,1,0,NULL)==VA_ARGUMENT);
    }
    {
        const uint8_t cast[]={0xfb,24,1,0,0x6e,0xc0,0};
        va_cursor at={0};
        va_wasm_gc_operator op={0};
        va_wasm_gc_immediate arg={0},readback={0};
        CHECK(parity_profile(VA_WASM,"wasm-gc",&p)==VA_OK);
        CHECK(va_wasm_gc(24,&op)==VA_OK && op.code==0xfb18 &&
              op.shape==VA_GC_BRANCH && op.pop==1 && op.push==-1);
        CHECK(va_wasm_gc(31,&op)==VA_UNSUPPORTED && va_wasm_gc(0,NULL)==VA_ARGUMENT);
        arg.shape=VA_GC_BRANCH;
        arg.source.abstract_type=VA_WASM_ANYREF;
        arg.source.nullable=1;
        arg.target.index=64;
        memset(out,0xcc,sizeof(out));
        CHECK(va_wasm_gc_make(p,24,arg,out,sizeof(cast)-1,&n)==VA_CAPACITY &&
              n==sizeof(cast) && out[0]==0xcc && out[n-2]==0xcc);
        CHECK(va_wasm_gc_make(p,24,arg,out,sizeof(out),&n)==VA_OK &&
              n==sizeof(cast) && !memcmp(out,cast,n));
        {
            va_span wire={out,n};
            uint8_t text[64];
            CHECK(va_wasm_from_encoding(p,wire,&i)==VA_OK && !i.bytes && !i.len &&
                  i.advance==sizeof(cast) && i.code==op.code && i.flow==VA_CONDITIONAL);
            i.operands[1].value=2;
            CHECK(va_format(&i,VA_DEFAULT,text,sizeof(text),&n)==VA_OK &&
                  n==strlen("br_on_cast 2 (ref null any) (ref 64)") &&
                  !memcmp(text,"br_on_cast 2 (ref null any) (ref 64)",n));
            CHECK(va_wasm_from_encoding(p,wire,NULL)==VA_ARGUMENT);
            wire.len--;
            CHECK(va_wasm_from_encoding(p,wire,&i)==VA_TRUNCATED && !i.len && i.operands[1].value==2);
        }
        {
            const uint32_t arms[]={0,127,128},one[]={3};
            uint32_t depths[4]={99};
            uint8_t payload[4]={0xee};
            va_instruction edited={0};
            const va_wasm_index_edit edits[]={{VA_WASM_TYPE,64,1},{VA_WASM_TYPE,64,2}};
            edited.size=sizeof(edited);
            CHECK(va_wasm_remap(&i,edits,2,NULL,0,&n,&edited)==VA_OVERLAP && !n);
            CHECK(va_wasm_remap(&i,edits,1,NULL,0,&n,&edited)==VA_OK && !n &&
                  edited.operands[3].value==1 && edited.operands[1].value==2);
            CHECK(va_wasm_br_table(p,arms,3,2,payload,3,&n,&i)==VA_CAPACITY &&
                  n==4 && payload[0]==0xee && i.code==op.code);
            CHECK(va_wasm_br_table(p,arms,3,2,payload,sizeof(payload),&n,&i)==VA_OK &&
                  n==4 && !i.len && i.advance==7 && payload[2]==128 && payload[3]==1);
            CHECK(va_wasm_depths(&i,depths,3,&n)==VA_CAPACITY && n==4 && depths[0]==99);
            CHECK(va_wasm_depths(&i,depths,4,&n)==VA_OK && n==4 &&
                  !memcmp(depths,arms,sizeof(arms)) && depths[3]==2);
            CHECK(va_wasm_with_depths(&i,one,1,NULL,0,&n,&edited)==VA_OK && !n &&
                  va_encode(&edited,0,out,sizeof(out),&n)==VA_OK && n==3 &&
                  out[0]==14 && out[1]==0 && out[2]==3);
            CHECK(va_wasm_with_depths(&i,NULL,0,NULL,0,&n,&edited)==VA_OPERAND);
        }
        CHECK(va_step(p,cast,sizeof(cast),1,&at,&i,&n)==VA_OK && i.code==op.code);
        i.operands[3].value=65;
        CHECK(va_wasm_gc_immediate_of(&i,&readback)==VA_OK && readback.shape==VA_GC_BRANCH &&
              readback.source.abstract_type==VA_WASM_ANYREF && readback.source.nullable==1 &&
              readback.target.index==65 && readback.depth==0);
        arg.source.nullable=2;
        CHECK(va_wasm_gc_make(p,24,arg,out,sizeof(out),&n)==VA_OPERAND && n==0);
        arg.source.nullable=1;
        arg.source.index=1;
        CHECK(va_wasm_gc_make(p,24,arg,out,sizeof(out),&n)==VA_OPERAND && n==0);
        arg.source.index=0;
        arg.count=1;
        CHECK(va_wasm_gc_make(p,24,arg,out,sizeof(out),&n)==VA_OPERAND && n==0);
        CHECK(va_wasm_ref_eq(p,out,sizeof(out),&n)==VA_OK && n==1 && out[0]==0xd3);
    }
    {
        const uint8_t rmw[]={0xfe,0x1e,2,5};
        va_atomic_operator op={0};
        va_cursor at={0};
        CHECK(parity_profile(VA_WASM,"wasm-threads",&p)==VA_OK);
        CHECK(va_wasm_atomic(rmw[1],&op)==VA_OK && op.kind==VA_ATOMIC_ADD && op.align==2 &&
              op.inputs[0]==VA_ADDRESS && op.inputs[1]==VA_I32 && op.result==VA_I32);
        CHECK(va_step(p,rmw,sizeof(rmw),1,&at,&i,&n)==VA_OK && i.available &&
              i.code==op.code && i.effects.pop==2 && i.effects.push==1);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==sizeof(rmw) && !memcmp(out,rmw,n));
    }

// Former lines 2537..2727
    {
        va_instruction made={0};
        va_power_vle_context transfer;
        va_power_integer integer;
        va_operand arg={0};
        va_name id;
        size_t index=0;
        do {
            CHECK(va_preset_at(VA_POWER,index++,&id,&p)==VA_OK);
        } while (id.len!=3 || memcmp(id.data,"vle",3));
        CHECK(sizeof(transfer)==2 && va_power_vle_make(p,0,4,NULL,0,&made)==VA_ARGUMENT);
        made.size=sizeof(made);
        CHECK(va_power_vle_make(p,0,4,NULL,0,&made)==VA_OK && made.flow==VA_RETURN);
        CHECK(va_power_vle_branch(p,0x1000,0x1006,VA_POWER_VLE_SHORT,VA_POWER_VLE_SET,
                                  2,0,&made)==VA_OK);
        CHECK(made.size==sizeof(made) && !made.len && !made.bytes && made.advance==2 &&
              made.flow==VA_CONDITIONAL && made.effects.read==UINT32_C(0x20000000) &&
              made.operands[2].kind==VA_TARGET && made.operands[2].value==0x1006);
        CHECK(va_power_vle_context_query(&made,&transfer)==VA_UNSUPPORTED);
        CHECK(va_power_vle_branch(p,0,0,2,VA_POWER_VLE_SET,2,1,&made)==VA_OPERAND);
        CHECK(va_power_vle_branch(p,0,0,2,VA_POWER_VLE_ALWAYS,0,2,&made)==VA_OPERAND);
        CHECK(va_power_vle_branch(p,0,0,4,VA_POWER_VLE_COUNTER_ZERO,1,1,&made)==VA_OPERAND);
        CHECK(va_power_vle_branch(p,0,0,3,VA_POWER_VLE_ALWAYS,0,0,&made)==VA_OPERAND);
        CHECK(va_power_vle_branch(p,0,0,4,5,0,0,&made)==VA_OPERAND);
        CHECK(va_power_vle_make(p,0,4,NULL,1,&made)==VA_ARGUMENT);
        CHECK(va_encode(&made,0x1000,out,sizeof(out),&n)==VA_OK && n==2 && !memcmp(out,"\xe6\x03",2));
        arg.kind=VA_MEM; arg.base=1; arg.width=352; arg.displacement=-128;
        CHECK(va_power_vle_make(p,0,0x18001000,&arg,1,&made)==VA_OK);
        CHECK(va_power_vle_context_query(&made,&transfer)==VA_OK &&
              transfer.group==VA_POWER_VLE_GPR && transfer.load);
        CHECK(va_power_vle_context_query(&made,NULL)==VA_ARGUMENT);
        CHECK(va_power_vle_context_query(NULL,&transfer)==VA_ARGUMENT);
        CHECK(va_power_integer_effects(&made,&integer)==VA_OK && integer.gpr_read==2 &&
              integer.gpr_written==0x1ff9);
        arg.width=32;
        CHECK(va_power_vle_make(p,0,0x18001000,&arg,1,&made)==VA_OPERAND);
        CHECK(va_encode(&made,0,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,"\x18\x01\x10\x80",4));
    }
    {
        va_instruction made={0};
        va_power_mma_info mma;
        va_power_mma_masks masks={5,6,2,1};
        va_power_integer integer;
        va_power_atomic_info atomic;
        va_power_vector status;
        va_name id;
        size_t index=0;
        const uint8_t wire[]={7,0x90,0x80,0x56,0xef,0x85,0xa1,0x54};
        do {
            CHECK(va_preset_at(VA_POWER,index++,&id,&p)==VA_OK);
        } while (id.len!=7 || memcmp(id.data,"power10",7));
        CHECK(sizeof(mma)==40 && sizeof(atomic)==16 && sizeof(masks)==4);
        CHECK(va_power_move_acc(p,0,VA_POWER_XXMTACC,2,&made)==VA_ARGUMENT);
        made.size=sizeof(made);
        {
            va_power_system_info detail;
            va_power_spr spr;
            const va_name name={(const uint8_t *)"tlbie",5};
            const va_name ctrl={(const uint8_t *)"CTRL",4};
            va_operand args[5]={{0}};
            uint32_t code=0;
            size_t k;
            CHECK(sizeof(detail)==24 && sizeof(spr)==sizeof(va_name)+8);
            for(k=0;k<42;k++) {
                CHECK(va_power_system_at(k,&made)==VA_OK);
                CHECK(va_power_system_query(&made,&detail)==VA_OK);
            }
            CHECK(va_power_system_at(k,&made)==VA_END);
            CHECK(va_power_system_select(name,&code)==VA_OK);
            args[0].kind=args[1].kind=VA_REG;
            args[0].value=2; args[1].value=4;
            args[2].kind=args[3].kind=args[4].kind=VA_IMM;
            args[3].value=args[4].value=1;
            CHECK(va_power_system_make(p,0,code,args,5,&made)==VA_OK);
            CHECK(va_power_system_query(&made,&detail)==VA_OK && detail.spr==UINT16_MAX &&
                  detail.privilege==VA_POWER_SUPERVISOR_OR_HYPERVISOR &&
                  detail.requires_sf && detail.special_written==VA_POWER_TLB);
            CHECK(va_power_system_make(p,0,code,args,6,&made)==VA_OPERAND);
            CHECK(va_power_system_make(p,0,code,NULL,1,&made)==VA_ARGUMENT);
            CHECK(va_power_spr_at(123,&spr)==VA_OK && spr.number==1023);
            CHECK(va_power_spr_at(124,&spr)==VA_END);
            CHECK(va_power_spr_query(815,&spr)==VA_OK && spr.name.len==3 &&
                  !memcmp(spr.name.data,"tar",3) && spr.read_alias && spr.write_alias);
            CHECK(va_power_spr_query(814,&spr)==VA_UNSUPPORTED);
            CHECK(va_power_spr_select(ctrl,0,&spr)==VA_OK && spr.number==136 && !spr.write_privilege);
            CHECK(va_power_spr_select(ctrl,1,&spr)==VA_OK && spr.number==152);
            CHECK(va_power_spr_select(ctrl,2,&spr)==VA_ARGUMENT);
            CHECK(va_power_spr_make(p,0,spr.number,1,7,&made)==VA_OK);
            CHECK(va_power_system_query(&made,&detail)==VA_OK && detail.spr==152 &&
                  detail.spr_written && detail.privilege==VA_POWER_SUPERVISOR);
            CHECK(va_power_spr_make(p,0,152,0,7,&made)==VA_INVALID);
            CHECK(va_power_spr_make(p,0,152,1,32,&made)==VA_OPERAND);
        }
        {
            va_power_extended_info detail;
            va_operand args[3]={{0}};
            const va_name name={(const uint8_t *)"daddq.",6};
            uint32_t code=0;
            size_t k;
            CHECK(sizeof(detail)==72);
            for (k=0;k<156;++k) {
                CHECK(va_power_extended_at(k,&made)==VA_OK);
                CHECK(va_power_extended_query(&made,&detail)==VA_OK);
            }
            CHECK(va_power_extended_at(k,&made)==VA_END);
            CHECK(va_power_extended_select(name,&code)==VA_OK);
            args[0].kind=args[1].kind=args[2].kind=VA_REG;
            args[0].value=94; args[1].value=68; args[2].value=70;
            CHECK(va_power_extended_make(p,0,code,args,3,&made)==VA_OK);
            CHECK(va_power_extended_query(&made,&detail)==VA_OK && detail.family==VA_POWER_DECIMAL &&
                  detail.pair_operands==7 && detail.vsr_read==0xf0 && detail.fpr_written==0xc0000000);
            CHECK(va_power_extended_make(p,0,code,NULL,3,&made)==VA_ARGUMENT);
            args[0].value=95;
            CHECK(va_power_extended_make(p,0,code,args,3,&made)==VA_INVALID);
            CHECK(va_encode(&made,0,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,"\xff\xc4\x30\x05",4));
        }
        {
            va_power_branch_info detail;
            va_operand args[3]={{0}};
            const va_name name={(const uint8_t *)"bcl",3};
            uint32_t code=0;
            size_t k;
            CHECK(sizeof(detail)==16);
            for (k=0;k<76;++k) {
                CHECK(va_power_classic_at(k,&made)==VA_OK);
                CHECK(va_encode(&made,0,out,sizeof(out),&n)==VA_OK && n==made.advance);
            }
            CHECK(va_power_classic_at(k,&made)==VA_END);
            CHECK(va_power_classic_select(name,2,&code)==VA_ARGUMENT);
            CHECK(va_power_classic_select(name,1,&code)==VA_UNSUPPORTED);
            CHECK(va_power_classic_select(name,0,&code)==VA_OK);
            args[0].kind=args[1].kind=VA_IMM;
            args[0].value=15; args[1].value=31;
            args[2].kind=VA_TARGET; args[2].value=0x1008;
            CHECK(va_power_classic_make(p,0x1000,code,args,3,&made)==VA_OK);
            CHECK(va_power_branch_query(&made,&detail)==VA_OK && detail.link &&
                  detail.link_address==0x1004 && detail.destination==VA_POWER_BRANCH_RELATIVE &&
                  detail.cr_test==VA_POWER_IF_TRUE && detail.ctr_test==VA_POWER_IGNORE &&
                  detail.prediction==VA_POWER_PREDICT_LIKELY && detail.bh==255);
            CHECK(va_power_classic_make(p,0,code,args,2,&made)==VA_OPERAND);
            CHECK(va_encode(&made,0x1000,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,"\x41\xff\x00\x09",4));
        }
        {
            va_power_alu_info detail;
            va_operand args[2]={{0}};
            const va_name name={(const uint8_t *)"subfzeo.",8};
            uint32_t code=0;
            size_t k;
            CHECK(sizeof(detail)==24);
            for (k=0;k<180;++k) {
                CHECK(va_power_alu_at(k,&made)==VA_OK);
                CHECK(va_power_alu_query(&made,&detail)==VA_OK);
            }
            CHECK(va_power_alu_at(k,&made)==VA_END);
            CHECK(va_power_alu_select(name,&code)==VA_OK);
            args[0].kind=args[1].kind=VA_REG;
            args[0].value=9; args[1].value=20;
            CHECK(va_power_alu_make(p,0,code,args,2,&made)==VA_OK);
            CHECK(va_power_alu_query(&made,&detail)==VA_OK && detail.record && detail.overflow_enabled);
            CHECK(detail.xer_read==(VA_POWER_XER_SO|VA_POWER_XER_CA));
            CHECK(detail.xer_written==(VA_POWER_XER_SO|VA_POWER_XER_OV|VA_POWER_XER_CA|
                                       VA_POWER_XER_OV32|VA_POWER_XER_CA32));
            CHECK(va_power_alu_make(p,0,code,NULL,2,&made)==VA_ARGUMENT);
            CHECK(va_power_alu_make(p,0,code,args,1,&made)==VA_OPERAND);
            CHECK(va_encode(&made,0,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,"\x7d\x34\x05\x91",4));
        }
        CHECK(va_power_move_acc(p,0,VA_POWER_XXMTACC,2,&made)==VA_OK);
        CHECK(va_power_mma_query(&made,&mma)==VA_OK && mma.is_move &&
              mma.operation==VA_POWER_XXMTACC && mma.acc_written==4 &&
              mma.vsr_read==0xf00 && mma.vsr_undefined==0xf00);
        CHECK(va_power_ger(p,0x1038,VA_POWER_XVI16GER2SPP,7,37,20,&masks,&made)==VA_OK &&
              made.origin.ip==0x1038 && !made.len && !made.bytes && made.advance==8);
        CHECK(va_power_mma_query(&made,&mma)==VA_OK && !mma.is_move && mma.accumulator==7 &&
              mma.masked && mma.masks.x==5 && mma.masks.y==6 && mma.masks.has_products &&
              mma.masks.products==2 && mma.acc_read==128 && mma.acc_written==128 &&
              mma.vsr_undefined==UINT64_C(0xf0000000) && mma.saturates && mma.accumulates);
        CHECK(va_power_vector_effects(&made,&status)==VA_OK && status.vsr_read==mma.vsr_read &&
              status.vscr_written==1 && va_power_atomic_query(&made,&atomic)==VA_UNSUPPORTED);
        masks.has_products=2;
        CHECK(va_power_ger(p,0,VA_POWER_XVI16GER2SPP,7,37,20,&masks,&made)==VA_OPERAND);
        CHECK(va_encode(&made,0,out,sizeof(out),&n)==VA_OK && n==sizeof(wire) && !memcmp(out,wire,n));
        CHECK(va_power_atomic(p,0,VA_POWER_LDAT,31,4,VA_POWER_ATOMIC_COMPARE_AND_SWAP_NOT_EQUAL,
                              &made)==VA_OK);
        CHECK(va_power_atomic_query(&made,&atomic)==VA_OK && atomic.fc==16 &&
              atomic.operation==VA_POWER_LDAT && atomic.implicit_read==3 && atomic.conditional_write);
        CHECK(va_power_integer_effects(&made,&integer)==VA_OK && integer.gpr_read==19 &&
              integer.gpr_written==UINT32_C(0x80000000));
        CHECK(va_power_atomic(p,0,VA_POWER_LDAT,31,4,VA_POWER_ATOMIC_STORE_TWIN,&made)==VA_OPERAND);
        CHECK(va_power_atomic_query(&made,&atomic)==VA_OK && atomic.fc==16);
        CHECK(va_power_atomic_query(&made,NULL)==VA_ARGUMENT && va_power_mma_query(NULL,&mma)==VA_ARGUMENT);
    }

// Former lines 2729..2729
        const uint8_t indexed[]={0x7c,0x64,0x28,0x2e};

// Former lines 2732..2732
        va_power_integer integer;

// Former lines 2739..2742
        CHECK(va_default(VA_POWER,&p)==VA_OK);
        CHECK(va_step(p,indexed,sizeof(indexed),1,&at,&i,&n)==VA_OK);
        CHECK(va_power_integer_effects(&i,&integer)==VA_OK &&
              integer.gpr_read==48 && integer.gpr_written==8 && !integer.gpr_undefined);

// Former lines 2827..2827
        CHECK(va_extension_hi_at(VA_EVM,0,&entry,&bit)==VA_END);

// Former lines 2836..2836
        CHECK(va_extension_at(VA_EVM,0,&entry,&bit)==VA_END);

// Former lines 2910..3017
    {
        va_instruction part={0},built={0},changed={0};
        part.size=built.size=changed.size=sizeof(va_instruction);
        CHECK(va_default(VA_CIL,&p)==VA_OK);
        {
            va_cil_operator ops[254];
            uint8_t storage[8];
            for (size_t j=0;j<sizeof(cil_modes)/sizeof(cil_modes[0]);++j) {
                va_profile raw={VA_CIL,0,cil_modes[j],1,0,0,0};
                const size_t total=219+cil_private[j];
                ops[0].code=99;
                CHECK(va_cil_operators(raw,ops,total-1,&n)==VA_CAPACITY && n==total && ops[0].code==99);
                CHECK(va_cil_operators(raw,ops,254,&n)==VA_OK && n==total);
                for (size_t k=0;k<total;++k) {
                    va_operand args[2]={{0}};
                    size_t count=parity_cil_args(&ops[k],args);
                    CHECK(ops[k].standalone && (!k || ops[k].code>ops[k-1].code));
                    CHECK(va_cil_select(raw,ops[k].name,19,args,count,storage,sizeof(storage),
                                        &n,&part)==VA_OK && part.code==ops[k].code && !part.len);
                    CHECK(part.origin.ip==19 && part.effects.reads==(ops[k].width!=0));
                    CHECK(va_encode(&part,19,out,sizeof(out),&n)==VA_OK && part.advance==n);
                }
            }
        }
        va_profile mono=p;
        mono.mode=612;
        va_cil_mono_info private_op={0};
        CHECK(va_cil_mono_operator(mono,15,&private_op)==VA_OK &&
              private_op.flow==VA_CALL && private_op.pop==2 && !private_op.push &&
              private_op.declared_flow==VA_NEXT && !private_op.declared_pop &&
              private_op.declared_push==1 && private_op.width==0);
        CHECK(va_cil_mono_operator(p,15,&private_op)==VA_UNSUPPORTED && private_op.pop==2);
        CHECK(va_cil_mono_operator(mono,15,NULL)==VA_ARGUMENT);
        CHECK(va_cil_constant(p,VA_CIL_I4,(uint64_t)-1,&part)==VA_OK && part.code==0x15);
        CHECK(va_cil_constant(p,VA_CIL_I4,UINT64_C(0x80000000),&part)==VA_RANGE && part.code==0x15);
        CHECK(va_cil_variable(p,VA_CIL_LDLOC,256,&part)==VA_OK && part.code==0xfe0c);
        CHECK(va_cil_variable(p,VA_CIL_LDLOC,65536,&part)==VA_RANGE);
        CHECK(va_cil_branch(p,VA_CIL_BR,VA_CIL_SHORT,0x10000,&part)==VA_OK);
        CHECK(va_format(&part,VA_DEFAULT,out,sizeof(out),&n)==VA_OK && n==13);
        CHECK(va_encode(&part,0,out,sizeof(out),&n)==VA_RANGE);
        CHECK(va_cil_simple(p,0x2a,&part)==VA_OK && part.flow==VA_RETURN);
        CHECK(va_cil_reference(p,VA_CIL_CALLVIRT,0x04000001,&part)==VA_INVALID);
        CHECK(va_cil_reference(p,VA_CIL_CALLVIRT,0x06000001,&part)==VA_OK);
        va_cil_prefix prefixes[]={{VA_CIL_CONSTRAINED,0x02000001},{VA_CIL_TAIL,0}};
        va_cil_prefix picked[2]={{0}};
        uint8_t prefix_bytes[8]={0xaa};
        CHECK(va_cil_with_prefixes(&part,prefixes,2,prefix_bytes,7,&n,&built)==VA_CAPACITY);
        CHECK(n==8 && prefix_bytes[0]==0xaa && built.code==0);
        CHECK(va_cil_with_prefixes(&part,prefixes,2,prefix_bytes,8,&n,&built)==VA_OK);
        CHECK(built.opcode_offset==8 && built.operands[1].data==prefix_bytes && !built.len);
        {
            const uint32_t values[]={0x01000005,0x0a000002};
            const uint8_t source[]={0x1a,0x28,1,0,0,6,0x2a};
            va_span body={source,sizeof(source)};
            va_cil_token_site sites[2]={{0}};
            uint8_t changed_bytes[8]={91};
            CHECK(va_cil_token_sites(&built,sites,2,&n)==VA_OK && n==2 &&
                  sites[0].offset==2 && sites[1].offset==9 && sites[1].token.kind==VA_CIL_METHOD);
            CHECK(va_cil_with_tokens(&built,values,2,changed_bytes,7,&n,&changed)==VA_CAPACITY &&
                  n==8 && changed_bytes[0]==91 && !changed.code);
            CHECK(va_cil_with_tokens(&built,values,2,changed_bytes,8,&n,&changed)==VA_OK &&
                  n==8 && changed_bytes[2]==5 && changed.operands[0].value==values[1]);
            CHECK(va_cil_method_token_sites(p,body,sites,2,&n)==VA_OK && n==1 &&
                  sites[0].offset==2 && sites[0].token.value==0x06000001);
            CHECK(va_cil_method_replace_tokens(p,body,values,1,NULL,0,&n)==VA_INVALID && !n);
            CHECK(va_cil_method_replace_tokens(p,body,values+1,1,out,sizeof(out),&n)==VA_OK &&
                  n==sizeof(source) && out[2]==2 && out[5]==10 && out[6]==0x2a);
            memset(&changed,0,sizeof(changed));
            changed.size=sizeof(changed);
        }
        CHECK(va_cil_prefixes(&built,picked,1,&n)==VA_CAPACITY && n==2 && picked[0].code==0);
        CHECK(va_cil_prefixes(&built,picked,2,&n)==VA_OK && !memcmp(picked,prefixes,sizeof(picked)));
        CHECK(va_cil_with_prefixes(&built,NULL,0,NULL,0,&n,&changed)==VA_OK && !n);
        CHECK(va_encode(&changed,0,out,sizeof(out),&n)==VA_OK && n==5 && out[0]==0x6f);
        va_profile raw=p;
        raw.options=1;
        CHECK(va_cil_raw_prefix(raw,prefixes[1],&part)==VA_OK && part.code==VA_CIL_TAIL);
        CHECK(va_cil_raw_prefix(p,prefixes[1],&part)==VA_PROFILE);
        uint64_t targets[64],actual[64]={0};
        uint8_t table[256]={0xcc},wire[261];
        for (size_t k=0;k<64;++k) targets[k]=0x1000+k;
        CHECK(va_cil_switch(p,0x1000,targets,64,table,255,&n,&built)==VA_CAPACITY);
        CHECK(n==256 && table[0]==0xcc && built.code==VA_CIL_CALLVIRT);
        CHECK(va_cil_switch(p,0x1000,targets,64,table,sizeof(table),&n,&built)==VA_OK);
        CHECK(built.advance==261 && built.operands[0].data==table);
        CHECK(va_cil_switch_targets(&built,actual,63,&n)==VA_CAPACITY && n==64 && !actual[0]);
        CHECK(va_cil_switch_targets(&built,actual,64,&n)==VA_OK && !memcmp(actual,targets,sizeof(targets)));
        CHECK(va_encode(&built,0x1000,wire,sizeof(wire),&n)==VA_OK && n==261);
        CHECK(wire[0]==0x45 && wire[1]==64 && wire[5]==0xfb && wire[6]==0xfe);
        {
            /* Targets are absolute for fresh tables. At 0x1000 this table
               would branch into its own fields. At 0x2000 they are external. */
            va_item source={0};
            va_mapping placed={0};
            va_block one={0x1000,&source,1};
            source.instruction=&built;
            CHECK(va_layout(&one,1,&placed,1,NULL,0,&result)==VA_CONTEXT);
            one.base=0x2000;
            CHECK(va_layout(&one,1,&placed,1,NULL,0,&result)==VA_CAPACITY && result.size==261);
            CHECK(va_layout(&one,1,&placed,1,wire,sizeof(wire),&result)==VA_OK);
        }
        CHECK(va_cil_with_switch_targets(&built,NULL,0,NULL,0,&n,&changed)==VA_OK && !n);
        CHECK(va_cil_switch_targets(&changed,NULL,0,&n)==VA_OK && !n && changed.advance==5);
        targets[0]=UINT64_C(1)<<43;
        out[0]=0xaa;
        CHECK(va_cil_with_switch_targets(&built,targets,1,out,sizeof(out),&n,&changed)==VA_RANGE);
        CHECK(out[0]==0xaa && changed.advance==5);
    }
