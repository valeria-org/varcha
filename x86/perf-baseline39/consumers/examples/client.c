#include <varcha.h>
#include <stdio.h>
#include <string.h>
#include "parity.h"
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"failed at line %d\n",__LINE__);return 1; } } while(0)
int main(int argc, char **argv) {
    CHECK(VA_ABI_VERSION==4 && va_version()==VA_ABI_VERSION && va_instruction_size()==sizeof(va_instruction));
    CHECK(sizeof(va_profile)==40 && offsetof(va_profile,reserved)==2 &&
          offsetof(va_profile,mode)==4 && offsetof(va_profile,options)==8 &&
          offsetof(va_profile,extensions)==16 && offsetof(va_profile,extensions_hi)==24 &&
          offsetof(va_profile,extensions_2)==32);
    CHECK(offsetof(va_x86_padlock_info,operation)==8 && offsetof(va_x86_d3now_info,selector)==8);
    va_profile p;
    va_cursor c={0};
    va_instruction i={0};
    uint8_t input[]={0x62,0xf4,0xec,0x14,1,0xd8};
    uint8_t out[64]={0};
    size_t n=0;
    CHECK(va_default(VA_X86,&p)==VA_OK);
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
    {
        uint8_t sample[]={0x89,0xd8,0x90};
        va_cursor here={0};
        va_instruction v={0};
        va_x86_usage_info info={0};
        va_x86_use uses[2]={0};
        info.stack_delta=123;
        uses[0].slot=99;
        v.size=sizeof(v);
        CHECK(va_step(p,sample,sizeof(sample),1,&here,&v,&n)==VA_OK);
        CHECK(va_x86_usage(&v,&info,NULL,0,&n)==VA_CAPACITY && n==2);
        CHECK(va_x86_usage(&v,&info,uses,1,&n)==VA_CAPACITY && n==2);
        CHECK(info.stack_delta==123 && uses[0].slot==99);
        CHECK(va_x86_usage(&v,&info,NULL,1,&n)==VA_ARGUMENT);
        CHECK(va_x86_usage(&v,&info,uses,2,&n)==VA_OK && n==2 && !info.unknown);
        CHECK(uses[0].slot==0 && uses[0].access==VA_X86_WRITE && uses[0].zero_extends_to==97);
        CHECK(uses[1].slot==1 && uses[1].access==VA_X86_READ && uses[1].location.kind==VA_REG);
        CHECK(info.has_stack_delta && !info.stack_delta && info.effects.writes==1);
        CHECK(here.position==2);
        CHECK(va_step(p,sample+here.position,sizeof(sample)-here.position,1,&here,&v,&n)==VA_OK);
        CHECK(va_x86_usage(&v,&info,NULL,0,&n)==VA_OK && n==0);
    }
    {
        va_profile phi;
        va_name id;
        size_t index=0;
        do {
            CHECK(va_preset_at(VA_X86,index++,&id,&phi)==VA_OK);
        } while (id.len!=7 || memcmp(id.data,"x86-knc",7));
        va_operand operands[3];
        CHECK(va_x86_bnd(3,operands)==VA_OK && operands[0].value==344);
        CHECK(va_x86_opmask(5,operands)==VA_OK && operands[0].value==234);
        CHECK(va_x86_zmm(2,operands)==VA_OK && va_x86_zmm(6,operands+1)==VA_OK &&
              va_x86_zmm(3,operands+2)==VA_OK);
        va_instruction v={0};
        va_x86_knc_info f;
        va_mvex_options opts={3,VA_MVEX_CDAB,0,0};
        index=0;
        do {
            CHECK(va_x86_knc_at(index++,&f)==VA_OK);
        } while (!f.mvex || f.opcode_map!=1 || f.opcode!=0x58 || f.pp!=0);
        v.size=sizeof(v);
        CHECK(va_x86_knc_make(phi,f.code,operands,3,opts,&v)==VA_OK);
        CHECK(va_encode(&v,0,out,sizeof(out),&n)==VA_OK && n==6 &&
              !memcmp(out,"\x62\xf1\x48\x1b\x58\xd3",6));
        CHECK(va_x86_knc_query(&v,&f)==VA_OK && f.options.mask==3 &&
              f.options.transform==VA_MVEX_CDAB);
        opts.reserved=1;
        CHECK(va_x86_knc_make(phi,f.code,operands,3,opts,&v)==VA_OPERAND);
        CHECK(va_x86_knc_query(&v,&f)==VA_OK && f.options.mask==3);
    }
    CHECK(va_step(p,input,6,1,&c,&i,&n)==VA_ARGUMENT);
    i.size=sizeof(i);
    CHECK(va_step(p,input,5,0,&c,&i,&n)==VA_MORE && c.position==0 && n>0);
    CHECK(va_step(p,input,6,1,&c,&i,&n)==VA_OK && c.position==6);
    CHECK(i.effects.written==0 && (i.modifiers&1) && i.operands[2].kind==VA_REG);
    va_x86_detail detail;
    CHECK(va_x86_details(&i,VA_ARCHITECTURAL,-1,&detail)==VA_OK);
    CHECK(detail.modrm==5 && detail.sib==255 && !detail.observed_set && !detail.written);
    CHECK(va_format(&i,VA_INTEL,out,sizeof(out),&n)==VA_OK);
    CHECK(n==strlen("{nf} add r18, rax, rbx") && !memcmp(out,"{nf} add r18, rax, rbx",n));
    CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==6 && !memcmp(input,out,6));
    {
        va_x86_string_info info={0};
        va_name cmps={(const uint8_t*)"cmpsq",5};
        CHECK(va_x86_string_query(&i,0,0,&info)==VA_UNSUPPORTED);
        CHECK(va_x86_select(p,cmps,NULL,0,VA_X86_REP|VA_X86_ADDRESS_OVERRIDE,&i)==VA_OK);
        CHECK(va_x86_string_query(&i,UINT64_C(0x100000005),1024,&info)==VA_OK);
        CHECK(info.operation==VA_X86_CMPS && info.repeat==VA_REPEAT_REPE && info.step==-8);
        CHECK(info.counter==66 && info.source_index==71 && info.destination_index==72);
        CHECK(info.source_segment==0x3e && info.address_bits==32 && info.element_bits==64);
        CHECK(info.known_bounds && info.minimum==1 && info.maximum==5);
        CHECK(va_x86_string_query(&i,0,0,&info)==VA_OK && !info.minimum && !info.maximum);
    }
    CHECK(va_step(p,NULL,0,1,&c,&i,&n)==VA_END);
    uint8_t multiply[]={0x0f,0xaf,0xc3};
    va_x86_observation obs;
    uint32_t prior=0x41;
    CHECK(va_step(p,multiply,3,1,&c,&i,&n)==VA_OK);
    CHECK(va_x86_observe(&i,VA_RYZEN_3900X,-1,NULL,NULL,&obs)==VA_OK);
    CHECK(obs.from_prior==0xd4 && obs.source.len>0 && obs.width==32);
    CHECK(va_x86_observe(&i,VA_RYZEN_3900X,-1,&prior,NULL,&obs)==VA_OK);
    CHECK(obs.set==0x40 && obs.cleared==0x94 && !obs.from_prior);
    CHECK(va_x86_observe(&i,VA_ARCHITECTURAL,-1,NULL,NULL,&obs)==VA_UNSUPPORTED);
    CHECK(va_x86_observe(&i,VA_INTEL_13900P,256,NULL,NULL,&obs)==VA_ARGUMENT);
    {
        const uint8_t andn[]={0xc4,0xe2,0x68,0xf2,0xc1};
        const uint64_t value=0x103;
        va_instruction v={0};
        v.size=sizeof(v);
        va_cursor here={0};
        va_x86_result_observation observed;
        CHECK(va_step(p,andn,5,1,&here,&v,&n)==VA_OK);
        CHECK(va_x86_observe(&v,VA_RYZEN_3900X,-1,NULL,NULL,&obs)==VA_OK);
        CHECK(obs.cleared==16 && !obs.set);
        CHECK(va_x86_observe_result(&v,VA_RYZEN_3900X,-1,NULL,NULL,NULL,&observed)==VA_OK);
        CHECK(observed.from_result==4 && observed.flags.cleared==16);
        CHECK(va_x86_observe_result(&v,VA_RYZEN_3900X,-1,NULL,NULL,&value,&observed)==VA_OK);
        CHECK(!observed.from_result && observed.flags.set==4 && observed.flags.cleared==16);
        CHECK(va_x86_observe_result(&v,VA_ARCHITECTURAL,-1,NULL,NULL,&value,&observed)==VA_UNSUPPORTED);
        CHECK(observed.flags.set==4 && observed.flags.cleared==16);
    }
    {
        const uint8_t rcr[]={0xc0,0xd8,2};
        const uint64_t original=1;
        const uint32_t zero=0;
        va_x86_operand_observation x;
        va_x86_result_observation legacy;
        va_instruction v={0};
        v.size=sizeof(v);
        va_cursor here={0};
        CHECK(va_step(p,rcr,3,1,&here,&v,&n)==VA_OK);
        CHECK(va_x86_observe_result(&v,VA_INTEL_13900E,-1,NULL,NULL,NULL,&legacy)==VA_UNSUPPORTED);
        CHECK(va_x86_observe_operand(&v,VA_INTEL_13900E,-1,NULL,NULL,NULL,NULL,&x)==VA_OK);
        CHECK(x.overflow_operand_mask==1 && x.overflow_carry && !x.overflow_invert && !x.reserved);
        CHECK(va_x86_observe_operand(&v,VA_INTEL_13900E,-1,NULL,NULL,NULL,&original,&x)==VA_OK);
        CHECK(!x.overflow_operand_mask && x.overflow_carry && x.overflow_invert);
        CHECK(va_x86_observe_operand(&v,VA_INTEL_13900E,-1,&zero,NULL,NULL,&original,&x)==VA_OK);
        CHECK(x.result.flags.set==0x800 && !x.overflow_operand_mask && !x.overflow_carry);
        CHECK(va_x86_observe_operand(&v,VA_INTEL_13900P,-1,&zero,NULL,NULL,&original,&x)==VA_OK);
        CHECK(x.result.flags.cleared==0x800 && !x.result.flags.set);
        const uint8_t ror_cl[]={0x48,0xd3,0xc9};
        va_cursor alias={0};
        CHECK(va_step(p,ror_cl,3,1,&alias,&v,&n)==VA_OK);
        CHECK(va_x86_observe_operand(&v,VA_INTEL_13900E,3,NULL,NULL,NULL,NULL,&x)==VA_OK);
        CHECK(x.result.flags.set==0x800 && !x.overflow_operand_mask);
        CHECK(va_x86_observe_operand(&v,VA_INTEL_13900P,3,NULL,NULL,NULL,NULL,&x)==VA_OK);
        CHECK(x.overflow_operand_mask==(UINT64_C(1)<<63) && x.overflow_invert);
    }
    {
        const uint8_t near_jump[]={0xe9,0,0,0,0};
        uint8_t compact[5]={0};
        va_instruction v={0};
        va_cursor here={0};
        v.size=sizeof(v);
        CHECK(va_step(p,near_jump,5,1,&here,&v,&n)==VA_OK);
        va_item ref={0};
        ref.kind=VA_INSTRUCTION;
        ref.instruction=&v;
        va_block code={0,&ref,1};
        va_layout_options relax={0};
        va_record fields[2];
        va_mapping point;
        va_result emitted;
        relax.size=sizeof(relax);
        relax.branches=VA_RELAX;
        relax.records=fields;
        relax.record_capacity=2;
        CHECK(va_layout_ex(&code,1,&point,1,compact,5,&emitted,&relax)==VA_OK);
        CHECK(emitted.size==2 && point.source_len==5 && point.len==2 && !point.widened);
        CHECK(compact[0]==0xeb && compact[1]==3 && relax.record_count==2);
        CHECK(fields[1].offset==1 && fields[1].len==1 && fields[1].target==5);
    }
    CHECK(va_default(VA_EVM,&p)==VA_OK);
    uint8_t short_push[]={0x61,0xab};
    CHECK(va_step(p,short_push,2,1,&c,&i,&n)==VA_OK && i.advance==3 && i.len==2);
    CHECK(va_encode(&i,0,out,2,&n)==VA_CAPACITY && n==3 && out[0]==0x62);
    CHECK(va_encode(&i,0,out,3,&n)==VA_OK && out[2]==0);
    CHECK(va_default(VA_CIL,&p)==VA_OK);
    va_instruction j={0};
    j.size=sizeof(j); j.code=0x2b; j.profile=p; j.available=1; j.operands[0].kind=VA_TARGET;
    va_item s[2]={{0}};
    s[0].kind=VA_REFERENCE; s[0].instruction=&j; s[0].label=12;
    s[1].kind=VA_BIND;s[1].label=12;
    va_block b[]={{0x100,s,1},{0x200,s+1,1}};
    va_mapping map[2];
    va_result result;
    CHECK(va_layout(b,2,map,1,out,sizeof(out),&result)==VA_SCRATCH && result.mappings==2);
    CHECK(va_layout(b,2,map,2,out,sizeof(out),&result)==VA_OK && result.size==5);
    CHECK(map[0].widened && map[1].ip==0x200 && out[0]==0x38 && out[1]==0xfb);
    va_layout_options opts={0};
    va_record records[2];
    opts.size=sizeof(opts);
    opts.branches=VA_WIDEN;
    opts.records=records;
    opts.record_capacity=1;
    out[0]=0xaa;
    CHECK(va_layout_ex(b,2,map,2,out,sizeof(out),&result,&opts)==VA_CAPACITY);
    CHECK(opts.record_count==2 && result.size==5 && out[0]==0xaa);
    opts.record_capacity=2;
    CHECK(va_layout_ex(b,2,map,2,out,sizeof(out),&result,&opts)==VA_OK);
    CHECK(records[0].kind==VA_PART_INSTRUCTION && records[1].kind==VA_FIELD_RELATIVE);
    CHECK(records[1].offset==1 && records[1].len==4 && records[1].target==0x200);
    CHECK(records[1].has_label && records[1].label==12);
    CHECK(records[1].address_bits==64);
    va_item align={0};
    align.kind=VA_ALIGN;
    align.alignment=0x80000000u;
    va_block padded={1,&align,1};
    CHECK(va_layout_ex(&padded,1,map,2,NULL,0,&result,&opts)==VA_CAPACITY);
    CHECK(result.size==0x7fffffffu && opts.record_count==1);
    {
        va_cursor start={0};
        va_instruction branch={0};
        branch.size=sizeof(branch);
        va_profile a64;
        const uint8_t beq[]={0,0,0,0x54}, wide[]={0x41,0,0,0x54,0xff,0xff,7,0x14};
        CHECK(va_default(VA_ARM,&a64)==VA_OK);
        CHECK(va_step(a64,beq,4,1,&start,&branch,&n)==VA_OK);
        va_item source={0};
        source.kind=VA_REFERENCE; source.instruction=&branch; source.label=12;
        va_block pair[]={{0,&source,1},{0x200000,s+1,1}};
        va_record fields[4];
        va_layout_options direct={0};
        direct.size=sizeof(direct); direct.branches=VA_DIRECT;
        direct.records=fields; direct.record_capacity=3;
        out[0]=0xaa;
        CHECK(va_layout_ex(pair,2,map,2,out,sizeof(out),&result,&direct)==VA_CAPACITY);
        CHECK(result.size==8 && direct.record_count==4 && out[0]==0xaa);
        direct.record_capacity=4;
        CHECK(va_layout_ex(pair,2,map,2,out,sizeof(out),&result,&direct)==VA_OK);
        CHECK(!memcmp(out,wide,8) && fields[0].expansion==VA_CONDITIONAL_DIRECT);
        CHECK(fields[1].kind==VA_FIELD_INSTRUCTION && fields[1].target==8 && !fields[1].has_label);
        CHECK(fields[3].offset==4 && fields[3].target==0x200000 && fields[3].label==12);
    }
    {
        va_profile a64;
        va_cursor at={0};
        va_instruction call={0};
        va_a64_veneer info={0};
        const uint8_t raw[]={0,0,0,0x94};
        const uint8_t linked[]={0x10,0xf0,7,0xb0,0x10,0xd2,8,0x91,0,2,0x3f,0xd6};
        call.size=sizeof(call);
        CHECK(va_default(VA_ARM,&a64)==VA_OK);
        CHECK(va_step(a64,raw,4,1,&at,&call,&n)==VA_OK);
        va_item source={0};
        source.kind=VA_REFERENCE; source.instruction=&call; source.label=51;
        va_block group={0x200000,&source,1};
        va_symbol symbol={51,0x10001234};
        va_layout_options options={0};
        va_record fields[9]={{0}};
        options.size=sizeof(options); options.symbols=&symbol; options.symbol_count=1;
        options.records=fields; options.record_capacity=4;
        options.branches=VA_ALLOW_INDIRECT;
        CHECK(va_layout_ex(&group,1,map,1,NULL,0,&result,&options)==VA_RANGE);
        options.branches=VA_A64_VENEER_IP0;
        map[0].len=99; fields[0].kind=0xdd; out[0]=0xaa;
        CHECK(va_layout_ex(&group,1,map,0,NULL,0,&result,&options)==VA_SCRATCH);
        CHECK(result.mappings==1 && !options.record_count);
        CHECK(va_layout_ex(&group,1,map,1,NULL,0,&result,&options)==VA_CAPACITY);
        CHECK(result.size==12 && options.record_count==5);
        CHECK(va_layout_ex(&group,1,map,1,out,sizeof(out),&result,&options)==VA_CAPACITY);
        CHECK(map[0].len==99 && fields[0].kind==0xdd && out[0]==0xaa);
        options.record_capacity=9;
        CHECK(va_layout_ex(&group,1,map,1,out,sizeof(out),&result,&options)==VA_OK);
        CHECK(map[0].len==12 && !memcmp(out,linked,12) && fields[0].expansion==VA_A64_PAGE_IP0 &&
              fields[1].target==symbol.address && fields[1].label==51 &&
              fields[3].kind==VA_FIELD_INSTRUCTION && fields[3].label==51 &&
              fields[4].kind==VA_PART_INSTRUCTION && fields[4].offset==8);
        CHECK(va_a64_veneer_info(&call,map[0].ip,fields[0].expansion,&info)==VA_OK);
        CHECK(info.btype==2 && info.scratch==16 && info.gpr_written==0x40010000 &&
              info.return_ip==0x20000c && info.address_words==2 && !info.guard_words);
        CHECK(va_a64_veneer_info(&call,0,VA_SINGLE,&info)==VA_OPERAND && info.return_ip==0x20000c);
        options.branches=VA_A64_BTI_IP0;
        CHECK(va_layout_ex(&group,1,map,1,out,sizeof(out),&result,&options)==VA_CONTEXT &&
              !result.statement && !memcmp(out,linked,12));
        options.branches=VA_A64_VENEER_IP1; symbol.address=UINT64_C(0x123456789abcde00);
        CHECK(va_layout_ex(&group,1,map,1,NULL,0,&result,&options)==VA_CAPACITY &&
              result.size==20 && options.record_count==9);
    }
    {
        const uint8_t words[]={3,0,0,0x90,0x64,0,0x40,0xf9};
        const uint8_t linked[]={3,0,0,0xb0,0x64,0x0c,0x40,0xf9};
        va_profile a64;
        va_instruction part[2];
        va_cursor at={0};
        size_t used=0;
        CHECK(va_default(VA_ARM,&a64)==VA_OK);
        CHECK(va_batch(a64,words,8,1,&at,part,sizeof(*part),2,&used,&n)==VA_OK && used==2);
        va_item items[2]={{0}};
        items[0].instruction=part; items[1].instruction=part+1;
        va_block group={0xffc,items,2};
        va_page_pair ref={0,VA_PAGE_LABEL,12,0,32};
        va_symbol symbol={12,0xff8};
        va_record fields[4]={{0}};
        va_layout_options options={0};
        options.size=sizeof(options); options.symbols=&symbol; options.symbol_count=1;
        options.records=fields; options.record_capacity=3;
        out[0]=0xaa; map[0].ip=0x44; fields[0].kind=0xdd;
        CHECK(va_layout_pairs(&group,1,map,1,out,sizeof(out),&result,&options,&ref,1)==VA_SCRATCH);
        CHECK(result.mappings==2 && !options.record_count);
        CHECK(va_layout_pairs(&group,1,map,2,out,sizeof(out),&result,&options,&ref,1)==VA_CAPACITY);
        CHECK(result.size==8 && options.record_count==4 && out[0]==0xaa &&
              map[0].ip==0x44 && fields[0].kind==0xdd);
        options.record_capacity=4;
        CHECK(va_layout_pairs(&group,1,map,2,out,sizeof(out),&result,&options,&ref,1)==VA_OK);
        CHECK(!memcmp(out,linked,8) && map[0].group_len==2 && map[1].group_index==1);
        CHECK(fields[1].kind==VA_FIELD_INSTRUCTION && fields[1].ip==0 && fields[1].target==0x1018 &&
              fields[1].has_label && fields[1].label==12 && fields[3].kind==VA_FIELD_INSTRUCTION &&
              fields[3].ip==0x1000 && fields[3].target==0x1018 && fields[3].label==12);
        ref.addend=31;
        CHECK(va_layout_pairs(&group,1,map,2,out,sizeof(out),&result,&options,&ref,1)==VA_ALIGNMENT);
        CHECK(result.statement==1 && !options.record_count && !memcmp(out,linked,8));
        ref.kind=VA_PAGE_ABSOLUTE; ref.address=0x1020; ref.addend=-8;
        CHECK(va_layout_pairs(&group,1,map,2,out,sizeof(out),&result,NULL,&ref,1)==VA_OPERAND);
        ref.label=0;
        CHECK(va_layout_pairs(&group,1,map,2,out,sizeof(out),&result,NULL,&ref,1)==VA_OK &&
              result.size==8 && !memcmp(out,linked,8));
        ref.kind=VA_PAGE_SOURCE; ref.address=4;
        CHECK(va_layout_pairs(&group,1,map,2,out,sizeof(out),&result,NULL,&ref,1)==VA_CONTEXT);
        CHECK(va_layout_pairs(&group,1,map,2,out,sizeof(out),&result,NULL,NULL,0)==VA_OK &&
              !memcmp(out,words,8) && !map[0].group_len);
    }
    va_name entry;
    CHECK(va_preset_at(VA_EVM,10,&entry,&p)==VA_OK);
    CHECK(entry.len==5 && !memcmp(entry.data,"osaka",5) && p.mode==10);
    CHECK(va_preset_at(VA_EVM,11,&entry,&p)==VA_END);
    uint64_t option=0;
    CHECK(va_option_at(VA_EVM,0,&entry,&option)==VA_END);
    CHECK(va_option_at(VA_CIL,0,&entry,&option)==VA_OK && option==1);
    CHECK(entry.len==12 && !memcmp(entry.data,"raw-prefixes",12));
    CHECK(va_preset_at(VA_X86,0,NULL,&p)==VA_ARGUMENT);
    uint8_t ccmp[]={0x62,0xf4,0x94,0x04,0x39,0xd8};
    va_x86_condition conditional;
    CHECK(va_default(VA_X86,&p)==VA_OK);
    CHECK(va_step(p,ccmp,sizeof(ccmp),1,&c,&i,&n)==VA_OK);
    CHECK(va_x86_conditional(&i,0,&conditional)==VA_OK);
    CHECK(!conditional.taken && conditional.effects.set==64 && conditional.effects.reads==0);
    CHECK(va_x86_conditional(&i,64,&conditional)==VA_OK && conditional.taken);
    CHECK(conditional.effects.reads==3 && conditional.condition==4);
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
    CHECK(va_default(VA_X86,&p)==VA_OK);
    va_operand regs[3];
    CHECK(va_x86_gpr(18,64,regs)==VA_OK && va_x86_gpr(0,64,regs+1)==VA_OK);
    CHECK(va_x86_gpr(3,64,regs+2)==VA_OK);
    va_name add_name={(const uint8_t*)"add",3};
    CHECK(va_x86_mnemonic_at(0,&entry)==VA_OK && entry.len>0);
    CHECK(va_x86_select(p,add_name,regs,3,VA_X86_NF,&i)==VA_OK);
    CHECK(!i.bytes && !i.len && !i.effects.written);
    CHECK(va_x86_select(p,add_name,regs,1,0,&i)==VA_OPERAND);
    CHECK(va_format(&i,VA_INTEL,out,sizeof(out),&n)==VA_OK);
    CHECK(n==strlen("{nf} add r18, rax, rbx") && !memcmp(out,"{nf} add r18, rax, rbx",n));
    CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==6 && !memcmp(input,out,6));
    va_instruction rows[3];
    va_summary compact[3];
    size_t written=0;
    uint8_t stream[]={0x90,0xc3,0xeb};
    va_cursor start={0};
    CHECK(va_batch(p,stream,3,0,&start,rows,sizeof(*rows)-1,3,&written,&n)==VA_ARGUMENT);
    CHECK(va_batch(p,stream,3,0,&start,rows,sizeof(*rows),3,&written,&n)==VA_MORE);
    CHECK(written==2 && n==1 && start.position==2 && rows[1].origin.position==1);
    CHECK(rows[1].bytes==stream+1 && rows[1].flow==VA_RETURN && rows[1].size==sizeof(*rows));
    va_cursor scan_start={0};
    CHECK(va_scan(p,stream,3,1,&scan_start,compact,sizeof(*compact),3,&written,&n)==VA_TRUNCATED);
    CHECK(written==2 && !n && scan_start.position==2 && compact[1].code==rows[1].code);
    CHECK(compact[1].position==1 && compact[1].size==sizeof(*compact));
    CHECK(va_batch(p,NULL,0,1,&start,NULL,sizeof(*rows),0,&written,&n)==VA_OK && !written);
    CHECK(va_batch(p,NULL,0,1,&start,rows,sizeof(*rows),1,&written,&n)==VA_END && !written);
    uint8_t original_jump[]={0xeb,0,0xc3}, widened[]={0xe9,0xfb,0x0f,0,0,0xc3};
    va_cursor from={0x1000,0,0,0};
    CHECK(va_batch(p,original_jump,3,1,&from,rows,sizeof(*rows),3,&written,&n)==VA_OK);
    CHECK(written==2 && from.position==3 && from.ip==0x1003);
    va_item pair[2]={{0}};
    pair[0].kind=pair[1].kind=VA_INSTRUCTION;
    pair[0].instruction=rows;
    pair[1].instruction=rows+1;
    va_block split[]={{0x2000,pair,1},{0x3000,pair+1,1}};
    va_record moved[3];
    opts.records=moved;
    opts.record_capacity=3;
    CHECK(va_layout_ex(split,2,map,2,out,sizeof(out),&result,&opts)==VA_OK);
    CHECK(result.size==6 && !memcmp(out,widened,6) && map[0].widened && map[1].offset==5);
    CHECK(opts.record_count==3 && moved[1].kind==VA_FIELD_RELATIVE &&
          moved[1].target==0x3000 && moved[1].offset==1 && moved[1].len==4);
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
    uint8_t label[]={'i','t','e','m'};
    va_address_name names[]={{13,-4,{label,4}}, {14,0,{label,4}}};
    va_format_options style={sizeof(va_format_options),VA_DEFAULT,VA_NATIVE_RADIX,0,names,2};
    va_render_counts lengths={0};
    va_token spans[32];
    uint8_t sw[]={0x45,2,0,0,0,0,0,0,0,1,0,0,0};
    va_cursor switch_cursor={0};
    CHECK(va_default(VA_CIL,&p)==VA_OK);
    CHECK(va_step(p,sw,sizeof(sw),1,&switch_cursor,&i,&n)==VA_OK);
    CHECK(va_render(&i,&style,out,sizeof(out),spans,32,&lengths)==VA_OK);
    CHECK(lengths.bytes==strlen("switch (item-4, item)") && !memcmp(out,"switch (item-4, item)",lengths.bytes));
    style.flags=VA_TEXT_ONLY;
    CHECK(va_render(&i,&style,out,sizeof(out),NULL,0,&lengths)==VA_OK && lengths.tokens==0);
    names[1].address=13;
    CHECK(va_render(&i,&style,out,sizeof(out),NULL,0,&lengths)==VA_ARGUMENT);
    uint16_t sys_id=0;
    va_arm_system sys;
    CHECK(va_arm_system_id(3,3,4,2,0,&sys_id)==VA_OK && sys_id==0xda10);
    CHECK(va_arm_system_register(sys_id,1,&sys)==VA_OK && sys.fields[2]==4);
    CHECK(sys.name.len==4 && !memcmp(sys.name.data,"nzcv",4));
    CHECK(va_arm_system_id(0,0,0,0,0,&sys_id)==VA_RANGE && sys_id==0xda10);
    {
        const va_name symbol={(const uint8_t *)"DBGDTRTX_EL0",12};
        CHECK(va_default(VA_ARM,&p)==VA_OK);
        CHECK(va_arm_system_register_named(p,0,symbol,&sys)==VA_OK && sys.id==0x9828);
        CHECK(va_arm_system_register_named(p,1,symbol,&sys)==VA_OPERAND && sys.id==0x9828);
        CHECK(va_arm_system_register(sys.id,1,&sys)==VA_OK && sys.name.len==12 &&
              !memcmp(sys.name.data,"dbgdtrrx_el0",12));
        CHECK(va_arm_system_pair_register(0x9828,&sys)==VA_OK && sys.name.len==0);
        CHECK(va_arm_system_pair_register(0xc100,&sys)==VA_OK && sys.name.len==9 &&
              !memcmp(sys.name.data,"ttbr0_el1",9));
    }
    va_arm_vector arm_detail;
    va_cursor arm_cursor={0};
    uint8_t aes[]={2,3,176,243};
    CHECK(parity_profile(VA_ARM,"a32-crypto",&p)==VA_OK);
    CHECK(va_step(p,aes,4,1,&arm_cursor,&i,&n)==VA_OK);
    CHECK(va_arm_vector_effects(&i,&arm_detail)==VA_OK && arm_detail.vector_read==15 &&
          arm_detail.vector_written==3);
    {
        va_arm_mixed_form f,check;
        va_arm_fp_ref ref;
        va_instruction made={0},again={0};
        made.size=again.size=sizeof(made);
        CHECK(va_arm_mixed_query(&i,&f)==VA_UNSUPPORTED);
        CHECK(va_default(VA_ARM,&p)==VA_OK);
        size_t k=0;
        while (va_arm_mixed_at(k,&f)==VA_OK) {
            CHECK(f.name.len && !f.reserved[0] && !f.reserved[1]);
            CHECK(va_arm_mixed_select(f.operation,f.dst,f.src,f.shape==VA_ARM_MIXED_INDEXED,
                                      &check)==VA_OK && check.code==f.code);
            CHECK(va_arm_mixed_from_code(f.code,&check)==VA_OK && check.feature==f.feature);
            p.options=f.feature;
            CHECK(va_arm_mixed_extensions(f.code,&p.extensions)==VA_OK);
            va_arm_mixed_registers regs={f.shape,31,30,0,0,{0}};
            CHECK(va_arm_mixed_assemble(p,4,f.code,regs,&made)==VA_OK);
            CHECK(made.code==f.code && !made.len && !made.bytes && made.advance==4);
            CHECK(va_arm_mixed_query(&made,&check)==VA_OK && check.code==f.code);
            CHECK(va_arm_vector_effects(&made,&arm_detail)==VA_OK &&
                  arm_detail.vector_written==UINT32_C(0x80000000));
            CHECK(va_format(&made,VA_DEFAULT,out,sizeof(out),&n)==VA_OK &&
                  n>=f.name.len && !memcmp(out,f.name.data,f.name.len));
            CHECK(va_arm_fp_identify((uint16_t)made.operands[0].value,&ref)==VA_OK &&
                  ref.view==f.dst && ref.index==31);
            CHECK(va_arm_mixed_make(p,8,f.code,made.operands,f.shape+1,&again)==VA_OK);
            CHECK(va_encode(&again,12,out,sizeof(out),&n)==VA_OK && n==4);
            ++k;
        }
        CHECK(k==107 && va_arm_mixed_at(k,&f)==VA_END);
        p.extensions=0;
        CHECK(va_arm_mixed_select(VA_ARM_MIXED_LUTI4,VA_ARM_FP_V8H,VA_ARM_FP_V8H,0,&f)==VA_OK);
        CHECK(f.table_count==2 && f.segments==4 && !f.uses_fpcr && !f.uses_fpmr);
        va_arm_mixed_registers fields={VA_ARM_MIXED_LOOKUP,5,31,16,3,{0}};
        p.options=f.feature;
        CHECK(va_arm_mixed_assemble(p,0,f.code,fields,&made)==VA_OK);
        CHECK(va_encode(&made,4,out,sizeof(out),&n)==VA_OK && !memcmp(out,"\xe5\x73\x50\x4e",4));
        CHECK(va_arm_vector_effects(&made,&arm_detail)==VA_OK &&
              arm_detail.vector_read==UINT32_C(0x80010001));
        fields.reserved[1]=1;
        CHECK(va_arm_mixed_assemble(p,8,f.code,fields,&made)==VA_OPERAND && made.origin.ip==0);
        CHECK(va_arm_mixed_make(p,0,f.code,NULL,5,&made)==VA_ARGUMENT);
        CHECK(va_arm_mixed_at(0,NULL)==VA_ARGUMENT && va_arm_mixed_from_code(0,&f)==VA_UNSUPPORTED);
        CHECK(va_arm_fp_register(VA_ARM_FP_Q,32,&made.operands[3])==VA_OPERAND);
        CHECK(va_arm_fp_register(VA_ARM_FP_Q,17,&made.operands[3])==VA_OK);
        CHECK(va_arm_vector_effects(&made,&arm_detail)==VA_OK &&
              arm_detail.vector_read==UINT32_C(0x80020001));
        made.operands[4].value=4;
        CHECK(va_arm_mixed_query(&made,&check)==VA_RANGE);
    }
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
    va_effects path;
    uint8_t cfmov[]={0x62,0xec,0xe4,0x14,0x44,0x14,0x24};
    va_cursor cf_cursor={0};
    CHECK(va_default(VA_X86,&p)==VA_OK);
    CHECK(va_step(p,cfmov,sizeof(cfmov),1,&cf_cursor,&i,&n)==VA_OK);
    CHECK(va_x86_conditional_move(&i,0,&path)==VA_OK && path.reads==2 && path.writes==1);
    CHECK(va_x86_conditional_move(&i,64,&path)==VA_OK && path.reads==4 && path.writes==1);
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
    {
        va_x86_processor cpu={0};
        va_x86_diagnostics diagnostic={0};
        uint8_t sample[]={0xf0,0x0f,0x0d,8,0xf4};
        va_cursor at={0};
        size_t models=0;
        while (va_x86_processor_at(models,&cpu)==VA_OK) {
            va_x86_processor legacy={0};
            CHECK(cpu.profile.target==VA_X86 && cpu.profile.mode==64 && cpu.name.len);
            CHECK(cpu.profile.extensions && cpu.profile.extensions_hi);
            CHECK(va_x86_processor_at_mode(models,16,&legacy)==VA_OK);
            CHECK(legacy.profile.mode==16 && legacy.flags==cpu.flags &&
                  legacy.profile.options==cpu.profile.options &&
                  legacy.profile.extensions!=cpu.profile.extensions &&
                  legacy.profile.extensions_hi==cpu.profile.extensions_hi);
            CHECK(va_x86_processor_at_mode(models,8,&legacy)==VA_PROFILE && legacy.profile.mode==16);
            if (cpu.archive.len) CHECK(cpu.flags==VA_ARCHITECTURAL);
            ++models;
        }
        CHECK(models>=9 && va_x86_processor_at(models,&cpu)==VA_END);
        CHECK(va_x86_processor_at_mode(models,64,&cpu)==VA_END);
        CHECK(va_x86_processor_at_mode(0,32,NULL)==VA_ARGUMENT);
        CHECK(va_step(cpu.profile,sample,5,1,&at,&i,&n)==VA_OK && at.position==4);
        CHECK(!i.available && (i.modifiers&VA_X86_INVALID_LOCK));
        CHECK(va_x86_diagnose(&i,-1,&diagnostic)==VA_OK && diagnostic.fault==VA_FAULT_UD);
        CHECK(diagnostic.lock==VA_LOCK_FORBIDDEN && diagnostic.hint==VA_HINT_DEFINED);
        CHECK(va_x86_diagnose(&i,4,&diagnostic)==VA_ARGUMENT);
        CHECK(va_step(cpu.profile,sample+4,1,1,&at,&i,&n)==VA_OK && at.position==5);
        CHECK(va_x86_diagnose(&i,3,&diagnostic)==VA_OK && diagnostic.requires_ring0 &&
              diagnostic.fault==VA_FAULT_GP);
        {
            uint8_t rsm[]={0x0f,0xaa};
            va_cursor pos={0};
            va_x86_privilege_state state={0};
            CHECK(va_step(cpu.profile,rsm,sizeof rsm,1,&pos,&i,&n)==VA_OK);
            CHECK(va_x86_diagnose_with(&i,3,state,&diagnostic)==VA_OK &&
                  !diagnostic.requires_ring0 && diagnostic.fault==VA_FAULT_UNKNOWN);
            state.in_smm=VA_X86_TRUE;
            state.rsm_cpl0_only=VA_X86_TRUE;
            CHECK(va_x86_diagnose_with(&i,3,state,&diagnostic)==VA_OK &&
                  diagnostic.requires_ring0 && diagnostic.fault==VA_FAULT_GP);
            state.vmx=255;
            CHECK(va_x86_diagnose_with(&i,3,state,&diagnostic)==VA_OPERAND);
            CHECK(diagnostic.fault==VA_FAULT_GP);
        }
        {
            uint8_t divide[]={0xf7,0xf3};
            va_cursor pos={0};
            va_x86_observation observed={0};
            CHECK(va_step(cpu.profile,divide,2,1,&pos,&i,&n)==VA_OK);
            CHECK(va_x86_observe(&i,VA_RYZEN_3900X,-1,NULL,NULL,&observed)==VA_OK &&
                  observed.set==0x10 && observed.cleared==0xc4 && observed.from_prior==0x801);
            CHECK(va_x86_observe(&i,VA_INTEL_13900P,-1,NULL,NULL,&observed)==VA_OK &&
                  observed.from_prior==0x8d5);
        }
    }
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
    {
        const uint8_t raw[]={0x40,0x64,1,0x1d,0x40,0x64,0x41,0x1d,0x40,0x64,0x81,0x1d};
        va_instruction triplet[3]={{0}};
        va_arm_mops_form f;
        va_arm_mops_info info;
        va_arm_mops_registers regs={0,2,1,0};
        va_name name={(const uint8_t *)"CPYPRTWN",8};
        uint64_t ip=0;
        uint32_t code=0;
        for (size_t j=0;j<3;++j) triplet[j].size=sizeof(va_instruction);
        CHECK(va_default(VA_ARM,&p)==VA_OK);
        CHECK(va_arm_mops_decode_group(p,0x1000,raw,8,0,triplet,&n)==VA_MORE && n==4);
        CHECK(va_arm_mops_decode_group(p,0x1000,raw,8,1,triplet,&n)==VA_TRUNCATED && !triplet[0].len);
        CHECK(va_arm_mops_decode_group(p,0x1000,raw,sizeof(raw),1,triplet,&n)==VA_OK && !n);
        CHECK(!triplet[0].available && triplet[1].bytes==raw+4 && triplet[1].origin.position==4);
        CHECK(va_arm_mops_check_group(triplet,3)==VA_OK);
        CHECK(va_arm_mops_encode_group(triplet,3,0,out,sizeof(out),&n)==VA_PROFILE);
        CHECK(va_arm_mops_query(&triplet[1],&info)==VA_OK && info.registers.count==2 &&
              info.form.stage==VA_ARM_MOPS_MAIN && info.gpr_read==7 && info.gpr_written==7 &&
              info.option_b_only==3 && info.reads_data && info.writes_data && !info.writes_tags &&
              info.granule==1 && !info.constrained);
        CHECK(va_arm_mops_named(name,&f)==VA_OK && f.code==triplet[0].code);
        CHECK(va_arm_mops_select(VA_ARM_MOPS_COPY,VA_ARM_MOPS_PROLOGUE,VA_ARM_MOPS_UNPRIVILEGED,
              VA_ARM_MOPS_NON_TEMPORAL,&f)==VA_OK && f.code==triplet[0].code);
        CHECK(va_arm_mops_sequence(p,0x1000,f.code,regs,triplet)==VA_PROFILE && triplet[0].len==4);
        p.extensions|=f.extension;
        CHECK(va_arm_mops_sequence(p,0x1000,f.code,regs,triplet)==VA_OK && !triplet[0].len);
        CHECK(va_arm_mops_scan(triplet,1,0,&ip,&code)==VA_OK && ip==0x1004 && code==triplet[1].code);
        CHECK(va_arm_mops_scan(triplet,2,1,&ip,&code)==VA_CONTEXT && ip==0x1004);
        CHECK(va_arm_mops_scan(triplet,3,1,&ip,&code)==VA_OK && !ip && !code);
        CHECK(va_arm_mops_build(p,0x1000,f.code,regs,&i)==VA_OK && va_encode(&i,0,out,4,&n)==VA_CONTEXT);
        CHECK(va_arm_mops_make(p,0x1000,f.code,triplet[0].operands,3,&i)==VA_OK);
        CHECK(va_arm_mops_check_group(triplet,2)==VA_CONTEXT);
        CHECK(va_arm_mops_encode_group(triplet,3,0x2000,NULL,0,&n)==VA_CAPACITY && n==12);
        memset(out,0xcc,12);
        CHECK(va_arm_mops_encode_group(triplet,3,0x2000,out,11,&n)==VA_CAPACITY && n==12 && out[0]==0xcc);
        triplet[1].operands[0].base=35;
        CHECK(va_arm_mops_encode_group(triplet,3,0x2000,out,12,&n)==VA_CONTEXT && !n && out[0]==0xcc);
        triplet[1].operands[0].base=32;
        CHECK(va_arm_mops_encode_group(triplet,3,0x2000,out,12,&n)==VA_OK && !memcmp(raw,out,12));
        regs.reserved=1;
        CHECK(va_arm_mops_build(p,0,f.code,regs,&i)==VA_OPERAND);
        triplet[2].size=0;
        CHECK(va_arm_mops_check_group(triplet,3)==VA_ARGUMENT);
        CHECK(va_arm_mops_decode_group(p,0,raw,12,1,triplet,&n)==VA_ARGUMENT && !triplet[0].len);
        CHECK(va_arm_mops_scan(NULL,0,1,&ip,&code)==VA_OK && !code);
        CHECK(va_arm_mops_make(p,0,f.code,NULL,3,&i)==VA_ARGUMENT);
        CHECK(va_arm_mops_query(NULL,&info)==VA_ARGUMENT);
        CHECK(va_arm_mops_at(132,&i)==VA_END);
    }
    {
        va_arm_mte_form f;
        va_arm_mte_info info;
        va_operand args[3]={{0}};
        va_cursor at={0};
        const uint8_t raw[]={0xe0,0x07,0x81,0x69};
        CHECK(va_default(VA_ARM,&p)==VA_OK);
        CHECK(va_step(p,raw,sizeof(raw),1,&at,&i,&n)==VA_OK && !i.available);
        CHECK(va_arm_mte_query(&i,&info)==VA_OK && info.form.operation==VA_ARM_MTE_STGP &&
              info.form.address==VA_ARM_MTE_PRE_INDEX && info.form.feature &&
              info.gpr_read==0x80000003 && info.gpr_written==0x80000000 &&
              info.tags==VA_ARM_MTE_TAG_STORE_ADDRESS && info.block==VA_ARM_MTE_BLOCK_ONE &&
              info.data_write==VA_ARM_MTE_DATA_PAIR && info.granules==1 && info.written_bytes==16);
        CHECK(va_arm_mte_select(VA_ARM_MTE_STGP,VA_ARM_MTE_PRE_INDEX,&f)==VA_OK &&
              f.code==i.code && f.feature==info.form.feature);
        CHECK(va_arm_mte_from_code(i.code,&f)==VA_OK && f.operation==VA_ARM_MTE_STGP);
        args[0].kind=args[1].kind=VA_REG;
        args[0].value=32;
        args[1].value=33;
        CHECK(va_arm_mte_memory(f.code,64,32,&args[2])==VA_OK && args[2].width==64);
        CHECK(va_arm_mte_memory(f.code,64,31,&args[2])==VA_ALIGNMENT && args[2].displacement==32);
        CHECK(va_arm_mte_make(p,0,f.code,args,3,&i)==VA_PROFILE && i.len==4);
        p.options|=f.feature;
        CHECK(va_arm_mte_make(p,0,f.code,args,3,&i)==VA_OK && !i.len);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,raw,4));
        i.operands[2].base=34;
        CHECK(va_arm_mte_query(&i,&info)==VA_OK && info.gpr_read==7 && info.gpr_written==4);
        i.operands[2].base=63;
        CHECK(va_arm_mte_query(&i,&info)==VA_OPERAND && info.gpr_written==4);
        CHECK(va_arm_mte_at(0,&i)==VA_OK && !i.len);
        CHECK(va_arm_mte_at(25,&i)==VA_END && va_arm_mte_query(NULL,&info)==VA_ARGUMENT);
        CHECK(va_arm_mte_make(p,0,f.code,NULL,3,&i)==VA_ARGUMENT);
        CHECK(va_arm_mte_memory(f.code,64,0,NULL)==VA_ARGUMENT);
    }
    {
        uint8_t load[]={3,0x10,0x20,0};
        va_cursor at={0};
        va_arm_system name={0};
        va_arm_amx effect={0};
        va_arm_amx_memory transfer={0};
        CHECK(parity_profile(VA_ARM,"apple-m1-max",&p)==VA_OK);
        CHECK(va_arm_system_register_for(p,53120,1,&name)==VA_OK && name.name.len==9 &&
              !memcmp(name.name.data,"pmcr0_el1",9));
        CHECK(va_step(p,load,sizeof(load),1,&at,&i,&n)==VA_OK);
        CHECK(va_arm_amx_effects(&i,&effect)==VA_OK && effect.writes==VA_AMX_X &&
              effect.memory==VA_AMX_LOAD);
        CHECK(va_arm_amx_transfer(&i,0x1000,&transfer)==VA_OK && transfer.bytes==64 &&
              transfer.address==0x1000 && transfer.bank==VA_AMX_X);
    }
    {
        va_arm_pauth_form form,by_code;
        va_arm_pauth_info info;
        va_arm_pauth_hint hint;
        va_name label={(const uint8_t *)"RETAASPPC",9};
        va_operand target={0};
        size_t k;
        CHECK(va_default(VA_ARM,&p)==VA_OK);
        for (k=0;k<51;++k) {
            CHECK(va_arm_pauth_at(k,&form)==VA_OK && form.name.len);
            CHECK(va_arm_pauth_from_code(form.code,&by_code)==VA_OK &&
                  by_code.feature==form.feature && by_code.arity==form.arity);
            CHECK(va_arm_pauth_named(form.name,form.writeback,&by_code)==VA_OK &&
                  by_code.code==form.code);
            CHECK(va_arm_pauth_example(form.code,&i)==VA_OK && !i.len && i.available);
            CHECK(va_arm_pauth_query(&i,&info)==VA_OK && info.feature==form.feature);
            CHECK(va_encode(&i,i.origin.ip,out,sizeof(out),&n)==VA_OK && n==4);
        }
        CHECK(va_arm_pauth_at(k,&form)==VA_END && va_arm_pauth_at(0,NULL)==VA_ARGUMENT);
        CHECK(va_arm_pauth_from_code(0,&form)==VA_UNSUPPORTED);
        CHECK(va_arm_pauth_named(label,2,&form)==VA_OPERAND);
        CHECK(va_arm_pauth_named(label,0,&form)==VA_OK && form.arity==1 && form.has_label &&
              form.feature==(UINT64_C(1)<<63));
        target.kind=VA_TARGET;
        target.value=0x1000;
        CHECK(va_arm_pauth_make(p,0x1004,form.code,&target,1,&i)==VA_PROFILE);
        p.options=form.feature;
        CHECK(va_arm_pauth_make(p,0x1004,form.code,&target,1,&i)==VA_OK);
        CHECK(va_arm_pauth_query(&i,&info)==VA_OK && info.pc_read &&
              info.gpr_read==UINT32_C(0xc0000000) && !info.gpr_written);
        CHECK(va_encode(&i,0x1008,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x5f\x00\x00\x55",4));
        CHECK(va_arm_pauth_make(p,0xffc,form.code,&target,1,&i)==VA_RANGE && i.origin.ip==0x1004);
        CHECK(va_arm_pauth_make(p,0,form.code,NULL,1,&i)==VA_ARGUMENT);
        p.options=0;
        for (k=0;k<14;++k) {
            CHECK(va_arm_pauth_hint_at(k,&hint)==VA_OK && hint.name.len);
            CHECK(va_arm_hint_make(p,0,hint.selector,&i)==VA_OK && i.available);
            CHECK(va_arm_pauth_query(&i,&info)==VA_OK && info.inactive_hint &&
                  !info.gpr_read && !info.gpr_written);
        }
        CHECK(va_arm_pauth_hint_at(k,&hint)==VA_END);
        CHECK(va_arm_hint_make(p,0,0,&i)==VA_OK && va_arm_pauth_query(&i,&info)==VA_UNSUPPORTED);
    }
    {
        va_arm_branch64_form branch;
        va_name cbge={(const uint8_t *)"cbge",4};
        va_operand threshold={0};
        size_t pos=0;
        CHECK(va_default(VA_ARM,&p)==VA_OK);
        do {
            CHECK(va_arm_branch64_at(pos++,&branch)==VA_OK);
        } while (branch.code!=0xf5000000);
        CHECK(branch.compare_bits==64 && branch.feature && !branch.uses_condition);
        p.options|=branch.feature;
        threshold.kind=VA_IMM;
        threshold.value=64;
        CHECK(va_arm_compare_branch(p,0,cbge,32,threshold,8,&i)==VA_OK);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x40\x80\x1f\xf5",4));
        va_arm_integer_form f;
        va_operand imm={0};
        size_t k=0;
        CHECK(va_default(VA_ARM,&p)==VA_OK);
        do {
            CHECK(va_arm_integer_at(k++,&f)==VA_OK);
        } while (f.code!=0);
        CHECK(!f.conditional && !f.feature && f.name.len==3 && !memcmp(f.name.data,"udf",3));
        imm.kind=VA_IMM;
        imm.value=0x4567;
        CHECK(va_arm_integer_make(p,0,0,-1,&imm,1,&i)==VA_OK && !i.len);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x67\x45\x00\x00",4));
        CHECK(va_arm_integer_make(p,0,0,0,&imm,1,&i)==VA_OPERAND);
        va_arm_load_info m;
        va_operand args[2]={{0}};
        CHECK(va_arm_load_query(&i,&m)==VA_UNSUPPORTED);
        args[0].kind=VA_REG;
        args[0].value=8;
        args[1].kind=VA_MEM;
        args[1].base=39;
        args[1].width=16;
        args[1].scale=2;
        CHECK(va_arm_load_make(p,0,0x78e0d800,args,2,&i)==VA_OK);
        CHECK(va_arm_load_query(&i,&m)==VA_OK && m.gpr_read==129 && m.gpr_written==256 &&
              m.read_bytes==2 && !m.written_bytes && !m.prefetch);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\xe8\xd8\xe0\x78",4));
        CHECK(va_arm_load_at(209,&i)==VA_END && i.code==0x78e0d800);
        for (k=0;k<36;++k) {
            va_instruction example={0};
            example.size=sizeof(example);
            size_t argc=0;
            CHECK(va_arm_system64_at(k,&example)==VA_OK && !example.len);
            while (argc<5 && example.operands[argc].kind!=VA_NONE) ++argc;
            CHECK(va_arm_system64_make(example.profile,0,example.code,example.operands,argc,&i)==VA_OK);
            CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4);
            if (i.code==0xd5480000) CHECK(argc==5 && !memcmp(out,"\x20\x04\x4a\xd5",4));
        }
        CHECK(va_arm_system64_at(36,&i)==VA_END);
        {
            va_arm_system_op op={0},found={0};
            va_profile systems={0};
            CHECK(va_arm_system64_at(19,&i)==VA_OK && i.code==0xd5480000);
            systems=i.profile;
            for (k=0;k<444;++k) {
                CHECK(va_arm_system_op_at(k,&op)==VA_OK && op.name.len && op.reserved==0);
                uint8_t rt=op.arguments==VA_ARM_SYS_OMITTED ? 31 : 4;
                CHECK(va_arm_system_op_make(systems,0,op.code,rt,&i)==VA_OK);
                CHECK(va_arm_system_op_query(&i,&found)==VA_OK && op.code==found.code &&
                      op.nxs==found.nxs && op.arguments==found.arguments);
                CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4);
                uint32_t w=op.code|rt;
                CHECK(out[0]==(uint8_t)w && out[1]==(uint8_t)(w>>8) &&
                      out[2]==(uint8_t)(w>>16) && out[3]==(uint8_t)(w>>24));
            }
            CHECK(va_arm_system_op_at(k,&op)==VA_END);
            CHECK(va_arm_system_op_at(0,NULL)==VA_ARGUMENT);
            CHECK(va_arm_system_op_query(NULL,&op)==VA_ARGUMENT);
        }
        va_arm_rcw_info rinfo;
        for (k=0;k<64;++k) {
            va_instruction example={0};
            example.size=sizeof(example);
            CHECK(va_arm_rcw_at(k,&example)==VA_OK);
            CHECK(va_arm_rcw_query(&example,&rinfo)==VA_OK && rinfo.extensions==example.profile.extensions);
            CHECK(va_arm_rcw_make(example.profile,0,example.code,example.operands,
                rinfo.elements==2 && rinfo.operation==VA_ARM_ATOMIC_COMPARE_SWAP ? 5 : 3,&i)==VA_OK);
            CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4);
        }
        CHECK(va_arm_rcw_at(64,&i)==VA_END);
        {
            va_arm_fpatomic_info meta;
            va_instruction example={0},made={0};
            va_arm_vector masks;
            uint32_t selected=0;
            example.size=sizeof(example);
            made.size=sizeof(made);
            CHECK(sizeof(meta)==40 && va_arm_fpatomic_query(&i,&meta)==VA_UNSUPPORTED);
            for (k=0;k<120;++k) {
                CHECK(va_arm_fpatomic_at(k,&example)==VA_OK && !example.len);
                CHECK(va_arm_fpatomic_query(&example,&meta)==VA_OK &&
                      meta.extensions==example.profile.extensions && meta.code==example.code &&
                      meta.reads_fpcr && !meta.writes_fpsr && meta.tagchecked);
                CHECK(va_arm_fpatomic_select(meta.operation,meta.precision,meta.access,&selected)==VA_OK &&
                      selected==example.code);
                CHECK(va_arm_fpatomic_make(example.profile,4,selected,example.operands,
                                            meta.returns_old ? 3 : 2,&made)==VA_OK);
                CHECK(va_arm_vector_effects(&made,&masks)==VA_OK && masks.gpr_read==meta.gpr_read &&
                      masks.vector_read==meta.v_read && masks.vector_written==meta.v_written);
                CHECK(va_encode(&made,8,out,sizeof(out),&n)==VA_OK && n==4);
            }
            CHECK(va_arm_fpatomic_at(120,&example)==VA_END);
            CHECK(va_arm_fpatomic_select(VA_ARM_FPATOMIC_MAX_NUM,VA_ARM_FPATOMIC_BF16,
                                         VA_ARM_FPATOMIC_STORE_RELEASE,&selected)==VA_OK);
            CHECK(va_arm_fpatomic_registers(example.profile,0,selected,31,-1,31,&made)==VA_OK &&
                  va_arm_fpatomic_query(&made,&meta)==VA_OK && meta.order==VA_ARM_RELEASE &&
                  !meta.returns_old && !meta.tagchecked && meta.element_bits==16 && !meta.v_written);
            CHECK(va_arm_fpatomic_registers(example.profile,8,selected,31,31,31,&made)==VA_OPERAND);
            CHECK(va_arm_fpatomic_make(example.profile,0,selected,NULL,2,&made)==VA_ARGUMENT);
            CHECK(va_encode(&made,0,out,sizeof(out),&n)==VA_OK && n==4 &&
                  !memcmp(out,"\xff\xe3\x7f\x3c",4));
        }
        for (k=0;k<27;++k) {
            va_arm_ordered_info meta3;
            va_instruction example={0};
            example.size=sizeof(example);
            CHECK(va_arm_ordered_at(k,&example)==VA_OK);
            CHECK(va_arm_ordered_query(&example,&meta3)==VA_OK && !meta3.constrained);
            CHECK(va_arm_ordered_make(example.profile,0,example.code,example.operands,
                example.operands[3].kind!=VA_NONE ? 4 : meta3.elements+1,&i)==VA_OK);
            CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4);
        }
        CHECK(va_arm_ordered_at(27,&i)==VA_END);
        {
            va_arm_lsui_info meta;
            va_instruction example={0};
            uint32_t selected=0;
            example.size=sizeof(example);
            CHECK(sizeof(meta)==40 && va_arm_lsui_at(0,NULL)==VA_ARGUMENT);
            for (k=0;k<64;++k) {
                size_t count=0;
                CHECK(va_arm_lsui_at(k,&example)==VA_OK);
                CHECK(va_arm_lsui_query(&example,&meta)==VA_OK && !meta.constrained &&
                      meta.extensions==example.profile.extensions && meta.extensions);
                CHECK(va_arm_lsui_select(meta.operation,meta.order,meta.element_bits,
                      meta.elements,meta.address,&selected)==VA_OK && selected==example.code);
                while (count<5 && example.operands[count].kind!=VA_NONE) ++count;
                CHECK(va_arm_lsui_make(example.profile,0x400,selected,example.operands,
                      count,&i)==VA_OK && i.origin.ip==0x400 && !i.len);
                CHECK(va_encode(&i,0x800,out,sizeof(out),&n)==VA_OK && n==4);
            }
            CHECK(va_arm_lsui_at(k,&i)==VA_END);
            CHECK(va_arm_lsui_select(VA_ARM_ATOMIC_COMPARE_SWAP,VA_ARM_ACQ_REL,
                  64,2,VA_ARM_LSUI_BASE,&selected)==VA_OK && selected==0x49c0fc00);
            CHECK(va_arm_lsui_select(VA_ARM_ATOMIC_COMPARE_SWAP,VA_ARM_ACQ_REL,
                  32,2,VA_ARM_LSUI_BASE,&selected)==VA_OPERAND && selected==0x49c0fc00);
            CHECK(va_arm_lsui_make(example.profile,0,selected,NULL,5,&i)==VA_ARGUMENT);
            const uint8_t caspt[]={0x20,0xfc,0xde,0x49};
            va_cursor pos={0};
            CHECK(va_default(VA_ARM,&p)==VA_OK);
            CHECK(va_step(p,caspt,sizeof(caspt),1,&pos,&i,&n)==VA_OK && !i.available);
            CHECK(va_arm_lsui_query(&i,&meta)==VA_OK && meta.effective_order==VA_ARM_ACQ_REL &&
                  meta.conditional_write && meta.read_bytes==16 && meta.written_bytes==16 &&
                  meta.gpr_read==UINT32_C(0x40000003) && meta.gpr_written==UINT32_C(0x40000000));
            CHECK(va_arm_lsui_make(p,0,selected,i.operands,5,&example)==VA_PROFILE);
            CHECK(va_arm_lsui_make(example.profile,0,selected,i.operands,5,&example)==VA_OK);
            CHECK(va_encode(&example,0,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,caspt,n));
        }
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
    }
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
    {
        const uint8_t load[]={0x59,0xb5,0x45,0xa1};
        va_cursor at={0};
        va_arm_sme_info m={0};
        va_arm_sme_change change={0};
        va_operand state={0},tile={0};
        state.kind=VA_IMM;
        state.value=VA_SME_SM | VA_SME_ZA_ENABLED;
        CHECK(va_default(VA_ARM,&p)==VA_OK);
        CHECK(va_step(p,load,sizeof(load),1,&at,&i,&n)==VA_OK && !i.available);
        CHECK(va_arm_sme_query(&i,512,&m)==VA_OK && m.transfer_bytes==256 &&
              m.non_temporal && m.byte_offset==1280 && m.registers[0]==4 && m.stride[0]==4);
        CHECK(va_arm_sme_query(&i,384,&m)==VA_OPERAND && m.transfer_bytes==256);
        CHECK(va_arm_sme_tile(15,&tile)==VA_OK && tile.kind==VA_REG && tile.value==687);
        CHECK(va_arm_sme_tile(16,&tile)==VA_OPERAND && tile.value==687);
        CHECK(va_arm_sme_transition(&i,0,&change)==VA_CONTEXT);
        p.options=m.feature;
        CHECK(va_arm_sme_make(p,0,VA_SME_SMSTART,&state,1,&i)==VA_OK);
        CHECK(va_arm_sme_transition(&i,0,&change)==VA_OK && change.reset_sve &&
              change.zero_za && !change.invalidate_za && change.state==3);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x7f\x47\x03\xd5",4));
    }
    {
        const uint8_t movaz[]={0xfc,0xe6,0xc6,0xc0};
        const uint8_t luti6[]={0xf3,0xff,0x68,0xc1};
        va_cursor at={0};
        va_arm_sme_info_ex details={0};
        va_operand operands[4]={{0}};
        uint16_t minimum=0;
        CHECK(va_default(VA_ARM,&p)==VA_OK);
        CHECK(va_step(p,movaz,4,1,&at,&i,&n)==VA_OK && !i.available);
        CHECK(va_arm_sme_query_ex(&i,128,&details)==VA_OK && details.info.state_required==3 &&
              details.info.za_read==0x8080 && details.info.za_written==0x8080 &&
              details.info.vector_written==0xf0000000u && details.extensions==(UINT64_C(1)<<34));
        CHECK(va_arm_sme_minimum_svl(&i,&minimum)==VA_OK && minimum==256);
        CHECK(va_arm_sme_minimum_svl(NULL,&minimum)==VA_ARGUMENT && minimum==256);
        CHECK(va_arm_sme_minimum_svl(&i,NULL)==VA_ARGUMENT);
        p.options=details.info.feature;
        p.extensions=details.extensions;
        CHECK(va_arm_sve_register(28,0,&operands[0])==VA_OK);
        CHECK(va_arm_sme_tile(7,&operands[1])==VA_OK);
        operands[2].kind=VA_REG; operands[2].value=15;
        operands[3].kind=VA_IMM;
        CHECK(va_arm_sme_make(p,4096,i.code,operands,4,&i)==VA_OK);
        CHECK(va_arm_sme_minimum_svl(&i,&minimum)==VA_OK && minimum==256);
        CHECK(va_encode(&i,8192,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,movaz,4));
        p.extensions=UINT64_C(1)<<36;
        CHECK(va_step(p,luti6,4,1,&at,&i,&n)==VA_OK && i.available);
        CHECK(va_arm_sme_query_ex(&i,0,&details)==VA_OK && details.info.state_required==1 &&
              details.info.vector_read==0x80000301u && details.info.stride[0]==4 &&
              !details.info.zt0_read && details.extensions==p.extensions);
        CHECK(va_arm_sme_minimum_svl(&i,&minimum)==VA_OK && minimum==128);
    }
    {
        const uint8_t raw[]={0xc3,3,0x1e,0x80};
        va_cursor at={0};
        va_arm_sme_outer_form f={0},found={0};
        va_arm_sme_outer_args args={VA_SME_OUTER_QUARTER,3,14,30,0,0,0,0};
        va_arm_sme_info_ex details={0};
        va_arm_sme_info old={0};
        size_t k,counts[3]={0};
        CHECK(sizeof(old)==80 && offsetof(va_arm_sme_info_ex,extensions)==80);
        CHECK(va_default(VA_ARM,&p)==VA_OK);
        CHECK(va_step(p,raw,4,1,&at,&i,&n)==VA_OK && !i.available);
        CHECK(va_arm_sme_outer_query(&i,&f)==VA_OK && f.code==0x80100200 &&
              f.layout==VA_SME_OUTER_QUARTER && f.left_count==2 && f.right_count==2);
        CHECK(va_arm_sme_query_ex(&i,0,&details)==VA_OK && details.info.feature==f.feature &&
              details.extensions==f.extensions && f.extensions==(UINT64_C(1)<<16) &&
              details.info.vector_read==0xc000c000u && details.info.za_written==0x8888);
        CHECK(va_arm_sme_query(&i,0,&old)==VA_OK && old.za_written==details.info.za_written);
        CHECK(va_arm_sme_query_ex(&i,384,&details)==VA_OPERAND && details.info.za_written==0x8888);
        CHECK(va_arm_sme_outer_make(p,0,f.code,args,&i)==VA_PROFILE && !i.available);
        p.options=f.feature;
        p.extensions=f.extensions;
        CHECK(va_arm_sme_outer_make(p,4096,f.code,args,&i)==VA_OK && i.origin.ip==4096);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,raw,4));
        args.pn=1;
        CHECK(va_arm_sme_outer_make(p,0,f.code,args,&i)==VA_OPERAND && i.origin.ip==4096);
        CHECK(va_arm_sme_outer_from_code(f.code|1,&found)==VA_UNSUPPORTED);
        CHECK(va_arm_sme_outer_query(NULL,&found)==VA_ARGUMENT);
        for (k=0;k<185;++k) {
            va_arm_sme_outer_args start={0};
            CHECK(va_arm_sme_outer_at(k,&f)==VA_OK && f.layout<3);
            ++counts[f.layout];
            CHECK(va_arm_sme_outer_from_code(f.code,&found)==VA_OK && found.code==f.code);
            start.layout=f.layout;
            if (f.layout==VA_SME_OUTER_QUARTER) start.zm=16;
            if (f.layout==VA_SME_OUTER_SPARSE) start.zk=20;
            p.options=f.feature;
            p.extensions=f.extensions;
            CHECK(va_arm_sme_outer_make(p,0,f.code,start,&i)==VA_OK);
            CHECK(va_arm_sme_outer_query(&i,&found)==VA_OK && found.code==f.code);
            CHECK(va_arm_sme_query_ex(&i,0,&details)==VA_OK && details.extensions==f.extensions);
            CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4);
            for (unsigned j=0;j<4;++j) CHECK(out[j]==(uint8_t)(f.code>>(8*j)));
        }
        CHECK(va_arm_sme_outer_at(k,&f)==VA_END && counts[0]==36 && counts[1]==136 && counts[2]==13);
    }
    {
        const uint8_t raw[]={0xdf,0xcf,0x3f,0x64};
        const uint64_t args[]={31,30,7,15},bad[]={31,30,7,16};
        va_cursor at={0};
        va_arm_sve_fp_form f={0},found={0};
        va_arm_sve_info info={0};
        size_t k;
        CHECK(va_default(VA_ARM,&p)==VA_OK);
        CHECK(va_step(p,raw,sizeof(raw),1,&at,&i,&n)==VA_OK && !i.available);
        CHECK(va_arm_sve_fp_query(&i,&f)==VA_OK && f.code==0x6420c000 && f.reads_fpmr &&
              f.fields[3]==VA_SVE_FP_LANE && f.lanes==16 && f.reads==7 && f.writes==1);
        CHECK(va_arm_sve_fp_make(p,0,f.code,args,4,&i)==VA_PROFILE && !i.available);
        p.options=f.feature;
        CHECK(va_arm_sve_fp_make(p,4096,f.code,args,4,&i)==VA_OK && i.origin.ip==4096);
        CHECK(va_arm_sve_query(&i,0,&info)==VA_OK && info.vector_read==0xc0000080u);
        CHECK(va_arm_sve_fp_make(p,0,f.code,bad,4,&i)==VA_RANGE && i.origin.ip==4096);
        CHECK(va_arm_sve_fp_make(p,0,f.code,NULL,4,&i)==VA_ARGUMENT);
        CHECK(va_arm_sve_fp_make(p,0,f.code,args,SIZE_MAX,&i)==VA_OPERAND);
        CHECK(va_arm_sve_fp_query(NULL,&found)==VA_ARGUMENT);
        for (k=0;k<330;++k) {
            CHECK(va_arm_sve_fp_at(k,&f)==VA_OK && f.fields[0]!=VA_SVE_FP_END);
            CHECK(va_arm_sve_fp_from_code(f.code,&found)==VA_OK && found.code==f.code);
        }
        CHECK(va_arm_sve_fp_at(k,&f)==VA_END);
    }
    {
        const uint8_t load[]={0xff,0xbf,0x88,0xa4};
        va_cursor at={0};
        va_arm_sve_info info={0};
        CHECK(va_default(VA_ARM,&p)==VA_OK);
        CHECK(va_step(p,load,sizeof(load),1,&at,&i,&n)==VA_OK && !i.available);
        CHECK(va_arm_sve_query(&i,512,&info)==VA_OK && info.address==VA_SVE_SCALED &&
              info.policy==VA_SVE_ZERO && info.vector_written==UINT32_C(0x80000000) &&
              info.gpr_read==UINT32_C(0x80000000) && info.element_bits[0]==64 &&
              info.memory_bits==32 && info.footprint==32 && info.byte_offset==-256);
        CHECK(va_arm_sve_query(&i,257,&info)==VA_OPERAND && info.byte_offset==-256);
        CHECK(va_arm_sve_query(&i,0,&info)==VA_OK && !info.footprint && !info.byte_offset);
        uint32_t form=0;
        va_operand operands[3]={0};
        CHECK(va_arm_sve_form(VA_SVE_SADDLT,64,&form)==VA_OK &&
              va_arm_sve_register(31,0,&operands[0])==VA_OK &&
              va_arm_sve_register(2,0,&operands[1])==VA_OK &&
              va_arm_sve_register(3,0,&operands[2])==VA_OK &&
              va_arm_sve_register(16,1,&operands[2])==VA_OPERAND);
        CHECK(va_arm_sve_make(p,0,form,operands,3,&i)==VA_PROFILE && i.len==4);
        CHECK(parity_profile(VA_ARM,"a64-sve2",&p)==VA_OK);
        CHECK(va_arm_sve_make(p,0,form,operands,3,&i)==VA_OK && !i.len &&
              va_arm_sve_query(&i,0,&info)==VA_OK && info.vector_read==12);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,"\x5f\x04\xc3\x45",4));
    }
    {
        va_arm_sve_perm spec;
        va_arm_sve_info_ex detail;
        va_name name={(const uint8_t *)"pmov",4};
        va_operand args[3]={0};
        uint32_t code=0;
        CHECK(va_arm_sve_perm_at(90,&i)==VA_END);
        CHECK(va_arm_sve_perm_at(0,&i)==VA_OK);
        CHECK(va_arm_sve_perm_select(name,64,VA_SVE_PERM_TO_VECTOR,&code)==VA_OK);
        CHECK(va_arm_sve_perm_info(code,&spec)==VA_OK && spec.element_bits==64 &&
              spec.minimum_vl_bits==128 && spec.shape==VA_SVE_PERM_TO_VECTOR);
        CHECK(va_arm_sve_perm_select(name,64,255,&code)==VA_OPERAND);
        CHECK(va_arm_sve_register(28,0,&args[0])==VA_OK &&
              va_arm_sve_register(14,1,&args[1])==VA_OK);
        args[2].kind=VA_IMM; args[2].value=7;
        CHECK(parity_profile(VA_ARM,"a64-sve2",&p)==VA_OK);
        CHECK(va_arm_sve_make(p,0,code,args,3,&i)==VA_PROFILE);
        p.extensions|=UINT64_C(1)<<50;
        CHECK(va_arm_sve_make(p,0,code,args,3,&i)==VA_OK);
        CHECK(va_arm_sve_query_ex(&i,128,&detail)==VA_OK && detail.info.vector_read==(1u<<28) &&
              detail.info.predicate_read==(1u<<14) && detail.info.vector_written==(1u<<28));
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,"\xdc\x39\xef\x05",4));
        args[2].value=8;
        CHECK(va_arm_sve_make(p,0,code,args,3,&i)==VA_RANGE);
    }
    {
        const uint8_t raw[]={0xfe,0xff,0x98,0xa5};
        va_arm_sve_info_ex detail;
        va_arm_sve_shape shape={128,VA_SVE_SCALED,0,VA_SVE_NO_EXTEND,0,0,0};
        va_name name={(const uint8_t *)"LD4Q",4};
        va_operand addr;
        va_cursor at={0};
        uint32_t code;
        CHECK(parity_profile(VA_ARM,"a64-sve2",&p)==VA_OK);
        CHECK(va_step(p,raw,4,1,&at,&i,&n)==VA_OK && !i.available);
        CHECK(va_arm_sve_query_ex(&i,384,&detail)==VA_OK && detail.extensions &&
              detail.streaming_feature && detail.streaming_extensions && detail.info.memory_bits==128 &&
              detail.info.byte_offset==-1536 && detail.info.transfer_bytes==192 &&
              detail.prefetch==VA_SVE_NOT_PREFETCH && !detail.replicate_bytes);
        va_name unary={(const uint8_t *)"fabs",4};
        CHECK(va_arm_sve_unary_select(unary,64,64,VA_SVE_ZERO,&code)==VA_OK && code==0x04cca000);
        CHECK(va_arm_sve_unary_select(unary,64,64,VA_SVE_NONE,&code)==VA_OPERAND && code==0x04cca000);
        CHECK(va_arm_sve_unary_at(301,&i)==VA_END);
        va_instruction extra={0};
        extra.size=sizeof(extra);
        va_arm_sve_info_ex lengths={0};
        CHECK(va_arm_sve_extra_at(144,&extra)==VA_END);
        CHECK(va_arm_sve_extra_at(6,&extra)==VA_OK && extra.code==0x4560ac00 &&
              va_arm_sve_query_ex(&extra,0,&lengths)==VA_OK && lengths.minimum_vl==512 &&
              va_arm_sve_query_ex(&extra,256,&lengths)==VA_OPERAND &&
              va_arm_sve_query_ex(&extra,512,&lengths)==VA_OK);
        CHECK(va_arm_sve_transfer_select(name,shape,&code)==VA_OK && code==i.code);
        CHECK(va_arm_sve_memory(code,64,0,-32,&addr)==VA_OK && addr.width==128);
        CHECK(va_arm_sve_memory(code,64,0,-31,&addr)==VA_ALIGNMENT && addr.displacement==-32);
        CHECK(va_arm_sve_transfer_build(p,0,code,30,7,&addr,&i)==VA_PROFILE && i.len==4);
        p.extensions|=detail.extensions;
        CHECK(va_arm_sve_transfer_build(p,0,code,30,7,&addr,&i)==VA_OK && !i.len);
        CHECK(va_arm_sve_query_ex(&i,0,&detail)==VA_OK && detail.info.vector_written==0xc0000003);
        CHECK(va_encode(&i,0x1000,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(raw,out,4));
        CHECK(va_arm_sve_transfer_build(p,0,code,0,7,NULL,&i)==VA_ARGUMENT);
        CHECK(va_arm_sve_query_ex(NULL,0,&detail)==VA_ARGUMENT);
        shape.reserved=1;
        CHECK(va_arm_sve_transfer_select(name,shape,&code)==VA_OPERAND && code==i.code);
    }
    {
        va_name name={(const uint8_t *)"smullb",6};
        va_operand operands[4]={0};
        va_arm_sve_info_ex detail;
        uint32_t code=0;
        CHECK(parity_profile(VA_ARM,"a64-sve2",&p)==VA_OK);
        CHECK(va_arm_sve_intx_select(name,64,32,1,&code)==VA_OK);
        CHECK(va_arm_sve_register(0,0,&operands[0])==VA_OK &&
              va_arm_sve_register(1,0,&operands[1])==VA_OK &&
              va_arm_sve_register(15,0,&operands[2])==VA_OK);
        operands[3].kind=VA_IMM;
        operands[3].value=3;
        CHECK(va_arm_sve_make(p,0,code,operands,4,&i)==VA_OK &&
              va_arm_sve_query_ex(&i,0,&detail)==VA_OK &&
              detail.info.vector_read==0x8002 && detail.info.vector_written==1 &&
              detail.streaming_feature!=0);
        CHECK(va_encode(&i,8,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,"\x20\xc8\xff\x44",4));
        operands[3].value=4;
        CHECK(va_arm_sve_make(p,0,code,operands,4,&i)==VA_RANGE && i.code==code);
        CHECK(va_arm_sve_intx_select(name,64,32,2,&code)==VA_OPERAND && i.code==code);
        CHECK(va_arm_sve_intx_at(441,&i)==VA_END && i.code==code);
    }
    {
        const uint8_t caspal[]={6,0xfd,0x64,0x48};
        va_cursor at={0};
        va_arm_atomic_info info={0};
        CHECK(va_default(VA_ARM,&p)==VA_OK);
        CHECK(va_step(p,caspal,sizeof(caspal),1,&at,&i,&n)==VA_OK && !i.available);
        CHECK(va_arm_atomic_query(&i,&info)==VA_OK && info.feature &&
              info.operation==VA_ARM_ATOMIC_COMPARE_SWAP && info.order==VA_ARM_ACQ_REL &&
              info.effective_order==VA_ARM_ACQ_REL && info.conditional_write &&
              !info.constrained && info.elements==2 && info.element_bits==64);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_PROFILE);
        p.options|=info.feature;
        memset(&at,0,sizeof(at));
        CHECK(va_step(p,caspal,sizeof(caspal),1,&at,&i,&n)==VA_OK && i.available);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==sizeof(caspal) &&
              !memcmp(out,caspal,n));
        const uint8_t ldar_zero[]={0x5f,0xfc,0xdf,0xc8};
        memset(&at,0,sizeof(at));
        CHECK(va_step(p,ldar_zero,sizeof(ldar_zero),1,&at,&i,&n)==VA_OK && i.available);
        CHECK(va_arm_atomic_query(&i,&info)==VA_OK && info.effective_order==VA_ARM_ACQUIRE);
    }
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
    {
        const uint8_t from_cr[]={0x0f,0x20,0xc1};
        const uint8_t to_dr[]={0x0f,0x23,0xd7};
        const uint8_t reserved[]={0x0f,0x20,0xc9};
        va_name mov={(const uint8_t*)"mov",3};
        va_operand args[2];
        va_cursor at={0};
        va_x86_diagnostics diagnostic={0};
        CHECK(va_default(VA_X86,&p)==VA_OK);
        CHECK(va_x86_cr(0,64,NULL)==VA_ARGUMENT && va_x86_dr(0,32,NULL)==VA_ARGUMENT);
        CHECK(va_x86_gpr(1,64,args)==VA_OK && va_x86_cr(0,64,args+1)==VA_OK);
        CHECK(args[1].kind==VA_REG && args[1].value==301);
        CHECK(va_x86_cr(16,32,args+1)==VA_OPERAND && args[1].value==301);
        CHECK(va_x86_cr(32,64,args+1)==VA_OPERAND && args[1].value==301);
        va_operand high_cr={0};
        CHECK(va_x86_cr(18,64,&high_cr)==VA_OK && high_cr.value==359);
        CHECK(va_x86_select(p,mov,args,2,0,&i)==VA_OK);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK &&
              n==sizeof(from_cr) && !memcmp(out,from_cr,n));
        CHECK(va_x86_dr(2,64,args)==VA_OK && va_x86_gpr(7,64,args+1)==VA_OK);
        CHECK(args[0].kind==VA_REG && args[0].value==319);
        CHECK(va_x86_dr(2,16,args)==VA_OPERAND && args[0].value==319);
        CHECK(va_x86_select(p,mov,args,2,0,&i)==VA_OK);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK &&
              n==sizeof(to_dr) && !memcmp(out,to_dr,n));
        CHECK(va_x86_cr(1,64,args+1)==VA_OK && args[1].value==302);
        CHECK(va_step(p,reserved,sizeof(reserved),1,&at,&i,&n)==VA_OK && !i.available &&
              i.operands[1].value==args[1].value);
        CHECK(va_x86_diagnose(&i,-1,&diagnostic)==VA_OK &&
              diagnostic.invalid_operand && diagnostic.fault==VA_FAULT_UD);
        CHECK(va_x86_gpr(1,64,args)==VA_OK && va_x86_select(p,mov,args,2,0,&i)==VA_PROFILE);
    }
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
    {
        const uint8_t indexed[]={0x7c,0x64,0x28,0x2e};
        const uint8_t padlock[]={0xf3,0x0f,0xa6,0xdf};
        va_cursor at={0};
        va_power_integer integer;
        va_x86_padlock_info pk;
        va_x86_d3now_info op;
        va_x86_legacy38_info implicit;
        va_operand tmm={0};
        va_operand mm[2];
        va_name pfadd={(const uint8_t*)"pfadd",5};
        CHECK(va_default(VA_POWER,&p)==VA_OK);
        CHECK(va_step(p,indexed,sizeof(indexed),1,&at,&i,&n)==VA_OK);
        CHECK(va_power_integer_effects(&i,&integer)==VA_OK &&
              integer.gpr_read==48 && integer.gpr_written==8 && !integer.gpr_undefined);
        CHECK(va_x86_padlock_query(&i,&pk)==VA_UNSUPPORTED);
        CHECK(va_x86_legacy38_implicit(&i,&implicit)==VA_UNSUPPORTED);
        CHECK(va_default(VA_X86,&p)==VA_OK);
        CHECK(va_x86_tmm(7,&tmm)==VA_OK && tmm.kind==VA_REG && tmm.value==268);
        CHECK(va_x86_tmm(8,&tmm)==VA_OPERAND && tmm.value==268);
        CHECK(va_x86_tmm(0,NULL)==VA_ARGUMENT);
        const uint8_t loadiwkey[]={0xf3,0x0f,0x38,0xdc,0xd3};
        memset(&at,0,sizeof(at));
        CHECK(va_step(p,loadiwkey,sizeof(loadiwkey),1,&at,&i,&n)==VA_OK);
        CHECK(va_x86_legacy38_implicit(&i,&implicit)==VA_OK && implicit.reads_eax &&
              implicit.xmm_reads==1 && implicit.xmm_writes==0);
        CHECK(va_x86_legacy38_implicit(NULL,&implicit)==VA_ARGUMENT);
        {
            va_name subp={(const uint8_t*)"fsubp",5}, fld={(const uint8_t*)"fld",3};
            va_operand st={0}, fp_src={0};
            uint32_t movement=0;
            CHECK(va_x86_st(0,NULL)==VA_ARGUMENT && va_x86_st(3,&st)==VA_OK);
            CHECK(st.kind==VA_REG && st.value==240 && va_x86_st(8,&st)==VA_OPERAND && st.value==240);
            CHECK(va_x86_select(p,subp,&st,1,0,&i)==VA_OK);
            CHECK(va_x87_stack(&i,&movement)==VA_OK && movement==VA_X87_POP);
            CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==2 && out[0]==0xde && out[1]==0xeb);
            fp_src.kind=VA_MEM; fp_src.base=97; fp_src.width=80; fp_src.scale=1;
            CHECK(va_x86_select(p,fld,&fp_src,1,VA_X86_FS|VA_X86_GS,&i)==VA_OPERAND);
            CHECK(va_x86_select(p,fld,&fp_src,1,VA_X86_FS,&i)==VA_OK);
            CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==3 &&
                  out[0]==0x64 && out[1]==0xdb && out[2]==0x28);
        }
        CHECK(va_x86_mm(8,mm)==VA_OPERAND && va_x86_mm(1,mm)==VA_OK && va_x86_mm(5,mm+1)==VA_OK);
        CHECK(va_x86_select(p,pfadd,mm,2,0,&i)==VA_OK);
        CHECK(va_x86_d3now_query(&i,&op)==VA_OK && op.selector==0x9e && op.extension==16);
        CHECK(va_x86_legacy38_implicit(&i,&implicit)==VA_UNSUPPORTED);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 && out[2]==0xcd && out[3]==0x9e);
        memset(&at,0,sizeof(at));
        CHECK(va_step(p,padlock,sizeof(padlock),1,&at,&i,&n)==VA_OK);
        CHECK(va_x86_padlock_query(&i,&pk)==VA_OK && pk.operation==VA_XSHA384 &&
              pk.known_access && pk.memory_read==0xc0 && pk.gpr_written==0x42);
        CHECK(va_x86_padlock_query_for(&i,VA_PADLOCK_VIA,&pk)==VA_OK && !pk.known_access);
        CHECK(va_x86_padlock_query_for(&i,3,&pk)==VA_ARGUMENT);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 && out[3]==0xd8);
    }
    {
        const uint8_t enter[]={0xc8,0x34,0x12,5};
        va_name push={(const uint8_t*)"push",4};
        va_operand fs={0};
        va_cursor at={0};
        CHECK(va_default(VA_X86,&p)==VA_OK);
        CHECK(va_x86_segment(6,&fs)==VA_OPERAND);
        CHECK(va_x86_segment(4,&fs)==VA_OK && fs.kind==VA_REG);
        CHECK(va_x86_select(p,push,&fs,1,0,&i)==VA_OK);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==2 && out[0]==0x0f && out[1]==0xa0);
        CHECK(va_step(p,enter,sizeof(enter),1,&at,&i,&n)==VA_OK);
        CHECK(va_x86_details(&i,VA_ARCHITECTURAL,-1,&detail)==VA_OK &&
              detail.immediate==1 && detail.immediate_len==2 &&
              detail.immediate2==3 && detail.immediate2_len==1);
    }
    {
        const uint8_t begin[]={0x66,0xc7,0xf8,0x10,0};
        const uint8_t test[]={0x0f,0x01,0xd6};
        uint64_t bit=0,rtm=0,hle=0,ace2=0,lkgs=0;
        CHECK(va_extension_hi_at(VA_X86,0,NULL,&bit)==VA_ARGUMENT);
        CHECK(va_extension_hi_at(VA_X86,0,&entry,NULL)==VA_ARGUMENT);
        CHECK(va_extension_hi_at(VA_EVM,0,&entry,&bit)==VA_END);
        for (size_t index=0;;++index) {
            int32_t rc=va_extension_hi_at(VA_X86,index,&entry,&bit);
            if (rc==VA_END) break;
            CHECK(rc==VA_OK && bit && !(bit&(bit-1)));
            if (entry.len==4 && !memcmp(entry.data,"lkgs",4)) lkgs=bit;
        }
        CHECK(va_extension_at(VA_X86,0,NULL,&bit)==VA_ARGUMENT);
        CHECK(va_extension_at(VA_X86,0,&entry,NULL)==VA_ARGUMENT);
        CHECK(va_extension_at(VA_EVM,0,&entry,&bit)==VA_END);
        for (size_t index=0;;++index) {
            int32_t rc=va_extension_at(VA_X86,index,&entry,&bit);
            if (rc==VA_END) break;
            CHECK(rc==VA_OK && bit && !(bit&(bit-1)));
            if (entry.len==3 && !memcmp(entry.data,"rtm",3)) rtm=bit;
            if (entry.len==3 && !memcmp(entry.data,"hle",3)) hle=bit;
            if (entry.len==12 && !memcmp(entry.data,"padlock-ace2",12)) ace2=bit;
        }
        CHECK(rtm==1 && hle==2 && va_default(VA_X86,&p)==VA_OK);
        CHECK(ace2==(UINT64_C(1)<<16) && p.reserved==0);
        CHECK((p.extensions&(rtm|hle|ace2))==(rtm|hle|ace2));
        va_cursor empty={0};
        CHECK(lkgs==1 && (p.extensions_hi&lkgs));
        uint64_t ace_v2=0;
        for(size_t j=0;va_extension_2_at(VA_X86,j,&entry,&bit)==VA_OK;++j)
            if(entry.len==5 && !memcmp(entry.data,"ace-2",5)) ace_v2=bit;
        CHECK(ace_v2==1 && (p.extensions_2&ace_v2));
        p.extensions_2=UINT64_C(1)<<63;
        CHECK(va_step(p,test,sizeof(test),1,&empty,&i,&n)==VA_PROFILE && empty.position==0);
        p.extensions_2=ace_v2;
        p.extensions_hi=lkgs;
        p.reserved=1;
        CHECK(va_step(p,test,sizeof(test),1,&empty,&i,&n)==VA_PROFILE && empty.position==0);
        p.reserved=0;
        p.extensions=UINT64_C(1)<<63;
        CHECK(va_step(p,test,sizeof(test),1,&empty,&i,&n)==VA_PROFILE && empty.position==0);
        const uint8_t ctr[]={0xf3,0x0f,0xa7,0xd8};
        va_x86_padlock_info feature={0};
        p.extensions=ace2;
        CHECK(va_step(p,ctr,sizeof(ctr),1,&empty,&i,&n)==VA_OK && i.available);
        CHECK(i.profile.extensions_hi==lkgs && i.profile.extensions_2==ace_v2);
        CHECK(va_x86_padlock_query(&i,&feature)==VA_OK && feature.extension==ace2);
        i.profile.reserved=1;
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_PROFILE);
        const uint64_t profiles[]={0,hle,rtm,hle|rtm,ace2,ace2|rtm};
        for (size_t k=0;k<sizeof(profiles)/sizeof(profiles[0]);++k) {
            va_cursor at={0};
            at.ip=UINT64_C(0x10000fff0);
            p.extensions=profiles[k];
            p.extensions_hi=k%2 ? lkgs : 0;
            CHECK(va_step(p,begin,sizeof(begin),1,&at,&i,&n)==VA_OK);
            CHECK(i.profile.reserved==0 && i.profile.extensions==p.extensions && !strcmp(i.mnemonic,"xbegin"));
            CHECK(i.profile.extensions_hi==p.extensions_hi);
            CHECK(i.flow==VA_CONDITIONAL && i.operands[0].kind==VA_TARGET &&
                  i.operands[0].value==UINT64_C(0x100010005));
            CHECK(i.available==!!(p.extensions&rtm));
            CHECK(va_encode(&i,i.origin.ip,out,sizeof(out),&n)==(i.available?VA_OK:VA_PROFILE));
            if (i.available) CHECK(n==sizeof(begin) && !memcmp(out,begin,n));
            CHECK(va_step(p,test,sizeof(test),1,&at,&i,&n)==VA_OK);
            CHECK(!strcmp(i.mnemonic,"xtest") && i.available==!!(p.extensions&(rtm|hle)));
            CHECK(i.effects.written==0x40 && i.effects.cleared==0x895);
            CHECK(va_encode(&i,0,out,sizeof(out),&n)==(i.available?VA_OK:VA_PROFILE));
            if (i.available) CHECK(n==sizeof(test) && !memcmp(out,test,n));
        }
    }
    {
        const uint8_t direct[]={0x9a,0x12,0x34,0x56,0x78};
        va_cursor at={0};
        va_name lcall={(const uint8_t*)"lcall",5};
        CHECK(parity_profile(VA_X86,"x86-16",&p)==VA_OK);
        CHECK(va_step(p,direct,sizeof(direct),1,&at,&i,&n)==VA_OK && i.available);
        CHECK(i.flow==VA_CALL && i.operands[0].kind==VA_IMM &&
              i.operands[0].value==0x78563412 && i.operands[1].kind==VA_NONE);
        CHECK(va_x86_details(&i,VA_ARCHITECTURAL,-1,&detail)==VA_OK &&
              detail.immediate==1 && detail.immediate_len==2 &&
              detail.immediate2==3 && detail.immediate2_len==2);
        va_operand pointer=i.operands[0];
        CHECK(va_x86_select(p,lcall,&pointer,1,0,&i)==VA_OK);
        CHECK(va_encode(&i,0x8000,out,sizeof(out),&n)==VA_OK &&
              n==sizeof(direct) && !memcmp(out,direct,n));
        pointer.kind=VA_TARGET;
        CHECK(va_x86_select(p,lcall,&pointer,1,0,&i)==VA_OPERAND);
    }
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
    {
        va_x86_vector_info form={0},info={0};
        va_operand operands[2];
        va_instruction made={0};
        made.size=sizeof(made);
        CHECK(va_default(VA_X86,&p)==VA_OK);
        CHECK(va_x86_xmm(2,&operands[0])==VA_OK && va_x86_xmm(3,&operands[1])==VA_OK);
        size_t k=0;
        while(va_x86_vector_at(k++,&form)==VA_OK &&
              !(form.name.len==7 && !memcmp(form.name.data,"vcomxsh",7))) {}
        CHECK(form.bits==128 && form.avx10_version==2 && form.opcode_map==5 && form.opcode==0x2f);
        form.options.rounding=VA_EVEX_SAE;
        CHECK(va_x86_vector_make(p,form.code,operands,2,form.options,&made)==VA_OK);
        CHECK(va_x86_vector_query(&made,&info)==VA_OK && info.options.rounding==VA_EVEX_SAE);
        CHECK(va_encode(&made,0,out,sizeof(out),&n)==VA_OK && n==6 &&
              !memcmp(out,"\x62\xf5\x7e\x18\x2f\xd3",6));
        form.options.zeroing=2;
        CHECK(va_x86_vector_make(p,form.code,operands,2,form.options,&made)==VA_OPERAND);
        CHECK(made.code==info.code && va_x86_vector_at(504,&form)==VA_END);
        va_x86_vector_candidate first={0};
        va_x86_vector_options opts={0};
        va_name name={(const uint8_t *)"vaddps",6};
        va_operand y[3];
        CHECK(va_x86_vector_candidates(NULL,0,&n)==VA_CAPACITY && n==3614);
        first.code=123;
        CHECK(va_x86_vector_candidates(&first,1,&n)==VA_CAPACITY && first.code==123);
        CHECK(va_x86_ymm(2,&y[0])==VA_OK && va_x86_ymm(3,&y[1])==VA_OK &&
              va_x86_ymm(4,&y[2])==VA_OK);
        CHECK(va_x86_select_vector(p,name,y,3,opts,&made)==VA_OK && !made.len);
        opts.reserved=1;
        CHECK(va_x86_select_vector(p,name,y,3,opts,&made)==VA_OPERAND);
        CHECK(va_encode(&made,0,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\xc5\xe4\x58\xd4",4));
    }
    if (argc > 1 && parity_check(argv[1])) return 1;
    puts("Varcha C passed");
    return 0;
}
