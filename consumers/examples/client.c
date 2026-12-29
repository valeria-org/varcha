#include <varcha.h>
#include <stdio.h>
#include <string.h>
#include "parity.h"
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"failed at line %d\n",__LINE__);return 1; } } while(0)
static int check_field_scan(void) {
    va_profile x,arm;
    CHECK(!va_default(VA_X86,&x) && !va_default(VA_ARM,&arm));
    va_x86_field_summary rows[2];
    va_cursor at={0};
    at.ip=UINT64_MAX;
    at.position=8;
    at.a=42;
    at.b=18;
    const uint8_t input[]={0x90,0xc8,0x34,0x12,4};
    size_t written=9, needed=9, stride=sizeof(*rows);
    memset(rows,0xab,sizeof(rows));
    CHECK(va_x86_scan_fields(x,input,3,0,&at,rows,stride-1,2,&written,&needed)==VA_ARGUMENT);
    CHECK(va_x86_scan_fields(x,input,3,0,&at,NULL,stride,2,&written,&needed)==VA_ARGUMENT);
    CHECK(va_x86_scan_fields(x,NULL,3,0,&at,rows,stride,2,&written,&needed)==VA_ARGUMENT);
    CHECK(va_x86_scan_fields(x,input,3,0,&at,rows,stride,SIZE_MAX,&written,&needed)==VA_ARGUMENT);
    CHECK(va_x86_scan_fields(x,input,3,0,&at,NULL,stride,0,&written,&needed)==VA_OK);
    CHECK(!written && !needed && at.position==8 && at.ip==UINT64_MAX);
    CHECK(va_x86_scan_fields(arm,NULL,0,1,&at,NULL,stride,0,&written,&needed)==VA_UNSUPPORTED);
    va_profile bad=x;
    bad.mode=24;
    CHECK(va_x86_scan_fields(bad,NULL,0,1,&at,NULL,stride,0,&written,&needed)==VA_PROFILE);
    CHECK(va_x86_scan_fields(x,NULL,0,0,&at,rows,stride,1,&written,&needed)==VA_MORE);
    CHECK(!written && needed==1 && at.position==8 && at.ip==UINT64_MAX);
    CHECK(va_x86_scan_fields(x,input,3,0,&at,rows,stride,2,&written,&needed)==VA_MORE);
    CHECK(written==1 && needed==1 && at.position==9 && !at.ip && at.a==42 && at.b==18);
    CHECK(rows[0].size==stride && rows[0].ip==UINT64_MAX && rows[0].position==8 &&
          rows[0].modrm==255 && rows[0].sib==255 && !rows[0].immediate_len &&
          rows[1].size==0xababababu);
    CHECK(va_x86_scan_fields(x,input+1,2,1,&at,rows,stride,1,&written,&needed)==VA_TRUNCATED);
    CHECK(!written && !needed && rows[0].position==8 && at.position==9);
    CHECK(!va_x86_scan_fields(x,input+1,4,1,&at,rows,stride,1,&written,&needed));
    CHECK(written==1 && !needed && rows[0].position==9 && rows[0].immediate==1 &&
          rows[0].immediate_len==2 && rows[0].immediate2==3 && rows[0].immediate2_len==1 &&
          at.position==13 && at.ip==4);
    CHECK(va_x86_scan_fields(x,NULL,0,1,&at,rows,stride,1,&written,&needed)==VA_END);
    at.position=SIZE_MAX-1;
    CHECK(va_x86_scan_fields(x,input,5,1,&at,rows,stride,2,&written,&needed)==VA_OVERFLOW);
    CHECK(written==1 && !needed && at.position==SIZE_MAX && at.ip==5 &&
          rows[0].position==SIZE_MAX-1 && rows[1].size==0xababababu);
    return 0;
}

static int check_length_scan(void) {
    va_profile x,arm;
    CHECK(!va_default(VA_X86,&x) && !va_default(VA_ARM,&arm));
    uint8_t lengths[3];
    va_cursor at={0};
    at.ip=UINT64_MAX;
    at.position=8;
    at.a=42;
    at.b=18;
    /* nop; enter 0x1234,4 in pieces, as in check_field_scan. */
    const uint8_t input[]={0x90,0xc8,0x34,0x12,4};
    size_t written=9, needed=9;
    memset(lengths,0xab,sizeof(lengths));
    CHECK(va_x86_scan_lengths(x,input,3,0,&at,NULL,2,&written,&needed)==VA_ARGUMENT);
    CHECK(va_x86_scan_lengths(x,NULL,3,0,&at,lengths,2,&written,&needed)==VA_ARGUMENT);
    CHECK(va_x86_scan_lengths(x,input,3,0,&at,lengths,SIZE_MAX,&written,&needed)==VA_ARGUMENT);
    CHECK(va_x86_scan_lengths(x,input,3,0,&at,NULL,0,&written,&needed)==VA_OK);
    CHECK(!written && !needed && at.position==8 && at.ip==UINT64_MAX);
    CHECK(va_x86_scan_lengths(arm,NULL,0,1,&at,NULL,0,&written,&needed)==VA_UNSUPPORTED);
    va_profile bad=x;
    bad.mode=24;
    CHECK(va_x86_scan_lengths(bad,NULL,0,1,&at,NULL,0,&written,&needed)==VA_PROFILE);
    CHECK(va_x86_scan_lengths(x,NULL,0,0,&at,lengths,1,&written,&needed)==VA_MORE);
    CHECK(!written && needed==1 && at.position==8 && at.ip==UINT64_MAX);
    CHECK(va_x86_scan_lengths(x,input,3,0,&at,lengths,2,&written,&needed)==VA_MORE);
    CHECK(written==1 && needed==1 && at.position==9 && !at.ip && at.a==42 && at.b==18);
    CHECK(lengths[0]==1 && lengths[2]==0xab);
    CHECK(va_x86_scan_lengths(x,input+1,2,1,&at,lengths,1,&written,&needed)==VA_TRUNCATED);
    CHECK(!written && !needed && at.position==9);
    CHECK(!va_x86_scan_lengths(x,input+1,4,1,&at,lengths,1,&written,&needed));
    CHECK(written==1 && !needed && lengths[0]==4 && at.position==13 && at.ip==4);
    CHECK(va_x86_scan_lengths(x,NULL,0,1,&at,lengths,1,&written,&needed)==VA_END);
    at.position=SIZE_MAX-1;
    CHECK(va_x86_scan_lengths(x,input,5,1,&at,lengths,2,&written,&needed)==VA_OVERFLOW);
    CHECK(written==1 && !needed && at.position==SIZE_MAX && at.ip==5 && lengths[0]==1);
    /* The same lengths as va_scan over a longer stream. */
    uint8_t code[1800];
    for (size_t k=0; k<sizeof(code); k+=6) {
        const uint8_t mov[]={0x48,0x8b,0x44,0x24,0x20,0x90};
        memcpy(code+k,mov,6);
    }
    uint8_t many[256];
    va_summary rows[256];
    va_cursor a={0}, b={0};
    size_t n=0, m=0;
    CHECK(!va_x86_scan_lengths(x,code,sizeof(code),1,&a,many,256,&n,&needed));
    CHECK(!va_scan(x,code,sizeof(code),1,&b,rows,sizeof(*rows),256,&m,&needed));
    CHECK(n==256 && m==256 && a.position==b.position && a.ip==b.ip);
    for (size_t k=0; k<n; ++k) CHECK(many[k]==rows[k].len);
    return 0;
}

static int check_packed_records(void) {
    va_profile x,arm;
    CHECK(!va_default(VA_X86,&x) && !va_default(VA_ARM,&arm));
    va_x86_inst rows[3];
    va_cursor at={0};
    at.ip=0x1000;
    /* mov rax,[rip+0x10]; add eax,ebx; ret, cut inside the last one. */
    const uint8_t input[]={0x48,0x8b,0x05,0x10,0,0,0,0x01,0xd8,0xc2,0x08};
    size_t written=9, needed=9, stride=sizeof(*rows);
    CHECK(va_x86_decode(x,input,sizeof(input),1,&at,rows,stride-1,3,&written,&needed)==VA_ARGUMENT);
    CHECK(va_x86_decode(arm,NULL,0,1,&at,NULL,stride,0,&written,&needed)==VA_UNSUPPORTED);
    CHECK(va_x86_decode(x,input,sizeof(input),0,&at,rows,stride,3,&written,&needed)==VA_MORE);
    CHECK(written==2 && needed==1 && at.position==9 && at.ip==0x1009);
    va_x86_header info={0};
    CHECK(va_x86_inst_header(NULL,&info)==VA_ARGUMENT);
    CHECK(!va_x86_inst_header(&rows[0],&info));
    CHECK(info.size==sizeof(info) && info.ip==0x1000 && info.len==7 && info.mode==64 &&
          info.operand_count==2 && info.available && info.flow==VA_NEXT && info.opcode_offset==1);
    va_operand ops[5];
    size_t count=0;
    CHECK(va_x86_inst_operands(&rows[0],ops,1,&count)==VA_CAPACITY && count==2);
    CHECK(!va_x86_inst_operands(&rows[0],ops,5,&count) && count==2);
    CHECK(ops[0].kind==VA_REG && ops[1].kind==VA_MEM && ops[1].has_target &&
          ops[1].value==0x1017 && ops[1].displacement==0x10 && ops[1].width==64);
    va_name name={0};
    CHECK(!va_x86_inst_mnemonic(&rows[1],&name) && name.len==3 && !memcmp(name.data,"add",3));
    /* Copies are independent of the input and of the decoder. */
    va_x86_inst copy=rows[1];
    va_instruction full={0};
    full.size=sizeof(full);
    CHECK(!va_x86_inst_expand(x,&copy,input+7,2,NULL,&full));
    CHECK(full.len==2 && full.bytes==input+7 && full.origin.ip==0x1007 && full.operands[1].kind==VA_REG &&
          full.effects.written!=0 && !strcmp(full.mnemonic,"add"));
    CHECK(va_x86_inst_expand(x,&copy,input+7,1,NULL,&full)==VA_TRUNCATED);
    va_profile legacy=x;
    legacy.mode=32;
    CHECK(va_x86_inst_expand(legacy,&copy,NULL,0,NULL,&full)==VA_PROFILE);
    CHECK(va_x86_decode(x,input+9,2,1,&at,rows,stride,3,&written,&needed)==VA_TRUNCATED);
    CHECK(!written && at.position==9);
    const uint8_t ret[]={0xc2,0x08,0x00};
    CHECK(!va_x86_decode(x,ret,sizeof(ret),1,&at,rows,stride,3,&written,&needed));
    CHECK(written==1 && at.position==12 && at.ip==0x100c);
    CHECK(!va_x86_inst_operands(&rows[0],ops,5,&count) && count==1 && ops[0].kind==VA_IMM && ops[0].value==8);
    /* A64: add x0,x1,#1; b.eq +8; ret, with the last word cut short. */
    const uint8_t words[]={0x20,0x04,0x00,0x91, 0x40,0x00,0x00,0x54, 0xc0,0x03,0x5f};
    va_arm_inst arows[3];
    va_cursor a64={0};
    a64.ip=0x4000;
    CHECK(va_arm_decode(x,NULL,0,1,&a64,NULL,sizeof(arows[0]),0,&written,&needed)==VA_UNSUPPORTED);
    CHECK(va_arm_decode(arm,words,sizeof(words),0,&a64,arows,sizeof(arows[0]),3,&written,&needed)==VA_MORE);
    CHECK(written==2 && needed==1 && a64.position==8 && a64.ip==0x4008);
    va_arm_header ah={0};
    CHECK(!va_arm_inst_header(&arows[1],&ah) && ah.size==sizeof(ah) && ah.ip==0x4004 &&
          ah.word==0x54000040u && ah.flow==VA_CONDITIONAL && ah.operand_count==1 && ah.available);
    CHECK(!va_arm_inst_operands(&arows[1],ops,5,&count) && count==1 && ops[0].kind==VA_TARGET && ops[0].value==0x400c);
    CHECK(!va_arm_inst_mnemonic(&arows[0],&name) && name.len==3 && !memcmp(name.data,"add",3));
    full.size=sizeof(full);
    CHECK(!va_arm_inst_expand(arm,&arows[0],words,4,NULL,&full) && full.len==4 && full.bytes==words &&
          !strcmp(full.mnemonic,"add"));
    CHECK(va_arm_inst_expand(x,&arows[0],NULL,0,NULL,&full)==VA_PROFILE);
    /* Listing without expansion: the text of va_format on the expansion. */
    for (size_t k=0;k<2;k++) {
        uint8_t a[64],b[64];
        size_t na=0,nb=0;
        full.size=sizeof(full);
        CHECK(!va_arm_inst_expand(arm,&arows[k],NULL,0,NULL,&full) &&
              !va_format(&full,VA_DEFAULT,a,sizeof(a),&na));
        CHECK(!va_arm_inst_format(arm,&arows[k],b,sizeof(b),&nb) && nb==na && !memcmp(a,b,na));
    }
    {
        uint8_t b[4];
        size_t nb=0;
        CHECK(va_arm_inst_format(arm,&arows[0],b,sizeof(b),&nb)==VA_CAPACITY && nb==14);
        CHECK(va_arm_inst_format(x,&arows[0],b,sizeof(b),&nb)==VA_PROFILE);
        CHECK(va_arm_inst_format(arm,NULL,b,sizeof(b),&nb)==VA_ARGUMENT);
    }
    {
        va_arm_inst repacked;
        va_arm_header rh;
        full.size=sizeof(full);
        CHECK(!va_arm_inst_expand(arm,&arows[0],words,4,NULL,&full) &&
              !va_arm_inst_pack(&full,&repacked) &&
              !va_arm_inst_header(&repacked,&rh) &&
              rh.word==0x91000420u && rh.code==full.code && rh.available);
        full.operands[2].value=2;
        CHECK(!va_arm_inst_pack(&full,&repacked) &&
              !va_arm_inst_header(&repacked,&rh) &&
              rh.word==0x91000820u);
        va_instruction xfull;
        xfull.size=sizeof(xfull);
        uint8_t nop[]={0x90};
        va_cursor xt={0};
        CHECK(!va_step(x,nop,1,1,&xt,&xfull,&count) &&
              va_arm_inst_pack(&xfull,&repacked)==VA_UNSUPPORTED);
    }
    va_arm_inst forged=arows[0];
    forged.bits[3]|=0xff;
    CHECK(va_arm_inst_header(&forged,&ah)==VA_INVALID);
    return 0;
}

/* Listing options: defaults reproduce va_format, edited fields apply, and a
   packed record lists like its expansion without being expanded. */
static int check_format_options(void) {
    va_profile x;
    CHECK(!va_default(VA_X86,&x));
    va_cursor at={0};
    at.ip=0x1000;
    /* mov rax,[rip+0x10]; sub rsp,0x28; je +2 */
    const uint8_t input[]={0x48,0x8b,0x05,0x10,0,0,0,0x48,0x83,0xec,0x28,0x74,0x02};
    va_instruction rows[3];
    size_t written=0, needed=0, n=0;
    for (size_t k=0;k<3;k++) rows[k].size=sizeof(rows[k]);
    CHECK(!va_batch(x,input,sizeof(input),1,&at,rows,sizeof(rows[0]),3,&written,&needed) && written==3);
    va_x86_format_options o={0};
    CHECK(va_x86_format_defaults(VA_INTEL,&o)==VA_ARGUMENT);
    o.size=sizeof(o);
    CHECK(va_x86_format_defaults(9,&o)==VA_ARGUMENT);
    uint8_t a[96], b[96];
    for (uint32_t syntax=VA_DEFAULT; syntax<=VA_FAST; syntax++) {
        CHECK(!va_x86_format_defaults(syntax,&o) && o.size==sizeof(o) && o.syntax==syntax);
        for (size_t k=0;k<3;k++) {
            size_t na=0, nb=0;
            CHECK(!va_format(&rows[k],syntax,a,sizeof(a),&na));
            CHECK(!va_format_with(&rows[k],&o,b,sizeof(b),&nb) && na==nb && !memcmp(a,b,na));
        }
    }
    CHECK(!va_x86_format_defaults(VA_MASM,&o));
    CHECK(o.hex_prefix.len==0 && o.hex_suffix.len==1 && o.hex_suffix.data[0]=='h' && o.hex_group==4 &&
          (o.flags & VA_X86_FMT_ADD_LEADING_ZERO_TO_HEX_NUMBERS) && o.number_base==VA_X86_BASE_HEX &&
          o.memory_size==VA_X86_MEM_ALWAYS && o.immediates==VA_X86_IMM_NATURAL);
    CHECK(!va_x86_format_defaults(VA_INTEL,&o));
    o.flags|=VA_X86_FMT_UPPERCASE_MNEMONICS|VA_X86_FMT_UPPERCASE_REGISTERS;
    o.number_base=VA_X86_BASE_DECIMAL;
    CHECK(va_format_with(&rows[1],&o,b,4,&n)==VA_CAPACITY && n==11);
    CHECK(!va_format_with(&rows[1],&o,b,sizeof(b),&n) && n==11 && !memcmp(b,"SUB RSP, 40",11));
    CHECK(!va_x86_format_defaults(VA_INTEL,&o));
    o.conditions[2]=1;
    CHECK(!va_format_with(&rows[2],&o,b,sizeof(b),&n) && n==9 && !memcmp(b,"jz 0x100f",9));
    o.conditions[2]=2;
    CHECK(va_format_with(&rows[2],&o,b,sizeof(b),&n)==VA_ARGUMENT);
    o.conditions[2]=0;
    o.flags|=1ull<<40;
    CHECK(va_format_with(&rows[2],&o,b,sizeof(b),&n)==VA_ARGUMENT);
    o.flags&=~(1ull<<40);
    const uint8_t bad[]={0xff};
    o.hex_prefix.data=bad;
    o.hex_prefix.len=1;
    CHECK(va_format_with(&rows[1],&o,b,sizeof(b),&n)==VA_INVALID);
    /* Packed records. */
    va_x86_inst packed[3];
    at.position=0;
    at.ip=0x1000;
    CHECK(!va_x86_decode(x,input,sizeof(input),1,&at,packed,sizeof(packed[0]),3,&written,&needed));
    CHECK(!va_x86_format_defaults(VA_GAS,&o));
    size_t offset[]={0,7,11};
    for (size_t k=0;k<3;k++) {
        size_t na=0, nb=0;
        size_t len=k<2?(k?4u:7u):2u;
        CHECK(!va_format(&rows[k],VA_GAS,a,sizeof(a),&na));
        CHECK(!va_x86_inst_format_with(&packed[k],input+offset[k],len,&o,b,sizeof(b),&nb) &&
              na==nb && !memcmp(a,b,na));
    }
    CHECK(!va_x86_format_defaults(VA_INTEL,&o));
    CHECK(!va_x86_inst_format_with(&packed[0],input,7,&o,b,sizeof(b),&n) &&
          n==31 && !memcmp(b,"mov rax, qword ptr [rip + 0x10]",31));
    /* Without bytes the record lists like a constructed one. */
    CHECK(!va_x86_inst_format_with(&packed[0],NULL,0,&o,b,sizeof(b),&n) &&
          n==31 && !memcmp(b,"mov rax, qword ptr [rel 0x1017]",31));
    CHECK(va_x86_inst_format_with(&packed[0],input,3,&o,b,sizeof(b),&n)==VA_TRUNCATED);
    CHECK(va_x86_inst_format_with(&packed[0],input,7,NULL,b,sizeof(b),&n)==VA_ARGUMENT);
    /* Other targets. */
    va_profile arm;
    CHECK(!va_default(VA_ARM,&arm));
    const uint8_t word[]={0xc0,0x03,0x5f,0xd6};
    va_instruction r={0};
    r.size=sizeof(r);
    va_cursor ac={0};
    CHECK(!va_step(arm,word,sizeof(word),1,&ac,&r,&needed));
    CHECK(va_format_with(&r,&o,b,sizeof(b),&n)==VA_UNSUPPORTED);
    return 0;
}

/* Per-form metadata: VPDPBUSD zmm0, zmm0, zmm1 and two shape variants. */
static uint32_t forms[16384];
static int check_op_info(void) {
    va_profile x, arm;
    CHECK(!va_default(VA_X86,&x) && !va_default(VA_ARM,&arm));
    const uint8_t evex[]={0x62,0xf2,0x7d,0x48,0x50,0xc1};
    va_cursor at={0};
    va_instruction i={0};
    i.size=sizeof(i);
    size_t n=0;
    CHECK(!va_step(x,evex,sizeof(evex),1,&at,&i,&n));
    va_x86_op_info info, again;
    memset(&info,0xcc,sizeof(info));
    CHECK(va_x86_op_info_for(&i,&info)==VA_ARGUMENT && info.code==0xcccccccc);
    info.size=sizeof(info);
    CHECK(!va_x86_op_info_for(&i,&info));
    CHECK(info.size==sizeof(info) && info.code==i.code && info.mode==64 && !info.query &&
          info.modes==(VA_X86_MODE16|VA_X86_MODE32|VA_X86_MODE64) && info.shape==VA_X86_SHAPE_REGISTER);
    CHECK(info.encoding==VA_X86_ENCODING_EVEX && info.map==VA_X86_MAP_0F38 &&
          info.prefix==VA_X86_PREFIX_66 && info.opcode==0x50 && info.w==VA_X86_W0 && info.l==VA_X86_L512);
    CHECK(info.group==255 && info.rm_group==255 && !info.has_modrm && !info.operand_size && !info.address_size);
    CHECK(info.memory_bits==512 && info.broadcast_bits==32 && info.operand_count==3);
    CHECK(info.flags==(VA_X86_OP_BROADCAST|VA_X86_OP_MASK|VA_X86_OP_ZEROING));
    CHECK(info.mnemonic.len==8 && !memcmp(info.mnemonic.data,"vpdpbusd",8));
    CHECK(info.operands[0].kind==VA_X86_KIND_REGISTER && info.operands[0].register_class==VA_X86_CLASS_ZMM &&
          info.operands[0].field==VA_X86_FIELD_REG && info.operands[1].field==VA_X86_FIELD_VVVV);
    CHECK(info.operands[2].kind==VA_X86_KIND_REGISTER_OR_MEMORY && info.operands[2].field==VA_X86_FIELD_RM);
    CHECK(info.operands[3].kind==VA_X86_KIND_NONE && !info.operands[4].reg);
    again.size=sizeof(again);
    CHECK(!va_x86_op_info_from_code(x,i.code,&again) && !memcmp(&info,&again,sizeof(info)));
    CHECK(va_x86_op_info_from_code(x,UINT32_MAX,&again)==VA_UNSUPPORTED && again.code==i.code);
    CHECK(va_x86_op_info_from_code(arm,i.code,&again)==VA_UNSUPPORTED);
    {
        uint8_t text[64];
        memset(text,0xcc,sizeof(text));
        CHECK(va_x86_op_code_string(&info,NULL,0,&n)==VA_CAPACITY && n==25);
        CHECK(va_x86_op_code_string(&info,text,24,&n)==VA_CAPACITY && n==25 && text[0]==0xcc);
        CHECK(!va_x86_op_code_string(&info,text,sizeof(text),&n) && n==25 &&
              !memcmp(text,"EVEX.512.66.0F38.W0 50 /r",25) && text[25]==0xcc);
        CHECK(!va_x86_instruction_string(&info,text,sizeof(text),&n) && n==46 &&
              !memcmp(text,"VPDPBUSD zmm1 {k1}{z}, zmm2, zmm3/m512/m32bcst",46));
        CHECK(va_x86_op_code_string(&info,text,sizeof(text),NULL)==VA_ARGUMENT);
        again=info;
        again.shape=2;
        CHECK(va_x86_op_code_string(&again,text,sizeof(text),&n)==VA_OPERAND);
        again.size=0;
        CHECK(va_x86_op_code_string(&again,text,sizeof(text),&n)==VA_INVALID);
    }
    {
        va_x86_cpuid_test tests[4];
        CHECK(va_x86_op_cpuid(&info,NULL,0,&n)==VA_CAPACITY && n==3);
        CHECK(!va_x86_op_cpuid(&info,tests,4,&n) && n==3 && !tests[0].group && tests[0].leaf==7 &&
              tests[0].reg==VA_X86_CPUID_ECX && tests[0].mask==(1u<<11) && tests[2].group==1);
    }
    {
        /* VBROADCASTSS: AVX2 for the register source, AVX for memory. */
        const uint8_t reg[]={0xc4,0xe2,0x7d,0x18,0xc1}, mem[]={0xc4,0xe2,0x7d,0x18,0x00};
        va_x86_cpuid_test test;
        va_instruction rep={0};
        uint8_t wire[16];
        memset(&at,0,sizeof(at));
        CHECK(!va_step(x,reg,sizeof(reg),1,&at,&i,&n) && !va_x86_op_info_for(&i,&info));
        CHECK(info.shape==VA_X86_SHAPE_REGISTER && !va_x86_op_cpuid(&info,&test,1,&n) && test.mask==(1u<<5));
        memset(&at,0,sizeof(at));
        CHECK(!va_step(x,mem,sizeof(mem),1,&at,&i,&n) && !va_x86_op_info_for(&i,&info));
        CHECK(info.shape==VA_X86_SHAPE_MEMORY && !va_x86_op_cpuid(&info,&test,1,&n) && test.mask==(1u<<28));
        rep.size=sizeof(rep);
        CHECK(va_x86_representative(x,i.code,2,&rep)==VA_ARGUMENT);
        CHECK(!va_x86_representative(x,i.code,VA_X86_SHAPE_MEMORY,&rep) && rep.code==i.code && !rep.len);
        CHECK(rep.operands[1].kind==VA_MEM && !va_encode(&rep,0,wire,sizeof(wire),&n) && n==5);
    }
    {
        /* 67h selects JECXZ. The record keeps the query modifier. */
        const uint8_t jecxz[]={0x67,0xe3,0x00};
        memset(&at,0,sizeof(at));
        CHECK(!va_step(x,jecxz,sizeof(jecxz),1,&at,&i,&n) && !va_x86_op_info_for(&i,&info));
        CHECK(info.address_size==32 && info.query==32 && info.operand_count==1 &&
              info.operands[0].kind==VA_X86_KIND_RELATIVE && info.operands[0].width==8);
        uint8_t text[32];
        CHECK(!va_x86_op_code_string(&info,text,sizeof(text),&n) && n>4 && !memcmp(text,"a32 ",4));
        CHECK(!va_x86_op_info_from_code(x,i.code,&info) && info.address_size==64);
    }
    {
        va_name name;
        CHECK(!va_x86_form_name(x,i.code,i.modifiers,&name) && name.len==5 && !memcmp(name.data,"jecxz",5));
        CHECK(va_x86_form_name(x,UINT32_MAX,0,&name)==VA_UNSUPPORTED);
    }
    CHECK(va_x86_forms(arm,NULL,0,&n)==VA_UNSUPPORTED);
    CHECK(va_x86_forms(x,NULL,1,&n)==VA_ARGUMENT);
    CHECK(!va_x86_forms(x,forms,sizeof(forms)/sizeof(*forms),&n) && n>7000);
    {
        size_t count=n, k;
        int seen=0;
        for (k=0;k<count;++k) seen|=forms[k]==info.code;
        CHECK(seen);
        uint32_t first=forms[0];
        forms[0]^=1;
        CHECK(va_x86_forms(x,forms,count-1,&n)==VA_CAPACITY && n==count && forms[0]==(first^1));
        forms[0]=first;
        CHECK(!va_x86_op_info_from_code(x,forms[count/2],&info) && info.code==forms[count/2]);
    }
    return 0;
}
/* A64 explicit addressing, effects coverage, scalable FP status, streaming
   legality and the unallocated PSTATE selector form. */
static int check_arm_effects(void) {
    va_profile a, x;
    CHECK(!va_default(VA_ARM,&a) && !va_default(VA_X86,&x));
    va_cursor at={0};
    va_instruction i={0}, made={0};
    uint8_t out[8];
    size_t n=0;
    i.size=made.size=sizeof(i);
    const uint8_t pre[]={0x20,0x0c,0x41,0xf8}, sxtx[]={0x20,0xf8,0x62,0xf8};
    va_name ldr={(const uint8_t*)"ldr",3};
    va_arm_addressing mode={VA_ARM_ADDRESS_PRE_INDEX,0,0,0};
    CHECK(!va_step(a,pre,4,1,&at,&i,&n));
    CHECK(!va_arm_select_with(a,0,ldr,-1,i.operands,2,mode,&made));
    CHECK(!va_encode(&made,0,out,sizeof(out),&n) && n==4 && !memcmp(out,pre,4));
    mode.kind=VA_ARM_ADDRESS_PLAIN;
    CHECK(!va_arm_select_with(a,0,ldr,-1,i.operands,2,mode,&made));
    CHECK(!va_encode(&made,0,out,sizeof(out),&n) && n==4 && memcmp(out,pre,4));
    mode.kind=VA_ARM_ADDRESS_POST_INDEX;
    mode.reserved=1;
    made.code=7;
    CHECK(va_arm_select_with(a,0,ldr,-1,i.operands,2,mode,&made)==VA_OPERAND && made.code==7);
    mode.reserved=0;
    CHECK(va_arm_select_with(a,0,ldr,0,i.operands,2,mode,&made)==VA_OPERAND);
    memset(&at,0,sizeof(at));
    CHECK(!va_step(a,sxtx,4,1,&at,&i,&n));
    mode.kind=VA_ARM_ADDRESS_INDEX;
    mode.extend=VA_ARM_EXTEND_SXTX;
    mode.shifted=1;
    CHECK(!va_arm_select_with(a,0,ldr,-1,i.operands,2,mode,&made));
    CHECK(!va_encode(&made,0,out,sizeof(out),&n) && n==4 && !memcmp(out,sxtx,4));
    mode.extend=4;
    CHECK(va_arm_select_with(a,0,ldr,-1,i.operands,2,mode,&made)==VA_OPERAND);
    {
        const uint8_t fadd[]={0x00,0xd4,0x20,0x4e}, fmopa[]={0,0,0x80,0x80}, frintp[]={0x00,0xa0,0xc1,0x65};
        va_arm_effect_audit audit;
        va_arm_fp_controls fc;
        uint32_t legality=0;
        memset(&at,0,sizeof(at));
        CHECK(!va_step(a,fadd,4,1,&at,&i,&n) && !va_arm_audit(&i,&audit) && audit.complete);
        CHECK(audit.coverage[VA_ARM_EFFECT_REGISTERS]==VA_ARM_COVERAGE_KNOWN &&
              audit.detail[VA_ARM_EFFECT_REGISTERS]==VA_ARM_SOURCE_SIMD &&
              audit.detail[VA_ARM_EFFECT_FP_STATUS]==VA_ARM_SOURCE_FP_CONTROLS &&
              audit.detail[VA_ARM_EFFECT_MATRIX]==VA_ARM_SOURCE_STREAMING &&
              audit.coverage[VA_ARM_EFFECT_MEMORY]==VA_ARM_COVERAGE_NONE && !audit.detail[VA_ARM_EFFECT_MEMORY]);
        CHECK(!va_arm_streaming_query(&i,&legality) && legality==VA_ARM_STREAMING_REQUIRES_FA64);
        CHECK(va_arm_sve_fp_controls_query(&i,&fc)==VA_UNSUPPORTED);
        memset(&at,0,sizeof(at));
        CHECK(!va_step(a,fmopa,4,1,&at,&i,&n) && !va_arm_sme_fp_controls_query(&i,&fc));
        /* Instructions that write ZA set no FPSR flag. */
        CHECK(fc.fpcr_read==VA_ARM_FPCR_ALWAYS && fc.fpsr_known && fc.merge_operand==UINT8_MAX &&
              !fc.fpsr_may_set);
        CHECK(!va_arm_audit(&i,&audit) && audit.detail[VA_ARM_EFFECT_FP_STATUS]==VA_ARM_SOURCE_SME_FP_CONTROLS);
        CHECK(va_arm_streaming_query(&i,&legality)==VA_UNSUPPORTED && legality==VA_ARM_STREAMING_REQUIRES_FA64);
        memset(&at,0,sizeof(at));
        CHECK(!va_step(a,frintp,4,1,&at,&i,&n) && !va_arm_sve_fp_controls_query(&i,&fc));
        CHECK(fc.fpsr_known && fc.fpsr_may_set==(VA_ARM_FPSR_IOC|VA_ARM_FPSR_IDC));
        CHECK(va_arm_sme_fp_controls_query(&i,&fc)==VA_UNSUPPORTED);
    }
    {
        const uint8_t scvtf[]={0x00,0xd8,0x21,0x5e}, fcvtms[]={0x00,0xb8,0x21,0x5e},
                      chkfeat[]={0x1f,0x25,0x03,0xd5}, hole[]={0x9f,0x44,0x01,0xd5}, nop[]={0x90};
        va_arm_effect_audit audit;
        va_arm_scalar64_info s64;
        uint32_t legality=0;
        memset(&at,0,sizeof(at));
        CHECK(!va_step(a,scvtf,4,1,&at,&i,&n) && !va_arm_streaming_query(&i,&legality) &&
              legality==VA_ARM_STREAMING_REQUIRES_FA64_OR_FPRCVT && !va_arm_audit(&i,&audit) &&
              audit.complete && audit.detail[VA_ARM_EFFECT_MATRIX]==VA_ARM_SOURCE_STREAMING);
        memset(&at,0,sizeof(at));
        CHECK(!va_step(a,fcvtms,4,1,&at,&i,&n) && !va_arm_streaming_query(&i,&legality) &&
              legality==VA_ARM_STREAMING_REQUIRES_FA64_OR_FPRCVT && !va_arm_audit(&i,&audit) &&
              audit.complete && audit.detail[VA_ARM_EFFECT_MATRIX]==VA_ARM_SOURCE_STREAMING);
        memset(&at,0,sizeof(at));
        CHECK(!va_step(a,chkfeat,4,1,&at,&i,&n) && !va_arm_scalar64_query(&i,-1,&s64) &&
              s64.x_read==(1u<<16) && s64.x_written==(1u<<16) &&
              !va_arm_audit(&i,&audit) &&
              audit.coverage[VA_ARM_EFFECT_REGISTERS]==VA_ARM_COVERAGE_UNKNOWN &&
              audit.detail[VA_ARM_EFFECT_REGISTERS]==VA_ARM_GAP_HINT);
        memset(&at,0,sizeof(at));
        CHECK(!va_step(a,hole,4,1,&at,&i,&n) && i.code==VA_ARM_UNALLOCATED_PSTATE &&
              !i.available && i.flow==VA_TRAP && i.operands[3].kind==VA_REG);
        CHECK(va_format(&i,VA_DEFAULT,NULL,0,&n)==VA_CAPACITY && n==21);
        CHECK(!va_arm_audit(&i,&audit) && !audit.complete &&
              audit.coverage[VA_ARM_EFFECT_REGISTERS]==VA_ARM_COVERAGE_UNKNOWN &&
              audit.detail[VA_ARM_EFFECT_REGISTERS]==VA_ARM_GAP_EXCEPTION);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_PROFILE);
        i.available=1;
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_INVALID);
        memset(&at,0,sizeof(at));
        CHECK(!va_step(x,nop,1,1,&at,&i,&n) && va_arm_audit(&i,&audit)==VA_UNSUPPORTED);
    }
    return 0;
}
/* Branch widths, packing, A64 catalog lookups, conditions and mapping offsets. */
static int check_parity_additions(void) {
    va_profile x, a;
    CHECK(!va_default(VA_X86,&x) && !va_default(VA_ARM,&a));
    va_cursor at={0};
    va_instruction i={0}, made={0};
    uint8_t out[16];
    size_t n=0;
    i.size=made.size=sizeof(i);
    const uint8_t jmp[]={0xe9,0,0,0,0}, load[]={0x48,0x8b,0x05,0x10,0,0,0};
    at.ip=0x1000;
    CHECK(!va_step(x,jmp,sizeof(jmp),1,&at,&i,&n));
    CHECK(!va_x86_shorten(&i,&made) && made.bytes==jmp && made.len==5 && made.code!=i.code);
    CHECK(!va_encode(&made,0x1000,out,sizeof(out),&n) && n==2 && out[0]==0xeb && out[1]==3);
    {
        va_instruction wide={0};
        wide.size=sizeof(wide);
        CHECK(!va_x86_promote(&made,&wide) && wide.code==i.code);
        wide.code=7;
        CHECK(va_x86_promote(&i,&wide)==VA_UNSUPPORTED && wide.code==7);
        va_block block={0x1000,NULL,1};
        va_item item={0};
        va_mapping map;
        va_result result;
        item.kind=VA_INSTRUCTION;
        item.instruction=&made;
        block.items=&item;
        CHECK(!va_layout(&block,1,&map,1,out,sizeof(out),&result) && result.size==2 &&
              map.source_ip==0x1000 && map.source_len==5);
        uint64_t offset=0;
        CHECK(!va_map_offset(&map,1,0,0x1000,0x1000,5,&offset) && offset==2);
        CHECK(!va_stream_map_offset(x,jmp,sizeof(jmp),0x1000,0x1000,&map,1,0,0,&offset) && !offset);
        CHECK(va_map_offset(&map,1,0,0x1000,0x1000,1,&offset)==VA_CONTEXT && !offset);
        CHECK(va_map_offset(NULL,1,0,0,0,0,&offset)==VA_ARGUMENT);
    }
    memset(&at,0,sizeof(at));
    CHECK(!va_step(x,load,sizeof(load),1,&at,&i,&n));
    CHECK(!va_x86_set_relative_ip_width(&i,32,&made) && (made.modifiers & VA_X86_MOD_ADDRESS_OVERRIDE));
    CHECK(va_x86_set_relative_ip_width(&i,64,&made)==VA_UNSUPPORTED);
    {
        va_x86_inst packed;
        va_x86_header h;
        CHECK(!va_x86_inst_pack(&i,&packed) && !va_x86_inst_header(&packed,&h) &&
              h.code==i.code && h.len==7 && h.operand_count==2);
    }
    {
        va_arm_crypto_form form;
        va_arm_integer_form integer;
        va_arm_branch64_form branch;
        size_t k=0;
        uint32_t cc=99;
        while (!va_arm_crypto_at(k,&form)) ++k;
        CHECK(va_arm_crypto_at(k,&form)==VA_END && k>30);
        CHECK(!va_arm_crypto_from_code(0x4e284800,&form) && form.name.len==4 &&
              !memcmp(form.name.data,"aese",4) && form.code==0x4e284800 && !form.reserved);
        CHECK(va_arm_crypto_from_code(0x4e284820,&form)==VA_UNSUPPORTED);
        const uint8_t csel[]={0x20,0x00,0x80,0x1a}, bne[]={0x41,0x00,0x00,0x54}, nop[]={0x1f,0x20,0x03,0xd5};
        memset(&at,0,sizeof(at));
        CHECK(!va_step(a,csel,4,1,&at,&i,&n) && !va_arm_condition(&i,&cc) && cc==0);
        CHECK(!va_arm_integer_from_code(i.code,&integer) && integer.conditional && integer.name.len==4);
        memset(&at,0,sizeof(at));
        CHECK(!va_step(a,bne,4,1,&at,&i,&n) && !va_arm_condition(&i,&cc) && cc==1);
        CHECK(!va_arm_branch64_from_code(i.code,&branch) && branch.uses_condition);
        CHECK(!va_arm_branch64_example(i.code,&made) && made.code==i.code);
        memset(&at,0,sizeof(at));
        cc=99;
        CHECK(!va_step(a,nop,4,1,&at,&i,&n) && va_arm_condition(&i,&cc)==VA_UNSUPPORTED && cc==99);
        const uint8_t pre[]={0x20,0x0c,0x41,0xf8};
        memset(&at,0,sizeof(at));
        CHECK(!va_step(a,pre,4,1,&at,&i,&n) &&
              (i.modifiers & (VA_ARM_MOD_WRITEBACK|VA_ARM_MOD_POST_INDEX))==VA_ARM_MOD_WRITEBACK);
    }
    {
        va_arm_hint hint;
        uint32_t op=99;
        const uint8_t psb[]={0x3f,0x22,0x03,0xd5};
        CHECK(!va_arm_hint_at(17,&hint) && hint.assigned && hint.selector==17 && hint.name.len==3 &&
              !memcmp(hint.name.data,"psb",3) && hint.keyword.len==5);
        CHECK(!va_arm_hint_at(9,&hint) && !hint.assigned && !hint.name.len);
        CHECK(va_arm_hint_at(128,&hint)==VA_RANGE);
        memset(&at,0,sizeof(at));
        CHECK(!va_step(a,psb,4,1,&at,&i,&n) && !va_arm_hint_query(&i,&hint) && hint.selector==17);
        CHECK(va_arm_amx_query(&i,&op)==VA_UNSUPPORTED && op==99);
        va_profile apple=a;
        va_name key;
        size_t k=0;
        for (;; ++k) {
            CHECK(va_preset_at(VA_ARM,k,&key,&apple)==VA_OK);
            if (key.len==12 && !memcmp(key.data,"apple-m1-max",12)) break;
        }
        CHECK(!va_arm_amx_make(apple,0,VA_AMX_LDX,3,&made) && !va_arm_amx_query(&made,&op) && op==VA_AMX_LDX);
        CHECK(!va_encode(&made,0,out,sizeof(out),&n) && n==4 && !memcmp(out,"\x03\x10\x20\x00",4));
        CHECK(!va_arm_amx_make(apple,0,VA_AMX_CLR,-1,&made) && !va_arm_amx_query(&made,&op) && op==VA_AMX_CLR);
        CHECK(va_arm_amx_make(apple,0,VA_AMX_SET,3,&made)==VA_OPERAND);
        CHECK(va_arm_amx_make(a,0,VA_AMX_LDX,3,&made)==VA_PROFILE);
        CHECK(va_arm_amx_make(apple,0,24,-1,&made)==VA_OPERAND);
    }
    return 0;
}
static int preset_named(uint16_t target, const char *key, va_profile *p) {
    va_name name;
    size_t len=strlen(key);
    for (size_t k=0;; ++k) {
        if (va_preset_at(target,k,&name,p)!=VA_OK) return 0;
        if (name.len==len && !memcmp(name.data,key,len)) return 1;
    }
}
/* Knights Corner and scalar selection by name, rebuilding decoded records. */
static int check_x86_rebuild(void) {
    va_profile x, knc;
    CHECK(!va_default(VA_X86,&x) && preset_named(VA_X86,"x86-knc",&knc));
    va_cursor at={0};
    va_instruction i={0}, made={0};
    va_operand args[3];
    va_name name;
    uint32_t flags=0;
    uint8_t out[16];
    size_t n=0;
    i.size=made.size=sizeof(i);
    {
        va_name vaddps={(const uint8_t*)"VADDPS",6}, undoc={(const uint8_t*)"undoc",5};
        va_mvex_options o={3,VA_MVEX_CDAB,0,0};
        CHECK(!va_x86_zmm(2,&args[0]) && !va_x86_zmm(6,&args[1]) && !va_x86_zmm(3,&args[2]));
        CHECK(!va_x86_select_knc(knc,vaddps,args,3,o,&made));
        CHECK(!va_encode(&made,0,out,sizeof(out),&n) && n==6 && !memcmp(out,"\x62\xf1\x48\x1b\x58\xd3",6));
        CHECK(va_x86_select_knc(knc,undoc,args,2,o,&i)==VA_UNSUPPORTED);
        /* Knights Corner forms have their own selector. */
        CHECK(va_x86_select_query(&made,&name,&flags)==VA_UNSUPPORTED);
    }
    {
        const uint8_t lock[]={0xf0,0x48,0x0f,0xb1,0x0b};
        CHECK(!va_step(x,lock,sizeof(lock),1,&at,&i,&n));
        CHECK(!va_x86_select_query(&i,&name,&flags) && name.len==7 &&
              !memcmp(name.data,"cmpxchg",7) && flags==VA_X86_LOCK);
        CHECK(!va_x86_select(x,name,i.operands,2,flags,&made) && made.code==i.code);
        CHECK(!va_encode(&made,0,out,sizeof(out),&n) && n==5 && !memcmp(out,lock,5));
        va_name add={(const uint8_t*)"add",3};
        CHECK(!va_x86_gpr(0,32,&args[0]) && !va_x86_gpr(3,32,&args[1]));
        CHECK(!va_x86_select(x,add,args,2,VA_X86_EVEX,&made));
        CHECK(!va_encode(&made,0,out,sizeof(out),&n) && n==6 && !memcmp(out,"\x62\xf4\x7c\x08\x01\xd8",6));
        CHECK(!va_x86_select_query(&made,&name,&flags) && flags==VA_X86_EVEX && name.len==3);
    }
    return 0;
}
/* Effects coverage, MXCSR, x87 state, classifiers, traits and registers. */
static int check_x86_queries(void) {
    va_profile x, x32;
    CHECK(!va_default(VA_X86,&x) && preset_named(VA_X86,"x86-32",&x32));
    va_cursor at={0};
    va_instruction i={0};
    uint8_t out[16];
    size_t n=0;
    i.size=sizeof(i);
    {
        const uint8_t addps[]={0x0f,0x58,0xc1}, fld[]={0xd9,0xc0}, intn[]={0xcd,0x80};
        va_x86_effect_audit audit;
        va_x86_mxcsr m;
        va_x87_state s;
        CHECK(!va_step(x,addps,3,1,&at,&i,&n) && !va_x86_audit(&i,&audit) && audit.complete);
        CHECK(audit.mxcsr.kind==VA_X86_COVERAGE_KNOWN && audit.mxcsr.detail==VA_X86_SOURCE_MXCSR &&
              audit.registers.detail==VA_X86_SOURCE_USAGE && audit.x87.kind==VA_X86_COVERAGE_NONE &&
              !audit.x87.detail);
        CHECK(!va_x86_mxcsr_query(&i,&m) && m.rounding && m.daz && m.ftz && !m.image &&
              m.exceptions==(VA_X86_MXCSR_IE|VA_X86_MXCSR_DE|VA_X86_MXCSR_OE|VA_X86_MXCSR_UE|VA_X86_MXCSR_PE));
        CHECK(va_x87_state_query(&i,&s)==VA_UNSUPPORTED);
        memset(&at,0,sizeof(at));
        CHECK(!va_step(x,fld,2,1,&at,&i,&n) && !va_x87_state_query(&i,&s) &&
              s.control==VA_X86_READ && s.status==VA_X86_CONDITIONAL_WRITE && !s.tags && !s.top_reset);
        CHECK(va_x86_mxcsr_query(&i,&m)==VA_UNSUPPORTED);
        memset(&at,0,sizeof(at));
        CHECK(!va_step(x,intn,2,1,&at,&i,&n) && !va_x86_audit(&i,&audit) && !audit.complete &&
              audit.stack.kind==VA_X86_COVERAGE_UNKNOWN && audit.stack.detail==VA_X86_GAP_INTERRUPT);
    }
    {
        const uint8_t far[]={0x9a,0x78,0x56,0x34,0x12,0xcd,0xab}, je[]={0x74,0x00}, wrmsr[]={0x0f,0x30};
        va_x86_traits t;
        va_name name;
        uint8_t bits=0;
        memset(&at,0,sizeof(at));
        CHECK(!va_step(x32,far,sizeof(far),1,&at,&i,&n) && !va_x86_traits_query(&i,&t));
        CHECK(t.far_pointer && t.far_selector==0xabcd && t.far_offset==0x12345678 &&
              t.far_offset_bits==32 && t.condition==255 && t.address_bits==32 && !t.loaded_segment);
        memset(&at,0,sizeof(at));
        CHECK(!va_step(x,je,2,1,&at,&i,&n) && !va_x86_traits_query(&i,&t) && t.condition==4 &&
              (t.condition^1)==5 && t.condition_reads==0x40 && !t.far_pointer && t.operand_bits==8);
        CHECK(!va_x86_relative_target_bits(&i,1,&bits) && bits==64);
        CHECK(va_x86_relative_target_bits(&i,3,&bits)==VA_RANGE);
        memset(&at,0,sizeof(at));
        CHECK(!va_step(x,wrmsr,2,1,&at,&i,&n) && !va_x86_operation(&i,VA_X86_FAMILY_SYSTEM,&name) &&
              name.len==5 && !memcmp(name.data,"wrmsr",5));
        CHECK(va_x86_operation(&i,VA_X86_FAMILY_DESCRIPTOR,&name)==VA_UNSUPPORTED);
        CHECK(va_x86_operation(&i,99,&name)==VA_ARGUMENT);
    }
    {
        va_x86_register r;
        va_operand reg;
        CHECK(!va_x86_gpr(4,8,&reg) && !va_x86_register_query((uint16_t)reg.value,&r) && r.bits==8 &&
              r.register_class==VA_X86_CLASS_GPR8 && r.index==4 && !r.high_byte);
        CHECK(!va_x86_high8(0,&reg) && !va_x86_register_query((uint16_t)reg.value,&r) &&
              r.high_byte && !r.index);
        CHECK(!va_x86_zmm(31,&reg) && !va_x86_register_query((uint16_t)reg.value,&r) &&
              r.bits==512 && r.register_class==VA_X86_CLASS_ZMM && r.index==31);
        CHECK(va_x86_register_query(0,&r)==VA_OPERAND);
    }
    {
        const uint8_t load[]={0x48,0x8b,0x05,0x10,0,0,0};
        va_x86_field_summary f;
        memset(&at,0,sizeof(at));
        CHECK(!va_step(x,load,sizeof(load),1,&at,&i,&n));
        CHECK(va_x86_encode_fields(&i,0x1000,out,2,&n,&f)==VA_CAPACITY && n==7);
        CHECK(!va_x86_encode_fields(&i,0x1000,out,sizeof(out),&n,&f) && n==7 && f.len==7 &&
              f.code==i.code && f.ip==0x1000 && f.prefix_len==1 && f.modrm==2 && f.sib==255 &&
              f.displacement==3 && f.displacement_len==4 && !f.immediate_len);
        CHECK(!memcmp(out,"\x48\x8b\x05\x10\xf0\xff\xff",7));
        va_x86_format_options o;
        va_format_options fo;
        va_token tokens[16];
        va_render_counts counts;
        char text[64], plain[64];
        memset(&o,0,sizeof(o));
        memset(&fo,0,sizeof(fo));
        o.size=sizeof(o);
        fo.size=sizeof(fo);
        CHECK(!va_x86_format_defaults(VA_INTEL,&o));
        o.flags|=VA_X86_FMT_UPPERCASE_MNEMONICS;
        CHECK(!va_render_with(&i,&fo,&o,(uint8_t*)text,sizeof(text),tokens,16,&counts) &&
              counts.bytes>4 && !memcmp(text,"MOV ",4) && tokens[0].role==VA_T_MNEMONIC && tokens[0].len==3);
        CHECK(!va_format_with(&i,&o,(uint8_t*)plain,sizeof(plain),&n) && n==counts.bytes &&
              !memcmp(plain,text,n));
        o.size=0;
        CHECK(va_render_with(&i,&fo,&o,(uint8_t*)text,sizeof(text),tokens,16,&counts)==VA_ARGUMENT);
    }
    return 0;
}
/* A64 selection by element arrangement and the SME helpers. */
static int check_arranged(void) {
    va_profile a, sve;
    CHECK(!va_default(VA_ARM,&a) && preset_named(VA_ARM,"a64-sve",&sve));
    va_instruction i={0}, made={0};
    va_operand args[3];
    va_arm_arrangement shape, found;
    uint8_t out[8];
    size_t n=0;
    i.size=made.size=sizeof(i);
    memset(&shape,0,sizeof(shape));
    va_name add={(const uint8_t*)"add",3}, cpy={(const uint8_t*)"cpy",3};
    shape.element_bits[0]=32;
    shape.uniform=1;
    CHECK(!va_arm_sve_register(0,0,&args[0]) && !va_arm_sve_register(1,0,&args[1]) &&
          !va_arm_sve_register(2,0,&args[2]));
    CHECK(!va_arm_select_arranged(sve,0,add,args,3,&shape,&made));
    CHECK(!va_encode(&made,0,out,sizeof(out),&n) && n==4 && !memcmp(out,"\x20\x00\xa2\x04",4));
    CHECK(!va_arm_arrangement_query(&made,&found) && !found.uniform && found.element_bits[0]==32 &&
          found.element_bits[2]==32 && !found.element_bits[3] && (found.require & VA_ARM_ARRANGE_SHIFT) &&
          !(found.require & VA_ARM_ARRANGE_PREDICATE) && found.registers[0]==1);
    CHECK(!va_arm_select_arranged(sve,0,add,args,3,&found,&i) && i.code==made.code);
    CHECK(va_arm_select_arranged(a,0,add,args,3,&shape,&i)==VA_PROFILE);
    shape.reserved[0]=1;
    CHECK(va_arm_select_arranged(sve,0,add,args,3,&shape,&i)==VA_ARGUMENT);
    shape.reserved[0]=0;
    va_name unknown={(const uint8_t*)"frobnicate",10};
    CHECK(va_arm_select_arranged(sve,0,unknown,args,3,&shape,&i)==VA_UNSUPPORTED);
    /* CPY Z0.S, P1/M, #5, LSL #8 needs the predicate and the shift. */
    memset(&shape,0,sizeof(shape));
    shape.element_bits[0]=32;
    CHECK(!va_arm_sve_register(1,1,&args[1]));
    args[2].kind=VA_SIGNED;
    args[2].value=5;
    CHECK(va_arm_select_arranged(sve,0,cpy,args,3,&shape,&i)==VA_CONTEXT);
    shape.require=VA_ARM_ARRANGE_PREDICATE|VA_ARM_ARRANGE_SHIFT;
    shape.predicate=VA_SVE_MERGE;
    shape.shift=8;
    CHECK(!va_arm_select_arranged(sve,0,cpy,args,3,&shape,&made));
    CHECK(!va_encode(&made,0,out,sizeof(out),&n) && !memcmp(out,"\xa0\x60\x91\x05",4));
    CHECK(!va_arm_arrangement_query(&made,&found) && found.predicate==VA_SVE_MERGE && found.shift==8);
    {
        static uint32_t codes[8192];
        size_t all=0, named=0;
        CHECK(va_arm_scalable_forms(NULL,NULL,0,&all)==VA_CAPACITY && all>3000);
        CHECK(!va_arm_scalable_forms(NULL,codes,8192,&n) && n==all);
        CHECK(va_arm_scalable_forms(&add,codes,1,&named)==VA_CAPACITY && named>4);
        CHECK(!va_arm_scalable_forms(&add,codes,8192,&n) && n==named);
        for (size_t k=0; k<named; ++k) {
            va_cursor at={0};
            uint8_t word[4]={(uint8_t)codes[k],(uint8_t)(codes[k]>>8),(uint8_t)(codes[k]>>16),
                             (uint8_t)(codes[k]>>24)};
            CHECK(!va_step(sve,word,4,1,&at,&i,&n) && i.code==codes[k] && !strcmp(i.mnemonic,"add"));
            CHECK(!k || codes[k-1]<codes[k]);
        }
    }
    {
        const uint8_t fmopa[]={0,0,0x80,0x80};
        va_operand tile;
        va_cursor at={0};
        uint8_t index=0, accepted=2;
        CHECK(!va_arm_sme_tile(5,&tile) && !va_arm_sme_tile_index((uint16_t)tile.value,&index) && index==5);
        CHECK(va_arm_sme_tile_index(32,&index)==VA_OPERAND && index==5);
        CHECK(!va_step(a,fmopa,4,1,&at,&i,&n));
        CHECK(!va_arm_sme_accepts_length(&i,256,&accepted) && accepted==1);
        CHECK(!va_arm_sme_accepts_length(&i,384,&accepted) && accepted==0);
        CHECK(va_arm_sme_accepts_length(&made,256,&accepted)==VA_UNSUPPORTED && accepted==0);
    }
    return 0;
}
/* One-call relocation matches decoding plus va_layout_pairs. */
static int check_relocate(void) {
    va_profile x;
    CHECK(!va_default(VA_X86,&x));
    const uint8_t code[]={0x90,0xeb,0x00,0xc3}, bad[]={0x90,0xff};
    va_code_block s={x,code,sizeof(code),0x1000,0x2000};
    va_mapping map[3], expected[3];
    va_result result, layout;
    va_layout_options opts;
    va_record records[8];
    uint8_t out[16], again[16];
    memset(&opts,0,sizeof(opts));
    opts.size=sizeof(opts);
    opts.branches=VA_WIDEN;
    CHECK(va_relocate(&s,1,NULL,0,NULL,0,&result,NULL,NULL,0)==VA_SCRATCH && result.mappings==3);
    CHECK(va_relocate(&s,1,map,3,NULL,0,&result,&opts,NULL,0)==VA_CAPACITY && result.size==4 &&
          opts.record_count>=3);
    opts.records=records;
    opts.record_capacity=8;
    CHECK(!va_relocate(&s,1,map,3,out,sizeof(out),&result,&opts,NULL,0) && result.size==4 &&
          !memcmp(out,code,4) && map[1].ip==0x2001 && map[1].source_ip==0x1001 && map[1].source_len==2);
    /* The same layout from decoded items. */
    va_instruction items[3];
    va_item rows[3];
    va_cursor at={0};
    size_t n=0;
    at.ip=0x1000;
    for (int k=0; k<3; ++k) {
        items[k].size=sizeof(items[k]);
        /* The step advances the cursor past the instruction. */
        CHECK(!va_step(x,code+at.position,sizeof(code)-at.position,1,&at,&items[k],&n));
        memset(&rows[k],0,sizeof(rows[k]));
        rows[k].kind=VA_INSTRUCTION;
        rows[k].instruction=&items[k];
    }
    va_block block={0x2000,rows,3};
    CHECK(!va_layout_pairs(&block,1,expected,3,again,sizeof(again),&layout,NULL,NULL,0) &&
          layout.size==4 && !memcmp(again,out,4));
    for (int k=0; k<3; ++k)
        CHECK(map[k].ip==expected[k].ip && map[k].source_ip==expected[k].source_ip &&
              map[k].len==expected[k].len);
    va_code_block two[2]={{x,code,sizeof(code),0x1000,0x2000},{x,bad,sizeof(bad),0,0x3000}};
    CHECK(va_relocate(two,2,map,3,out,sizeof(out),&result,NULL,NULL,0)==VA_TRUNCATED &&
          result.statement==4);
    CHECK(!va_relocate(NULL,0,NULL,0,NULL,0,&result,NULL,NULL,0) && !result.size && !result.mappings);
    return 0;
}
static int select_x86(va_profile p, const char *mnemonic, const va_operand *args, size_t count,
                      uint32_t flags, va_instruction *out) {
    va_name name={(const uint8_t*)mnemonic,strlen(mnemonic)};
    out->size=sizeof(*out);
    return va_x86_select(p,name,args,count,flags,out);
}
static va_operand absolute_memory(uint16_t width) {
    va_operand m;
    memset(&m,0,sizeof(m));
    m.kind=VA_MEM;
    m.width=width;
    return m;
}
static va_operand immediate(uint64_t value) {
    va_operand m;
    memset(&m,0,sizeof(m));
    m.kind=VA_IMM;
    m.value=value;
    return m;
}
/* Lay out ref at base with operand slot bound to a label on the NOP after
   it. The only fixup is absolute and holds the label's address, the output
   decodes to the same address in the same bytes, and the mapping keeps a
   decoded instruction's source span. */
static int bound_absolute(va_profile p, const va_instruction *ref, uint32_t slot, uint64_t base,
                          uint8_t kind, uint8_t len, size_t source_len) {
    static const uint8_t nop=0x90;
    va_item items[3];
    va_block block={base,items,3};
    va_mapping map[3];
    va_result result;
    va_record records[8];
    va_layout_options opts;
    uint8_t out[32];
    memset(items,0,sizeof(items));
    memset(&opts,0,sizeof(opts));
    items[0].kind=VA_REFERENCE;
    items[0].instruction=ref;
    items[0].operand=slot;
    items[0].label=7;
    items[1].kind=VA_BIND;
    items[1].label=7;
    items[2].kind=VA_DATA;
    items[2].data=&nop;
    items[2].len=1;
    CHECK(!va_check_item(p,&items[0]));
    opts.size=sizeof(opts);
    opts.branches=VA_WIDEN;
    opts.records=records;
    opts.record_capacity=8;
    CHECK(!va_layout_ex(&block,1,map,3,out,sizeof(out),&result,&opts));
    CHECK(map[0].source_len==source_len && (!source_len || map[0].source_ip==0x1000));
    const uint64_t mask=p.mode==64 ? UINT64_MAX : (UINT64_C(1)<<p.mode)-1;
    const va_record *f=NULL;
    for (size_t k=0; k<opts.record_count; ++k) {
        if (records[k].kind<VA_FIELD_RELATIVE) continue;
        CHECK(!f);
        f=&records[k];
    }
    CHECK(f && f->kind==VA_FIELD_ABSOLUTE && f->has_label && f->label==7 && !f->statement &&
          !f->ip && !f->address_bits && f->target==(map[1].ip&mask) && f->len==len);
    /* The field holds the address little-endian. */
    uint64_t stored=0;
    for (size_t k=0; k<f->len; ++k) stored|=(uint64_t)out[f->offset+k]<<(8*k);
    CHECK(stored==(f->len==8 ? f->target : f->target&((UINT64_C(1)<<(8*f->len))-1)));
    va_instruction moved;
    va_x86_address a;
    va_x86_field_summary fields;
    va_cursor at={0};
    size_t written=0, needed=0;
    uint8_t offset=0, field_len=0;
    at.ip=base;
    moved.size=sizeof(moved);
    CHECK(!va_step(p,out,map[0].len,1,&at,&moved,&needed));
    CHECK(!va_x86_address_operand(&moved,slot,&a) && a.field==kind && a.address==f->target);
    memset(&at,0,sizeof(at));
    at.ip=base;
    CHECK(!va_x86_scan_fields(p,out,map[0].len,1,&at,&fields,sizeof(fields),1,&written,&needed) &&
          written==1);
    CHECK(!va_x86_address_span(&moved,&fields,slot,&offset,&field_len) &&
          map[0].offset+offset==f->offset && field_len==f->len);
    return 0;
}
/* Bind the selected instruction, then the same instruction decoded at
   0x1000 and moved to another base, which keeps its source span. */
static int bound_twice(va_profile p, const va_instruction *selected, uint32_t slot, uint8_t kind,
                       uint8_t len) {
    uint8_t wire[16];
    size_t n=0, needed=0;
    va_instruction decoded;
    va_cursor at={0};
    CHECK(!bound_absolute(p,selected,slot,0x200,kind,len,0));
    CHECK(!va_encode(selected,0x1000,wire,sizeof(wire),&n));
    at.ip=0x1000;
    decoded.size=sizeof(decoded);
    CHECK(!va_step(p,wire,n,1,&at,&decoded,&needed) && decoded.len==n);
    CHECK(!bound_absolute(p,&decoded,slot,0x3000,kind,len,n));
    return 0;
}
typedef struct { uint8_t bytes[64]; size_t size; va_record records[32]; size_t count; } moved_code;
/* Move code from ip to base with va_relocate. An implicitly moved address
   adds no fixup, so no record is absolute. */
static int relocated(va_profile p, const uint8_t *code, size_t len, uint64_t ip, uint64_t base,
                     moved_code *m) {
    va_code_block s={p,code,len,ip,base};
    va_mapping map[16];
    va_result result;
    va_layout_options opts;
    memset(&opts,0,sizeof(opts));
    opts.size=sizeof(opts);
    opts.branches=VA_WIDEN;
    opts.records=m->records;
    opts.record_capacity=32;
    int rc=va_relocate(&s,1,map,16,m->bytes,sizeof(m->bytes),&result,&opts,NULL,0);
    if (rc) return rc;
    m->size=result.size;
    m->count=opts.record_count;
    for (size_t k=0; k<m->count; ++k)
        if (m->records[k].kind==VA_FIELD_ABSOLUTE) return -1;
    return 0;
}
#define MOVED(p,code,ip,base,expected) \
    (!relocated(p,(const uint8_t*)code,sizeof(code)-1,ip,base,&m) && m.size==sizeof(expected)-1 && \
     !memcmp(m.bytes,expected,m.size))
/* Absolute data addresses, address immediates and far-pointer offsets as
   layout fields in 16-, 32- and 64-bit code, and the data addresses of
   moved code. */
static int check_absolute_references(void) {
    va_profile x, p16, p32, arm;
    CHECK(!va_default(VA_X86,&x) && !va_default(VA_ARM,&arm));
    p16=p32=x;
    p16.mode=16;
    p32.mode=32;
    va_instruction i, made;
    va_operand args[2], reg;
    va_x86_address a;
    va_x86_field_summary fields;
    va_cursor at={0};
    uint8_t out[16], offset=0, len=0;
    size_t n=0;
    i.size=made.size=sizeof(i);
    /* Each kind in each mode, through the C equivalent of emit_reference:
       select by name, then a VA_REFERENCE item. */
    CHECK(!va_x86_gpr(3,16,&args[0]));
    args[1]=absolute_memory(16);
    CHECK(!select_x86(p16,"mov",args,2,0,&made) && !bound_twice(p16,&made,1,VA_X86_ADDRESS_FIELD_MEMORY,2));
    CHECK(!va_x86_gpr(0,16,&args[0]));
    CHECK(!va_x86_mov_moffs(p16,16,&args[0],&args[1],&made) &&
          !bound_twice(p16,&made,1,VA_X86_ADDRESS_FIELD_MEMORY,2));
    args[1]=immediate(0);
    CHECK(!select_x86(p16,"mov",args,2,0,&made) && !bound_twice(p16,&made,1,VA_X86_ADDRESS_FIELD_IMMEDIATE,2));
    args[0]=immediate(UINT64_C(0x1234)<<16);
    CHECK(!select_x86(p16,"ljmp",args,1,VA_X86_BRANCH16,&made) &&
          !bound_twice(p16,&made,0,VA_X86_ADDRESS_FIELD_FAR_OFFSET,2));
    CHECK(!va_x86_gpr(3,32,&args[0]));
    args[1]=absolute_memory(32);
    CHECK(!select_x86(p32,"mov",args,2,0,&made) && !bound_twice(p32,&made,1,VA_X86_ADDRESS_FIELD_MEMORY,4));
    args[0]=immediate(0);
    CHECK(!select_x86(p32,"push",args,1,VA_X86_FULL_IMMEDIATE,&made) &&
          !bound_twice(p32,&made,0,VA_X86_ADDRESS_FIELD_IMMEDIATE,4));
    args[0]=immediate(UINT64_C(0x1234)<<32);
    CHECK(!select_x86(p32,"lcall",args,1,VA_X86_BRANCH32,&made) &&
          !bound_twice(p32,&made,0,VA_X86_ADDRESS_FIELD_FAR_OFFSET,4));
    CHECK(!va_x86_gpr(3,32,&args[0]));
    args[1]=absolute_memory(32);
    CHECK(!select_x86(x,"mov",args,2,0,&made) && !bound_twice(x,&made,1,VA_X86_ADDRESS_FIELD_MEMORY,4));
    CHECK(!va_x86_gpr(0,64,&args[0]));
    args[1]=absolute_memory(64);
    CHECK(!va_x86_mov_moffs(x,64,&args[0],&args[1],&made) &&
          !bound_twice(x,&made,1,VA_X86_ADDRESS_FIELD_MEMORY,8));
    args[1]=immediate(0);
    CHECK(!select_x86(x,"mov",args,2,VA_X86_FULL_IMMEDIATE,&made) &&
          !bound_twice(x,&made,1,VA_X86_ADDRESS_FIELD_IMMEDIATE,8));
    /* Long mode has no direct far pointer. */
    args[0]=immediate(UINT64_C(0x1234)<<32);
    CHECK(select_x86(x,"ljmp",args,1,VA_X86_BRANCH32,&made)!=VA_OK);

    /* The field accepts only addresses it can hold. */
    {
        va_item items[3];
        va_block block={0x100,items,3};
        va_mapping map[3];
        va_result result;
        va_layout_options opts;
        va_record records[8];
        va_symbol high={9,0x10000};
        CHECK(!va_x86_gpr(3,16,&args[0]));
        args[1]=absolute_memory(16);
        CHECK(!select_x86(p16,"mov",args,2,0,&made));
        memset(items,0,sizeof(items));
        memset(&opts,0,sizeof(opts));
        items[0].kind=VA_REFERENCE;
        items[0].instruction=&made;
        items[0].operand=1;
        items[0].label=9;
        items[1].kind=VA_INSTRUCTION;
        items[1].instruction=&made;
        items[2].kind=VA_INSTRUCTION;
        items[2].instruction=&made;
        opts.size=sizeof(opts);
        opts.branches=VA_WIDEN;
        opts.symbols=&high;
        opts.symbol_count=1;
        opts.records=records;
        opts.record_capacity=8;
        CHECK(va_layout_ex(&block,1,map,3,out,sizeof(out),&result,&opts)==VA_RANGE && !result.statement);
        high.address=0xffff;
        CHECK(!va_layout_ex(&block,1,map,3,out,sizeof(out),&result,&opts) && result.size==12 &&
              out[2]==0xff && out[3]==0xff);
    }

    /* Operands that hold no address. */
    {
        const uint8_t shl1[]={0xd1,0xe0}, shl5[]={0xc1,0xe0,5}, rip[]={0x8b,0x05,0,0,0,0},
                      based[]={0x8b,0x03}, round[]={0x66,0x0f,0x3a,0x08,0xc1,0};
        CHECK(!va_step(x,shl1,sizeof(shl1),1,&at,&i,&n) && va_x86_address_operand(&i,0,&a)==VA_OPERAND &&
              va_x86_address_operand(&i,1,&a)==VA_OPERAND && va_x86_address_operand(&i,5,&a)==VA_OPERAND);
        memset(&at,0,sizeof(at));
        CHECK(!va_step(x,shl5,sizeof(shl5),1,&at,&i,&n) && !va_x86_address_operand(&i,1,&a) &&
              a.field==VA_X86_ADDRESS_FIELD_IMMEDIATE && a.address==5);
        memset(&at,0,sizeof(at));
        CHECK(!va_step(x,rip,sizeof(rip),1,&at,&i,&n) && va_x86_address_operand(&i,1,&a)==VA_OPERAND);
        memset(&at,0,sizeof(at));
        CHECK(!va_step(x,based,sizeof(based),1,&at,&i,&n) && va_x86_address_operand(&i,1,&a)==VA_OPERAND);
        memset(&at,0,sizeof(at));
        CHECK(!va_step(x,round,sizeof(round),1,&at,&i,&n) && va_x86_address_operand(&i,2,&a)==VA_OPERAND);
        memset(&at,0,sizeof(at));
        CHECK(!va_step(arm,(const uint8_t*)"\x1f\x20\x03\xd5",4,1,&at,&i,&n) &&
              va_x86_address_operand(&i,0,&a)==VA_UNSUPPORTED);
        CHECK(va_x86_address_operand(NULL,0,&a)==VA_ARGUMENT && va_x86_address_operand(&i,0,NULL)==VA_ARGUMENT);
    }

    /* Store an address, query its field and find its bytes. */
    {
        const uint8_t load[]={0xa1,0x05,0x10,0x40,0}, push8[]={0x6a,0}, far[]={0xea,0,0,0,0,0x34,0x12},
                      wide[]={0x8b,0x04,0x25,0,0,0,0};
        memset(&at,0,sizeof(at));
        at.ip=0x401000;
        CHECK(!va_step(p32,load,sizeof(load),1,&at,&i,&n) && !va_x86_address_operand(&i,1,&a) &&
              a.field==VA_X86_ADDRESS_FIELD_MEMORY && a.address==0x401005 && !a.reserved[0]);
        CHECK(!va_x86_set_address(&i,1,0x500005,&made) && made.len==sizeof(load) &&
              made.origin.ip==0x401000 && !va_x86_address_operand(&made,1,&a) && a.address==0x500005);
        CHECK(!va_x86_encode_fields(&made,0x401000,out,sizeof(out),&n,&fields) && n==5 &&
              !memcmp(out,"\xa1\x05\x00\x50\x00",5));
        CHECK(!va_x86_address_span(&made,&fields,1,&offset,&len) && offset==1 && len==4);
        CHECK(va_x86_address_span(&made,&fields,0,&offset,&len)==VA_OPERAND && offset==1);
        fields.size=0;
        CHECK(va_x86_address_span(&made,&fields,1,&offset,&len)==VA_ARGUMENT);
        CHECK(va_x86_set_address(&i,0,0x500005,&made)==VA_OPERAND);
        /* In place, and refused beyond the address size. */
        CHECK(!va_x86_set_address(&made,1,0x123456,&made) && !va_x86_address_operand(&made,1,&a) &&
              a.address==0x123456);
        CHECK(va_x86_set_address(&made,1,UINT64_C(0x100000000),&made)==VA_RANGE &&
              !va_x86_address_operand(&made,1,&a) && a.address==0x123456);
        /* A sign-extended byte takes the operand-size value. */
        memset(&at,0,sizeof(at));
        CHECK(!va_step(p32,push8,sizeof(push8),1,&at,&i,&n));
        CHECK(!va_x86_set_address(&i,0,0xffffff80,&made) && !va_encode(&made,0,out,sizeof(out),&n) &&
              n==2 && out[1]==0x80);
        CHECK(va_x86_set_address(&i,0,0x80,&made)==VA_RANGE);
        /* A far pointer keeps its selector, and its span is the offset. */
        memset(&at,0,sizeof(at));
        CHECK(!va_step(p32,far,sizeof(far),1,&at,&i,&n) && !va_x86_set_address(&i,0,0x401000,&made));
        CHECK(!va_x86_address_operand(&made,0,&a) && a.field==VA_X86_ADDRESS_FIELD_FAR_OFFSET &&
              a.address==0x401000);
        CHECK(!va_x86_encode_fields(&made,0,out,sizeof(out),&n,&fields) && n==7 &&
              !memcmp(out,"\xea\x00\x10\x40\x00\x34\x12",7));
        CHECK(!va_x86_address_span(&made,&fields,0,&offset,&len) && offset==1 && len==4);
        CHECK(va_x86_set_address(&i,0,UINT64_C(0x100000000),&made)==VA_RANGE);
        /* A 64-bit ModRM address must sign-extend from 32 bits, which the
           encoder checks. */
        memset(&at,0,sizeof(at));
        CHECK(!va_step(x,wide,sizeof(wide),1,&at,&i,&n));
        CHECK(!va_x86_set_address(&i,1,0x80000000,&made) &&
              va_encode(&made,0,out,sizeof(out),&n)==VA_RANGE);
        CHECK(!va_x86_set_address(&i,1,UINT64_C(0xffffffff80000000),&made) &&
              !va_encode(&made,0,out,sizeof(out),&n) && !memcmp(out,"\x8b\x04\x25\x00\x00\x00\x80",7));
        CHECK(!va_x86_gpr(3,64,&reg) && !va_x86_set_address(&i,1,0,&made));
        made.operands[1].base=(uint16_t)reg.value;
        CHECK(va_x86_set_address(&made,1,0,&made)==VA_OPERAND);
    }

    /* Moved code. A data address that names a moved instruction start
       follows it, any other stays. Immediates and far pointers stay. */
    moved_code m;
    /* 16-bit code: only an explicit CS override addresses the code. */
    CHECK(MOVED(p16,"\x2e\xa1\x04\x01\x90",0x100,0x200,"\x2e\xa1\x04\x02\x90"));
    CHECK(MOVED(p16,"\x90\xa1\x04\x01\x90",0x100,0x200,"\x90\xa1\x04\x01\x90"));
    CHECK(MOVED(p16,"\xb8\x03\x01\x90",0x100,0x200,"\xb8\x03\x01\x90"));
    CHECK(MOVED(p16,"\xea\x05\x01\x00\x00\x90",0x100,0x200,"\xea\x05\x01\x00\x00\x90"));
    /* 32-bit code: CS, DS, ES and SS share the flat segment, FS does not. */
    CHECK(MOVED(p32,"\xa1\x05\x10\x40\x00\x90",0x401000,0x500000,"\xa1\x05\x00\x50\x00\x90"));
    CHECK(MOVED(p32,"\x26\xa1\x06\x10\x40\x00\x90",0x401000,0x500000,"\x26\xa1\x06\x00\x50\x00\x90"));
    CHECK(MOVED(p32,"\x64\xa1\x06\x10\x40\x00\x90",0x401000,0x500000,"\x64\xa1\x06\x10\x40\x00\x90"));
    CHECK(MOVED(p32,"\xa1\x02\x10\x40\x00\x90",0x401000,0x500000,"\xa1\x02\x10\x40\x00\x90"));
    CHECK(MOVED(p32,"\x68\x05\x10\x40\x00\x90",0x401000,0x500000,"\x68\x05\x10\x40\x00\x90"));
    CHECK(MOVED(p32,"\xea\x07\x10\x40\x00\x08\x00\x90",0x401000,0x500000,
                "\xea\x07\x10\x40\x00\x08\x00\x90"));
    /* 64-bit code: an absolute address, and RIP-relative targets. */
    CHECK(MOVED(x,"\x8b\x04\x25\x07\x10\x00\x00\x90",0x1000,0x2000,"\x8b\x04\x25\x07\x20\x00\x00\x90"));
    CHECK(relocated(x,(const uint8_t*)"\x8b\x04\x25\x07\x10\x00\x00\x90",8,0x1000,
                    UINT64_C(0x100000000),&m)==VA_RANGE);
    CHECK(MOVED(x,"\x48\xb8\x0a\x10\x00\x00\x00\x00\x00\x00\x90",0x1000,0x2000,
                "\x48\xb8\x0a\x10\x00\x00\x00\x00\x00\x00\x90"));
    /* The RIP-relative load reaches the NOP before a branch that widens,
       so its displacement grows by the three extra bytes. */
    CHECK(MOVED(x,"\x90\xeb\x7f\x8b\x05\xf7\xff\xff\xff\x90",0x1000,0x2000,
                "\x90\xe9\x7c\xf0\xff\xff\x8b\x05\xf4\xff\xff\xff\x90"));
    {
        const va_record *rel=NULL;
        for (size_t k=0; k<m.count; ++k)
            if (m.records[k].kind==VA_FIELD_RELATIVE && m.records[k].statement==2) rel=&m.records[k];
        CHECK(rel && rel->target==0x2000 && !rel->has_label && rel->offset==8 && rel->len==4 &&
              rel->ip==0x200c && rel->address_bits==64);
    }
    /* A target inside the load itself or outside the code stays. */
    CHECK(MOVED(x,"\x8b\x05\xfd\xff\xff\xff\x90",0x1000,0x2000,"\x8b\x05\xfd\xef\xff\xff\x90"));
    CHECK(MOVED(x,"\x8b\x05\xfa\x3f\x00\x00\x90",0x1000,0x2000,"\x8b\x05\xfa\x2f\x00\x00\x90"));
    /* EIP-relative targets follow modulo 2^32 and must stay below 4 GiB. */
    CHECK(MOVED(x,"\x67\x8b\x05\x00\x00\x00\x00\x90",0x1000,0x80000000,"\x67\x8b\x05\x00\x00\x00\x00\x90"));
    CHECK(relocated(x,(const uint8_t*)"\x67\x8b\x05\x00\x00\x00\x00\x90",8,0x1000,
                    UINT64_C(0x100000000),&m)==VA_RANGE);
    return 0;
}
#undef MOVED
/* Processor generations before CPUID and their models. */
static int check_generations(void) {
    va_x86_generation_info g;
    va_x86_generation_model m;
    va_profile x;
    va_cursor at={0};
    va_instruction i={0};
    uint32_t gen=99, k=0;
    size_t n=0, needed=0;
    const uint8_t push[]={0x6a,0x05};
    i.size=sizeof(i);
    CHECK(!va_default(VA_X86,&x));
    while (!va_x86_generation_at(k,&g)) ++k;
    CHECK(k==7 && va_x86_generation_at(7,&g)==VA_END);
    CHECK(!va_x86_generation_at(VA_X86_GEN_80186,&g) && g.name.len==5 && !memcmp(g.name.data,"80186",5) &&
          g.excluded_by==(UINT64_C(1)<<11) && (g.profile_bits & g.excluded_by)==0);
    CHECK(!va_x86_profile_generation(x,&gen) && gen==VA_X86_GEN_FEATURE);
    for (;; ++n) {
        CHECK(!va_x86_generation_model_at(n,16,&m));
        if (m.name.len==11 && !memcmp(m.name.data,"intel-80186",11)) break;
    }
    CHECK(m.generation==VA_X86_GEN_80186 && !va_x86_profile_generation(m.profile,&gen) &&
          gen==VA_X86_GEN_80186);
    CHECK(!va_step(m.profile,push,2,1,&at,&i,&needed) && i.available &&
          !va_x86_generation_query(&i,&gen) && gen==VA_X86_GEN_80186);
    CHECK(!va_x86_form_generation(m.profile,i.code,&gen) && gen==VA_X86_GEN_80186);
    CHECK(!va_x86_form_generation(x,i.code,&gen) && gen==VA_X86_GEN_FEATURE);
    /* The 8086 model is 16-bit only. */
    CHECK(va_x86_generation_model_at(0,32,&m)==VA_PROFILE);
    while (va_x86_generation_model_at(n,16,&m)==VA_OK) ++n;
    CHECK(va_x86_generation_model_at(n,16,&m)==VA_END && n==8);
    return 0;
}
/* Uses of packed records equal the uses of their expansions. */
static int check_packed_usage(void) {
    va_profile x, x32;
    CHECK(!va_default(VA_X86,&x) && preset_named(VA_X86,"x86-32",&x32));
    const uint8_t code[]={0x50,0x48,0x01,0xd8,0xff,0x24,0x8e,0x0f,0x28,0xc1,0xc3};
    va_x86_inst rows[8];
    va_cursor at={0};
    size_t written=0, needed=0;
    CHECK(!va_x86_decode(x,code,sizeof(code),1,&at,rows,sizeof(rows[0]),8,&written,&needed) &&
          written==5);
    for (size_t k=0, offset=0; k<written; ++k) {
        va_x86_header h;
        va_instruction full;
        va_x86_usage_info a, b;
        va_x86_use ua[16], ub[16];
        size_t na=0, nb=0;
        full.size=sizeof(full);
        CHECK(!va_x86_inst_header(&rows[k],&h));
        CHECK(!va_x86_inst_expand(x,&rows[k],code+offset,h.len,NULL,&full));
        CHECK(!va_x86_inst_usage(x,&rows[k],0,&a,ua,16,&na));
        CHECK(!va_x86_usage(&full,&b,ub,16,&nb) && na==nb);
        CHECK(a.effects.read==b.effects.read && a.effects.written==b.effects.written &&
              a.effects.reads==b.effects.reads && a.effects.writes==b.effects.writes &&
              a.effects.push==b.effects.push && a.effects.pop==b.effects.pop &&
              a.unknown==b.unknown && a.has_stack_delta==b.has_stack_delta &&
              a.stack_delta==b.stack_delta);
        for (size_t u=0; u<na; ++u)
            CHECK(ua[u].access==ub[u].access && ua[u].role==ub[u].role && ua[u].slot==ub[u].slot &&
                  ua[u].location.kind==ub[u].location.kind && ua[u].location.value==ub[u].location.value);
        CHECK(va_x86_inst_usage(x,&rows[k],0,&a,NULL,0,&nb)==(na ? VA_CAPACITY : VA_OK) && nb==na);
        offset+=h.len;
    }
    va_x86_usage_info info;
    CHECK(va_x86_inst_usage(x32,&rows[0],0,&info,NULL,0,&needed)==VA_PROFILE);
    return 0;
}
static int check_detached(void) {
    va_profile x,arm;
    CHECK(!va_default(VA_X86,&x) && !va_default(VA_ARM,&arm));
    va_cursor start={0};
    start.ip=0x8000;
    start.position=19;
    va_instruction source={0},copy={0};
    source.size=sizeof(source);
    copy.size=sizeof(copy);
    /* RIP + (-0x8007) targets address zero, not an absent target. */
    uint8_t load[]={0x48,0x8b,5,0xf9,0x7f,0xff,0xff};
    size_t n=0;
    CHECK(!va_step(x,load,sizeof(load),1,&start,&source,&n));
    CHECK(source.operands[1].has_target && !source.operands[1].value);
    CHECK(va_exact(NULL,&copy)==VA_ARGUMENT && va_exact(&source,NULL)==VA_ARGUMENT);
    CHECK(va_exact(&source,&source)==VA_ARGUMENT && source.bytes==load);
    copy.size--;
    CHECK(va_exact(&source,&copy)==VA_ARGUMENT && !copy.code);
    copy.size++;
    source.size--;
    CHECK(va_exact(&source,&copy)==VA_ARGUMENT && !copy.code);
    source.size++;
    source.flow=VA_RETURN;
    source.effects.writes=0;
    CHECK(!va_exact(&source,&copy) && !copy.bytes && !copy.len && !copy.origin.position &&
          !copy.origin.ip && copy.flow==VA_NEXT && copy.effects.writes==1 && copy.code==source.code);
    unsigned char saved[sizeof(copy)];
    memcpy(saved,&copy,sizeof(copy));
    source.available=0;
    CHECK(va_exact(&source,&copy)==VA_PROFILE && !memcmp(saved,&copy,sizeof(copy)));
    source.available=1;
    source.operands[4].kind=VA_IMM;
    CHECK(va_exact(&source,&copy)==VA_OPERAND && !memcmp(saved,&copy,sizeof(copy)));
    va_item items[3]={{0}};
    items[0].kind=VA_REFERENCE;
    items[0].instruction=&copy;
    items[0].label=17;
    CHECK(va_check_item(x,NULL)==VA_ARGUMENT && va_check_item(arm,items)==VA_PROFILE);
    CHECK(va_check_item(x,items)==VA_OPERAND);
    items[0].operand=UINT32_MAX;
    CHECK(va_check_item(x,items)==VA_OPERAND);
    items[0].operand=1;
    /* Without has_target the operand is an absolute address, which a
       reference also binds. Based memory holds none. */
    copy.operands[1].has_target=0;
    CHECK(!va_check_item(x,items));
    {
        va_operand rbx;
        CHECK(!va_x86_gpr(3,64,&rbx));
        copy.operands[1].base=(uint16_t)rbx.value;
        CHECK(va_check_item(x,items)==VA_OPERAND);
        copy.operands[1].base=0;
    }
    copy.operands[1].has_target=1;
    CHECK(!va_check_item(x,items));
    items[1].kind=VA_ALIGN;
    CHECK(va_check_item(x,items+1)==VA_ALIGNMENT);
    items[1].alignment=3;
    CHECK(va_check_item(x,items+1)==VA_ALIGNMENT);
    items[1].alignment=8;
    items[1].fill=0xcc;
    CHECK(!va_check_item(x,items+1));
    items[2].kind=VA_BIND;
    items[2].label=17;
    va_block block={0x1000,items,3};
    va_mapping map[3];
    va_result result;
    uint8_t got[8],expected[]={0x48,0x8b,5,1,0,0,0,0xcc};
    memset(load,0,sizeof(load));
    CHECK(!va_layout(&block,1,map,3,got,sizeof(got),&result) && result.size==8 &&
          !map[0].source_len && !memcmp(expected,got,8));

    uint8_t add[]={0x20,4,0,0x91};
    start.ip=0x800;
    CHECK(!va_step(arm,add,4,1,&start,&source,&n));
    source.operands[2].value=2;
    CHECK(!va_exact(&source,&copy) && !copy.len && !copy.bytes && copy.origin.ip==0x800 &&
          !copy.origin.position && copy.advance==4 && !strcmp(copy.mnemonic,"add"));
    CHECK(!va_encode(&copy,0x1000,got,sizeof(got),&n) && n==4 && got[1]==8);
    memcpy(saved,&copy,sizeof(copy));
    source.operands[2].value=4096;
    CHECK(va_exact(&source,&copy)!=VA_OK && !memcmp(saved,&copy,sizeof(copy)));
    return 0;
}

int main(int argc, char **argv) {
    CHECK(VA_ABI_VERSION==10 && va_version()==VA_ABI_VERSION && va_instruction_size()==sizeof(va_instruction));
    CHECK(sizeof(va_profile)==40 && offsetof(va_profile,reserved)==2 &&
          offsetof(va_profile,mode)==4 && offsetof(va_profile,options)==8 &&
          offsetof(va_profile,extensions)==16 && offsetof(va_profile,extensions_1)==24 &&
          offsetof(va_profile,extensions_2)==32);
    CHECK(offsetof(va_x86_padlock_info,operation)==8 && offsetof(va_x86_d3now_info,selector)==8);
    /* The additional byte fits the original record's trailing padding. */
    struct prior_operand_layout {
        va_x86_result_observation result;
        uint64_t overflow_operand_mask;
        uint8_t overflow_carry,overflow_invert,reserved;
    };
    CHECK(sizeof(va_x86_operand_observation)==sizeof(struct prior_operand_layout));
    CHECK(offsetof(va_x86_operand_observation,reserved)==offsetof(struct prior_operand_layout,reserved));
    CHECK(offsetof(va_x86_operand_observation,carry_operand_mask)==offsetof(struct prior_operand_layout,reserved)+1);
    va_profile p;
    va_cursor c={0};
    va_instruction i={0};
    uint8_t input[]={0x62,0xf4,0xec,0x14,1,0xd8};
    uint8_t out[64]={0};
    size_t n=0;
    CHECK(va_default(VA_X86,&p)==VA_OK);
    CHECK(parity_active_profiles());
    CHECK(!check_detached());
    CHECK(!check_field_scan());
    CHECK(!check_length_scan());
    CHECK(!check_packed_records());
    CHECK(!check_format_options());
    CHECK(!check_op_info());
    CHECK(!check_x86_rebuild());
    CHECK(!check_x86_queries());
    CHECK(!check_arranged());
    CHECK(!check_relocate());
    CHECK(!check_absolute_references());
    CHECK(!check_packed_usage());
    CHECK(!check_generations());
    CHECK(!check_arm_effects());
    CHECK(!check_parity_additions());
    {
        const uint8_t code[]={0x90,0xb8,0xaa,0xbb,0xcc,0xdd};
        size_t at=0,needed=0;
        va_cursor saved={0};
        CHECK(va_diagnose(p,code,6,1,&saved,&at,&needed)==VA_OK && !at && !needed);
        CHECK(va_diagnose(p,code+1,2,0,&saved,&at,&needed)==VA_MORE && at==2 && needed==3);
        CHECK(va_diagnose(p,code+1,2,1,&saved,&at,&needed)==VA_TRUNCATED && at==2 && !needed);
        CHECK(va_diagnose(p,NULL,0,1,&saved,&at,&needed)==VA_END && !at && !needed);
        CHECK(va_diagnose(p,NULL,0,0,&saved,&at,&needed)==VA_MORE && !at && needed==1);
        CHECK(va_diagnose(p,NULL,1,0,&saved,&at,&needed)==VA_ARGUMENT && !at && needed==1);
        CHECK(va_diagnose(p,code,6,1,NULL,&at,&needed)==VA_ARGUMENT && !at && needed==1);
        CHECK(va_diagnose(p,code,6,1,&saved,NULL,&needed)==VA_ARGUMENT && needed==1);
        CHECK(!saved.ip && !saved.position && !saved.a && !saved.b);
        CHECK(va_seek(p,code,6,1,UINT64_MAX,6,&saved,&at,&needed)==VA_OK);
        CHECK(saved.position==6 && saved.ip==5 && at==6 && !needed);
        CHECK(va_seek(p,code,3,0,UINT64_MAX,2,&saved,&at,&needed)==VA_MORE);
        CHECK(saved.ip==5 && saved.position==6 && at==1 && needed==3);
        CHECK(va_seek(p,code,3,1,UINT64_MAX,3,&saved,&at,&needed)==VA_TRUNCATED);
        CHECK(at==1 && !needed);
        CHECK(va_seek(p,code,6,1,UINT64_MAX,2,&saved,&at,&needed)==VA_ALIGNMENT);
        CHECK(at==1 && saved.ip==5 && saved.position==6);
        CHECK(va_seek(p,code,6,1,0,7,&saved,&at,&needed)==VA_RANGE && !at);
        CHECK(va_seek(p,NULL,0,1,0,0,NULL,&at,&needed)==VA_ARGUMENT);
        CHECK(va_seek(p,NULL,1,1,0,0,&saved,&at,&needed)==VA_ARGUMENT);
        CHECK(va_seek(p,NULL,0,1,0,0,&saved,&at,&needed)==VA_OK && !saved.position && !saved.ip);
    }
    {
        va_profile trial=p;
        CHECK(va_check_profile(trial)==VA_OK);
        trial.reserved=1;
        CHECK(va_check_profile(trial)==VA_PROFILE);
        trial=p;
        trial.extensions_2|=UINT64_C(1)<<4; /* POP CS requires 16-bit mode. */
        CHECK(va_check_profile(trial)==VA_PROFILE);
        trial.mode=16;
        CHECK(va_check_profile(trial)==VA_OK);
        trial.target=11;
        CHECK(va_check_profile(trial)==VA_UNSUPPORTED);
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
        const uint8_t bytes[]={0xf3,0xa7};
        va_cursor here={0};
        va_instruction v={0};
        va_x86_usage_info info={0};
        va_x86_use uses[5]={0};
        v.size=sizeof(v);
        CHECK(va_step(p,bytes,sizeof(bytes),1,&here,&v,&n)==VA_OK);
        n=99;
        info.stack_delta=123;
        uses[0].slot=99;
        CHECK(va_x86_usage_with_repeat(&v,32,1,&info,uses,5,&n)==VA_PROFILE && n==99);
        CHECK(va_x86_usage_with_repeat(&v,64,1,&info,NULL,1,&n)==VA_ARGUMENT && n==99);
        CHECK(va_x86_usage_with_repeat(&v,64,0,&info,NULL,0,&n)==VA_CAPACITY && n==1);
        CHECK(va_x86_usage_with_repeat(&v,64,1,&info,uses,4,&n)==VA_CAPACITY && n==5);
        CHECK(info.stack_delta==123 && uses[0].slot==99);
        CHECK(va_x86_usage_with_repeat(&v,64,0,&info,uses,5,&n)==VA_OK && n==1);
        CHECK(!info.unknown && !info.effects.read && !info.effects.reads && !info.effects.written);
        CHECK(uses[0].role==VA_X86_USE_STRING && uses[0].slot==255 && uses[0].access==VA_X86_READ);
        CHECK(va_x86_usage_with_repeat(&v,64,UINT64_C(1)<<32,&info,uses,5,&n)==VA_OK && n==5);
        CHECK(!info.unknown && info.effects.read==1024 && info.effects.written==0x8d5);
        CHECK(uses[4].access==VA_X86_READ_WRITE && uses[1].location.kind==VA_MEM &&
              uses[1].location.width==32 && uses[1].access==VA_X86_READ);
    }
    {
        uint8_t sample[]={0xd9,0xf5,0xdf,0xe0,0x90};
        va_cursor here={0};
        va_instruction v={0};
        va_x87_condition_info fsw={0};
        CHECK(sizeof(fsw)==12 && offsetof(va_x87_condition_info,c1)==10);
        v.size=sizeof(v);
        CHECK(va_step(p,sample,sizeof(sample),1,&here,&v,&n)==VA_OK);
        CHECK(va_x87_condition(NULL,&fsw)==VA_ARGUMENT && va_x87_condition(&v,NULL)==VA_ARGUMENT);
        CHECK(va_x87_condition(&v,&fsw)==VA_OK && fsw.written==VA_X87_ALL);
        CHECK(fsw.if_complete==(VA_X87_C0|VA_X87_C1|VA_X87_C3) && fsw.c1==VA_X87_C1_QUOTIENT);
        CHECK(!fsw.read && !fsw.cleared && !fsw.undefined && !fsw.reserved);
        CHECK(va_step(p,sample+2,sizeof(sample)-2,1,&here,&v,&n)==VA_OK);
        CHECK(va_x87_condition(&v,&fsw)==VA_OK && fsw.read==VA_X87_ALL);
        CHECK(fsw.undefined==VA_X87_ALL && !fsw.written && !fsw.if_complete && !fsw.c1);
        CHECK(va_step(p,sample+4,sizeof(sample)-4,1,&here,&v,&n)==VA_OK);
        va_x87_condition_info saved=fsw;
        CHECK(va_x87_condition(&v,&fsw)==VA_UNSUPPORTED && !memcmp(&saved,&fsw,sizeof(fsw)));
    }
    {
        va_profile code16=p;
        va_cursor at={0};
        va_instruction v={0};
        va_operand cs={0};
        va_x86_usage_info info={0};
        va_x86_use uses[8]={0};
        uint8_t sample[]={0x9a,1,2,3,4};
        code16.mode=16;
        v.size=sizeof(v);
        CHECK(va_x86_segment(1,&cs)==VA_OK);
        CHECK(va_step(code16,sample,sizeof(sample),1,&at,&v,&n)==VA_OK);
        CHECK(va_x86_usage_with_stack(&v,32,&info,uses,8,&n)==VA_OK && n==5);
        CHECK(info.has_stack_delta && info.stack_delta==-4 && (info.unknown&VA_X86_UNKNOWN_STACK));
        CHECK(uses[0].role==VA_X86_USE_IMPLICIT && uses[0].access==VA_X86_READ_WRITE &&
              uses[0].location.kind==VA_REG && uses[0].location.value==cs.value);
    }
    {
        va_profile code32=p;
        va_cursor at={0};
        va_instruction v={0};
        va_x86_usage_info info={0};
        va_x86_use uses[8]={0};
        uint8_t sample[]={0x50};
        code32.mode=32;
        v.size=sizeof(v);
        CHECK(va_step(code32,sample,sizeof(sample),1,&at,&v,&n)==VA_OK);
        n=99;
        info.stack_delta=123;
        uses[0].slot=99;
        CHECK(va_x86_usage_with_stack(&v,64,&info,uses,8,&n)==VA_PROFILE && n==99);
        CHECK(va_x86_usage_with_stack(&v,16,&info,uses,1,&n)==VA_CAPACITY && n==4);
        CHECK(info.stack_delta==123 && uses[0].slot==99);
        CHECK(va_x86_usage_with_stack(&v,16,&info,uses,8,&n)==VA_OK && n==4);
        CHECK(info.has_stack_delta && info.stack_delta==-4 && !info.unknown);
        CHECK(uses[3].role==VA_X86_USE_STACK && uses[3].address_bits==16 &&
              uses[3].location.width==32);
        va_x86_address_value inputs[]={{uses[3].location.base,0,0,0,2},
                                       {uses[3].segment,0,0,0,0x10000},
                                       {uses[3].segment,0,0,0,0x10000}};
        uint64_t address=7;
        CHECK(va_x86_virtual_address(&uses[3],0,inputs,1,&address)==VA_CONTEXT && address==7);
        CHECK(va_x86_virtual_address(&uses[3],0,inputs,3,&address)==VA_CONTEXT && address==7);
        CHECK(va_x86_virtual_address(&uses[3],1,NULL,0,&address)==VA_OPERAND && address==7);
        CHECK(va_x86_virtual_address(&uses[3],0,NULL,1,&address)==VA_ARGUMENT && address==7);
        CHECK(va_x86_virtual_address(&uses[3],0,inputs,2,&address)==VA_OK && address==0x1fffe);

        uint8_t bit=99;
        va_x86_use word={0};
        word.slot=80;
        CHECK(va_x86_bit_string_use(&v,0,&word,&bit)==VA_UNSUPPORTED && bit==99 && word.slot==80);
        const uint8_t bts[]={0x0f,0xab,8};
        va_cursor start={0};
        CHECK(va_step(code32,bts,sizeof(bts),1,&start,&v,&n)==VA_OK);
        CHECK(va_x86_bit_string_use(&v,0xffffffff,&word,&bit)==VA_OK);
        CHECK(bit==31 && word.slot==0 && word.location.displacement==-4 && word.location.width==32);
    }
    {
        const uint8_t bytes[]={0x62,0xf1,0x7f,0xcb,0x6f,0x50,1,0x90};
        va_cursor start={0};
        va_instruction v={0};
        v.size=sizeof(v);
        va_x86_use memory={0};
        uint8_t bits=0;
        uint64_t active=0, high=UINT64_C(1)<<63;
        CHECK(va_step(p,bytes,sizeof(bytes),1,&start,&v,&n)==VA_OK);
        CHECK(va_x86_masked_memory_use(&v,UINT64_MAX,&memory,&bits,&active)==VA_OK);
        CHECK(memory.access==VA_X86_CONDITIONAL_READ && memory.location.width==512 &&
              !memory.vsib_bits && bits==8 && active==UINT64_MAX);
        CHECK(va_x86_masked_memory_use(&v,0,&memory,&bits,&active)==VA_OK && active==0);
        CHECK(va_x86_masked_memory_use(&v,high,&memory,&bits,&active)==VA_OK && active==high);
        memory.slot=99;
        bits=7;
        CHECK(va_x86_masked_memory_use(&v,0,&memory,&bits,NULL)==VA_ARGUMENT);
        CHECK(va_step(p,bytes+7,sizeof(bytes)-7,1,&start,&v,&n)==VA_OK);
        CHECK(va_x86_masked_memory_use(&v,0,&memory,&bits,&active)==VA_UNSUPPORTED);
        CHECK(memory.slot==99 && bits==7 && active==high);
    }
    {
        const uint8_t kmov[]={0x62,0xf9,0x7d,8,0x92,0xcc};
        va_cursor start={0};
        va_instruction v={0};
        va_x86_cpuid_test tests[5]={{0}};
        v.size=sizeof(v);
        CHECK(va_step(p,kmov,sizeof(kmov),1,&start,&v,&n)==VA_OK);
        CHECK(va_x86_cpuid(&v,NULL,0,&n)==VA_CAPACITY && n==5);
        CHECK(va_x86_cpuid(&v,NULL,1,&n)==VA_ARGUMENT);
        tests[0].group=99;
        CHECK(va_x86_cpuid(&v,tests,4,&n)==VA_CAPACITY && n==5 && tests[0].group==99);
        CHECK(va_x86_cpuid(&v,tests,5,&n)==VA_OK && n==5);
        CHECK(!tests[0].group && tests[0].leaf==7 && tests[0].subleaf==1 &&
              tests[0].reg==VA_X86_CPUID_EDX && tests[0].mask==(1u<<21) &&
              tests[0].value==(1u<<21) && !tests[0].at_least);
        CHECK(!tests[1].group && tests[1].mask==(1u<<17));
        CHECK(tests[2].group==1 && tests[3].group==1 && tests[4].group==1 &&
              tests[4].leaf==0x24 && tests[4].reg==VA_X86_CPUID_EBX && tests[4].at_least &&
              tests[4].mask==255 && tests[4].value==1 && !tests[4].reserved);
        const uint8_t popcnt[]={0xf3,0x0f,0xb8,0xc1};
        va_cursor scalar={0};
        CHECK(va_step(p,popcnt,sizeof(popcnt),1,&scalar,&v,&n)==VA_OK);
        CHECK(va_x86_cpuid(&v,tests,1,&n)==VA_OK && n==1);
        CHECK(tests[0].group==0 && tests[0].leaf==1 && tests[0].reg==VA_X86_CPUID_ECX &&
              tests[0].value==(1u<<23) && tests[0].mask==tests[0].value);
        const uint8_t prefetch[]={0x0f,0x0d,8};
        va_cursor hint={0};
        CHECK(va_step(p,prefetch,sizeof(prefetch),1,&hint,&v,&n)==VA_OK);
        CHECK(va_x86_cpuid_for(&v,VA_X86_VENDOR_AMD,tests,1,&n)==VA_CAPACITY && n==3);
        CHECK(tests[0].mask==(1u<<23));
        CHECK(va_x86_cpuid_for(&v,VA_X86_VENDOR_AMD,tests,3,&n)==VA_OK && n==3);
        CHECK(tests[2].group==2 && tests[2].reg==VA_X86_CPUID_EDX && tests[2].mask==(1u<<31));
        CHECK(va_x86_cpuid_for(&v,99,tests,3,&n)==VA_ARGUMENT && n==3);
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

        const uint8_t sample[]={0x62,0xf2,0xf9,0x0b,0x90,0x54,0xa1,1};
        va_cursor start={0};
        va_x86_use memory={0};
        memory.slot=99;
        uint8_t bits=7;
        uint64_t active=77;
        CHECK(va_step(phi,sample,sizeof(sample),1,&start,&v,&n)==VA_OK);
        CHECK(va_x86_masked_memory_use(&v,6,&memory,&bits,&active)==VA_CONTEXT);
        CHECK(va_x86_mvex_masked_memory_use(&v,6,VA_X86_MVEX_STREAM_ORIGIN,
              8,&memory,&bits,&active)==VA_OPERAND);
        CHECK(va_x86_mvex_masked_memory_use(&v,6,VA_X86_MVEX_REMAINING_MASK,
              65536,&memory,&bits,&active)==VA_ARGUMENT);
        CHECK(va_x86_mvex_masked_memory_use(&v,6,VA_X86_MVEX_REMAINING_MASK,
              2,&memory,&bits,&active)==VA_OPERAND);
        CHECK(memory.slot==99 && bits==7 && active==77);
        CHECK(va_x86_mvex_masked_memory_use(&v,6,VA_X86_MVEX_REMAINING_MASK,
              4,&memory,&bits,&active)==VA_OK);
        CHECK(memory.vsib_bits==32 && bits==64 && active==2);
    }
    CHECK(va_step(p,input,6,1,&c,&i,&n)==VA_ARGUMENT);
    i.size=sizeof(i);
    CHECK(va_step(p,input,5,0,&c,&i,&n)==VA_MORE && c.position==0 && n>0);
    CHECK(va_step(p,input,6,1,&c,&i,&n)==VA_OK && c.position==6);
    CHECK(i.effects.written==0 && (i.modifiers&1) && i.operands[2].kind==VA_REG);
    va_x86_detail detail;
    CHECK(va_x86_details(&i,VA_ARCHITECTURAL,-1,&detail)==VA_OK);
    CHECK(detail.modrm==5 && detail.sib==255 && !detail.observed_set && !detail.written);
    {
        /* IF is bit 9. CLI/STI can change VIF instead of IF under PVI.
           CLC/STC are ordinary unconditional updates of CF. */
        const uint8_t ops[]={0xfa,0xfb,0xf8,0xf9,0x9d,0xcf};
        for (uint32_t mode=16;mode<=64;mode*=2) {
            va_x86_processor cpu={0};
            CHECK(va_x86_processor_at_mode(0,mode,&cpu)==VA_OK);
            if (mode==64) {
                const uint8_t call[]={0x0f,0x05};
                va_cursor at={0};
                va_instruction inst={0};
                va_x86_detail flags={0};
                inst.size=sizeof(inst);
                CHECK(va_step(cpu.profile,call,sizeof(call),1,&at,&inst,&n)==VA_OK);
                CHECK(va_x86_details(&inst,cpu.flags,-1,&flags)==VA_OK);
                CHECK(flags.written==0x40ed5u && flags.read==flags.written);
                CHECK(flags.may_preserve==flags.written && !flags.definitely_overwritten);
            }
            if (mode!=64) {
                size_t model=0;
                do {
                    CHECK(va_x86_processor_at_mode(model++,mode,&cpu)==VA_OK);
                } while (cpu.vendor.len!=3 || memcmp(cpu.vendor.data,"AMD",3));
                for (uint8_t op=5;op<=7;op+=2) {
                    const uint8_t raw[]={0x0f,op};
                    va_cursor at={0};
                    va_instruction inst={0};
                    va_x86_detail flags={0};
                    inst.size=sizeof(inst);
                    CHECK(va_step(cpu.profile,raw,sizeof(raw),1,&at,&inst,&n)==VA_OK && inst.available);
                    CHECK(va_x86_details(&inst,cpu.flags,-1,&flags)==VA_OK);
                    CHECK(!flags.read && !flags.written && !flags.undefined_flags);
                    CHECK(flags.cleared==(op==5 ? 512u : 0) && flags.set==(op==7 ? 512u : 0));
                    CHECK(!flags.may_preserve && flags.definitely_overwritten==512u);
                }
            }
            for (size_t j=0;j<sizeof(ops);++j) {
                va_cursor at={0};
                va_instruction inst={0};
                va_x86_detail flags={0};
                inst.size=sizeof(inst);
                CHECK(va_step(cpu.profile,ops+j,1,1,&at,&inst,&n)==VA_OK);
                CHECK(va_x86_details(&inst,VA_ARCHITECTURAL,-1,&flags)==VA_OK);
                if (j<4) {
                    const uint32_t bit=j<2 ? 512u : 1u;
                    CHECK(flags.set==((j&1) ? bit : 0) && flags.cleared==((j&1) ? 0 : bit));
                    CHECK(flags.may_preserve==(j<2 ? bit : 0));
                    CHECK(flags.definitely_overwritten==(j<2 ? 0 : bit));
                } else {
                    CHECK((flags.written&512u) && flags.may_preserve==512u);
                    CHECK(flags.definitely_overwritten==(flags.written&~512u));
                }
            }
        }
    }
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
        CHECK(va_x86_select(p,cmps,NULL,0,VA_X86_REP|VA_X86_ADDRESS_OVERRIDE|VA_X86_FS,&i)==VA_OK);
        CHECK(va_x86_string_query(&i,1,0,&info)==VA_OK && info.source_segment==0x64);
        va_profile legacy=p;
        legacy.mode=16;
        va_name je={(const uint8_t*)"je",2};
        va_operand dst={0};
        dst.kind=VA_TARGET;
        dst.value=16;
        CHECK(va_x86_select(legacy,je,&dst,1,VA_X86_BRANCH32|VA_X86_HINT_TAKEN,&i)==VA_OK);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,"\x3e\x66\x74\x0c",4));
        CHECK(va_x86_select(legacy,je,&dst,1,VA_X86_BRANCH32|VA_X86_BRANCH16,&i)==VA_OPERAND);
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
        const uint8_t bextr[]={0xc4,0xe2,0xe8,0xf7,1};
        const uint64_t value=0x103;
        va_instruction v={0};
        va_cursor here={0};
        va_x86_result_observation observed;
        v.size=sizeof(v);
        CHECK(va_step(p,bextr,sizeof(bextr),1,&here,&v,&n)==VA_OK);
        CHECK(va_x86_observe(&v,VA_RYZEN_7700X,-1,NULL,NULL,&obs)==VA_OK);
        CHECK(obs.set==16 && obs.cleared==128);
        CHECK(va_x86_observe_result(&v,VA_RYZEN_7700X,-1,NULL,NULL,NULL,&observed)==VA_OK);
        CHECK(observed.from_result==4 && observed.flags.cleared==128);
        CHECK(va_x86_observe_result(&v,VA_RYZEN_7700X,-1,NULL,NULL,&value,&observed)==VA_OK);
        CHECK(!observed.from_result && observed.flags.set==20 && observed.flags.cleared==128);
    }
    {
        const uint8_t shrd[]={0x0f,0xac,0xc8,3};
        va_instruction v={0};
        v.size=sizeof(v);
        va_cursor here={0};
        uint8_t overflow=42;
        CHECK(va_step(p,shrd,sizeof(shrd),1,&here,&v,&n)==VA_OK);
        CHECK(va_x86_double_shift_overflow(&v,VA_ARCHITECTURAL,0,4,&overflow)==VA_UNSUPPORTED);
        CHECK(va_x86_double_shift_overflow(&v,99,0,4,&overflow)==VA_ARGUMENT && overflow==42);
        CHECK(va_x86_double_shift_overflow(&v,VA_INTEL_13900E,0,4,NULL)==VA_ARGUMENT);
        CHECK(va_x86_double_shift_overflow(&v,VA_INTEL_13900E,0,4,&overflow)==VA_OK && overflow==1);
        CHECK(va_x86_double_shift_overflow(&v,VA_INTEL_13900P,0,4,&overflow)==VA_OK && overflow==0);
        const uint8_t shrd_cl[]={0x48,0x0f,0xad,0xc8};
        va_cursor count_cursor={0};
        CHECK(va_step(p,shrd_cl,sizeof(shrd_cl),1,&count_cursor,&v,&n)==VA_OK);
        overflow=42;
        CHECK(va_x86_double_shift_overflow_cl(&v,VA_INTEL_13900P,0,4,68,&overflow)==VA_UNSUPPORTED);
        CHECK(va_x86_double_shift_overflow_cl(&v,VA_INTEL_13900P,0,64,64,&overflow)==VA_UNSUPPORTED);
        CHECK(va_x86_double_shift_overflow_cl(&v,99,0,4,4,&overflow)==VA_ARGUMENT && overflow==42);
        CHECK(va_x86_double_shift_overflow_cl(&v,VA_INTEL_13900E,0,4,4,NULL)==VA_ARGUMENT);
        CHECK(va_x86_double_shift_overflow_cl(&v,VA_INTEL_13900E,0,4,4,&overflow)==VA_OK && overflow==1);
        CHECK(va_x86_double_shift_overflow_cl(&v,VA_INTEL_13900P,0,4,4,&overflow)==VA_OK && overflow==0);

        /* SHRD qword ptr [RAX+128],RCX,49 and the analogous CL form. */
        const uint8_t displaced[]={0x48,0x0f,0xac,0x88,128,0,0,0,49,0x48,0x0f,0xad,0x88,128,0,0,0};
        va_cursor memory_cursor={0};
        const uint64_t bit48=UINT64_C(1)<<48;
        CHECK(va_step(p,displaced,sizeof(displaced),1,&memory_cursor,&v,&n)==VA_OK);
        CHECK(va_x86_double_shift_overflow(&v,VA_RYZEN_7700X,0,bit48,&overflow)==VA_OK && overflow==1);
        CHECK(va_x86_double_shift_overflow(&v,VA_INTEL_13900P,0,bit48,&overflow)==VA_UNSUPPORTED && overflow==1);
        CHECK(va_step(p,displaced+memory_cursor.position,sizeof(displaced)-memory_cursor.position,
                      1,&memory_cursor,&v,&n)==VA_OK);
        CHECK(va_x86_double_shift_overflow_cl(&v,VA_RYZEN_7700X,0,4,4,&overflow)==VA_UNSUPPORTED && overflow==1);
        CHECK(va_x86_double_shift_overflow_cl(&v,VA_XEON_SILVER_4110,0,4,4,&overflow)==VA_OK && overflow==0);
    }
    {
        const uint8_t shl_ah[]={0xc0,0xe4,2};
        const uint64_t original=0x20;
        va_x86_operand_observation x;
        va_x86_result_observation legacy;
        va_instruction v={0};
        v.size=sizeof(v);
        va_cursor here={0};
        CHECK(va_step(p,shl_ah,3,1,&here,&v,&n)==VA_OK);
        CHECK(va_x86_observe(&v,VA_INTEL_13900E,-1,NULL,NULL,&obs)==VA_OK);
        CHECK(!obs.set && obs.cleared==16);
        CHECK(va_x86_observe_result(&v,VA_RYZEN_3900X,-1,NULL,NULL,NULL,&legacy)==VA_OK);
        CHECK(legacy.flags.set==16 && !legacy.flags.cleared && !legacy.from_result);
        CHECK(va_x86_observe_operand(&v,VA_INTEL_13900E,-1,NULL,NULL,NULL,NULL,&x)==VA_OK);
        CHECK(x.overflow_operand_mask==0x60 && !x.overflow_carry && !x.overflow_invert &&
              !x.carry_operand_mask && !x.reserved);
        CHECK(va_x86_observe_operand(&v,VA_INTEL_13900E,-1,NULL,NULL,NULL,&original,&x)==VA_OK);
        CHECK(x.result.flags.set==0x800 && x.result.flags.cleared==16);
        CHECK(va_x86_observe_operand(&v,VA_INTEL_13900P,-1,NULL,NULL,NULL,&original,&x)==VA_OK);
        CHECK(!x.result.flags.set && x.result.flags.cleared==0x810);
    }
    {
        const uint8_t shr_mem[]={0xd2,0x29};
        const uint64_t original=0x80;
        const uint32_t prior=0;
        va_cursor here={0};
        va_instruction v={0};
        va_x86_operand_observation x;
        v.size=sizeof(v);
        CHECK(va_step(p,shr_mem,sizeof(shr_mem),1,&here,&v,&n)==VA_OK);
        CHECK(va_x86_observe(&v,VA_INTEL_13900P,8,NULL,NULL,&obs)==VA_OK);
        CHECK(!obs.set && obs.cleared==16);
        memset(&x,0xff,sizeof(x));
        CHECK(va_x86_observe_operand(&v,VA_INTEL_13900P,8,&prior,NULL,NULL,NULL,&x)==VA_OK);
        CHECK(x.carry_operand_mask==128 && x.overflow_operand_mask==128 &&
              !x.overflow_carry && !x.reserved && x.result.flags.cleared==16);
        CHECK(va_x86_observe_operand(&v,VA_INTEL_13900P,8,&prior,NULL,NULL,&original,&x)==VA_OK);
        CHECK(!x.carry_operand_mask && !x.overflow_operand_mask && x.result.flags.set==0x801);
        CHECK(va_x86_observe_operand(&v,VA_INTEL_13900P,9,NULL,NULL,NULL,NULL,&x)==VA_OK);
        CHECK(!x.carry_operand_mask && x.result.flags.cleared==17);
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

        const uint8_t add[]={0xf0,0x48,0x83,0x05,0,0,0,0,1};
        const uint8_t relocated[]={0xf0,0x67,0x48,0x83,0x05,0xff,0xff,0xff,0xff,1};
        uint8_t moved[sizeof(relocated)];
        va_cursor start={0};
        CHECK(va_step(p,add,sizeof(add),1,&start,&v,&n)==VA_OK);
        code.base=UINT64_C(1)<<60;
        CHECK(va_layout_ex(&code,1,&point,1,moved,sizeof(moved),&emitted,&relax)==VA_OK);
        CHECK(emitted.size==sizeof(moved) && memcmp(moved,relocated,sizeof(moved))==0);
        CHECK(relax.record_count==2 && fields[1].offset==5 && fields[1].len==4);
        CHECK(fields[1].target==9 && fields[1].address_bits==32);
    }
    static const uint8_t short_branch[]={0xeb,0};
    va_instruction j={0};
    va_cursor j_cursor={0};
    j.size=sizeof(j);
    CHECK(va_default(VA_X86,&p)==VA_OK);
    CHECK(va_step(p,short_branch,2,1,&j_cursor,&j,&n)==VA_OK);
    va_item s[2]={{0}};
    s[0].kind=VA_REFERENCE; s[0].instruction=&j; s[0].label=12;
    s[1].kind=VA_BIND;s[1].label=12;
    va_block b[]={{0x100,s,1},{0x200,s+1,1}};
    va_mapping map[2];
    va_result result;
    CHECK(va_layout(b,2,map,1,out,sizeof(out),&result)==VA_SCRATCH && result.mappings==2);
    CHECK(va_layout(b,2,map,2,out,sizeof(out),&result)==VA_OK && result.size==5);
    CHECK(map[0].widened && map[1].ip==0x200 && out[0]==0xe9 && out[1]==0xfb);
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
    CHECK(va_preset_at(VA_X86,0,NULL,&p)==VA_ARGUMENT);
    uint8_t ccmp[]={0x62,0xf4,0x94,0x04,0x39,0xd8};
    va_x86_condition conditional;
    CHECK(va_default(VA_X86,&p)==VA_OK);
    CHECK(va_step(p,ccmp,sizeof(ccmp),1,&c,&i,&n)==VA_OK);
    CHECK(va_x86_conditional(&i,0,&conditional)==VA_OK);
    CHECK(!conditional.taken && conditional.effects.set==64 && conditional.effects.reads==0);
    CHECK(va_x86_conditional(&i,64,&conditional)==VA_OK && conditional.taken);
    CHECK(conditional.effects.reads==3 && conditional.condition==4);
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
    uint8_t label[]={'i','t','e','m'};
    va_address_name names[]={{13,-4,{label,4}}, {14,0,{label,4}}};
    va_format_options style={sizeof(va_format_options),VA_DEFAULT,VA_NATIVE_RADIX,0,names,2};
    va_render_counts lengths={0};
    va_token spans[32];
    uint8_t jump_named[]={0xeb,11};
    va_cursor name_cursor={0};
    CHECK(va_step(p,jump_named,sizeof(jump_named),1,&name_cursor,&i,&n)==VA_OK);
    CHECK(va_render(&i,&style,out,sizeof(out),spans,32,&lengths)==VA_OK);
    CHECK(lengths.bytes==strlen("jmp item-4") && !memcmp(out,"jmp item-4",lengths.bytes));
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
    {
        const va_name move={(const uint8_t *)"MOV",3}, set={(const uint8_t *)"cset",4};
        va_instruction i={0};
        va_operand args[2]={0};
        i.size=sizeof(i);
        CHECK(parity_profile(VA_ARM,"a64",&p)==VA_OK);
        args[0].kind=VA_REG;
        args[0].value=1; /* W1 */
        args[1].kind=VA_SIGNED;
        args[1].value=UINT64_MAX; /* -1 */
        CHECK(va_arm_select(p,0x100,move,-1,args,2,&i)==VA_OK);
        args[1].kind=VA_IMM;
        CHECK(va_arm_select(p,0x104,move,-1,args,2,&i)==VA_RANGE &&
              i.origin.ip==0x100 && !i.bytes && !i.len &&
              va_encode(&i,0x100,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x01\x00\x80\x12",4));
        args[0].value=33; /* X1 */
        args[1].value=UINT64_C(0x00ff00ff00ff00ff);
        CHECK(va_arm_select(p,0,move,-1,args,2,&i)==VA_OK &&
              va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\xe1\x9f\x00\xb2",4));
        args[0].value=2; /* W2 */
        CHECK(va_arm_select(p,0,set,1,args,1,&i)==VA_OK &&
              va_arm_select(p,0,set,15,args,1,&i)==VA_OPERAND &&
              va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\xe2\x07\x9f\x1a",4));
    }
    {
        const va_name add={(const uint8_t *)"ADD",3}, movi={(const uint8_t *)"movi",4};
        va_operand args[3]={0};
        va_instruction made={0};
        made.size=sizeof(made);
        CHECK(parity_profile(VA_ARM,"a64",&p)==VA_OK);
        for (uint8_t k=0;k<3;++k)
            CHECK(va_arm_fp_register(VA_ARM_FP_V16B,k+1,&args[k])==VA_OK);
        CHECK(va_arm_select(p,0x100,add,-1,args,3,&made)==VA_OK);
        CHECK(va_arm_fp_register(VA_ARM_FP_V2S,1,&args[0])==VA_OK &&
              va_arm_select(p,0,add,-1,args,3,&made)==VA_OPERAND);
        args[1].kind=args[2].kind=VA_IMM;
        args[1].value=18;
        args[2].value=8;
        CHECK(va_arm_select(p,0,movi,-1,args,3,&made)==VA_CONTEXT &&
              made.origin.ip==0x100 && !made.len && !made.bytes &&
              va_encode(&made,0x100,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x41\x84\x23\x4e",4));
        CHECK(va_arm_simd_make(p,0,0x0f00c400,args,3,&made)==VA_OK &&
              va_encode(&made,0,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x41\xc6\x00\x0f",4));
    }
    va_arm_vector arm_detail;
    {
        const va_name compare={(const uint8_t *)"FCCmp",5}, move={(const uint8_t *)"fmov",4};
        const va_name bad={NULL,1};
        va_instruction made={0};
        va_operand args[3]={0},constant={0};
        va_arm_fp_info info={0};
        va_arm_vector regs={0};
        made.size=sizeof(made);
        CHECK(sizeof(info)==52 && parity_profile(VA_ARM,"a64",&p)==VA_OK);
        CHECK(va_arm_fp_register(VA_ARM_FP_D,1,&args[0])==VA_OK &&
              va_arm_fp_register(VA_ARM_FP_D,2,&args[1])==VA_OK);
        args[2].kind=VA_IMM;
        args[2].value=10;
        CHECK(va_arm_fp_assemble(p,0x100,compare,0,args,3,&made)==VA_OK &&
              made.origin.ip==0x100 && !made.len && !made.bytes &&
              va_encode(&made,0x100,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x2a\x04\x62\x1e",4));
        CHECK(va_arm_select(p,0x100,compare,0,args,3,&made)==VA_OK &&
              va_arm_select(p,0x104,compare,-1,args,3,&made)==VA_OPERAND &&
              made.origin.ip==0x100 && !made.len && !made.bytes &&
              va_encode(&made,0x100,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x2a\x04\x62\x1e",4));
        va_arm_fp_status fpstate={0};
        CHECK(sizeof(fpstate)==16 &&
              va_arm_fp_status_query(&made,VA_ARM_NZCV_UNKNOWN,&fpstate)==VA_OK &&
              fpstate.available && !fpstate.options && fpstate.fpcr_read==VA_ARM_FPCR_CONDITIONAL &&
              fpstate.fpsr_may_set==(VA_ARM_FPSR_IOC|VA_ARM_FPSR_IDC) &&
              fpstate.merge_operand==UINT8_MAX && !fpstate.reserved[3]);
        CHECK(va_arm_fp_status_query(&made,0,&fpstate)==VA_OK &&
              fpstate.fpcr_read==VA_ARM_FPCR_NONE && !fpstate.fpsr_may_set);
        CHECK(va_arm_fp_status_query(&made,4,&fpstate)==VA_OK &&
              fpstate.fpcr_read==VA_ARM_FPCR_ALWAYS &&
              fpstate.fpsr_may_set==(VA_ARM_FPSR_IOC|VA_ARM_FPSR_IDC));
        CHECK(va_arm_fp_status_query(&made,16,&fpstate)==VA_RANGE &&
              va_arm_fp_status_query(&made,-2,&fpstate)==VA_RANGE &&
              va_arm_fp_status_query(NULL,4,&fpstate)==VA_ARGUMENT &&
              va_arm_fp_status_query(&made,4,NULL)==VA_ARGUMENT &&
              fpstate.fpcr_read==VA_ARM_FPCR_ALWAYS);
        CHECK(va_arm_fp_query(&made,VA_ARM_NZCV_UNKNOWN,&info)==VA_OK &&
              info.condition==0 && !info.condition_known && !info.reserved &&
              info.registers.vector_read==6 && info.effects.reads==3 && info.effects.written==15);
        CHECK(va_arm_fp_query(&made,4,&info)==VA_OK && info.condition_known &&
              info.condition_passed && info.registers.vector_read==6 && info.effects.read==4);
        CHECK(va_arm_fp_query(&made,0,&info)==VA_OK && info.condition_known &&
              !info.condition_passed && !info.registers.vector_read && !info.effects.reads &&
              !info.effects.written && info.effects.set==10 && info.effects.cleared==5);
        CHECK(va_arm_fp_query(&made,16,&info)==VA_RANGE && info.effects.set==10 &&
              va_arm_fp_query(&made,-2,&info)==VA_RANGE && info.effects.set==10);
        CHECK(va_arm_fp_query(NULL,0,&info)==VA_ARGUMENT &&
              va_arm_fp_query(&made,0,NULL)==VA_ARGUMENT);
        CHECK(va_arm_fp_assemble(p,0,compare,-1,args,3,&made)==VA_OPERAND &&
              va_arm_fp_assemble(p,0,compare,16,args,3,&made)==VA_OPERAND &&
              va_arm_fp_assemble(p,0,bad,0,args,3,&made)==VA_ARGUMENT &&
              va_arm_fp_assemble(p,0,compare,0,NULL,3,&made)==VA_ARGUMENT &&
              va_arm_fp_assemble(p,0,compare,0,args,SIZE_MAX,&made)==VA_OPERAND &&
              made.origin.ip==0x100);
        made.operands[1]=args[0];
        CHECK(va_arm_fp_query(&made,4,&info)==VA_OK && info.registers.vector_read==2 &&
              va_arm_vector_effects(&made,&regs)==VA_OK && regs.vector_read==2);
        CHECK(va_arm_fp_constant(VA_ARM_FP_H,1.5,&constant)==VA_OK &&
              constant.kind==VA_IMM && constant.value==0x3e00);
        CHECK(va_arm_fp_constant(VA_ARM_FP_D,0,&constant)==VA_RANGE &&
              va_arm_fp_constant(VA_ARM_FP_V2D,1,&constant)==VA_OPERAND && constant.value==0x3e00);
        CHECK(va_arm_fp_constant(VA_ARM_FP_S,-2.0,&args[1])==VA_OK &&
              va_arm_fp_register(VA_ARM_FP_S,5,&args[0])==VA_OK &&
              va_arm_fp_assemble(p,0,move,-1,args,2,&made)==VA_OK &&
              va_encode(&made,0,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x05\x10\x30\x1e",4));
        CHECK(va_arm_fp_query(&made,0,&info)==VA_OK && info.condition==UINT8_MAX &&
              !info.condition_known && !info.registers.vector_read && info.registers.vector_written==32);
        const uint8_t half[]={3,0x10,0xef,0x1e};
        va_cursor at={0};
        CHECK(va_step(p,half,4,1,&at,&made,&n)==VA_OK && !made.available &&
              va_arm_fp_query(&made,VA_ARM_NZCV_UNKNOWN,&info)==VA_OK &&
              info.registers.vector_written==8 && va_encode(&made,0,out,sizeof(out),&n)==VA_PROFILE);
        made.size=0;
        CHECK(va_arm_fp_assemble(p,0,move,-1,args,2,&made)==VA_ARGUMENT &&
              va_arm_fp_query(&made,0,&info)==VA_ARGUMENT && !made.size);
    }
    {
        const uint8_t rdm[]={0x20,0xd8,0xa2,0x6f};
        const uint8_t nop[]={0x1f,0x20,3,0xd5};
        va_cursor at={0};
        va_instruction made={0};
        va_arm_saturation sat={0};
        va_operand args[4]={{0}};
        va_profile base;
        made.size=sizeof(made);
        CHECK(va_default(VA_ARM,&base)==VA_OK);
        CHECK(sizeof(sat)==40 && offsetof(va_arm_saturation,fpsr_may_set)==24 &&
              VA_ARM_FPSR_QC==(UINT32_C(1)<<27));
        CHECK(va_step(base,rdm,4,1,&at,&made,&n)==VA_OK && !made.available &&
              va_arm_saturation_query(&made,&sat)==VA_OK && !sat.available && sat.options &&
              sat.fpsr_may_set==VA_ARM_FPSR_QC && sat.indexed_lane==3 && sat.accumulator);
        CHECK(va_arm_saturation_make(base,0,made.code,made.operands,4,&i)==VA_PROFILE);
        CHECK(va_step(base,nop,4,1,&at,&made,&n)==VA_OK &&
              va_arm_saturation_query(&made,&sat)==VA_UNSUPPORTED && sat.indexed_lane==3);
        CHECK(va_arm_fp_register(VA_ARM_FP_V4S,0,&args[0])==VA_OK &&
              va_arm_fp_register(VA_ARM_FP_V8H,1,&args[1])==VA_OK &&
              va_arm_fp_register(VA_ARM_FP_V8H,2,&args[2])==VA_OK);
        args[3].kind=VA_IMM;
        args[3].value=7;
        CHECK(va_arm_saturation_make(base,4,0x4f403000,args,4,&made)==VA_OK &&
              !made.len && va_arm_saturation_query(&made,&sat)==VA_OK &&
              sat.available && !sat.options && sat.lanes==4 && sat.source_bits==16 &&
              sat.result_bits==32 && sat.source_start==4 && !sat.result_start &&
              sat.indexed_lane==7 && sat.accumulator && sat.registers.vector_read==7 &&
              sat.registers.vector_written==1 && !sat.reserved &&
              va_encode(&made,4,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x20\x38\x72\x4f",4));
        args[3].value=8;
        CHECK(va_arm_saturation_make(base,0,made.code,args,4,&made)==VA_RANGE &&
              va_arm_saturation_make(base,0,0x4e205400,args,3,&made)==VA_UNSUPPORTED &&
              va_arm_saturation_make(base,0,made.code,NULL,4,&made)==VA_ARGUMENT &&
              va_arm_saturation_make(base,0,made.code,args,SIZE_MAX,&made)==VA_OPERAND &&
              made.origin.ip==4 && made.operands[3].value==7);
        made.operands[3].value=8;
        CHECK(va_arm_saturation_query(&made,&sat)==VA_RANGE &&
              va_arm_saturation_query(NULL,&sat)==VA_ARGUMENT &&
              va_arm_saturation_query(&made,NULL)==VA_ARGUMENT && sat.indexed_lane==7);
        made.size=0;
        CHECK(va_arm_saturation_query(&made,&sat)==VA_ARGUMENT &&
              va_arm_saturation_make(base,0,made.code,args,4,&made)==VA_ARGUMENT);
    }
    {
        const uint8_t convert[]={0x20,0x78,0xe1,0x2e};
        const uint8_t matrix[]={0x20,0xec,0xc2,0x4e};
        const uint8_t nop[]={0x1f,0x20,3,0xd5};
        va_profile base;
        va_cursor at={0};
        va_instruction item={0},built={0};
        va_arm_fp_controls controls={0};
        item.size=built.size=sizeof(item);
        CHECK(va_default(VA_ARM,&base)==VA_OK);
        CHECK(sizeof(controls)==32 && offsetof(va_arm_fp_controls,fpmr_read)==16 &&
              offsetof(va_arm_fp_controls,available)==24);
        CHECK(va_step(base,convert,4,1,&at,&item,&n)==VA_OK &&
              va_arm_fp_controls_query(&item,VA_ARM_NZCV_UNKNOWN,&controls)==VA_OK &&
              !controls.available && controls.options && !controls.extensions &&
              controls.fpcr_read==VA_ARM_FPCR_ALWAYS && controls.fpsr_known &&
              controls.fpsr_may_set==VA_ARM_FPSR_IOC && controls.merge_operand==UINT8_MAX &&
              controls.fpmr_read==(VA_ARM_FPMR_F8S2|VA_ARM_FPMR_LSCALE2));
        base.options|=controls.options;
        CHECK(va_arm_simd_make(base,0,item.code,item.operands,2,&built)==VA_OK &&
              va_arm_fp_controls_query(&built,0,&controls)==VA_OK && controls.available &&
              !controls.reserved[2]);
        CHECK(va_arm_fp_controls_query(&built,16,&controls)==VA_RANGE &&
              va_arm_fp_controls_query(&built,-2,&controls)==VA_RANGE &&
              va_arm_fp_controls_query(NULL,0,&controls)==VA_ARGUMENT &&
              va_arm_fp_controls_query(&built,0,NULL)==VA_ARGUMENT && controls.available);
        CHECK(va_step(base,matrix,4,1,&at,&item,&n)==VA_OK &&
              va_arm_fp_controls_query(&item,0,&controls)==VA_OK &&
              !controls.available && !controls.options && controls.extensions &&
              controls.fpsr_known && !controls.fpmr_read &&
              controls.fpsr_may_set==(VA_ARM_FPSR_IOC|VA_ARM_FPSR_OFC|VA_ARM_FPSR_UFC|VA_ARM_FPSR_IXC));
        base.extensions|=controls.extensions;
        CHECK(va_arm_simd_make(base,0,item.code,item.operands,3,&built)==VA_OK &&
              va_arm_fp_controls_query(&built,0,&controls)==VA_OK && controls.available &&
              controls.fpsr_known && controls.fpsr_may_set==0x1d && controls.extensions);
        CHECK(va_step(base,nop,4,1,&at,&item,&n)==VA_OK &&
              va_arm_fp_controls_query(&item,0,&controls)==VA_UNSUPPORTED && controls.extensions);
    }
    {
        const uint8_t dot[]={0x20,0xf0,0x62,0x0f};
        const uint8_t complex_op[]={0x20,0x78,0x82,0x6f};
        va_cursor at={0};
        va_instruction made={0},built={0};
        va_arm_fp_bf16 bf={0};
        va_arm_fp_complex fc={0};
        va_profile base;
        made.size=built.size=sizeof(made);
        CHECK(va_default(VA_ARM,&base)==VA_OK);
        CHECK(sizeof(bf)==48 && sizeof(fc)==64 && sizeof(va_arm_fp_lane_inputs)==3 &&
              offsetof(va_arm_fp_bf16,inputs)==36 && offsetof(va_arm_fp_complex,inputs)==40);
        CHECK(va_step(base,dot,4,1,&at,&made,&n)==VA_OK && !made.available &&
              va_arm_fp_bf16_query(&made,&bf)==VA_OK && !bf.status.available &&
              bf.status.options && !bf.status.fpsr_may_set && bf.operation==VA_ARM_BF16_DOT &&
              bf.result_lanes==2 && bf.indexed_lane==1 && bf.registers.vector_read==7 &&
              bf.inputs[0].vd==1 && bf.inputs[0].vn==3 && bf.inputs[0].vm==12 &&
              bf.inputs[1].vn==12 && bf.inputs[1].vm==12 && !bf.inputs[2].vd && !bf.reserved);
        CHECK(va_arm_fp_complex_query(&made,&fc)==VA_UNSUPPORTED &&
              va_arm_simd_make(base,0,made.code,made.operands,4,&built)==VA_PROFILE);
        CHECK(va_step(base,complex_op,4,1,&at,&made,&n)==VA_OK &&
              va_arm_fp_complex_query(&made,&fc)==VA_OK && !fc.status.available &&
              fc.status.options && fc.status.fpsr_may_set==157 && fc.accumulator &&
              fc.rotation==270 && fc.indexed_lane==1 && fc.result_lanes==4 &&
              fc.inputs[3].vd==8 && fc.inputs[3].vn==8 && fc.inputs[3].vm==4 &&
              !fc.inputs[4].vd && !fc.reserved[1] &&
              va_arm_fp_bf16_query(&made,&bf)==VA_UNSUPPORTED && bf.indexed_lane==1);
        base.options|=fc.status.options;
        CHECK(va_arm_simd_make(base,0,made.code,made.operands,5,&built)==VA_OK &&
              va_arm_fp_complex_query(&built,&fc)==VA_OK && fc.status.available);
        built.operands[4].value=45;
        CHECK(va_arm_fp_complex_query(&built,&fc)==VA_RANGE && fc.rotation==270 &&
              va_arm_fp_complex_query(NULL,&fc)==VA_ARGUMENT &&
              va_arm_fp_complex_query(&built,NULL)==VA_ARGUMENT &&
              va_arm_fp_bf16_query(NULL,&bf)==VA_ARGUMENT &&
              va_arm_fp_bf16_query(&built,NULL)==VA_ARGUMENT);
    }
    {
        const uint8_t product[]={0x20,0x18,0x32,0x5f};
        const uint8_t convert[]={0x20,0x68,0x61,0x7e};
        va_cursor at={0};
        va_instruction made={0};
        va_arm_fp_arithmetic fp={0};
        va_operand args[3]={{0}};
        va_profile base;
        made.size=sizeof(made);
        CHECK(va_default(VA_ARM,&base)==VA_OK);
        CHECK(sizeof(fp)==40 && offsetof(va_arm_fp_arithmetic,layout)==32);
        CHECK(va_step(base,product,4,1,&at,&made,&n)==VA_OK && !made.available &&
              va_arm_fp_arithmetic_query(&made,&fp)==VA_OK && !fp.status.available &&
              fp.status.options && fp.status.fpsr_may_set==29 && fp.accumulator &&
              fp.status.merge_operand==0 && fp.indexed_lane==7 && fp.registers.vector_read==7);
        CHECK(va_step(base,convert,4,1,&at,&made,&n)==VA_OK &&
              va_arm_fp_arithmetic_query(&made,&fp)==VA_UNSUPPORTED && fp.indexed_lane==7);
        CHECK(va_arm_fp_register(VA_ARM_FP_S,0,&args[0])==VA_OK &&
              va_arm_fp_register(VA_ARM_FP_S,1,&args[1])==VA_OK &&
              va_arm_fp_register(VA_ARM_FP_S,2,&args[2])==VA_OK);
        CHECK(va_arm_simd_make(base,0,0x5e20e400,args,3,&made)==VA_OK &&
              !made.len && va_arm_fp_arithmetic_query(&made,&fp)==VA_OK &&
              fp.status.available && !fp.status.options && fp.status.fpcr_read==VA_ARM_FPCR_ALWAYS &&
              fp.status.merge_operand==2 && fp.layout==VA_ARM_FP_ELEMENTWISE &&
              fp.source_lanes==1 && fp.result_lanes==1 && fp.element_bits==32 &&
              fp.registers.vector_read==6 && fp.registers.vector_written==1 &&
              !fp.accumulator && !fp.compare_zero && fp.indexed_lane==UINT8_MAX && !fp.reserved);
        CHECK(va_arm_fp_register(VA_ARM_FP_D,2,&made.operands[2])==VA_OK &&
              va_arm_fp_arithmetic_query(&made,&fp)==VA_OPERAND &&
              va_arm_fp_arithmetic_query(NULL,&fp)==VA_ARGUMENT &&
              va_arm_fp_arithmetic_query(&made,NULL)==VA_ARGUMENT && fp.status.merge_operand==2);
        made.size=0;
        CHECK(va_arm_fp_arithmetic_query(&made,&fp)==VA_ARGUMENT);
    }
    {
        const uint8_t product[]={0x20,0xc8,0xb2,0x6f};
        const uint8_t nop[]={0x1f,0x20,3,0xd5};
        va_cursor at={0};
        va_instruction made={0};
        va_arm_fp_conversion fp={0};
        va_operand args[2]={{0}};
        va_profile base;
        made.size=sizeof(made);
        CHECK(va_default(VA_ARM,&base)==VA_OK);
        CHECK(sizeof(fp)==48 && offsetof(va_arm_fp_conversion,rounding)==32);
        CHECK(va_step(base,product,4,1,&at,&made,&n)==VA_OK && !made.available &&
              va_arm_fp_conversion_query(&made,&fp)==VA_OK && !fp.status.available &&
              fp.status.options && fp.status.fpsr_may_set==157 && fp.accumulator &&
              fp.source_start==4 && fp.indexed_lane==7 && fp.registers.vector_read==7);
        CHECK(va_arm_fp_conversion_make(base,0,made.code,made.operands,4,&i)==VA_PROFILE);
        CHECK(va_step(base,nop,4,1,&at,&made,&n)==VA_OK &&
              va_arm_fp_conversion_query(&made,&fp)==VA_UNSUPPORTED && fp.indexed_lane==7);
        CHECK(va_arm_fp_register(VA_ARM_FP_S,0,&args[0])==VA_OK &&
              va_arm_fp_register(VA_ARM_FP_D,1,&args[1])==VA_OK);
        CHECK(va_arm_fp_conversion_make(base,4,0x7e616800,args,2,&made)==VA_OK &&
              !made.len && va_arm_fp_conversion_query(&made,&fp)==VA_OK &&
              fp.status.available && !fp.status.options && fp.status.fpcr_read==VA_ARM_FPCR_ALWAYS &&
              fp.status.merge_operand==0 && fp.rounding==VA_ARM_FP_ROUND_ODD &&
              fp.lanes==1 && fp.source_bits==64 && fp.result_bits==32 && !fp.accumulator &&
              fp.registers.vector_read==2 && fp.registers.vector_written==1 &&
              !fp.scale && !fp.integer_limit && fp.indexed_lane==UINT8_MAX && !fp.reserved[5] &&
              va_encode(&made,4,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x20\x68\x61\x7e",4));
        CHECK(va_arm_fp_conversion_make(base,0,made.code,args,1,&made)==VA_OPERAND &&
              va_arm_fp_conversion_make(base,0,0x4e220c00,args,2,&made)==VA_UNSUPPORTED &&
              va_arm_fp_conversion_make(base,0,made.code,NULL,2,&made)==VA_ARGUMENT &&
              va_arm_fp_conversion_make(base,0,made.code,args,SIZE_MAX,&made)==VA_OPERAND &&
              made.origin.ip==4 && made.code==0x7e616800);
        made.operands[1]=args[0];
        CHECK(va_arm_fp_conversion_query(&made,&fp)==VA_OPERAND &&
              va_arm_fp_conversion_query(NULL,&fp)==VA_ARGUMENT &&
              va_arm_fp_conversion_query(&made,NULL)==VA_ARGUMENT &&
              fp.rounding==VA_ARM_FP_ROUND_ODD);
        made.size=0;
        CHECK(va_arm_fp_conversion_query(&made,&fp)==VA_ARGUMENT &&
              va_arm_fp_conversion_make(base,0,made.code,args,2,&made)==VA_ARGUMENT);
    }
    {
        va_profile base,crypto;
        va_instruction made={0};
        va_operand args[3]={{0}};
        va_arm_vector masks={0};
        va_arm_load_info info={0};
        made.size=sizeof(made);
        CHECK(va_default(VA_ARM,&base)==VA_OK &&
              parity_profile(VA_ARM,"a64-crypto",&crypto)==VA_OK);
        CHECK(va_arm_fp_register(VA_ARM_FP_V4S,0,&args[0])==VA_OK &&
              va_arm_fp_register(VA_ARM_FP_V4S,1,&args[1])==VA_OK &&
              va_arm_fp_register(VA_ARM_FP_V4S,2,&args[2])==VA_OK &&
              va_arm_simd_make(base,8,0x4ea08400,args,3,&made)==VA_OK &&
              made.origin.ip==8 && made.advance==4 && !made.bytes && !made.len &&
              va_arm_vector_effects(&made,&masks)==VA_OK &&
              masks.vector_read==6 && masks.vector_written==1 &&
              va_encode(&made,8,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x20\x84\xa2\x4e",4));
        CHECK(va_arm_simd_make(base,8,made.code,args,2,&made)==VA_OPERAND &&
              va_arm_simd_make(base,8,made.code,NULL,3,&made)==VA_ARGUMENT &&
              va_arm_simd_make(base,8,made.code,args,SIZE_MAX,&made)==VA_OPERAND &&
              va_arm_crypto_make(crypto,8,made.code,args,3,&made)==VA_UNSUPPORTED &&
              made.origin.ip==8 && made.code==0x4ea08400);
        CHECK(va_arm_fp_register(VA_ARM_FP_Q,0,&args[0])==VA_OK);
        memset(&args[1],0,sizeof(args[1]));
        args[1].kind=VA_MEM; args[1].base=66; args[1].width=128;
        args[1].has_target=1; args[1].value=0x1010;
        CHECK(va_arm_simd_make(base,0x1000,0x9c000000,args,2,&made)==VA_OK &&
              va_arm_load_query(&made,&info)==VA_OK && info.read_bytes==16 &&
              va_encode(&made,0x1004,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x60\x00\x00\x9c",4));
        CHECK(va_arm_fp_register(VA_ARM_FP_V8B,0,&args[0])==VA_OK);
        memset(&args[1],0,sizeof(args[1]));
        args[1].kind=VA_REG; args[1].value=1;
        CHECK(va_arm_simd_make(base,0,0x0e010c00,args,2,&made)==VA_OK &&
              !made.modifiers && va_arm_vector_effects(&made,&masks)==VA_OK);
        made.modifiers=UINT64_C(2)<<32;
        CHECK(va_arm_vector_effects(&made,&masks)==VA_OPERAND);
        for (size_t j=0;j<3;j++) {
            memset(&args[j],0,sizeof(args[j]));
            args[j].kind=VA_REG; args[j].value=j;
        }
        CHECK(va_arm_crypto_make(crypto,0,0x1ac04800,args,3,&made)==VA_OK &&
              va_arm_vector_effects(&made,&masks)==VA_UNSUPPORTED &&
              va_encode(&made,0,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x20\x48\xc2\x1a",4));
        CHECK(va_arm_crypto_make(base,0,made.code,args,3,&made)==VA_PROFILE &&
              va_arm_crypto_make(crypto,0,0x1ac24820,args,3,&made)==VA_UNSUPPORTED &&
              va_arm_crypto_make(crypto,0,made.code,NULL,1,&made)==VA_ARGUMENT &&
              va_arm_crypto_make(crypto,0,made.code,args,3,NULL)==VA_ARGUMENT &&
              made.code==0x1ac04800);
        made.size=0;
        CHECK(va_arm_crypto_make(crypto,0,made.code,args,3,&made)==VA_ARGUMENT &&
              va_arm_simd_make(base,0,made.code,args,3,&made)==VA_ARGUMENT);
    }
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
            CHECK(va_arm_mixed_from_code(f.code,&check)==VA_OK && check.options==f.options);
            p.options=f.options;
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
        p.options=f.options;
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
    va_effects path;
    uint8_t cfmov[]={0x62,0xec,0xe4,0x14,0x44,0x14,0x24};
    va_cursor cf_cursor={0};
    CHECK(va_default(VA_X86,&p)==VA_OK);
    CHECK(va_step(p,cfmov,sizeof(cfmov),1,&cf_cursor,&i,&n)==VA_OK);
    CHECK(va_x86_conditional_move(&i,0,&path)==VA_OK && path.reads==2 && path.writes==1);
    CHECK(va_x86_conditional_move(&i,64,&path)==VA_OK && path.reads==4 && path.writes==1);
    {
        va_x86_processor cpu={0};
        va_x86_diagnostics diagnostic={0};
        uint8_t sample[]={0xf0,0x0f,0x0d,8,0xf4};
        va_cursor at={0};
        size_t models=0;
        while (va_x86_processor_at(models,&cpu)==VA_OK) {
            va_x86_processor legacy={0};
            CHECK(cpu.profile.target==VA_X86 && cpu.profile.mode==64 && cpu.name.len);
            CHECK(cpu.profile.extensions && cpu.profile.extensions_1);
            CHECK(va_x86_processor_at_mode(models,16,&legacy)==VA_OK);
            CHECK(legacy.profile.mode==16 && legacy.flags==cpu.flags &&
                  legacy.profile.options==cpu.profile.options &&
                  legacy.profile.extensions!=cpu.profile.extensions &&
                  legacy.profile.extensions_1==cpu.profile.extensions_1);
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
            va_profile generic={0};
            CHECK(va_default(VA_X86,&generic)==VA_OK);
            CHECK(va_step(generic,rsm,sizeof rsm,1,&pos,&i,&n)==VA_OK && i.available);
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
        p.extensions|=f.extensions;
        CHECK(va_arm_mops_sequence(p,0x1000,f.code,regs,triplet)==VA_OK && !triplet[0].len);
        {
            const va_name branch={(const uint8_t *)"B",1};
            va_operand target={0};
            va_item list[4]={{0}};
            va_block block={0x2000,list,4};
            va_result result={0};
            va_mapping mapping[4]={{0}};
            uint8_t data[16]={0xaa};
            for (size_t j=0;j<3;++j) list[j].instruction=&triplet[j];
            target.kind=VA_TARGET; target.value=0x2004;
            CHECK(va_arm_select(p,0x200c,branch,-1,&target,1,&i)==VA_OK);
            list[3].instruction=&i;
            mapping[0].ip=0x44;
            CHECK(va_layout(&block,1,mapping,4,data,sizeof(data),&result)==VA_CONTEXT);
            CHECK(result.statement==3 && mapping[0].ip==0x44 && data[0]==0xaa);
            i.operands[0].value=0x2000;
            CHECK(va_layout(&block,1,mapping,4,data,sizeof(data),&result)==VA_OK);
            CHECK(result.size==16 && !memcmp(data,raw,12) && mapping[2].group_index==2);
        }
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
        va_arm_mte_resolved_address transfer={0};
        va_operand args[3]={{0}};
        va_cursor at={0};
        const uint8_t raw[]={0xe0,0x07,0x81,0x69};
        CHECK(va_default(VA_ARM,&p)==VA_OK);
        CHECK(va_step(p,raw,sizeof(raw),1,&at,&i,&n)==VA_OK && !i.available);
        CHECK(va_arm_mte_query(&i,&info)==VA_OK && info.form.operation==VA_ARM_MTE_STGP &&
              info.form.address==VA_ARM_MTE_PRE_INDEX && info.form.options &&
              info.gpr_read==0x80000003 && info.gpr_written==0x80000000 &&
              info.tags==VA_ARM_MTE_TAG_STORE_ADDRESS && info.block==VA_ARM_MTE_BLOCK_ONE &&
              info.data_write==VA_ARM_MTE_DATA_PAIR && info.granules==1 && info.written_bytes==16);
        CHECK(va_arm_mte_resolve(&i,0,NULL,&transfer)==VA_PROFILE);
        CHECK(va_arm_mte_select(VA_ARM_MTE_STGP,VA_ARM_MTE_PRE_INDEX,&f)==VA_OK &&
              f.code==i.code && f.options==info.form.options);
        CHECK(va_arm_mte_from_code(i.code,&f)==VA_OK && f.operation==VA_ARM_MTE_STGP);
        args[0].kind=args[1].kind=VA_REG;
        args[0].value=32;
        args[1].value=33;
        CHECK(va_arm_mte_memory(f.code,64,32,&args[2])==VA_OK && args[2].width==64);
        CHECK(va_arm_mte_memory(f.code,64,31,&args[2])==VA_ALIGNMENT && args[2].displacement==32);
        CHECK(va_arm_mte_make(p,0,f.code,args,3,&i)==VA_PROFILE && i.len==4);
        p.options|=f.options;
        CHECK(va_arm_mte_make(p,0,f.code,args,3,&i)==VA_OK && !i.len);
        CHECK(va_arm_mte_resolve(&i,0x1000,NULL,&transfer)==VA_OK &&
              transfer.address==0x1020 && transfer.writeback_reg==64 &&
              transfer.writeback==0x1020 && transfer.granules==1 && transfer.written_bytes==16);
        CHECK(va_arm_mte_resolve(&i,7,NULL,&transfer)==VA_ALIGNMENT && transfer.address==0x1020);
        CHECK(va_arm_mte_resolve(&i,0,NULL,NULL)==VA_ARGUMENT);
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
        va_name err_name={(const uint8_t *)"E_LSU_ERR_STS",13};
        CHECK(va_arm_system_register_named(p,1,err_name,&name)==VA_OK &&
              name.id==0xdf90 && name.name.len==13 && !memcmp(name.name.data,"e_lsu_err_sts",13));
        CHECK(va_arm_system_register_named(p,0,err_name,&name)==VA_OPERAND &&
              name.id==0xdf90 && name.name.len==13);
        CHECK(va_arm_system_register_for(p,name.id,0,&name)==VA_OK && !name.name.len);
        CHECK(va_arm_system_register_for(p,0xdfc0,0,&name)==VA_OK && name.name.len==11 &&
              !memcmp(name.name.data,"l2c_err_sts",11));
        CHECK(va_step(p,load,sizeof(load),1,&at,&i,&n)==VA_OK);
        CHECK(va_arm_amx_effects(&i,&effect)==VA_OK && effect.writes==VA_AMX_X &&
              effect.memory==VA_AMX_LOAD);
        CHECK(va_arm_amx_transfer(&i,0x1000,&transfer)==VA_OK && transfer.bytes==64 &&
              transfer.address==0x1000 && transfer.bank==VA_AMX_X);
        va_instruction detached={0};
        detached.size=sizeof(detached);
        CHECK(!va_exact(&i,&detached) && !detached.bytes &&
              !va_arm_amx_effects(&detached,&effect) && effect.writes==VA_AMX_X);
        detached.operands[0].value=63;
        CHECK(!va_arm_amx_transfer(&detached,0x1000,&transfer) && !transfer.address);
        detached.operands[0].value=64;
        CHECK(va_arm_amx_effects(&detached,&effect)==VA_OPERAND && effect.writes==VA_AMX_X);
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
                  by_code.options==form.options && by_code.arity==form.arity);
            CHECK(va_arm_pauth_named(form.name,form.writeback,&by_code)==VA_OK &&
                  by_code.code==form.code);
            CHECK(va_arm_pauth_example(form.code,&i)==VA_OK && !i.len && i.available);
            CHECK(va_arm_pauth_query(&i,&info)==VA_OK && info.options==form.options);
            CHECK(va_encode(&i,i.origin.ip,out,sizeof(out),&n)==VA_OK && n==4);
        }
        CHECK(va_arm_pauth_at(k,&form)==VA_END && va_arm_pauth_at(0,NULL)==VA_ARGUMENT);
        CHECK(va_arm_pauth_from_code(0,&form)==VA_UNSUPPORTED);
        CHECK(va_arm_pauth_named(label,2,&form)==VA_OPERAND);
        CHECK(va_arm_pauth_named(label,0,&form)==VA_OK && form.arity==1 && form.has_label &&
              form.options==(UINT64_C(1)<<63));
        target.kind=VA_TARGET;
        target.value=0x1000;
        CHECK(va_arm_pauth_make(p,0x1004,form.code,&target,1,&i)==VA_PROFILE);
        p.options=form.options;
        CHECK(va_arm_pauth_make(p,0x1004,form.code,&target,1,&i)==VA_OK);
        CHECK(va_arm_pauth_query(&i,&info)==VA_OK && info.pc_read &&
              info.gpr_read==UINT32_C(0xc0000000) && !info.gpr_written);
        CHECK(va_encode(&i,0x1008,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x5f\x00\x00\x55",4));
        CHECK(va_arm_pauth_make(p,0xffc,form.code,&target,1,&i)==VA_RANGE && i.origin.ip==0x1004);
        CHECK(va_arm_pauth_make(p,0,form.code,NULL,1,&i)==VA_ARGUMENT);
        {
            const uint8_t words[][4]={{0,0,0xe0,0xad},{0,0x0c,0x20,0xf8}};
            va_arm_load_info access;
            va_arm_vector vectors;
            for (k=0;k<2;++k) {
                va_cursor at={0};
                CHECK(va_step(p,words[k],4,1,&at,&i,&n)==VA_OK && !i.available &&
                      i.len==4 && !memcmp(i.bytes,words[k],4));
                CHECK(va_arm_load_query(&i,&access)==VA_OK && access.constrained &&
                      access.gpr_read==1 && access.gpr_written==1 &&
                      access.read_bytes==(k?8:32) && !access.written_bytes);
                if (k) {
                    CHECK(va_arm_pauth_query(&i,&info)==VA_OK && info.read_bytes==8);
                } else {
                    CHECK(va_arm_vector_effects(&i,&vectors)==VA_OK && vectors.vector_written==1);
                }
                CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_PROFILE && !n);
                i.available=1;
                CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OPERAND && !n);
            }
        }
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
        CHECK(branch.compare_bits==64 && branch.options && !branch.uses_condition);
        p.options|=branch.options;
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
        CHECK(!f.conditional && !f.options && f.name.len==3 && !memcmp(f.name.data,"udf",3));
        imm.kind=VA_IMM;
        imm.value=0x4567;
        CHECK(va_arm_integer_make(p,0,0,-1,&imm,1,&i)==VA_OK && !i.len);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x67\x45\x00\x00",4));
        CHECK(va_arm_integer_make(p,0,0,0,&imm,1,&i)==VA_OPERAND);
        {
            const va_name add={(const uint8_t *)"AdD",3}, branch_name={(const uint8_t *)"B",1};
            const va_name invalid_utf8={(const uint8_t *)"\xff",1}, bad_name={NULL,1};
            va_operand op[5]={{0}};
            op[0].kind=VA_REG; op[0].value=32;
            op[1].kind=VA_REG; op[1].value=33;
            op[2].kind=VA_IMM; op[2].value=4096;
            CHECK(va_arm_select(p,0x1000,add,-1,op,3,&i)==VA_OK);
            CHECK(!i.len && i.origin.ip==0x1000 && i.operands[3].value==12);
            CHECK(va_encode(&i,0x1000,out,sizeof(out),&n)==VA_OK && n==4 &&
                  !memcmp(out,"\x20\x04\x40\x91",4));
            op[2].value=4097;
            CHECK(va_arm_select(p,0,add,-1,op,3,&i)==VA_RANGE);
            CHECK(va_arm_select(p,0,add,-1,op,6,&i)==VA_OPERAND);
            CHECK(va_arm_select(p,0,add,-2,op,3,&i)==VA_OPERAND);
            CHECK(va_arm_select(p,0,bad_name,-1,op,3,&i)==VA_ARGUMENT);
            CHECK(va_arm_select(p,0,invalid_utf8,-1,op,3,&i)==VA_OPERAND);
            CHECK(va_arm_select(p,0,add,-1,NULL,3,&i)==VA_ARGUMENT);
            CHECK(va_arm_select(p,0,add,-1,op,3,NULL)==VA_ARGUMENT);
            op[0].value=0; op[1].value=1;
            op[2].kind=VA_REG; op[2].value=2;
            op[3].kind=VA_IMM; op[4].kind=VA_IMM;
            CHECK(va_arm_select(p,0,add,-1,op,5,&i)==VA_CONTEXT);
            CHECK(i.code==0x91000000 && i.origin.ip==0x1000 && i.operands[3].value==12);
            op[0].kind=VA_TARGET; op[0].value=0x1000;
            CHECK(va_arm_select(p,0x1004,branch_name,1,op,1,&i)==VA_OK);
            CHECK(va_encode(&i,0x1004,out,sizeof(out),&n)==VA_OK && n==4 &&
                  !memcmp(out,"\xe1\xff\xff\x54",4));
        }
        {
            const va_name ldr={(const uint8_t *)"Ldr",3};
            va_operand op[2]={{0}};
            op[0].kind=VA_REG; op[0].value=32;
            op[1].kind=VA_MEM; op[1].base=33; op[1].width=64; op[1].displacement=7;
            CHECK(va_arm_select(p,0,ldr,-1,op,2,&i)==VA_OK);
            CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 &&
                  !memcmp(out,"\x20\x70\x40\xf8",4));
            op[1].width=32;
            CHECK(va_arm_select(p,0,ldr,-1,op,2,&i)==VA_OPERAND);
            CHECK(i.operands[1].width==64 && i.operands[1].displacement==7);
            memset(&op[1],0,sizeof(op[1])); op[1].kind=VA_TARGET; op[1].value=12;
            CHECK(va_arm_select(p,0,ldr,-1,op,2,&i)==VA_OK);
            CHECK(i.operands[1].kind==VA_MEM && i.operands[1].has_target && i.operands[1].value==12);
            CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 &&
                  !memcmp(out,"\x60\x00\x00\x58",4));
        }
        {
            va_operand op[2]={{0}};
            op[0].kind=VA_REG;
            op[0].value=34; /* X2 */
            op[1].kind=VA_TARGET;
            op[1].value=0;
            CHECK(va_arm_integer_make(p,0x1ffc,0x90000000,-1,op,2,&i)==VA_OK && !i.len);
            CHECK(va_encode(&i,0x1ffc,out,sizeof(out),&n)==VA_OK && n==4 &&
                  !memcmp(out,"\xe2\xff\xff\xf0",4));
            op[1].value=1;
            CHECK(va_arm_integer_make(p,0,0x90000000,-1,op,2,&i)==VA_ALIGNMENT);
            CHECK(va_arm_integer_make(p,0,0x91000000,-1,op,2,&i)==VA_OPERAND);
            CHECK(i.code==0x90000000 && i.origin.ip==0x1ffc && i.operands[1].value==0);
            CHECK(va_arm_integer_make(p,0,0xd4000001,-1,&imm,1,&i)==VA_OK);
            CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK &&
                  !memcmp(out,"\xe1\xac\x08\xd4",4));
        }
        {
            const uint8_t cfinv[]={0x1f,0x41,0,0xd5};
            va_cursor pos={0};
            p.options=UINT64_C(1)<<43; /* FLAGM */
            CHECK(va_step(p,cfinv,4,1,&pos,&i,&n)==VA_OK && !i.available &&
                  i.code==0xd500401f && i.modifiers==VA_ARM_SYSTEM_SBZ &&
                  i.len==4 && !memcmp(i.bytes,cfinv,4));
            CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_PROFILE && !n);
            i.available=1;
            CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OPERAND && !n);
            CHECK(va_arm_integer_make(p,0,0xd500401f,-1,NULL,0,&i)==VA_OK);
            CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 &&
                  !memcmp(out,"\x1f\x40\x00\xd5",4));
            p.options=0;
        }
        {
            const uint8_t words[][4]={{0xff,0x3f,3,0xd5},{0x20,0,0x42,0x9b},{0x68,0x20,0x21,0x1e}};
            const uint64_t flags[]={VA_ARM_SYSTEM_SBZ,VA_ARM_INTEGER_SBO,VA_ARM_FP_SBZ};
            va_profile full=p;
            full.extensions=UINT64_C(1)<<1; /* FEAT_SB */
            va_instruction decoded={0};
            decoded.size=sizeof(decoded);
            for (size_t j=0;j<3;++j) {
                va_cursor pos={0};
                CHECK(va_step(full,words[j],4,1,&pos,&decoded,&n)==VA_OK && !decoded.available &&
                      decoded.modifiers==flags[j] && decoded.len==4 && !memcmp(decoded.bytes,words[j],4));
                if (j==1) {
                    va_arm_scalar64_info info={0};
                    CHECK(va_arm_scalar64_query(&decoded,VA_ARM_NZCV_UNKNOWN,&info)==VA_OK &&
                          info.x_read==6 && info.x_written==1);
                } else if (j==2) {
                    va_arm_fp_info info={0};
                    va_arm_fp_status status={0};
                    CHECK(va_arm_fp_query(&decoded,VA_ARM_NZCV_UNKNOWN,&info)==VA_OK &&
                          info.registers.vector_read==8);
                    CHECK(va_arm_fp_status_query(&decoded,VA_ARM_NZCV_UNKNOWN,&status)==VA_OK &&
                          !status.available);
                }
                CHECK(va_encode(&decoded,0,out,sizeof(out),&n)==VA_PROFILE && !n);
                decoded.available=1;
                CHECK(va_encode(&decoded,0,out,sizeof(out),&n)==VA_OPERAND && !n);
            }
        }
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
        {
            uint64_t base=1, index=0xffffffff;
            va_arm_resolved_address address={0};
            CHECK(va_arm_load_address(&i,&base,&index,&address)==VA_OK);
            CHECK(address.address==UINT64_MAX && !address.writeback_reg && !address.writeback);
            CHECK(va_arm_load_address(&i,&base,NULL,&address)==VA_CONTEXT);
            CHECK(address.address==UINT64_MAX);
        }
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\xe8\xd8\xe0\x78",4));
        CHECK(va_arm_load_at(209,&i)==VA_END && i.code==0x78e0d800);
        {
            const uint8_t bytes[]={0xe2,0xdb,0xe0,0x3c, 0x3f,0x20,0xc0,0x4c};
            va_arm_resolved_address address={0};
            va_cursor at={0};
            uint64_t base=16, index=UINT64_MAX;
            CHECK(va_step(p,bytes,8,1,&at,&i,&n)==VA_OK);
            CHECK(va_arm_load_query(&i,&m)==VA_OK && m.read_bytes==16 && !m.gpr_written &&
                  m.gpr_read==UINT32_C(0x80000001));
            CHECK(va_arm_load_address(&i,&base,&index,&address)==VA_OK &&
                  !address.address && !address.writeback_reg);
            CHECK(va_step(p,bytes+4,4,1,&at,&i,&n)==VA_OK);
            CHECK(va_arm_load_query(&i,&m)==VA_OK && m.read_bytes==64 &&
                  m.gpr_read==3 && m.gpr_written==2);
            CHECK(va_arm_load_address(&i,&base,NULL,&address)==VA_CONTEXT);
            CHECK(va_arm_load_address(&i,&base,&index,&address)==VA_OK &&
                  address.address==16 && address.writeback_reg==33 && address.writeback==15);
        }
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
                va_arm_load_info access;
                CHECK(va_arm_load_query(&example,&access)==VA_OK && access.gpr_read==meta.gpr_read &&
                      !access.gpr_written && access.read_bytes==meta.element_bits/8 &&
                      access.read_bytes==access.written_bytes);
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
            va_arm_atomic_info info;
            va_instruction example={0};
            uint32_t selected=0;
            example.size=sizeof(example);
            CHECK(va_arm_atomic_at(0,NULL)==VA_ARGUMENT);
            for (k=0;k<237;++k) {
                size_t count=0;
                CHECK(va_arm_atomic_at(k,&example)==VA_OK && !example.len);
                CHECK(va_arm_atomic_query(&example,&info)==VA_OK && !info.constrained);
                CHECK(va_arm_atomic_select(info.operation,info.order,info.element_bits,
                      info.elements,&selected)==VA_OK && selected==example.code);
                while (count<5 && example.operands[count].kind!=VA_NONE) ++count;
                CHECK(va_arm_atomic_make(example.profile,0x400,selected,example.operands,
                      count,&i)==VA_OK && i.origin.ip==0x400 && !i.len);
                CHECK(va_arm_atomic_query(&i,&info)==VA_OK && info.options==example.profile.options);
                CHECK(va_encode(&i,0x800,out,sizeof(out),&n)==VA_OK && n==4);
            }
            CHECK(va_arm_atomic_at(k,&example)==VA_END);
            selected=0x1234;
            CHECK(va_arm_atomic_select(VA_ARM_ATOMIC_LOAD,VA_ARM_RELEASE,64,1,&selected)
                  ==VA_OPERAND && selected==0x1234);
            CHECK(va_arm_atomic_select(VA_ARM_ATOMIC_ADD,VA_ARM_RELAXED,32,1,NULL)==VA_ARGUMENT);
            CHECK(va_arm_atomic_make(example.profile,0,example.code,NULL,1,&i)==VA_ARGUMENT);
            CHECK(va_arm_atomic_make(example.profile,0,example.code,NULL,0,&i)==VA_OPERAND);
            CHECK(i.code==example.code && i.origin.ip==0x400);
        }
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
                va_arm_load_info access;
                va_arm_resolved_address address;
                uint64_t base=48;
                CHECK(va_arm_load_query(&example,&access)==VA_OK &&
                      access.gpr_read==meta.gpr_read && access.gpr_written==meta.gpr_written &&
                      access.read_bytes==meta.read_bytes && access.written_bytes==meta.written_bytes);
                CHECK(va_arm_load_address(&example,&base,NULL,&address)==VA_OK &&
                      address.address==base && !!address.writeback_reg==meta.writeback);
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
        p.options=m.options;
        CHECK(va_arm_sme_make(p,0,VA_SME_SMSTART,&state,1,&i)==VA_OK);
        CHECK(va_arm_sme_transition(&i,0,&change)==VA_OK && change.reset_sve &&
              change.zero_za && !change.invalidate_za && change.state==3);
        CHECK(VA_SME_FPSR_RESET==(VA_ARM_FPSR_QC|0x9f) && VA_SME_FPMR_RESET==0);
        CHECK(va_arm_sme_transition(&i,VA_SME_SM,&change)==VA_OK &&
              !change.reset_sve && change.zero_za);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x7f\x47\x03\xd5",4));
    }
    {
        const uint8_t expected[]={0x8f,0x7f,0xa5,0xc1};
        va_arm_sme_info_ex details={0};
        va_operand operands[3]={{0}};
        operands[0].kind=VA_REG; operands[0].value=11;
        operands[1].kind=VA_IMM; operands[1].value=7;
        CHECK(va_arm_sve_register(28,0,&operands[2])==VA_OK);
        CHECK(parity_profile(VA_ARM,"a64-sme2",&p)==VA_OK);
        CHECK(va_arm_sme_make(p,0,0xc1a51c08,operands,3,&i)==VA_PROFILE);
        p.extensions=UINT64_C(1)<<18;
        CHECK(va_arm_sme_make(p,0,0xc1a51c08,operands,3,&i)==VA_OK);
        CHECK(va_arm_sme_query_ex(&i,128,&details)==VA_OK &&
              details.info.options==p.options && details.extensions==p.extensions &&
              details.info.state_required==3 && details.info.vector_read==0xf0000000u);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK &&
              n==4 && !memcmp(out,expected,4));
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
        p.options=details.info.options;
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
        const va_name op={(const uint8_t *)"MOVA",4},bad={NULL,1};
        const uint8_t word[]={0xc7,0xc2,0x04,0xc0};
        va_arm_sme_tile_form f={0},found={0};
        va_operand args[4]={{0}};
        va_cursor at={0};
        size_t k,counts[5]={0};
        CHECK(sizeof(f)==32 && offsetof(va_arm_sme_tile_form,code)==sizeof(va_name));
        CHECK(va_default(VA_ARM,&p)==VA_OK);
        CHECK(va_step(p,word,4,1,&at,&i,&n)==VA_OK && !i.available);
        CHECK(va_arm_sme_tile_query(&i,&f)==VA_OK && f.code==0xc0048000u &&
              f.shape==VA_SME_TILE_TO_ZA && f.orientation==VA_SME_VERTICAL &&
              f.count==2 && f.za_bits==8);
        CHECK(va_arm_sme_tile_select(op,8,VA_SME_VERTICAL,2,VA_SME_TILE_TO_ZA,&found)==VA_OK &&
              found.code==f.code && found.name.len==3 && !memcmp(found.name.data,"mov",3));
        CHECK(va_arm_sme_tile_select(bad,8,2,2,3,&found)==VA_ARGUMENT);
        CHECK(va_arm_sme_tile_select(op,8,3,2,3,&found)==VA_OPERAND);
        CHECK(va_arm_sme_tile_select(op,8,2,2,5,&found)==VA_OPERAND);
        CHECK(va_arm_sme_tile_select(op,8,2,3,3,&found)==VA_UNSUPPORTED && found.code==f.code);
        CHECK(va_arm_sme_tile_example(f.code,NULL)==VA_ARGUMENT);
        CHECK(va_arm_sme_tile_example(f.code|1u,&i)==VA_UNSUPPORTED && !i.available);
        CHECK(va_arm_sme_tile(0,args)==VA_OK && va_arm_sve_register(22,0,args+3)==VA_OK);
        args[1].kind=VA_REG; args[1].value=14;
        args[2].kind=VA_IMM; args[2].value=14;
        CHECK(va_arm_sme_make(p,0,f.code,args,4,&i)==VA_PROFILE && !i.available);
        CHECK(parity_profile(VA_ARM,"a64-sme2",&p)==VA_OK);
        CHECK(va_arm_sme_make(p,0,f.code,args,4,&i)==VA_OK && !i.len);
        CHECK(va_arm_sme_tile_query(&i,&found)==VA_OK && found.code==f.code);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,word,4));
        for (k=0;k<110;++k) {
            CHECK(va_arm_sme_tile_at(k,&f)==VA_OK && f.shape<5);
            ++counts[f.shape];
            CHECK(va_arm_sme_tile_from_code(f.code,&found)==VA_OK && found.code==f.code);
            CHECK(va_arm_sme_tile_select(f.name,f.za_bits,f.orientation,f.count,f.shape,
                                         &found)==VA_OK && found.code==f.code);
            CHECK(va_arm_sme_tile_example(f.code,&i)==VA_OK && !i.len && i.available);
            CHECK(va_arm_sme_tile_query(&i,&found)==VA_OK && found.code==f.code);
            CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 &&
                  out[0]==(uint8_t)f.code && out[1]==(uint8_t)(f.code>>8) &&
                  out[2]==(uint8_t)(f.code>>16) && out[3]==(uint8_t)(f.code>>24));
        }
        CHECK(va_arm_sme_tile_at(k,&found)==VA_END && found.code==f.code);
        CHECK(counts[0]==4 && counts[1]==11 && counts[2]==11 && counts[3]==28 && counts[4]==56);
    }
    {
        const va_name op={(const uint8_t *)"FVDOTT",6},bad={NULL,1};
        const uint8_t word[]={0xd7,0x4e,0xdf,0xc1};
        va_arm_sme_array_form f={0},found={0};
        va_arm_sme_info_ex details={0};
        va_operand args[5]={{0}};
        va_cursor at={0};
        size_t k,counts[4]={0};
        CHECK(sizeof(f)==32 && offsetof(va_arm_sme_array_form,code)==sizeof(va_name));
        CHECK(va_default(VA_ARM,&p)==VA_OK);
        CHECK(va_step(p,word,4,1,&at,&i,&n)==VA_OK && !i.available);
        CHECK(va_arm_sme_array_query(&i,&f)==VA_OK && f.code==0xc1d00810u &&
              f.shape==VA_SME_ARRAY_INDEXED && f.vgx==4 && f.left_count==2 &&
              f.left_aligned && f.right_count==1 && f.slices==1 && f.lanes==4);
        CHECK(va_arm_sme_array_select(op,32,8,4,VA_SME_ARRAY_INDEXED,&found)==VA_OK &&
              found.code==f.code && !found.reserved);
        CHECK(va_arm_sme_array_query(NULL,&found)==VA_ARGUMENT);
        CHECK(va_arm_sme_array_select(bad,32,8,4,0,&found)==VA_ARGUMENT);
        CHECK(va_arm_sme_array_select(op,32,8,2,VA_SME_ARRAY_INDEXED,&found)==VA_UNSUPPORTED);
        CHECK(va_arm_sme_array_select(op,32,8,4,4,&found)==VA_OPERAND && found.code==f.code);
        CHECK(va_arm_sme_query_ex(&i,0,&details)==VA_OK);
        args[0].kind=VA_REG; args[0].value=10;
        args[1].kind=VA_IMM; args[1].value=7;
        args[4].kind=VA_IMM; args[4].value=2;
        CHECK(va_arm_sve_register(22,0,args+2)==VA_OK && va_arm_sve_register(15,0,args+3)==VA_OK);
        CHECK(va_arm_sme_make(p,0,f.code,args,5,&i)==VA_PROFILE && !i.available);
        p.options=details.info.options; p.extensions=details.extensions;
        CHECK(va_arm_sme_make(p,0,f.code,args,5,&i)==VA_OK && !i.len);
        CHECK(va_arm_sme_array_query(&i,&found)==VA_OK && found.code==f.code);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,word,4));
        for (k=0;k<328;++k) {
            CHECK(va_arm_sme_array_at(k,&f)==VA_OK && f.shape<4);
            ++counts[f.shape];
            CHECK(va_arm_sme_array_from_code(f.code,&found)==VA_OK && found.code==f.code);
            CHECK(va_arm_sme_array_select(f.name,f.za_bits,f.source_bits,f.vgx,f.shape,
                                          &found)==VA_OK && found.code==f.code);
        }
        CHECK(va_arm_sme_array_at(k,&found)==VA_END && found.code==f.code);
        CHECK(counts[0]==24 && counts[1]==107 && counts[2]==84 && counts[3]==113);
    }
    {
        const uint8_t raw[]={0x20,0x04,0x02,0xa1};
        const va_name load={(const uint8_t *)"LD1B",4},bad={NULL,1};
        va_cursor at={0};
        va_arm_sme_transfer_form f={0},found={0};
        va_operand addr={0};
        va_arm_sme_info info={0};
        size_t k;
        CHECK(sizeof(f)==32 && offsetof(va_arm_sme_transfer_form,code)==sizeof(va_name));
        CHECK(va_default(VA_ARM,&p)==VA_OK);
        CHECK(va_step(p,raw,4,1,&at,&i,&n)==VA_OK && !i.available);
        CHECK(va_arm_sme_transfer_query(&i,&f)==VA_OK && f.code==0xa1000000u &&
              f.count==2 && f.stride==8 && f.address==VA_SME_TRANSFER_INDEX &&
              !f.store && !f.non_temporal && f.element_bits==8);
        CHECK(va_arm_sme_transfer_select(load,2,8,VA_SME_TRANSFER_INDEX,&found)==VA_OK &&
              found.code==f.code);
        CHECK(va_arm_sme_transfer_select(bad,2,8,VA_SME_TRANSFER_INDEX,&found)==VA_ARGUMENT);
        CHECK(va_arm_sme_transfer_select(load,2,4,VA_SME_TRANSFER_INDEX,&found)==VA_UNSUPPORTED);
        CHECK(va_arm_sme_transfer_select(load,2,8,0,&found)==VA_OPERAND && found.code==f.code);
        CHECK(va_arm_sme_transfer_memory(f.code,33,34,0,&addr)==VA_OK);
        CHECK(va_arm_sme_transfer_memory(f.code,33,0,0,&addr)==VA_OPERAND);
        CHECK(va_arm_sme_transfer_build(p,4096,f.code,0,9,&addr,&i)==VA_PROFILE && !i.available);
        CHECK(parity_profile(VA_ARM,"a64-sme2",&p)==VA_OK);
        CHECK(va_arm_sme_transfer_build(p,4096,f.code,0,9,&addr,&i)==VA_OK && !i.len);
        CHECK(va_arm_sme_transfer_build(p,0,f.code,8,9,&addr,&i)==VA_OPERAND && i.origin.ip==4096);
        CHECK(va_arm_sme_transfer_build(p,0,f.code,0,9,NULL,&i)==VA_ARGUMENT);
        CHECK(va_arm_sme_transfer_query(NULL,&found)==VA_ARGUMENT);
        CHECK(va_arm_sme_query(&i,256,&info)==VA_OK && info.vector_written==0x101 &&
              info.predicate_read==(1u<<9) && info.transfer_bytes==64);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,raw,4));
        for (k=0;k<128;++k) {
            CHECK(va_arm_sme_transfer_at(k,&f)==VA_OK);
            CHECK(va_arm_sme_transfer_from_code(f.code,&found)==VA_OK && found.code==f.code);
            CHECK(va_arm_sme_transfer_select(f.name,f.count,f.stride,f.address,&found)==VA_OK &&
                  found.code==f.code);
            CHECK(va_arm_sme_transfer_memory(f.code,32,f.address==VA_SME_TRANSFER_INDEX ? 32 : 0,
                                             0,&addr)==VA_OK);
            CHECK(va_arm_sme_transfer_build(p,0,f.code,0,8,&addr,&i)==VA_OK);
            CHECK(va_arm_sme_transfer_query(&i,&found)==VA_OK && found.code==f.code);
            CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4);
            for (unsigned j=0;j<4;++j) CHECK(out[j]==(uint8_t)(f.code>>(8*j)));
        }
        CHECK(va_arm_sme_transfer_at(k,&found)==VA_END && found.code==f.code);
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
        CHECK(va_arm_sme_query_ex(&i,0,&details)==VA_OK && details.info.options==f.options &&
              details.extensions==f.extensions && f.extensions==(UINT64_C(1)<<16) &&
              details.info.vector_read==0xc000c000u && details.info.za_written==0x8888);
        CHECK(va_arm_sme_query(&i,0,&old)==VA_OK && old.za_written==details.info.za_written);
        CHECK(va_arm_sme_query_ex(&i,384,&details)==VA_OPERAND && details.info.za_written==0x8888);
        CHECK(va_arm_sme_outer_make(p,0,f.code,args,&i)==VA_PROFILE && !i.available);
        p.options=f.options;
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
            p.options=f.options;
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
        p.options=f.options;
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
        CHECK(va_arm_sve_form(VA_SVE_BRKA_MERGE,8,&form)==VA_OK &&
              va_arm_sve_form(VA_SVE_BRKB_MERGE,16,&form)==VA_OPERAND &&
              va_arm_sve_register(6,1,&operands[0])==VA_OK &&
              va_arm_sve_register(15,1,&operands[1])==VA_OK &&
              va_arm_sve_register(2,1,&operands[2])==VA_OK);
        CHECK(va_arm_sve_make(p,0,form,operands,3,&i)==VA_OK &&
              va_arm_sve_query(&i,0,&info)==VA_OK && info.predicate_read==0x8044 &&
              va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,"\x56\x7c\x10\x25",4));
        CHECK(va_arm_sve_form(VA_SVE_CPY_IMM_ZERO_LSL8,64,&form)==VA_OK &&
              va_arm_sve_form(VA_SVE_CPY_IMM_ZERO_LSL8,8,&form)==VA_OPERAND &&
              va_arm_sve_register(8,0,&operands[0])==VA_OK &&
              va_arm_sve_register(9,1,&operands[1])==VA_OK);
        operands[2].kind=VA_SIGNED;
        operands[2].value=(uint64_t)-7;
        CHECK(va_arm_sve_make(p,0,form,operands,3,&i)==VA_OK &&
              va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,"\x28\x3f\xd9\x05",4));
    }
    {
        const uint8_t raw[]={0x3f,0xb8,0x60,4};
        va_cursor at={0};
        va_arm_sve_info_ex detail={0};
        va_operand operands[2]={0};
        va_name name={0};
        uint32_t form=0;
        uint64_t bit=0;
        size_t k;
        CHECK(parity_profile(VA_ARM,"a64-sme2",&p)==VA_OK);
        CHECK(va_step(p,raw,sizeof(raw),1,&at,&i,&n)==VA_OK && !i.available);
        CHECK(va_arm_sve_query_ex(&i,0,&detail)==VA_OK && detail.streaming_options==p.options);
        for (k=0;;++k) {
            CHECK(va_extension_at(VA_ARM,k,&name,&bit)==VA_OK);
            if (name.len==10 && !memcmp(name.data,"ssve-fexpa",10)) break;
        }
        CHECK(bit==(UINT64_C(1)<<62) && detail.streaming_extensions==bit);
        CHECK(va_arm_sve_form(VA_SVE_FEXPA,8,&form)==VA_OPERAND);
        CHECK(va_arm_sve_form(VA_SVE_FEXPA,16,&form)==VA_OK && form==i.code);
        CHECK(va_arm_sve_register(31,0,&operands[0])==VA_OK &&
              va_arm_sve_register(1,0,&operands[1])==VA_OK);
        CHECK(va_arm_sve_make(p,0,form,operands,2,&i)==VA_PROFILE && !i.available);
        p.extensions|=bit;
        CHECK(va_arm_sve_make(p,0,form,operands,2,&i)==VA_OK && i.available);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,raw,4));
    }
    {
        const uint8_t words[]={0xe4,0x2c,0x90,4,4,0x0d,0x80,4,0x24,4,0x93,5};
        const va_arm_movprfx_kind zero={32,VA_SVE_ZERO,3}, wrong={32,VA_SVE_MERGE,4};
        const va_arm_movprfx_kind invalid={32,VA_SVE_NONE,0}, plain={0,VA_SVE_NONE,0};
        const uint8_t convert[]={0x44,0x3c,0x0a,0x65};
        va_arm_sve_fp_form fp={0};
        va_cursor at={0};
        va_instruction prefix={0},add={0},cpy={0};
        va_arm_movprfx_info info={0};
        uint8_t buf[8],sentinel[8];
        prefix.size=add.size=cpy.size=sizeof(prefix);
        memset(buf,0x5a,sizeof(buf));
        memcpy(sentinel,buf,sizeof(buf));
        at.ip=0x104;
        CHECK(parity_profile(VA_ARM,"a64-sve2",&p)==VA_OK);
        CHECK(va_step(p,words+4,8,1,&at,&add,&n)==VA_OK);
        CHECK(va_arm_movprfx_prepend(zero,7,&add,&prefix)==VA_OK &&
              prefix.origin.ip==0x100 && !prefix.bytes && !prefix.len);
        CHECK(va_arm_movprfx_query(&prefix,&add,&info)==VA_OK &&
              info.verdict==VA_ARM_MOVPRFX_COMPATIBLE && info.violation==VA_ARM_MOVPRFX_NONE &&
              info.operand==UINT8_MAX && !info.reserved);
        CHECK(va_arm_movprfx_encode_pair(&prefix,&add,NULL,0,&n)==VA_CAPACITY && n==8);
        CHECK(va_arm_movprfx_encode_pair(&prefix,&add,buf,7,&n)==VA_CAPACITY && n==8 &&
              !memcmp(buf,sentinel,8));
        CHECK(va_arm_movprfx_encode_pair(&prefix,&add,buf,8,&n)==VA_OK && n==8 &&
              !memcmp(buf,words,8));
        CHECK(va_arm_movprfx_encode_pair(&prefix,&add,NULL,8,&n)==VA_ARGUMENT &&
              va_arm_movprfx_encode_pair(&prefix,&add,buf,8,NULL)==VA_ARGUMENT);
        CHECK(va_arm_movprfx_prepend(wrong,2,&add,&prefix)==VA_CONTEXT &&
              va_arm_movprfx_make(p,0,invalid,1,1,&prefix)==VA_OPERAND &&
              va_arm_movprfx_encode_pair(&prefix,&add,buf,8,&n)==VA_OK && !memcmp(buf,words,8));
        memcpy(buf,sentinel,8);
        add.operands[3]=add.operands[0];
        CHECK(va_arm_movprfx_query(&prefix,&add,&info)==VA_OK &&
              info.verdict==VA_ARM_MOVPRFX_REJECTED &&
              info.violation==VA_ARM_MOVPRFX_SOURCE_OVERLAP && info.operand==3);
        CHECK(va_arm_movprfx_encode_pair(&prefix,&add,buf,8,&n)==VA_CONTEXT && !n &&
              !memcmp(buf,sentinel,8));
        CHECK(va_arm_movprfx_query(&prefix,NULL,&info)==VA_ARGUMENT && info.operand==3 &&
              va_arm_movprfx_query(&prefix,&add,NULL)==VA_ARGUMENT);
        CHECK(va_step(p,words+8,4,1,&at,&cpy,&n)==VA_OK);
        CHECK(va_arm_movprfx_query(&prefix,&cpy,&info)==VA_CONTEXT && info.operand==3);
        CHECK(va_arm_movprfx_make(p,0x104,zero,4,7,&prefix)==VA_OK);
        CHECK(va_arm_movprfx_query(&prefix,&cpy,&info)==VA_OK &&
              info.verdict==VA_ARM_MOVPRFX_REJECTED && info.violation==VA_ARM_MOVPRFX_FOLLOWER);
        CHECK(va_arm_movprfx_prepend(zero,2,&cpy,&prefix)==VA_CONTEXT &&
              va_arm_movprfx_encode_pair(&prefix,&cpy,buf,8,&n)==VA_CONTEXT && !n &&
              !memcmp(buf,sentinel,8));
        CHECK(va_arm_sve_fp_from_code(0x650a3c00,&fp)==VA_OK);
        p.options|=fp.options;
        CHECK(va_step(p,convert,sizeof(convert),1,&at,&i,&n)==VA_OK && i.available);
        CHECK(va_arm_movprfx_make(p,0x108,plain,4,7,&prefix)==VA_OK);
        CHECK(va_arm_movprfx_query(&prefix,&i,&info)==VA_OK &&
              info.verdict==VA_ARM_MOVPRFX_REJECTED && info.violation==VA_ARM_MOVPRFX_FOLLOWER &&
              info.operand==UINT8_MAX);
        CHECK(va_arm_movprfx_prepend(plain,2,&i,&prefix)==VA_CONTEXT &&
              va_arm_movprfx_encode_pair(&prefix,&i,buf,8,&n)==VA_CONTEXT && !n &&
              !memcmp(buf,sentinel,8));
        const uint8_t brk[]={0,0,0x20,0xd4};
        at.ip=0x10c;
        CHECK(va_step(p,brk,4,1,&at,&i,&n)==VA_OK &&
              va_arm_movprfx_query(&prefix,&i,&info)==VA_OK &&
              info.verdict==VA_ARM_MOVPRFX_UNVERIFIED && info.violation==VA_ARM_MOVPRFX_NONE);
        CHECK(va_arm_movprfx_encode_pair(&prefix,&i,buf,8,&n)==VA_UNSUPPORTED && !n &&
              !memcmp(buf,sentinel,8));
        prefix.size=0;
        CHECK(va_arm_movprfx_make(p,0,zero,4,7,&prefix)==VA_ARGUMENT &&
              va_arm_movprfx_prepend(zero,7,&add,&prefix)==VA_ARGUMENT &&
              va_arm_movprfx_query(&prefix,&add,&info)==VA_ARGUMENT &&
              va_arm_movprfx_encode_pair(&prefix,&add,buf,8,&n)==VA_ARGUMENT && !prefix.size);
    }
    {
        va_arm_sve_arithmetic spec={0};
        va_name name={(const uint8_t *)"LSL",3};
        va_operand args[4]={0};
        uint32_t code=0;
        CHECK(va_arm_sve_arithmetic_at(309,&i)==VA_END);
        CHECK(va_arm_sve_arithmetic_at(0,&i)==VA_OK);
        CHECK(va_arm_sve_arithmetic_select(name,32,VA_SVE_ARITH_IMMEDIATE,&code)==VA_OK);
        CHECK(va_arm_sve_arithmetic_info(code,&spec)==VA_OK && spec.element_bits==32 &&
              spec.tied && spec.policy==VA_SVE_MERGE && spec.shape==VA_SVE_ARITH_IMMEDIATE &&
              !spec.reserved[0] && !spec.reserved[1] && !spec.reserved[2]);
        CHECK(va_arm_sve_arithmetic_select(name,32,255,&code)==VA_OPERAND);
        CHECK(va_arm_sve_arithmetic_info(code|1,&spec)==VA_UNSUPPORTED && spec.element_bits==32);
        CHECK(va_arm_sve_arithmetic_info(code,NULL)==VA_ARGUMENT);
        CHECK(parity_profile(VA_ARM,"a64-sve",&p)==VA_OK &&
              va_arm_sve_register(7,0,&args[0])==VA_OK &&
              va_arm_sve_register(5,1,&args[1])==VA_OK);
        args[2]=args[0];
        args[3].kind=VA_IMM;
        args[3].value=31;
        CHECK(va_arm_sve_make(p,0,code,args,4,&i)==VA_OK &&
              va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,"\xe7\x97\x43\x04",4));
        args[3].value=32;
        CHECK(va_arm_sve_make(p,0,code,args,4,&i)==VA_RANGE && i.code==code);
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
              detail.streaming_options && detail.streaming_extensions && detail.info.memory_bits==128 &&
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
              detail.streaming_options!=0);
        CHECK(va_encode(&i,8,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,"\x20\xc8\xff\x44",4));
        operands[3].value=4;
        CHECK(va_arm_sve_make(p,0,code,operands,4,&i)==VA_RANGE && i.code==code);
        CHECK(va_arm_sve_intx_select(name,64,32,2,&code)==VA_OPERAND && i.code==code);
        CHECK(va_arm_sve_intx_at(441,&i)==VA_END && i.code==code);
    }
    {
        const uint8_t blr[]={0xc0,3,0x3f,0xd6};
        const uint8_t add_wsp[]={0xff,0x43,0,0x11};
        const uint8_t compare[]={0x25,0,0x42,0xfa};
        const uint8_t nop[]={0x1f,0x20,3,0xd5};
        va_cursor at={0};
        va_arm_scalar64_info q={0};
        uint8_t passed=0;
        CHECK(va_default(VA_ARM,&p)==VA_OK);
        at.ip=0x1000;
        CHECK(va_step(p,blr,4,1,&at,&i,&n)==VA_OK);
        CHECK(va_arm_scalar64_query(&i,VA_ARM_NZCV_UNKNOWN,&q)==VA_OK &&
              q.flow==VA_CALL && q.pc_read && !q.pc_relative && q.has_link && q.link==0x1004 &&
              q.gpr_read==0x40000000 && q.gpr_read==q.x_read && !q.x_written &&
              q.gpr_written==0x40000000 && q.gpr_written==q.implicit_x_written);
        CHECK(va_step(p,add_wsp,4,1,&at,&i,&n)==VA_OK);
        CHECK(va_arm_scalar64_query(&i,0,&q)==VA_OK && !q.has_link && !q.pc_read &&
              q.w_read==0x80000000u && q.w_written==q.w_read && !q.x_read && !q.x_written);
        CHECK(va_step(p,compare,4,1,&at,&i,&n)==VA_OK);
        CHECK(va_arm_scalar64_query(&i,VA_ARM_NZCV_UNKNOWN,&q)==VA_OK &&
              !q.condition_known && q.effects.read==4 && q.effects.written==15 && q.x_read==6);
        CHECK(va_arm_scalar64_query(&i,4,&q)==VA_OK && q.condition_known &&
              q.condition_passed && q.x_read==6 && q.effects.reads==3);
        CHECK(va_arm_scalar64_query(&i,0,&q)==VA_OK && q.condition_known &&
              !q.condition_passed && !q.x_read && !q.effects.reads && !q.effects.written &&
              q.effects.read==4 && q.effects.set==5 && q.effects.cleared==10);
        CHECK(va_arm_condition_holds(15,0,&passed)==VA_OK && passed);
        CHECK(va_arm_condition_holds(256,0,&passed)==VA_RANGE && passed);
        CHECK(va_arm_condition_holds(0,16,&passed)==VA_RANGE && passed);
        CHECK(va_arm_condition_holds(0,0,NULL)==VA_ARGUMENT);
        CHECK(va_arm_scalar64_query(&i,-2,&q)==VA_RANGE && q.effects.set==5);
        CHECK(va_arm_scalar64_query(&i,16,&q)==VA_RANGE && q.effects.set==5);
        CHECK(va_arm_scalar64_query(NULL,0,&q)==VA_ARGUMENT && q.effects.set==5);
        CHECK(va_arm_scalar64_query(&i,0,NULL)==VA_ARGUMENT);
        i.size=0;
        CHECK(va_arm_scalar64_query(&i,0,&q)==VA_ARGUMENT && q.effects.set==5);
        i.size=sizeof(i);
        CHECK(va_step(p,nop,4,1,&at,&i,&n)==VA_OK);
        CHECK(va_arm_scalar64_query(&i,0,&q)==VA_UNSUPPORTED && q.effects.set==5);
        const uint8_t crc32cx[]={0x20,0x5c,0xc2,0x9a};
        const uint8_t mrs_nzcv[]={7,0x42,0x3b,0xd5};
        CHECK(va_step(p,crc32cx,4,1,&at,&i,&n)==VA_OK);
        CHECK(va_arm_scalar64_query(&i,0,&q)==VA_OK && q.w_read==2 && q.x_read==4 &&
              q.w_written==1 && !q.x_written);
        CHECK(va_step(p,mrs_nzcv,4,1,&at,&i,&n)==VA_OK);
        CHECK(va_arm_scalar64_query(&i,0,&q)==VA_OK && !q.gpr_read &&
              q.x_written==128 && q.effects.read==15);
        const uint8_t indexed[]={0x20,0xd8,0x60,0xf8}; /* LDR X0,[X1,W0,SXTW #3] */
        const uint8_t literal[]={0xe1,0xff,0xff,0x18}; /* LDR W1,#-4 */
        CHECK(va_step(p,indexed,4,1,&at,&i,&n)==VA_OK);
        CHECK(va_arm_scalar64_query(&i,0,&q)==VA_OK && q.w_read==1 && q.x_read==2 &&
              !q.w_written && q.x_written==1 && !q.pc_read);
        CHECK(va_step(p,literal,4,1,&at,&i,&n)==VA_OK);
        CHECK(va_arm_scalar64_query(&i,VA_ARM_NZCV_UNKNOWN,&q)==VA_OK && !q.gpr_read &&
              q.pc_read && q.pc_relative && q.w_written==2 && !q.x_written);
    }
    {
        const uint8_t caspal[]={6,0xfd,0x64,0x48};
        va_cursor at={0};
        va_arm_atomic_info info={0};
        CHECK(va_default(VA_ARM,&p)==VA_OK);
        CHECK(va_step(p,caspal,sizeof(caspal),1,&at,&i,&n)==VA_OK && !i.available);
        CHECK(va_arm_atomic_query(&i,&info)==VA_OK && info.options &&
              info.operation==VA_ARM_ATOMIC_COMPARE_SWAP && info.order==VA_ARM_ACQ_REL &&
              info.effective_order==VA_ARM_ACQ_REL && info.conditional_write &&
              !info.constrained && info.elements==2 && info.element_bits==64);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_PROFILE);
        p.options|=info.options;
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
        const uint8_t padlock[]={0xf3,0x0f,0xa6,0xdf};
        va_cursor at={0};
        va_x86_padlock_info pk;
        va_x86_d3now_info op;
        va_x86_legacy38_info implicit;
        va_operand tmm={0};
        va_operand mm[2];
        va_name pfadd={(const uint8_t*)"pfadd",5};
        const uint8_t arm_nop[]={0x1f,0x20,3,0xd5};
        CHECK(va_default(VA_ARM,&p)==VA_OK);
        CHECK(va_step(p,arm_nop,sizeof(arm_nop),1,&at,&i,&n)==VA_OK);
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
        CHECK(va_x86_d3now_query(&i,&op)==VA_OK && op.selector==0x9e && op.extensions==16);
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
        {
            const va_name mov={(const uint8_t*)"mov",3};
            va_operand high[2]={{0}};
            CHECK(va_x86_high8(0,NULL)==VA_ARGUMENT);
            CHECK(va_x86_high8(1,high)==VA_OK && va_x86_high8(4,high)==VA_OPERAND);
            high[1].kind=VA_IMM; high[1].value=0x5a;
            CHECK(va_x86_select(p,mov,high,2,0,&i)==VA_OK);
            CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==2 && out[0]==0xb5 && out[1]==0x5a);
        }
        CHECK(va_x86_segment(6,&fs)==VA_OPERAND);
        CHECK(va_x86_segment(4,&fs)==VA_OK && fs.kind==VA_REG);
        CHECK(va_x86_select(p,push,&fs,1,0,&i)==VA_OK);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==2 && out[0]==0x0f && out[1]==0xa0);
        CHECK(va_x86_select(p,push,&fs,1,VA_X86_STACK16,&i)==VA_OK);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==3 && out[0]==0x66 && out[2]==0xa0);
        {
            va_profile p16=p;
            va_operand imm={0};
            const uint8_t expected[]={0x66,0x68,0x5a,0xa5,0x12,0x34};
            p16.mode=16;
            imm.kind=VA_IMM; imm.value=0x3412a55a;
            CHECK(va_x86_select(p16,push,&imm,1,VA_X86_STACK32,&i)==VA_OK);
            CHECK(va_x86_select(p16,push,&imm,1,VA_X86_STACK64,&i)==VA_PROFILE);
            CHECK(va_x86_select(p16,push,&imm,1,VA_X86_STACK16|VA_X86_STACK32,&i)==VA_OPERAND);
            CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==sizeof(expected) &&
                  !memcmp(out,expected,n));
        }
        CHECK(va_step(p,enter,sizeof(enter),1,&at,&i,&n)==VA_OK);
        CHECK(va_x86_details(&i,VA_ARCHITECTURAL,-1,&detail)==VA_OK &&
              detail.immediate==1 && detail.immediate_len==2 &&
              detail.immediate2==3 && detail.immediate2_len==1);
    }
    {
        const uint8_t begin[]={0x66,0xc7,0xf8,0x10,0};
        const uint8_t test[]={0x0f,0x01,0xd6};
        uint64_t bit=0,rtm=0,hle=0,ace2=0,lkgs=0;
        CHECK(va_extension_1_at(VA_X86,0,NULL,&bit)==VA_ARGUMENT);
        CHECK(va_extension_1_at(VA_X86,0,&entry,NULL)==VA_ARGUMENT);
        for (size_t index=0;;++index) {
            int32_t rc=va_extension_1_at(VA_X86,index,&entry,&bit);
            if (rc==VA_END) break;
            CHECK(rc==VA_OK && bit && !(bit&(bit-1)));
            if (entry.len==4 && !memcmp(entry.data,"lkgs",4)) lkgs=bit;
        }
        CHECK(va_extension_at(VA_X86,0,NULL,&bit)==VA_ARGUMENT);
        CHECK(va_extension_at(VA_X86,0,&entry,NULL)==VA_ARGUMENT);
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
        CHECK(lkgs==1 && (p.extensions_1&lkgs));
        uint64_t ace_v2=0;
        for(size_t j=0;va_extension_2_at(VA_X86,j,&entry,&bit)==VA_OK;++j)
            if(entry.len==5 && !memcmp(entry.data,"ace-2",5)) ace_v2=bit;
        CHECK(ace_v2==1 && (p.extensions_2&ace_v2));
        p.extensions_2=UINT64_C(1)<<63;
        CHECK(va_step(p,test,sizeof(test),1,&empty,&i,&n)==VA_PROFILE && empty.position==0);
        p.extensions_2=ace_v2;
        p.extensions_1=lkgs;
        p.reserved=1;
        CHECK(va_step(p,test,sizeof(test),1,&empty,&i,&n)==VA_PROFILE && empty.position==0);
        p.reserved=0;
        p.extensions=UINT64_C(1)<<63;
        CHECK(va_step(p,test,sizeof(test),1,&empty,&i,&n)==VA_PROFILE && empty.position==0);
        const uint8_t ctr[]={0xf3,0x0f,0xa7,0xd8};
        va_x86_padlock_info feature={0};
        p.extensions=ace2;
        CHECK(va_step(p,ctr,sizeof(ctr),1,&empty,&i,&n)==VA_OK && i.available);
        CHECK(i.profile.extensions_1==lkgs && i.profile.extensions_2==ace_v2);
        CHECK(va_x86_padlock_query(&i,&feature)==VA_OK && feature.extensions==ace2);
        i.profile.reserved=1;
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_PROFILE);
        const uint64_t profiles[]={0,hle,rtm,hle|rtm,ace2,ace2|rtm};
        for (size_t k=0;k<sizeof(profiles)/sizeof(profiles[0]);++k) {
            va_cursor at={0};
            at.ip=UINT64_C(0x10000fff0);
            p.extensions=profiles[k];
            p.extensions_1=k%2 ? lkgs : 0;
            CHECK(va_step(p,begin,sizeof(begin),1,&at,&i,&n)==VA_OK);
            CHECK(i.profile.reserved==0 && i.profile.extensions==p.extensions && !strcmp(i.mnemonic,"xbegin"));
            CHECK(i.profile.extensions_1==p.extensions_1);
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
        const uint8_t reserved[]={0x62,0xa5,0x79,0x9f,0x6d,0xf7,0x90};
        va_cursor at={0};
        va_x86_vector_info info={0};
        va_x86_diagnostics diag={0};
        va_operand dst,src;
        va_instruction made={0};
        made.size=sizeof(made);
        CHECK(va_default(VA_X86,&p)==VA_OK);
        CHECK(va_step(p,reserved,sizeof(reserved),1,&at,&i,&n)==VA_OK);
        CHECK(!i.available && i.len==6 && !memcmp(i.bytes,reserved,6) && at.position==6);
        CHECK(va_x86_ymm(22,&dst)==VA_OK && va_x86_xmm(23,&src)==VA_OK);
        CHECK(i.operands[0].value==dst.value && i.operands[1].value==src.value);
        CHECK(va_x86_vector_query(&i,&info)==VA_OK && info.bits==256 &&
              info.options.rounding==VA_EVEX_SAE && info.options.mask==7 && info.options.zeroing);
        CHECK(va_x86_diagnose(&i,-1,&diag)==VA_OK && diag.invalid_operand && diag.fault==VA_FAULT_UD);
        CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_PROFILE);
        CHECK(va_x86_vector_make(p,info.code,i.operands,2,info.options,&made)==VA_INVALID);
        p.options|=UINT64_C(1)<<55; /* STRICT_ENCODING */
        at=(va_cursor){0};
        CHECK(va_step(p,reserved,sizeof(reserved),1,&at,&i,&n)==VA_INVALID && at.position==0);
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
    {
        va_name alias={(const uint8_t*)"VCMPEQ_OSPS",11};
        va_x86_vector_candidate choices[12]={0};
        va_x86_vector_options opts={0};
        va_operand src={0},dst={0},args[3]={{0}};
        va_instruction made={0};
        va_item marker={0};
        va_block block={0};
        va_mapping mapping={0};
        va_result result={0};
        uint16_t control=999, release=0;
        made.size=sizeof(made);
        CHECK(va_default(VA_X86,&p)==VA_OK);
        CHECK(va_x86_vector_lookup(alias,NULL,0,&n,&control)==VA_CAPACITY && n==5 && control==16);
        choices[0].code=123;
        CHECK(va_x86_vector_lookup(alias,choices,1,&n,&control)==VA_CAPACITY && choices[0].code==123);
        CHECK(va_x86_vector_lookup(alias,choices,12,&n,&control)==VA_OK && n==5 && control==16);
        CHECK(choices[0].name.len==6 && !memcmp(choices[0].name.data,"vcmpps",6));
        CHECK(va_x86_vector_lookup(alias,choices,12,&n,NULL)==VA_ARGUMENT);
        CHECK(va_x86_xmm(2,args)==VA_OK && va_x86_xmm(3,args+1)==VA_OK && va_x86_xmm(4,args+2)==VA_OK);
        CHECK(va_x86_select_vector(p,alias,args,3,opts,&made)==VA_OK &&
              made.operands[3].kind==VA_IMM && made.operands[3].value==control);
        CHECK(va_encode(&made,0,out,sizeof(out),&n)==VA_OK && n==5 && !memcmp(out,"\xc5\xe0\xc2\xd4\x10",5));
        CHECK(va_x86_push_flags(p,16,&made)==VA_OK && va_x86_push_flags(p,32,&made)==VA_PROFILE);
        CHECK(va_encode(&made,0,out,sizeof(out),&n)==VA_OK && n==2 && out[0]==0x66 && out[1]==0x9c);
        CHECK(va_x86_pop_flags(p,64,&made)==VA_OK && va_x86_pop_flags(p,64,NULL)==VA_ARGUMENT);
        CHECK(va_x86_retf(p,64,NULL,&made)==VA_OK && va_encode(&made,0,out,sizeof(out),&n)==VA_OK &&
              n==2 && out[0]==0x48 && out[1]==0xcb);
        CHECK(va_x86_retf(p,64,&release,&made)==VA_OK && va_encode(&made,0,out,sizeof(out),&n)==VA_OK &&
              n==4 && !memcmp(out,"\x48\xca\x00\x00",4));
        CHECK(va_x86_gpr(0,32,&dst)==VA_OK);
        src.kind=VA_MEM; src.width=32; src.displacement=0x1234;
        CHECK(va_x86_mov_moffs(p,32,&dst,&src,&made)==VA_OK);
        CHECK(va_encode(&made,0,out,sizeof(out),&n)==VA_OK && n==6 && !memcmp(out,"\x67\xa1\x34\x12\x00\x00",6));
        src.has_target=2;
        CHECK(va_x86_mov_moffs(p,32,&dst,&src,&made)==VA_OPERAND);
        CHECK(va_x86_mov_moffs(p,32,NULL,&src,&made)==VA_ARGUMENT);
        CHECK(va_x86_gpr(3,32,&src)==VA_OK && va_x86_reserved_nop(p,0x1f,&dst,&src,&made)==VA_PROFILE);
        {
            va_name sal={(const uint8_t*)"sal_r6",6};
            va_name test={(const uint8_t*)"test_r1",7};
            va_name add={(const uint8_t*)"add_82",6};
            va_profile legacy=p;
            legacy.mode=32;
            CHECK(va_x86_gpr(16,8,args)==VA_OK);
            args[1].kind=VA_IMM;
            args[1].value=1;
            CHECK(va_x86_select(p,sal,args,2,VA_X86_EVEX|VA_X86_FULL_IMMEDIATE,&made)==VA_OK);
            CHECK(va_x86_select(p,test,args,2,VA_X86_EVEX,&made)==VA_OPERAND);
            CHECK(va_encode(&made,0,out,sizeof(out),&n)==VA_OK && n==7 &&
                  !memcmp(out,"\x62\xfc\x7c\x08\xc0\xf0\x01",7));
            CHECK(va_x86_gpr(0,8,args)==VA_OK);
            CHECK(va_x86_select(p,test,args,2,0,&made)==VA_OK);
            CHECK(va_encode(&made,0,out,sizeof(out),&n)==VA_OK && n==3 && !memcmp(out,"\xf6\xc8\x01",3));
            CHECK(va_x86_select(legacy,add,args,2,0,&made)==VA_OK);
            CHECK(va_x86_select(p,add,args,2,0,&made)==VA_PROFILE);
            CHECK(va_encode(&made,0,out,sizeof(out),&n)==VA_OK && n==3 && !memcmp(out,"\x82\xc0\x01",3));
        }
        {
            va_name wide={(const uint8_t*)"reservednop_0f1f",16};
            va_name cyrix={(const uint8_t*)"UNDOC_DEDA",10};
            va_profile legacy=p;
            args[0]=dst; args[1]=src;
            CHECK(va_x86_select(p,wide,args,2,VA_X86_REP,&made)==VA_OK);
            args[1]=dst;
            CHECK(va_x86_select(p,wide,args,2,0,&made)==VA_OPERAND);
            wide.len=11;
            CHECK(va_x86_select(p,wide,args,2,0,&made)==VA_UNSUPPORTED);
            CHECK(va_encode(&made,0,out,sizeof(out),&n)==VA_OK && n==4 && !memcmp(out,"\xf3\x0f\x1f\xd8",4));
            legacy.mode=32;
            legacy.extensions_1=UINT64_C(1)<<44;
            CHECK(va_x86_select(legacy,cyrix,NULL,0,0,&made)==VA_OK);
            cyrix.len=5;
            CHECK(va_x86_select(legacy,cyrix,NULL,0,0,&made)==VA_UNSUPPORTED);
            CHECK(va_encode(&made,0,out,sizeof(out),&n)==VA_OK && n==2 && !memcmp(out,"\xde\xda",2));
        }
        p.extensions_1 |= UINT64_C(1)<<47;
        CHECK(va_x86_reserved_nop(p,0x1f,&dst,&src,&made)==VA_OK);
        CHECK(va_x86_reserved_nop(p,0x17,&dst,&src,&made)==VA_OPERAND);
        CHECK(va_encode(&made,0,out,sizeof(out),&n)==VA_OK && n==3 && !memcmp(out,"\x0f\x1f\xd8",3));
        marker.kind=VA_DATA;
        block.items=&marker; block.count=1; block.base=0x1000;
        CHECK(va_layout(&block,1,&mapping,1,NULL,0,&result)==VA_OK && result.size==0 &&
              result.mappings==1 && mapping.ip==block.base && mapping.len==0);
    }
    {
        va_profile p = {0};
        va_instruction i = {0};
        va_result result = {0};
        uint8_t out[512];
        size_t n = 0, k = 0;
        i.size = sizeof(i);
    {
        va_instruction cp={0};
        va_arm_mcp_info info={0};
        va_profile mainline={0};
        va_cursor slot={0};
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
        CHECK(va_arm_mcp_make(mainline,slot,key,args,5,&cp)==VA_OK && cp.effects.written==15);
        CHECK(va_arm_mcp_query(&cp,&info)==VA_OK && !info.gpr_written && !info.constrained);
        CHECK(va_encode(&cp,0,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x55\xee\xf6\xf0",4));
        mainline.extensions_1|=UINT64_C(1)<<8;
        CHECK(va_arm_mcp_make(mainline,slot,key,args,5,&cp)==VA_PROFILE);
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
        mainline.extensions_1|=UINT64_C(1)<<8;
        CHECK(va_arm_cde_make(mainline,slot,key,args,3,&custom)==VA_OK);
        CHECK(va_arm_cde_query(&custom,&info)==VA_OK && info.p0_read &&
              info.mask_before==8 && !info.mask_after && info.s_read==0xf000 && info.s_written==0xf000);
        CHECK(va_encode(&custom,0,out,sizeof(out),&n)==VA_OK && n==4 &&
              !memcmp(out,"\x20\xec\x44\x60",4));
    }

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

    uint8_t sw[]={0x45,2,0,0,0,0,0,0,0,1,0,0,0};
    va_cursor switch_cursor={0};
    CHECK(va_default(VA_CIL,&p)==VA_OK);
    CHECK(va_step(p,sw,sizeof(sw),1,&switch_cursor,&i,&n)==VA_OK);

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
        {
            uint16_t locals=99;
            uint8_t local_blob[]={0x07,0x02,0x08,0x45,0x08};
            va_span lspan={local_blob,sizeof(local_blob)};
            uint8_t bad_loc[]={0x0a,0x06,0x2a};
            va_span bad_body={bad_loc,sizeof(bad_loc)};
            uint8_t two_loc[]={0x16,0x13,0x01,0x11,0x01,0x26,0x2a};
            uint8_t fat_loc[19]={0x03,0x30,0x04,0x00,0x07,0x00,0x00,0x00,0x01,0x00,0x00,0x11};
            va_span fat_span={fat_loc,sizeof(fat_loc)};
            va_cil_entry entries5[5]={{0}};
            va_instruction detached={0};
            va_cil_method_def defs[2]={{0}};
            va_span body_out={0}, bad_pe={raw,sizeof(raw)};
            va_name tname={0};
            va_cil_token qtok={0x06000001,VA_CIL_METHOD};
            memcpy(fat_loc+12,two_loc,sizeof(two_loc));
            CHECK(va_cil_parse_local_signature(lspan,&locals)==VA_OK && locals==2);
            CHECK(va_cil_parse_local_signature(blob,&locals)==VA_INVALID);
            CHECK(va_cil_analyze_stack_locals(p,bad_body,&owner,-1,NULL,0,NULL,0,&stack)==VA_RANGE);
            CHECK(va_cil_analyze_stack_locals(p,fat_span,&owner,1,NULL,0,NULL,0,&stack)==VA_RANGE);
            CHECK(va_cil_analyze_stack_locals(p,fat_span,&owner,2,NULL,0,entries5,5,&stack)==VA_OK &&
                  stack.maximum==1 && stack.reachable==5);
            detached.size=sizeof(detached);
            CHECK(va_exact(&i,&detached)==VA_OK && !detached.bytes && !detached.len &&
                  detached.code==i.code && detached.operands[0].value==0x06000002);
            CHECK(va_cil_pe_methods(bad_pe,defs,2,&n)==VA_INVALID);
            CHECK(va_cil_pe_method_body(bad_pe,1,&body_out)==VA_INVALID);
            CHECK(va_cil_pe_token_name(bad_pe,qtok,&tname)==VA_INVALID);
            CHECK(va_cil_pe_analyze_method(p,bad_pe,1,entries,4,&stack)==VA_INVALID);
            CHECK(va_cil_pe_verify_method(p,bad_pe,1,0,entries,4,&stack)==VA_INVALID);
            CHECK(va_cil_pe_verify_method(p,bad_pe,1,2,entries,4,&stack)==VA_ARGUMENT);
        }
        {
            /* Owned CIL records: grouped prefix + ldind.i4, switch stops batch with VA_UNSUPPORTED. */
            const uint8_t cil_bytes[]={0xfe,0x13,0x4a, 0x45,0x00,0x00,0x00,0x00};
            va_cil_inst crows[2];
            va_cil_header ch={0};
            va_cursor cur={0};
            va_instruction expanded={0};
            va_cil_inst packed={0}, forged={0};
            va_name mn={0};
            uint8_t fmt[64], enc[32];
            size_t nf=0, ne=0, nw=0, nd=0, oc=0;
            va_operand c_ops[5]={{0}};
            va_profile x={0};
            CHECK(!va_default(VA_X86,&x));
            CHECK(va_cil_decode(x,cil_bytes,sizeof(cil_bytes),1,&cur,NULL,sizeof(crows[0]),0,&nw,&nd)==VA_UNSUPPORTED);
            CHECK(va_cil_decode(p,cil_bytes,sizeof(cil_bytes),1,&cur,crows,sizeof(crows[0]),2,&nw,&nd)==VA_UNSUPPORTED);
            CHECK(nw==1 && cur.position==3 && cur.ip==3);
            CHECK(!va_cil_inst_header(&crows[0],&ch) && ch.size==sizeof(ch) && ch.code==0x4a &&
                  ch.len==3 && ch.advance==3 && ch.opcode_offset==2 && ch.available && !ch.operand_count);
            CHECK(!va_cil_inst_operands(&crows[0],c_ops,5,&oc) && oc==0);
            CHECK(!va_cil_inst_mnemonic(&crows[0],&mn) && mn.len==8 && !memcmp(mn.data,"ldind.i4",8));
            CHECK(!va_cil_inst_format(&crows[0],fmt,sizeof(fmt),&nf) && nf>0);
            CHECK(!va_cil_inst_encode(&crows[0],0,enc,sizeof(enc),&ne) && ne==3 && !memcmp(enc,cil_bytes,3));
            expanded.size=sizeof(expanded);
            CHECK(!va_cil_inst_expand(p,&crows[0],cil_bytes,3,NULL,&expanded) && expanded.code==0x4a);
            CHECK(!va_cil_inst_pack(&expanded,&packed) && !memcmp(&packed,&crows[0],sizeof(packed)));
            forged=crows[0];
            forged.words[3]^=UINT64_C(1)<<63;
            CHECK(va_cil_inst_header(&forged,&ch)==VA_INVALID);
        }
        {
            /* Owned Arm records on A32 and narrow Thumb-16. */
            va_profile a32={0}, t32={0};
            const uint8_t a32_code[]={0x01,0x00,0x81,0xe2}; /* add r0, r1, #1 */
            const uint8_t th16_code[]={0x01,0x20, 0x70,0x47}; /* movs r0, #1; bx lr */
            va_arm_inst rows32[2];
            va_cursor c32={0};
            va_instruction ex32={0};
            va_arm_inst p32={0};
            uint8_t f1[64], f2[64];
            size_t n1=0, n2=0, nw=0, nd=0;
            CHECK(preset_named(VA_ARM,"a32",&a32));
            CHECK(preset_named(VA_ARM,"t32",&t32));
            CHECK(!va_arm_decode(a32,a32_code,4,1,&c32,rows32,sizeof(rows32[0]),1,&nw,&nd) && nw==1);
            ex32.size=sizeof(ex32);
            CHECK(!va_arm_inst_expand(a32,&rows32[0],a32_code,4,NULL,&ex32));
            CHECK(va_arm_inst_expand(t32,&rows32[0],NULL,0,NULL,&ex32)==VA_PROFILE);
            CHECK(!va_format(&ex32,VA_DEFAULT,f1,sizeof(f1),&n1) &&
                  !va_arm_inst_format(a32,&rows32[0],f2,sizeof(f2),&n2) && n1==n2 && !memcmp(f1,f2,n1));
            CHECK(!va_arm_inst_pack(&ex32,&p32));
            c32=(va_cursor){0};
            CHECK(!va_arm_decode(t32,th16_code,4,1,&c32,rows32,sizeof(rows32[0]),2,&nw,&nd) && nw==2 && c32.position==4);
            ex32.size=sizeof(ex32);
            CHECK(!va_arm_inst_expand(t32,&rows32[0],th16_code,2,NULL,&ex32) && ex32.len==2);
            CHECK(!va_format(&ex32,VA_DEFAULT,f1,sizeof(f1),&n1) &&
                  !va_arm_inst_format(t32,&rows32[0],f2,sizeof(f2),&n2) && n1==n2 && !memcmp(f1,f2,n1));
            CHECK(!va_arm_inst_pack(&ex32,&p32));
        }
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
            thumb_base.extensions_1=UINT64_C(1)<<4;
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
                  !neon.undefined_registers && !(neon.options & ~i.profile.options));
            CHECK(va_encode(&i,0,out,sizeof(out),&n)==VA_OK && n==4);
        }
        CHECK(va_arm_neon_at(16,k,&i)==VA_END && i.code==neon.t32_code);
        CHECK(va_arm_neon_at(64,0,&i)==VA_PROFILE && va_arm_neon_at(16,0,NULL)==VA_ARGUMENT);
        CHECK(va_arm_neon_register(128,16,&regs[0])==VA_OPERAND);
        for (k=0;k<3;++k) CHECK(va_arm_neon_register(128,(uint8_t)k,&regs[k])==VA_OK);
        CHECK(parity_profile(VA_ARM,"t32",&p)==VA_OK);
        CHECK(va_arm_neon_make(p,pred,0xef200840,regs,3,&i)==VA_OK);
        CHECK(va_arm_neon_query(&i,&neon)==VA_OK && neon.a32_code==0xf2200840 &&
              neon.allows_it && !neon.options && neon.suffix.len==3 &&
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

    }
    {
        va_profile a32={0}, t32={0};
        va_instruction ins={0};
        va_operand ops[3]={{0}};
        uint8_t out[4]={0};
        size_t n=0;
        va_name add={(const uint8_t*)"add",3}, adds={(const uint8_t*)"adds",4},
                beq={(const uint8_t*)"b.eq",4}, ldr={(const uint8_t*)"ldr",3};
        CHECK(parity_profile(VA_ARM,"a32",&a32)==VA_OK &&
              parity_profile(VA_ARM,"t32",&t32)==VA_OK);
        ins.size=sizeof(ins);
        ops[0].kind=VA_REG; ops[0].value=0;
        ops[1].kind=VA_REG; ops[1].value=1;
        ops[2].kind=VA_IMM; ops[2].value=3;
        CHECK(va_arm_select(a32,0x1000,add,-1,ops,3,&ins)==VA_OK &&
              !ins.len && ins.available && ins.effects.written==0 &&
              va_encode(&ins,0x1000,out,sizeof(out),&n)==VA_OK && n==4);
        CHECK(va_arm_select(t32,0x1000,add,-1,ops,3,&ins)==VA_OK &&
              !ins.len && ins.available && ins.effects.written==0 &&
              va_encode(&ins,0x1000,out,sizeof(out),&n)==VA_OK && n==4);
        CHECK(va_arm_select(t32,0x1000,adds,-1,ops,3,&ins)==VA_OK &&
              !ins.len && ins.available && ins.effects.written!=0 &&
              va_encode(&ins,0x1000,out,sizeof(out),&n)==VA_OK && n==2);
        memset(ops,0,sizeof(ops));
        ops[0].kind=VA_TARGET; ops[0].value=0x1010;
        CHECK(va_arm_select(a32,0x1000,beq,-1,ops,1,&ins)==VA_OK &&
              va_arm_select(a32,0x1000,beq,0,ops,1,&ins)==VA_OPERAND &&
              va_encode(&ins,0x1000,out,sizeof(out),&n)==VA_OK && n==4);
        CHECK(va_arm_select(t32,0x1000,beq,-1,ops,1,&ins)==VA_OK &&
              va_encode(&ins,0x1000,out,sizeof(out),&n)==VA_OK && n==2);
        ops[0].kind=VA_REG; ops[0].value=0;
        ops[1].kind=VA_TARGET; ops[1].value=0x1010;
        CHECK(va_arm_select(a32,0x1000,ldr,-1,ops,2,&ins)==VA_OK &&
              va_encode(&ins,0x1000,out,sizeof(out),&n)==VA_OK && n==4);
        CHECK(va_arm_select(t32,0x1000,ldr,-1,ops,2,&ins)==VA_OK &&
              va_encode(&ins,0x1000,out,sizeof(out),&n)==VA_OK && n==2);
    }
    {
        /* ABI 9 smoke checks: RISC-V, EVM, Lua/JIT, CPython, Wasm. */
        va_profile rp, ep, lp, cp, wp;
        CHECK(!parity_profile(VA_RISCV, "rv64gc", &rp));
        CHECK(!parity_profile(VA_EVM, "cancun", &ep));
        CHECK(!parity_profile(VA_LUA, "lua54", &lp));
        CHECK(!parity_profile(VA_CPYTHON, "cpython312", &cp));
        CHECK(!parity_profile(VA_WASM, "core", &wp));

        /* RISC-V Inst, select, auipc_addi, auipc_jalr, names, effects. */
        const uint8_t rv_bytes[] = {0x93, 0x00, 0x10, 0x00, 0x01, 0x00};
        va_cursor cur = {0};
        cur.ip = 0x1000;
        va_riscv_inst rrows[2];
        size_t wr = 0, need = 0;
        CHECK(!va_riscv_decode(rp, rv_bytes, sizeof(rv_bytes), 1, &cur, rrows, sizeof(rrows[0]), 2, &wr, &need) && wr == 2);
        uint64_t rbits[4] = {0};
        va_riscv_inst rround = {0};
        va_riscv_header rh = {0};
        va_riscv_fields rf = {0};
        va_riscv_effect re = {0};
        uint8_t fmt[128], enc[32];
        size_t nf = 0, ne = 0;
        CHECK(!va_riscv_inst_to_bits(&rrows[0], rbits) && !va_riscv_inst_from_bits(rbits, &rround) &&
              !memcmp(&rrows[0], &rround, sizeof(rround)));
        CHECK(!va_riscv_inst_header(&rrows[0], &rh) && rh.riscv_size == sizeof(rh) && !rh.riscv_compressed);
        CHECK(!va_riscv_inst_fields(&rrows[0], &rf) && rf.has_rd && rf.rv_rd == 1);
        CHECK(!va_riscv_inst_effects(&rrows[0], &re) && re.gpr_write == 2);
        CHECK(!va_riscv_inst_format(&rrows[0], fmt, sizeof(fmt), &nf) && nf > 0);
        CHECK(!va_riscv_inst_encode(&rrows[0], 0x1000, enc, sizeof(enc), &ne) && ne == 4 && !memcmp(enc, rv_bytes, 4));
        va_instruction p0 = {0}, p1 = {0}, sel = {0};
        p0.size = p1.size = sel.size = sizeof(va_instruction);
        CHECK(!va_riscv_auipc_addi(rp, 0x1000, 10, 0x12345, &p0, &p1));
        CHECK(!va_riscv_auipc_jalr(rp, 0x1000, 1, 6, 0x12344, &p0, &p1));
        va_name rn = {0}, cn = {0};
        CHECK(!va_riscv_reg_name(1, 1, &rn) && rn.len == 2 && !memcmp(rn.data, "ra", 2));
        CHECK(!va_riscv_csr_name(0x300, &cn) && cn.len == 7 && !memcmp(cn.data, "mstatus", 7));
        va_operand r_ops[3] = {0};
        r_ops[0].kind = VA_REG; r_ops[0].value = 10;
        r_ops[1].kind = VA_REG; r_ops[1].value = 0;
        r_ops[2].kind = VA_SIGNED; r_ops[2].value = 7;
        va_name rv_mn = {(const uint8_t *)"addi", 4};
        CHECK(!va_riscv_select(rp, 0x1000, rv_mn, r_ops, 3, &sel));

        /* EVM Inst, select, jumpdests, jump validation, stack analysis, EOF. */
        const uint8_t evm_bytes[] = {0x60, 0x04, 0x56, 0x00, 0x5b, 0x00};
        memset(&cur, 0, sizeof(cur));
        va_evm_inst erows[5];
        CHECK(!va_evm_decode(ep, evm_bytes, sizeof(evm_bytes), 1, &cur, erows, sizeof(erows[0]), 5, &wr, &need) && wr == 5);
        uint8_t pval[32] = {0};
        uint8_t is_short = 0;
        CHECK(!va_evm_inst_push_value(&erows[0], pval) && pval[31] == 4);
        CHECK(!va_evm_inst_is_short(&erows[0], &is_short) && !is_short);
        CHECK(!va_evm_inst_to_bits(&erows[0], rbits));
        va_evm_inst eround = {0};
        CHECK(!va_evm_inst_from_bits(rbits, &eround) && !memcmp(&erows[0], &eround, sizeof(eround)));
        CHECK(!va_evm_inst_format(&erows[0], fmt, sizeof(fmt), &nf) && nf > 0);
        CHECK(!va_evm_inst_encode(&erows[0], 0, enc, sizeof(enc), &ne) && ne == 2 && !memcmp(enc, evm_bytes, 2));
        uint8_t jd[4] = {0};
        CHECK(!va_evm_build_jumpdests(evm_bytes, sizeof(evm_bytes), jd, sizeof(jd), &ne) && ne == 1 && jd[0] == 0x10);
        va_evm_static_jump sj[4];
        CHECK(!va_evm_validate_jumps(ep, evm_bytes, sizeof(evm_bytes), sj, 4, &ne) && ne == 1);
        va_evm_stack_analysis esa = {0};
        va_evm_block_state ebs[4];
        CHECK(!va_evm_analyze_stack(ep, evm_bytes, sizeof(evm_bytes), &esa, ebs, 4, &ne) && esa.block_count >= 1);
        const uint8_t eof_bytes[] = {
            0xef, 0x00, 0x01, 0x01, 0x00, 0x04, 0x02, 0x00, 0x01, 0x00, 0x01,
            0x04, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00
        };
        va_span eof_sp = {eof_bytes, sizeof(eof_bytes)}, d_sp = {0};
        va_evm_eof_info ei = {0};
        va_evm_eof_type et = {0};
        va_span cs = {0};
        uint32_t ecode = 0;
        size_t edet = 0;
        CHECK(!va_evm_parse_eof(eof_sp, &ei, &et, 1, &cs, 1, NULL, 0, &d_sp) && ei.eof_codes == 1);
        CHECK(!va_evm_validate_eof(eof_sp, &ecode, &edet));
        va_name evm_mn = {(const uint8_t *)"add", 3};
        CHECK(!va_evm_select(ep, evm_mn, 0, NULL, 0, &sel));

        /* Lua Inst & select; invalid chunk verify rejects cleanly. */
        const uint8_t lua_word[] = {0x00, 0x00, 0x00, 0x00};
        memset(&cur, 0, sizeof(cur));
        va_lua_inst lrows[1];
        CHECK(!va_lua_decode(lp, lua_word, sizeof(lua_word), 1, &cur, lrows, sizeof(lrows[0]), 1, &wr, &need) && wr == 1);
        CHECK(!va_lua_inst_to_bits(&lrows[0], rbits));
        va_lua_inst lround = {0};
        CHECK(!va_lua_inst_from_bits(rbits, &lround) && !memcmp(&lrows[0], &lround, sizeof(lround)));
        uint8_t cbytes[16];
        size_t clen = sizeof(cbytes);
        CHECK(!va_lua_inst_capture_bytes(&lrows[0], cbytes, &clen) && clen == 0);
        va_span bad = {lua_word, sizeof(lua_word)};
        CHECK(va_lua_verify(bad, 0) != VA_OK && va_jit_verify(bad, 0) != VA_OK);

        /* CPython Inst, select, analyze_stack, invalid pyc rejection. */
        const uint8_t py_bytes[] = {0x97, 0x00, 0x79, 0x00};
        memset(&cur, 0, sizeof(cur));
        va_cpython_inst pyrows[2];
        CHECK(!va_cpython_decode(cp, py_bytes, sizeof(py_bytes), 1, &cur, pyrows, sizeof(pyrows[0]), 2, &wr, &need) && wr == 2);
        CHECK(!va_cpython_inst_to_bits(&pyrows[0], rbits));
        va_cpython_inst pyround = {0};
        CHECK(!va_cpython_inst_from_bits(rbits, &pyround) && !memcmp(&pyrows[0], &pyround, sizeof(pyround)));
        CHECK(!va_cpython_inst_format(&pyrows[0], fmt, sizeof(fmt), &nf) && nf > 0);
        CHECK(!va_cpython_inst_encode(&pyrows[0], 0, enc, sizeof(enc), &ne) && ne == 2 && !memcmp(enc, py_bytes, 2));
        va_python_code pcode = {0};
        pcode.profile = cp;
        pcode.code.data = py_bytes;
        pcode.code.len = sizeof(py_bytes);
        va_python_stack_summary pss = {0};
        va_python_stack_entry pse[4];
        CHECK(!va_python_analyze_stack(&pcode, 4, pse, 4, &pss) && pss.py_reachable >= 1);
        va_python_pyc_info pinfo = {0};
        va_span bad_pyc = {py_bytes, sizeof(py_bytes)};
        CHECK(va_python_pyc_header(bad_pyc, &pinfo) != VA_OK);

        /* Wasm Inst, operators, select, atomic, simd. */
        const uint8_t w_bytes[] = {0x41, 0x2a, 0x0b};
        memset(&cur, 0, sizeof(cur));
        va_wasm_inst wrows[2];
        CHECK(!va_wasm_decode(wp, w_bytes, sizeof(w_bytes), 1, &cur, wrows, sizeof(wrows[0]), 2, &wr, &need) && wr == 2);
        CHECK(!va_wasm_inst_to_bits(&wrows[0], rbits));
        va_wasm_inst wround = {0};
        CHECK(!va_wasm_inst_from_bits(rbits, &wround) && !memcmp(&wrows[0], &wround, sizeof(wround)));
        CHECK(!va_wasm_inst_format(&wrows[0], fmt, sizeof(fmt), &nf) && nf > 0);
        CHECK(!va_wasm_inst_encode(&wrows[0], 0, enc, sizeof(enc), &ne) && ne == 2 && !memcmp(enc, w_bytes, 2));
        va_operand w_ops[5];
        size_t woc = 0, wneed = 0;
        CHECK(!va_wasm_inst_operands(&wrows[0], w_ops, 5, &woc, NULL, 0, &wneed) && woc == 1);
        va_atomic_operator aop = {0};
        va_simd_operator sop = {0};
        CHECK(!va_wasm_atomic(0x00, &aop) && aop.name.len > 0);
        CHECK(!va_wasm_simd(0x00, &sop) && sop.name.len > 0);
    }
    {
        va_profile p = {0};
        va_cursor c = {0};
        va_instruction i = {0};
        i.size = sizeof(i);
        uint8_t out[256] = {0};
        size_t n = 0;
        va_power_vector vector = {0};
        uint8_t addv[] = {16, 34, 24, 0};
        va_name entry = {0};
        CHECK(va_preset_at(VA_POWER, 2, &entry, &p) == VA_OK);
        {
            va_profile xp = {0};
            va_cursor xc = {0};
            va_instruction xi = {0};
            va_power_inst xrec;
            uint8_t vadd128[] = {0x14, 0x81, 0x14, 0x1d};
            uint8_t xtext[64] = {0};
            size_t xlen = 0, xout = 0;
            uint8_t xenc[8] = {0};
            xi.size = sizeof(xi);
            CHECK(parity_profile(VA_POWER, "ppc64-vmx128", &xp) == VA_OK);
            CHECK(va_step(xp, vadd128, 4, 1, &xc, &xi, &xlen) == VA_OK);
            CHECK(va_format(&xi, VA_DEFAULT, xtext, sizeof(xtext), &xlen) == VA_OK &&
                  !strcmp((const char *)xtext, "vaddfp128 v100, v65, v34"));
            CHECK(va_power_inst_pack(&xi, &xrec) == VA_OK);
            CHECK(va_power_inst_encode(&xrec, 0, xenc, sizeof(xenc), &xout) == VA_OK &&
                  xout == 4 && !memcmp(xenc, vadd128, 4));
        }
        va_cursor vector_cursor = {0};
        CHECK(va_step(p, addv, 4, 1, &vector_cursor, &i, &n) == VA_OK);
        CHECK(va_power_vector_effects(&i, &vector) == VA_OK && vector.vsr_written == (UINT64_C(1) << 33));
        const uint8_t indexed[] = {0x7c, 0x64, 0x28, 0x2e};
        va_power_integer integer = {0};
        va_cursor at = {0};
        CHECK(va_default(VA_POWER, &p) == VA_OK);
        CHECK(va_step(p, indexed, sizeof(indexed), 1, &at, &i, &n) == VA_OK);
        CHECK(va_power_integer_effects(&i, &integer) == VA_OK &&
              integer.gpr_read == 48 && integer.gpr_written == 8 && !integer.gpr_undefined);
        (void)c;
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
        /* ABI 10: MIPS Inst, decode_state (delay slot), select, and Power Inst/select. */
        {
            va_profile mp = {0}, pp = {0}, rp_out = {0};
            CHECK(parity_profile(VA_MIPS, "mips32r2", &mp) == VA_OK);
            CHECK(parity_profile(VA_POWER, "power10", &pp) == VA_OK);
            const uint8_t m_stream[] = {0x00, 0x00, 0x00, 0x08, 0x01, 0x00, 0x42, 0x24};
            va_cursor mcur = {0};
            mcur.ip = 0x1000;
            va_mips_inst m0 = {0}, m1 = {0}, mround = {0};
            size_t mneed = 0, mwr = 0;
            CHECK(va_mips_decode_state(mp, m_stream, sizeof(m_stream), 1, &mcur, &m0, &mneed) == VA_OK);
            CHECK(va_mips_decode_state(mp, m_stream + 4, 4, 1, &mcur, &m1, &mneed) == VA_OK);
            va_mips_header mh = {0};
            CHECK(va_mips_inst_header(&m1, &mh) == VA_OK && mh.mips_size == sizeof(mh) && mh.mips_state_a != 0);
            CHECK(va_mips_inst_profile(&m1, &rp_out) == VA_OK && rp_out.target == VA_MIPS && rp_out.mode == 32);
            uint64_t mbits[4] = {0}, mnip = 0;
            size_t moc = 0;
            CHECK(va_mips_inst_to_bits(&m1, mbits) == VA_OK && va_mips_inst_from_bits(mbits, &mround) == VA_OK &&
                  !memcmp(&m1, &mround, sizeof(m1)));
            CHECK(va_mips_inst_next_ip(&m1, &mnip) == VA_OK && mnip == 0x1008);
            CHECK(va_mips_inst_operand_count(&m1, &moc) == VA_OK && moc == 3);
            va_effects mfx = {0};
            CHECK(va_mips_inst_effects(&m1, &mfx) == VA_OK);
            uint8_t mfmt[64], menc[8];
            size_t mf = 0, me = 0;
            CHECK(va_mips_inst_format(&m1, mfmt, sizeof(mfmt), &mf) == VA_OK && mf > 0);
            CHECK(va_mips_inst_encode(&m1, 0x1004, menc, sizeof(menc), &me) == VA_OK && me == 4);
            va_instruction mexp = {0}, msel = {0};
            mexp.size = msel.size = sizeof(mexp);
            CHECK(va_mips_inst_expand(mp, &m1, m_stream + 4, 4, NULL, &mexp) == VA_OK && mexp.origin.a == mh.mips_state_a);
            va_operand mops[3] = {{0}};
            mops[0].kind = VA_REG; mops[0].value = 2;
            mops[1].kind = VA_REG; mops[1].value = 3;
            mops[2].kind = VA_SIGNED; mops[2].value = 1;
            va_name m_mn = {(const uint8_t *)"addiu", 5};
            CHECK(va_mips_select(mp, 0x1000, m_mn, mops, 3, &msel) == VA_OK && !msel.len);
            va_mips_inst mpacked = {0};
            CHECK(va_mips_inst_pack(&msel, &mpacked) == VA_OK);
            memset(&mcur, 0, sizeof(mcur));
            va_mips_inst mbatch[2];
            CHECK(va_mips_decode(mp, m_stream, sizeof(m_stream), 1, &mcur, mbatch, sizeof(mbatch[0]), 2, &mwr, &mneed) == VA_OK && mwr == 2);

            const uint8_t p_stream[] = {0x60, 0x00, 0x00, 0x00};
            memset(&mcur, 0, sizeof(mcur));
            va_power_inst prow = {0}, pround = {0};
            CHECK(va_power_decode(pp, p_stream, sizeof(p_stream), 1, &mcur, &prow, sizeof(prow), 1, &mwr, &mneed) == VA_OK && mwr == 1);
            va_power_header ph = {0};
            CHECK(va_power_inst_header(&prow, &ph) == VA_OK && ph.power_size == sizeof(ph) && ph.power_len == 4);
            CHECK(va_power_inst_profile(&prow, &rp_out) == VA_OK && rp_out.target == VA_POWER && rp_out.mode == 64);
            CHECK(va_power_inst_to_bits(&prow, mbits) == VA_OK && va_power_inst_from_bits(mbits, &pround) == VA_OK &&
                  !memcmp(&prow, &pround, sizeof(prow)));
            CHECK(va_power_inst_effects(&prow, &mfx) == VA_OK);
            CHECK(va_power_inst_format(&prow, mfmt, sizeof(mfmt), &mf) == VA_OK && mf > 0);
            CHECK(va_power_inst_encode(&prow, 0, menc, sizeof(menc), &me) == VA_OK && me == 4 && !memcmp(menc, p_stream, 4));
            va_name p_mn = {(const uint8_t *)"nop", 3};
            CHECK(va_power_select(pp, 0, p_mn, NULL, 0, &msel) == VA_OK && !msel.len);
            va_power_inst ppacked = {0};
            CHECK(va_power_inst_pack(&msel, &ppacked) == VA_OK);
        }
    }
    if (argc > 1 && parity_check(argv[1])) return 1;
    if (argc > 2 && parity_bits(argv[2])) return 1;
    puts("Varcha C passed");
    return 0;
}
