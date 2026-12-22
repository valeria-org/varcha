#ifndef VARCHA_H
#define VARCHA_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
#define VA_ABI_VERSION 10u
/* Link and load the library supplied with these headers. Check
   va_version()==VA_ABI_VERSION first, then
   va_instruction_size()==sizeof(va_instruction) before exchanging structures.
   Inputs and returned views borrow immutable storage for each operation.
   Supply disjoint buffers and valid, aligned pointers. A NULL byte pointer is
   valid only at length zero. All output lengths are in bytes, excluding NUL. */
enum va_status {
 VA_OK=0, VA_MORE, VA_TRUNCATED, VA_INVALID, VA_UNSUPPORTED, VA_PROFILE,
 VA_OPERAND, VA_RANGE, VA_CAPACITY, VA_SCRATCH, VA_CONTEXT, VA_UNBOUND,
 VA_OVERLAP, VA_ALIGNMENT, VA_OVERFLOW, VA_ARGUMENT, VA_END
};
/* Supported modes are 16, 32 and 64 for x86 and Arm, 32/64 for MIPS and Power,
   fork IDs for EVM, dialect IDs for Lua, 311/312 for CPython, 1/2 for Wasm,
   335/Mono for CIL, and 32/64 for RISC-V. All target IDs 1..=10 are active.
   Unsupported IDs return VA_UNSUPPORTED. A mode outside the target's set returns VA_PROFILE. */
enum va_target {VA_X86=1, VA_ARM=2, VA_MIPS=3, VA_POWER=4, VA_EVM=5, VA_LUA=6, VA_CPYTHON=7, VA_WASM=8, VA_CIL=9, VA_RISCV=10};
enum va_operand_kind {VA_NONE, VA_REG, VA_IMM, VA_SIGNED, VA_TARGET, VA_MEM, VA_BYTES, VA_INDEX, VA_DEPTH};
enum va_flow {VA_NEXT,VA_BRANCH,VA_CONDITIONAL,VA_CALL,VA_RETURN,VA_INDIRECT,VA_TRAP,VA_STOP};
enum va_syntax {VA_DEFAULT, VA_INTEL, VA_GAS, VA_NASM, VA_MASM, VA_FAST};
/* Set reserved to zero. Each mask has its own discovery function, respectively
   va_option_at, va_extension_at, va_extension_1_at and va_extension_2_at.
   Unknown bits in any extension word return VA_PROFILE. */
typedef struct { uint16_t target, reserved; uint32_t mode; uint64_t options, extensions, extensions_1, extensions_2; } va_profile;
typedef struct { const uint8_t *data; size_t len; } va_name;
typedef struct { uint64_t ip,a,b; size_t position; } va_cursor;
typedef struct {
 uint64_t value;
 int64_t displacement;
 const uint8_t *data;
 size_t len;
 uint16_t base,index,width;
 uint8_t kind,scale,has_target;
} va_operand;
typedef struct {
 uint32_t read,written,cleared,set,undefined_flags;
 int32_t pop,push; /* -1 means unknown */
 uint8_t reads,writes;
} va_effects;
typedef struct {
 uint32_t size,code;
 va_profile profile;
 va_cursor origin;
 uint64_t advance,modifiers;
 const uint8_t *bytes;
 size_t len,opcode_offset;
 va_operand operands[5];
 va_effects effects;
 uint8_t flow,available;
 char mnemonic[48];
} va_instruction;
typedef struct {
 uint32_t size,code;
 size_t position,len;
 uint64_t ip,advance;
 uint8_t flow,available;
} va_summary;
/* Compact x86 index entry. All lengths and offsets count physical bytes
   from the instruction start. ModRM and SIB use 255 when absent. Other
   absent spans have length zero. EVEX disp8 occupies one byte regardless
   of its scale. A second immediate has its own span, as for ENTER. */
typedef struct {
 uint32_t size,code;
 size_t position;
 uint64_t ip,modifiers;
 uint8_t len,advance,flow,available;
 uint8_t prefix_len,opcode_offset,opcode_len,modrm,sib;
 uint8_t displacement,displacement_len,immediate,immediate_len,immediate2,immediate2_len;
} va_x86_field_summary;
enum va_item_kind {VA_INSTRUCTION,VA_REFERENCE,VA_BIND,VA_DATA,VA_ALIGN};
typedef struct {
 uint32_t kind,label,operand,alignment;
 uint8_t fill;
 const va_instruction *instruction;
 const uint8_t *data;
 size_t len;
} va_item;
typedef struct { uint64_t base; const va_item *items; size_t count; } va_block;
typedef struct {
 uint64_t ip,source_ip;
 size_t block,index,offset,len,source_len;
 uint32_t label;
 uint8_t has_label,widened,group_len,group_index; /* group_len=0 for standalone items */
} va_mapping;
typedef struct {size_t size, statement, mappings;} va_result;

/* RELAX variants try equivalent short x86 branches and eligible AMD64
   RIP/EIP-relative memory forms before widening. */
enum va_branch_policy {VA_EXACT, VA_WIDEN, VA_DIRECT, VA_ALLOW_INDIRECT,
                       VA_RELAX, VA_RELAX_DIRECT, VA_RELAX_INDIRECT,
                       /* A64 only. Authorize X16 (IP0) or X17 (IP1) on taken
                          indirect paths. BTI variants require a compatible
                          BTI instruction in the supplied layout. */
                       VA_A64_VENEER_IP0, VA_A64_VENEER_IP1,
                       VA_A64_BTI_IP0, VA_A64_BTI_IP1};
enum va_expansion {VA_SINGLE,VA_COUNTED_DIRECT,VA_COUNTED_INDIRECT,VA_JUMP_INDIRECT,
 VA_CALL_INDIRECT,VA_CONDITIONAL_INDIRECT,VA_CONDITIONAL_DIRECT,
 VA_A64_PAGE_IP0,VA_A64_PAGE_IP1,VA_A64_WIDE_IP0,VA_A64_WIDE_IP1,
 VA_A64_LITERAL_PAGE,VA_A64_LITERAL_IP0,VA_A64_LITERAL_IP1};
/* Supply the input branch, first output IP of the statement and its expansion.
   The taken path writes X registers in gpr_written. btype is 1 for BR and
   2 for BLR. return_ip is set only for BLR. No literal pool is required. */
typedef struct {
 uint64_t return_ip;
 uint32_t gpr_written;
 uint8_t scratch,guard_words,address_words,btype;
} va_a64_veneer;
int32_t va_a64_veneer_info(const va_instruction *branch,uint64_t ip,uint32_t expansion,
 va_a64_veneer *out);
enum va_record_kind {
 VA_PART_INSTRUCTION=1,VA_PART_DATA,VA_PART_PADDING,VA_PART_LITERAL,
 VA_FIELD_RELATIVE=17,VA_FIELD_ABSOLUTE,VA_FIELD_INSTRUCTION,VA_FIELD_BIG_ENDIAN
};
typedef struct {uint32_t label; uint64_t address;} va_symbol;
enum va_page_target {VA_PAGE_LABEL, VA_PAGE_ABSOLUTE, VA_PAGE_SOURCE};
/* A64 ADRP and its immediate successor. statement counts every item across
   all blocks. Zero address for a label and label for the two address kinds.
   VA_PAGE_SOURCE follows a decoded instruction start across relocation. */
typedef struct {
 size_t statement;
 uint32_t kind,label;
 uint64_t address;
 int64_t addend;
} va_page_pair;
typedef struct {
 size_t statement,offset,len;
 uint64_t ip,target; /* instruction IP for parts, relocation base and destination for fields */
 uint32_t label;
 uint8_t kind,has_label,expansion,address_bits; /* relative arithmetic wraps at address_bits */
} va_record;
typedef struct {
 uint32_t size,branches; /* initialize size to sizeof(va_layout_options) */
 const va_symbol *symbols;
 size_t symbol_count;
 va_record *records;
 size_t record_capacity,record_count;
} va_layout_options;

/* Select by canonical mnemonic plus typed operands. The result has no source
   bytes, can be formatted before layout and owns all its operand values.
   Set out->size first. Failed calls leave out unchanged. Use VA_TARGET for
   direct transfers. Default flags for CCMP/CTEST use RFLAGS bits 0,6,7,11
   shifted left by 16. The flags below apply only to this one selection. */
enum va_x86_select_flags {VA_X86_NF=1,VA_X86_LOCK=2,VA_X86_FULL_IMMEDIATE=4,VA_X86_NEAR=8,VA_X86_ZU=16,
                          VA_X86_XACQUIRE=32,VA_X86_XRELEASE=64,VA_X86_OPERAND_OVERRIDE=128,
                          VA_X86_REP=256,VA_X86_REPNE=512,VA_X86_ADDRESS_OVERRIDE=1024,
                          VA_X86_BND=2048,VA_X86_BRANCH16=4096,
                          /* IP width is independent of the short/near choice.
                             Select one hint or one segment override. */
                          VA_X86_BRANCH32=1<<20,VA_X86_BRANCH64=1<<21,
                          VA_X86_HINT_TAKEN=1<<28,VA_X86_HINT_NOT_TAKEN=1<<29,VA_X86_NOTRACK=1<<30,
                          VA_X86_ES=0x2000,VA_X86_CS=0x4000,VA_X86_SS=0x8000,
                          VA_X86_DS=0x20000,VA_X86_FS=0x40000,VA_X86_GS=0x80000,
                          /* Stack operand size for PUSH/POP, PUSHF/POPF and ENTER/LEAVE. */
                          VA_X86_STACK16=1<<24, VA_X86_STACK32=1<<25, VA_X86_STACK64=1<<26};
/* Require an APX EVEX encoding, like the {evex} pseudo prefix. The selector
   first chooses the ordinary operation, width and direction. It keeps an
   EVEX form already implied by NF, a new data destination, ZU or extended
   registers, and otherwise rebuilds the same form in the promoted map.
   Short accumulator and embedded-register forms use their ModRM
   equivalents. Operations without an EVEX form return VA_OPERAND. The flag
   requests neither NF nor a new data destination. This bit exceeds the
   range of a portable C11 int enumerator. FULL_IMMEDIATE requests a count
   byte even when a rotate or shift count is one. */
#define VA_X86_EVEX UINT32_C(0x80000000)
int32_t va_x86_mnemonic_at(size_t index,va_name *name);
int32_t va_x86_gpr(uint8_t index,uint16_t width,va_operand *out);
/* AH, CH, DH and BH are separate from low byte registers SPL through DIL. */
int32_t va_x86_high8(uint8_t index,va_operand *out);
/* ST(0) through ST(7), IDs 237 through 244, relative to x87 TOP. */
int32_t va_x86_st(uint8_t index,va_operand *out);
/* MM0 through MM7. */
int32_t va_x86_mm(uint8_t index,va_operand *out);
/* TMM0 through TMM7, register IDs 261 through 268. The active tile shape
   depends on configuration, so these registers have no fixed bit width. */
int32_t va_x86_tmm(uint8_t index,va_operand *out);
/* Control and debug fields accept 0 through 15 at width 32, 0 through 31 at width 64.
   Reserved fields are representable for structural decoding. */
int32_t va_x86_cr(uint8_t index,uint16_t width,va_operand *out);
int32_t va_x86_dr(uint8_t index,uint16_t width,va_operand *out);
int32_t va_x86_tr(uint8_t index,va_operand *out);
/* BND0..3 are architectural. Indices 4..15 preserve reserved fields. */
int32_t va_x86_bnd(uint8_t index,va_operand *out);
int32_t va_x86_xmm(uint8_t index,va_operand *out);
int32_t va_x86_ymm(uint8_t index,va_operand *out);
int32_t va_x86_zmm(uint8_t index,va_operand *out);
int32_t va_x86_bsr0(va_operand *out);
/* EVEX mask 0 disables predication. Rounding values 1..4 request embedded
   rounding with SAE, 5 requests SAE alone. Use zero for ordinary operation. */
enum va_evex_rounding { VA_EVEX_NONE,VA_EVEX_RN,VA_EVEX_RD,VA_EVEX_RU,VA_EVEX_RZ,VA_EVEX_SAE };
typedef struct { uint8_t mask,zeroing,broadcast,rounding; } va_evex_options;
/* The vector selector covers legacy, VEX, EVEX and XOP. Use bits=0
   to infer the width. VA_CONTEXT indicates an ambiguous vector length.
   address accepts the address-size override and segment bits only. */
#define VA_VECTOR_ADDRESS_OVERRIDE UINT64_C(32)
#define VA_VECTOR_ES UINT64_C(0x2600)
#define VA_VECTOR_CS UINT64_C(0x2e00)
#define VA_VECTOR_SS UINT64_C(0x3600)
#define VA_VECTOR_DS UINT64_C(0x3e00)
#define VA_VECTOR_FS UINT64_C(0x6400)
#define VA_VECTOR_GS UINT64_C(0x6500)
enum va_vector_prefix {
 VA_VECTOR_AUTO=0,VA_VECTOR_LEGACY,VA_VECTOR_VEX,VA_VECTOR_EVEX,VA_VECTOR_XOP
};
typedef struct {
 va_name name;
 uint32_t code;
 uint16_t bits;
 uint8_t prefix,reserved;
} va_x86_vector_candidate;
typedef struct {
 uint64_t address;
 va_evex_options evex;
 uint16_t bits;
 uint8_t prefix,reserved;
} va_x86_vector_options;
/* Query with NULL,0 first. VA_CAPACITY reports the required number of
   entries and leaves the array unchanged. Name views have static lifetime. */
int32_t va_x86_vector_candidates(va_x86_vector_candidate *out,size_t capacity,size_t *needed);
/* Resolve one canonical name or alias, including source width constraints.
   Both needed and immediate are set on success and VA_CAPACITY. Candidate
   names are canonical. immediate is the implied imm8 or this sentinel. */
enum { VA_X86_NO_CONTROL = 256 };
int32_t va_x86_vector_lookup(va_name name,va_x86_vector_candidate *out,
                             size_t capacity,size_t *needed,uint16_t *immediate);
int32_t va_x86_vector_options_query(const va_instruction *view,va_x86_vector_options *out);
int32_t va_x86_select_vector(va_profile profile,va_name name,const va_operand *args,
                             size_t count,va_x86_vector_options options,va_instruction *out);
enum va_ace_scale_format { VA_ACE_NO_SCALE,VA_ACE_E8M0,VA_ACE_E5M3 };
enum va_bsr_access {
 VA_BSR_NONE,VA_BSR_INIT,VA_BSR_WRITE_FULL,VA_BSR_WRITE_HIGH,VA_BSR_WRITE_LOW,
 VA_BSR_READ_HIGH,VA_BSR_READ_LOW,VA_BSR_READ_GROUPS
};
/* AVX10 additions, ACE and AMX-AVX512 data operations. avx10_version is zero
   for ACE and AMX. bits is the encoded vector length, zero for BSRINIT.
   group_a and group_b are valid with VA_BSR_READ_GROUPS. */
typedef struct {
 va_name name;
 uint32_t code;
 uint16_t bits;
 uint8_t avx10_version,opcode_map,opcode,pp,w;
 va_evex_options options;
 uint8_t bsr_access,group_a,group_b;
 uint8_t butterfly,twiddle_select,pair_select,gentleman_sande,reserved_control;
 uint8_t scale_format,reserved_scale;
 /* Register IDs, both zero for instructions without a ZMM pair. MXCSR
    fields apply only to TOP1PS and TOP1PD. */
 uint16_t source_pair[2],mxcsr_read,mxcsr_written;
} va_x86_vector_info;
int32_t va_x86_vector_at(size_t index,va_x86_vector_info *out);
int32_t va_x86_vector_query(const va_instruction *view,va_x86_vector_info *out);
int32_t va_x86_vector_make(va_profile profile,uint32_t code,const va_operand *args,
                           size_t count,va_evex_options options,va_instruction *out);
int32_t va_x86_opmask(uint8_t index,va_operand *out);
/* Select x86-knc for the Intel Knights Corner dialect. Initialization
   with all zeros requests no transform, writemask or eviction hint. */
enum va_mvex_transform {
 VA_MVEX_IDENTITY=0, VA_MVEX_BROADCAST_ONE, VA_MVEX_BROADCAST_FOUR,
 VA_MVEX_FLOAT16, VA_MVEX_UINT8, VA_MVEX_SINT8, VA_MVEX_UINT16, VA_MVEX_SINT16,
 VA_MVEX_DCBA, VA_MVEX_CDAB, VA_MVEX_BADC, VA_MVEX_DACB, VA_MVEX_AAAA,
 VA_MVEX_BBBB, VA_MVEX_CCCC, VA_MVEX_DDDD, VA_MVEX_CONTROL, VA_MVEX_SAE,
 VA_MVEX_RN, VA_MVEX_RD, VA_MVEX_RU, VA_MVEX_RZ,
 VA_MVEX_RN_SAE, VA_MVEX_RD_SAE, VA_MVEX_RU_SAE, VA_MVEX_RZ_SAE
};
typedef struct { uint8_t mask,transform,eviction,reserved; } va_mvex_options;
typedef struct {
 va_name name;
 uint32_t code;
 uint8_t opcode_map,opcode,pp,w,group,mvex,requires_mask,writes_mask;
 va_mvex_options options;
} va_x86_knc_info;
/* Enumeration ends at VA_END. Group 255 means no opcode extension.
   Query inspects the original record. Make requires initialized out->size. */
int32_t va_x86_knc_at(size_t index,va_x86_knc_info *out);
int32_t va_x86_knc_query(const va_instruction *view,va_x86_knc_info *out);
int32_t va_x86_knc_make(va_profile profile,uint32_t code,const va_operand *args,
 size_t count,va_mvex_options options,va_instruction *out);
/* Select a Knights Corner form by case-insensitive published name, as
   va_x86_select_vector does for the modern catalog. Each form with that name
   that builds with the operands and options is a candidate. The shortest
   encoding wins, then the lower form ID. A direct mask branch takes its
   short form, which layout may widen. Use va_x86_knc_make for the undoc
   selectors. Set out->size first. */
int32_t va_x86_select_knc(va_profile profile,va_name name,const va_operand *args,
 size_t count,va_mvex_options options,va_instruction *out);
/* Segment register indices 0 through 5 select ES, CS, SS, DS, FS and GS. */
int32_t va_x86_segment(uint8_t index,va_operand *out);
/* Widths are in bits. NULL release omits the RETF immediate, unlike &zero. */
int32_t va_x86_push_flags(va_profile profile,uint8_t bits,va_instruction *out);
int32_t va_x86_pop_flags(va_profile profile,uint8_t bits,va_instruction *out);
int32_t va_x86_retf(va_profile profile,uint8_t bits,const uint16_t *release,
                    va_instruction *out);
/* MOV accumulator and a displacement-only memory operand, in Intel order. */
int32_t va_x86_mov_moffs(va_profile profile,uint8_t address_bits,const va_operand *dst,
                         const va_operand *src,va_instruction *out);
/* FORCE_RESERVED_NOP dialect only. Supply the opcode byte after 0F. */
int32_t va_x86_reserved_nop(va_profile profile,uint8_t byte,const va_operand *dst,
                            const va_operand *src,va_instruction *out);
/* Opcode-qualified selectors include reservednop_0f0d and reservednop_0f18
   through reservednop_0f1f (r/m,reg), plus eight undoc_XXXX Cyrix forms.
   Bare reservednop and undoc are ambiguous. REP/REPNE select F3/F2 on
   reserved NOPs. The profile must permit the requested interpretation. */
int32_t va_x86_select(va_profile profile,va_name name,const va_operand *args,
                      size_t count,uint32_t flags,va_instruction *out);
/* The va_x86_select name and flags that rebuild a decoded or constructed
   scalar instruction. Names shared by several encodings map to their
   qualified selectors: far transfers, reserved NOPs, Cyrix duplicates,
   sal_r6, the _82 forms and test_r1. The flags carry the APX controls
   including VA_X86_EVEX, LOCK and HLE hints, BND, repeat prefixes, stack,
   branch and far widths, address size, segments and the CCMP or CTEST
   default flags. Selecting with them reproduces the form ID except where
   several encodings share the operands. SIMD and Knights Corner forms
   return VA_UNSUPPORTED: see va_x86_vector_options_query and
   va_x86_knc_query. The name is static. */
int32_t va_x86_select_query(const va_instruction *view,va_name *name,uint32_t *flags);
/* Choose the short form of a checked direct JMP, Jcc, JKcc or XBEGIN, the
   near form of a relative branch, or switch a PC-relative memory operand
   between RIP (64) and zero-extended EIP (32) in long mode. Layout checks
   the final reach. VA_UNSUPPORTED means no such form, and out is unchanged.
   The result keeps the input's source span as layout provenance, so query
   or format it after va_exact. Set both size fields first. */
int32_t va_x86_shorten(const va_instruction *view,va_instruction *out);
int32_t va_x86_promote(const va_instruction *view,va_instruction *out);
int32_t va_x86_set_relative_ip_width(const va_instruction *view,uint8_t bits,va_instruction *out);
/* Operation classifiers. VA_OK writes the static name of the instruction's
   operation in that family, which is also its scalar selector. AMX names
   the form. VA_UNSUPPORTED means the instruction is outside the family. */
enum va_x86_operation_family {
 VA_X86_FAMILY_SYSTEM, VA_X86_FAMILY_STATE, VA_X86_FAMILY_DESCRIPTOR, VA_X86_FAMILY_MSR,
 VA_X86_FAMILY_MPX, VA_X86_FAMILY_FIXED01, VA_X86_FAMILY_HISTORICAL, VA_X86_FAMILY_CYRIX,
 VA_X86_FAMILY_KEY_LOCKER, VA_X86_FAMILY_AMX
};
int32_t va_x86_operation(const va_instruction *view,uint32_t family,va_name *name);
/* Structural facts of a record. far_pointer marks a direct far CALL or JMP
   with far_selector and far_offset. far_offset_bits is the offset width of
   any far transfer. loaded_segment is the segment register written by a
   far-pointer load or LKGS. amx_pair holds both tiles of a pair load.
   operand_bits is the operand width. condition is the code 0..15 of Jcc,
   SETcc, CMOVcc and their APX forms, or 255. Its inverse is condition ^ 1
   and condition_reads holds the RFLAGS bits it tests. address_bits is the
   effective address width. Absent IDs and widths are zero. */
typedef struct {
 uint64_t far_offset;
 uint16_t far_selector,far_offset_bits,loaded_segment,amx_pair[2],operand_bits;
 uint32_t condition_reads;
 uint8_t address_bits,condition,far_pointer,jmpabs,xbegin,xop,simd0f,amx;
} va_x86_traits;
int32_t va_x86_traits_query(const va_instruction *view,va_x86_traits *out);
/* The width at which a relative target with a 1-, 2- or 4-byte field wraps.
   This is the branch width, except that XBEGIN uses the EIP or RIP width. */
int32_t va_x86_relative_target_bits(const va_instruction *view,uint8_t field_bytes,uint8_t *bits);
/* Width in bits, VA_X86_CLASS_* class and index of a register ID. high_byte
   marks AH, CH, DH and BH. An unknown ID returns VA_OPERAND. */
typedef struct { uint16_t bits; uint8_t register_class,index,high_byte,reserved[3]; } va_x86_register;
int32_t va_x86_register_query(uint16_t id,va_x86_register *out);
/* Encode like va_encode and describe the new physical fields, including a
   shrunk displacement, in a field summary at position zero. On VA_CAPACITY
   only needed changes. */
int32_t va_x86_encode_fields(const va_instruction *view,uint64_t ip,uint8_t *out,size_t cap,
 size_t *needed,va_x86_field_summary *fields);

enum va_x86_cpu {VA_ARCHITECTURAL,VA_INTEL_13900P,VA_RYZEN_7700X,
                 VA_INTEL_13900E,VA_RYZEN_3900X,VA_XEON_SILVER_4110,
                 VA_INTEL_9600KF_HYPERVISOR};
/* Model identity is separate from the 64-bit default profile and flag rules.
   Names are borrowed, static UTF-8. An empty archive means no comparison file. */
typedef struct { va_name name,vendor,archive; va_profile profile; uint32_t flags; } va_x86_processor;
int32_t va_x86_processor_at(size_t index,va_x86_processor *out);
/* Recompute mode-dependent features for 16, 32 or 64 bits. The unqualified
   function above is the 64-bit shorthand. */
int32_t va_x86_processor_at_mode(size_t index,uint32_t mode,va_x86_processor *out);
/* Processor generations before CPUID, oldest first. FEATURE covers every
   later form, whose CPUID feature flags the other profile words model.
   excluded_by is the extensions_2 bit that removes a generation's additions
   and profile_bits the bits of a processor of that generation. Enumerate
   va_x86_generation_at from zero to VA_END. */
enum va_x86_generation {
 VA_X86_GEN_8086, VA_X86_GEN_80186, VA_X86_GEN_80286, VA_X86_GEN_80386,
 VA_X86_GEN_80486, VA_X86_GEN_CPUID, VA_X86_GEN_FEATURE
};
typedef struct { va_name name; uint64_t excluded_by,profile_bits; } va_x86_generation_info;
int32_t va_x86_generation_at(uint32_t generation,va_x86_generation_info *out);
/* The generation of a decoded or constructed instruction, including 80386
   prefixes and segment registers in 16-bit code, of a form ID under a
   profile's mode, and the newest generation a profile admits. Long mode is
   always FEATURE. */
int32_t va_x86_generation_query(const va_instruction *view,uint32_t *generation);
int32_t va_x86_form_generation(va_profile profile,uint32_t code,uint32_t *generation);
int32_t va_x86_profile_generation(va_profile profile,uint32_t *generation);
/* Models from the 8086 to the 80486 with CPUID and their decode profiles at
   a mode. The 8086 to 80286 models are 16-bit only. */
typedef struct { va_name name; va_profile profile; uint32_t generation; } va_x86_generation_model;
int32_t va_x86_generation_model_at(size_t index,uint32_t mode,va_x86_generation_model *out);
/* A group is a conjunction. Satisfying any complete group meets the
   reported CPUID fields. OS state, privilege and inherited restrictions
   are separate. Group numbers start at zero and are contiguous.
   Compare (register_value & mask) to value, using >= if at_least is set.
   VA_UNSUPPORTED means there is no classification. On VA_CAPACITY only
   *needed changes. Use NULL,0 to discover the required number of tests. */
enum va_x86_cpuid_register { VA_X86_CPUID_EAX, VA_X86_CPUID_EBX, VA_X86_CPUID_ECX, VA_X86_CPUID_EDX };
typedef struct {
 uint32_t leaf,subleaf,mask,value;
 uint8_t reg,at_least,group,reserved;
} va_x86_cpuid_test;
int32_t va_x86_cpuid(const va_instruction *view,va_x86_cpuid_test *dst,size_t capacity,size_t *needed);
/* Select the vendor's CPUID enumeration rules for decoded PREFETCH forms.
   This never reinterprets a decoded instruction under another profile. */
enum va_x86_vendor { VA_X86_VENDOR_GENERIC=0, VA_X86_VENDOR_INTEL=1, VA_X86_VENDOR_AMD=2 };
int32_t va_x86_cpuid_for(const va_instruction *view,uint32_t vendor,va_x86_cpuid_test *dst,size_t capacity,size_t *needed);
#define VA_X86_INVALID_LOCK (UINT64_C(1) << 63)
enum va_x86_lock_use {VA_LOCK_ABSENT,VA_LOCK_ALLOWED,VA_LOCK_FORBIDDEN};
enum va_x86_hint {VA_HINT_NONE,VA_HINT_DEFINED,VA_HINT_RESERVED,VA_HINT_INVALID_OPERAND,VA_HINT_INACTIVE};
enum va_x86_hle {VA_HLE_NONE,VA_HLE_XACQUIRE,VA_HLE_XRELEASE};
enum va_x86_fault {VA_FAULT_UNKNOWN=0,VA_FAULT_UD=6,VA_FAULT_GP=13};
typedef struct {
 uint8_t lock,hint,hle,requires_ring0,fault,invalid_operand,invalid_mode;
} va_x86_diagnostics;
/* Read original bytes. cpl=-1 means unknown, 0..3 a protected-mode CPL.
   VA_FAULT_UNKNOWN means no covered rule identified a fault. A clear
   requires_ring0 flag makes no guarantee about other privilege checks. */
int32_t va_x86_diagnose(const va_instruction *view,int32_t cpl,va_x86_diagnostics *out);
/* Execution facts for MONITOR/MWAIT, VMCALL and RSM. A zeroed record
   preserves va_x86_diagnose semantics. All fields except vmx are va_x86_fact. */
enum va_x86_fact {VA_X86_UNSPECIFIED,VA_X86_FALSE,VA_X86_TRUE};
enum va_vmx_state {VA_VMX_UNKNOWN,VA_VMX_OUTSIDE,VA_VMX_ROOT,VA_VMX_NON_ROOT,VA_VMX_ROOT_COMPATIBILITY};
typedef struct {
 uint8_t monitor_user,vmx,in_smm,rsm_cpl0_only;
} va_x86_privilege_state;
int32_t va_x86_diagnose_with(const va_instruction *view,int32_t cpl,va_x86_privilege_state state,va_x86_diagnostics *out);
enum va_x86_access {
 VA_X86_READ=1, VA_X86_WRITE, VA_X86_READ_WRITE, VA_X86_CONDITIONAL_READ,
 VA_X86_CONDITIONAL_WRITE, VA_X86_READ_CONDITIONAL_WRITE,
 VA_X86_CONDITIONAL_READ_WRITE, VA_X86_ADDRESS
};
enum va_x86_role {
 VA_X86_USE_OPERAND, VA_X86_USE_BASE, VA_X86_USE_INDEX, VA_X86_USE_SEGMENT,
 VA_X86_USE_MASK, VA_X86_USE_IMPLICIT, VA_X86_USE_STACK, VA_X86_USE_STRING
};
enum va_x86_unknown {
 VA_X86_UNKNOWN_REGISTERS=1, VA_X86_UNKNOWN_MEMORY=2, VA_X86_UNKNOWN_STACK=4,
 VA_X86_UNKNOWN_CONDITION=8, VA_X86_UNKNOWN_WIDTH=16, VA_X86_INVALID_USAGE=32
};
typedef struct {
 va_operand location;
 uint16_t segment,zero_extends_to;
 uint8_t access,role,slot,address_bits,vsib_bits,reserved[7];
} va_x86_use;
/* Pass the original EVEX/MVEX k bits or packed vector sign bits. VA_OK writes
   a nominal memory expression, its element width and a logical memory
   element bitset. Bit j denotes VSIB lane j or byte offset j * element_bits/8
   from the scalar origin. No fault prediction. Errors leave outputs alone. */
int32_t va_x86_masked_memory_use(const va_instruction *view,uint64_t mask,
                                 va_x86_use *out,uint8_t *element_bits,uint64_t *active);
/* VA_CONTEXT from the plain query requests additional MVEX input.
   STREAM_ORIGIN is the nominal linear stream start, already adjusted
   by -64 for high forms. PERMUTE_INDICES packs the low four bits of each
   VPERMD index into bits 4*j..4*j+3. REMAINING_MASK holds the observed
   k register after one successful gather/scatter invocation. */
enum va_x86_mvex_memory_context {
 VA_X86_MVEX_STREAM_ORIGIN=1, VA_X86_MVEX_PERMUTE_INDICES, VA_X86_MVEX_REMAINING_MASK
};
int32_t va_x86_mvex_masked_memory_use(const va_instruction *view,uint64_t mask,
                                      uint32_t kind,uint64_t value,
                                      va_x86_use *out,uint8_t *element_bits,uint64_t *active);
/* Register-indexed memory BT/BTS/BTR/BTC. index is the raw register
   value. The low operand-width bits are signed. VA_OK writes the adjusted
   word address expression and a zero-based bit within that word. */
int32_t va_x86_bit_string_use(const va_instruction *view,uint64_t index,
                              va_x86_use *out,uint8_t *bit);
/* Scalar registers and segment bases have element = element_bits = 0.
   VSIB values specify one lane and its width in bits, 32 or 64. */
typedef struct {
 uint16_t reg;
 uint8_t element,element_bits;
 uint32_t reserved;
 uint64_t value;
} va_x86_address_value;
/* Evaluate one nominal memory event from va_x86_usage. Provide zero for
   a flat segment base. Clear the entry's segment for the effective offset.
   Missing or duplicate required inputs yield VA_CONTEXT. An invalid expression
   or lane yields VA_OPERAND. Only VA_OK writes out. No memory is accessed at
   the calculated address. See also va_x86_usage_info.unknown. */
int32_t va_x86_virtual_address(const va_x86_use *entry,uint8_t element,
                               const va_x86_address_value *values,size_t count,
                               uint64_t *out);
typedef struct {
 va_effects effects;
 int64_t stack_delta;
 uint32_t unknown;
 uint8_t has_stack_delta,reserved[3];
} va_x86_usage_info;
/* Inspect original bytes or a checked constructed instruction. Slots are zero
   based, 255 for implicit. Absent register IDs and VSIB widths are zero.
   VA_X86_ADDRESS means address calculation only. Check unknown before relying
   on completeness. Stack delta is in bytes when has_stack_delta is set.
   Capacity and needed count records. Supply NULL,0 to size the array. Only
   needed is written on VA_CAPACITY. Empty results still fill info on VA_OK. */
int32_t va_x86_usage(const va_instruction *view,va_x86_usage_info *info,
                     va_x86_use *out,size_t capacity,size_t *needed);
/* Same output rules. stack_bits selects the SS stack-address width, 16 or
   32 outside 64-bit mode, 64 in 64-bit mode. A mismatch returns VA_PROFILE.
   The ordinary query uses the code width. Neither changes the instruction. */
int32_t va_x86_usage_with_stack(const va_instruction *view,uint32_t stack_bits,
                                va_x86_usage_info *info,va_x86_use *out,
                                size_t capacity,size_t *needed);
/* Same stack and output rules, with the original REP count. Address size
   selects the low count bits. A memory use still describes one element.
   No change for other instructions, invalid records or unspecified F2. */
int32_t va_x86_usage_with_repeat(const va_instruction *view,uint32_t stack_bits,
                                 uint64_t count,va_x86_usage_info *info,
                                 va_x86_use *out,size_t capacity,size_t *needed);
enum va_x86_string_op {VA_X86_INS,VA_X86_OUTS,VA_X86_MOVS,VA_X86_CMPS,
                       VA_X86_STOS,VA_X86_LODS,VA_X86_SCAS};
enum va_x86_repeat {VA_REPEAT_ONCE,VA_REPEAT_REP,VA_REPEAT_REPE,
                    VA_REPEAT_REPNE,VA_REPEAT_UNSPECIFIED_F2};
enum va_x86_padlock_op {
 VA_MONTMUL,VA_XSHA1,VA_XSHA256,VA_XSHA384,VA_XSHA512,VA_SM3,
 VA_MONTMUL2,VA_XMODEXP,VA_XSTORE,VA_XCRYPTECB,VA_XCRYPTCBC,
 VA_XCRYPTCTR,VA_XCRYPTCFB,VA_XCRYPTOFB,VA_SM4,VA_XRNG2,VA_SM2
};
/* Register masks use bit n for GPR family n. Memory masks identify ES
   pointer registers. Check known_access before interpreting any mask. */
typedef struct {
 uint64_t extensions;
 uint8_t operation,repeat,address_bits,known_access;
 uint8_t gpr_read,gpr_written,memory_read,memory_written;
} va_x86_padlock_info;
int32_t va_x86_padlock_query(const va_instruction *view,va_x86_padlock_info *out);
enum va_x86_padlock_model {VA_PADLOCK_UNION,VA_PADLOCK_VIA,VA_PADLOCK_ZHAOXIN};
int32_t va_x86_padlock_query_for(const va_instruction *view,uint32_t model,va_x86_padlock_info *out);
/* Interpret a supplied CPUID.C0000001H:EDX for VIA or Zhaoxin.
   The outputs are separate Varcha extension masks. */
int32_t va_x86_padlock_features(uint32_t model,uint32_t edx,uint64_t *present,uint64_t *enabled);
/* Only assigned 3DNow! selectors have this detail. FEMMS has no selector. */
typedef struct { uint64_t extensions; uint8_t selector,reserved; } va_x86_d3now_info;
int32_t va_x86_d3now_query(const va_instruction *view,va_x86_d3now_info *out);
/* Implicit register accesses for covered legacy 0F 38 forms. Bit n means
   XMMn. Writes include conditional updates and clobbers. Reads the original
   decoded bytes or a checked constructed instruction. VA_UNSUPPORTED means
   no modeled implicit operands for this form. */
typedef struct { uint8_t reads_eax,xmm_reads,xmm_writes; } va_x86_legacy38_info;
int32_t va_x86_legacy38_implicit(const va_instruction *view,va_x86_legacy38_info *out);
typedef struct {
 uint64_t minimum,maximum;
 uint16_t source_index,destination_index,counter;
 uint8_t operation,repeat,element_bits,address_bits,source_segment;
 int8_t step;
 uint8_t known_bounds;
} va_x86_string_info;
/* Supply the incoming count register and RFLAGS. The engine masks the count
   to address size. Bounds assume normal completion and apply only when
   known_bounds is set. Zero register IDs and segment bytes mean absent.
   The SI side defaults to DS (0x3e), the DI side always uses ES. */
int32_t va_x86_string_query(const va_instruction *view,uint64_t count,
                            uint32_t rflags,va_x86_string_info *out);
typedef struct {
 uint32_t read,written,cleared,set,undefined_flags,may_preserve,definitely_overwritten;
 uint32_t observed_set,observed_clear;
 uint8_t guard_mask; /* apply observations only if CL & guard_mask, unless mask is zero */
 uint8_t prefix_len,opcode_offset,opcode_len,modrm,sib,displacement,displacement_len,immediate,immediate_len;
 uint8_t immediate2,immediate2_len; /* second immediate, e.g. ENTER nesting level */
 const uint8_t *source;
 size_t source_len;
} va_x86_detail;
/* Query original bytes. cl=-1 means unknown. Absent ModRM/SIB have offset 255.
   The provenance URL or source path is static, borrowed and not NUL terminated. */
int32_t va_x86_details(const va_instruction *view,uint32_t cpu,int32_t cl,va_x86_detail *detail);

typedef struct {
 va_name source;
 uint32_t set,cleared,from_prior,from_product;
 uint8_t width,guard_mask;
} va_x86_observation;
/* Read original bytes. cl=-1 or NULL prior/product leaves that dependency
   symbolic. Bits are RFLAGS positions. Width is in bits. Nonzero guard_mask
   requires (CL & guard_mask) != 0. VA_UNSUPPORTED means no matching rule.
   source is a borrowed static URL or source path. Only architectural undefined bits occur. */
int32_t va_x86_observe(const va_instruction *view,uint32_t cpu,int32_t cl,
                       const uint32_t *prior,const uint64_t *product,va_x86_observation *out);
/* Also report PF from even parity of the low byte of the destination for
   selected BMI instructions. Pass NULL result to retain that dependency. */
typedef struct {va_x86_observation flags; uint32_t from_result;} va_x86_result_observation;
int32_t va_x86_observe_result(const va_instruction *view,uint32_t cpu,int32_t cl,
                              const uint32_t *prior,const uint64_t *product,
                              const uint64_t *result,va_x86_result_observation *out);
/* Undefined OF for observed shifts and rotates. If operand_mask or carry is nonzero,
   XOR the selected bits of operand zero before execution, prior CF if carry
   is set, and invert. For memory supply the original little-endian value.
   For observed byte shifts by eight, carry_operand_mask selects the bit of
   operand zero that becomes CF (1 or 0x80). It is zero otherwise, including
   after resolution. This dependency is independent of the incoming CF.
   Supply NULL to leave inputs symbolic. Older queries omit operand terms
   and report VA_UNSUPPORTED if no representable observation remains. */
typedef struct {
    va_x86_result_observation result;
    uint64_t overflow_operand_mask;
    uint8_t overflow_carry,overflow_invert,reserved,carry_operand_mask;
} va_x86_operand_observation;
int32_t va_x86_observe_operand(const va_instruction *view,uint32_t cpu,int32_t cl,
                               const uint32_t *prior,const uint64_t *product,
                               const uint64_t *result,const uint64_t *operand,
                               va_x86_operand_observation *out);

/* Observed undefined OF for immediate SHLD and SHRD. Supply the original
   data values in Intel order, including any loaded destination value.
   The count comes from the instruction. Self-register inputs must agree
   at operand width. VA_OK writes zero or one, errors leave out unchanged.
   VA_UNSUPPORTED includes absent evidence and defined or preserved OF. */
int32_t va_x86_double_shift_overflow(const va_instruction *view,uint32_t cpu,
                                     uint64_t destination,uint64_t source,uint8_t *out);
/* Same contract for SHRD by CL. Pass the original CL byte. Its full value
   must match the low byte of each ECX or RCX data operand. */
int32_t va_x86_double_shift_overflow_cl(const va_instruction *view,uint32_t cpu,
                                        uint64_t destination,uint64_t source,uint8_t cl,uint8_t *out);

enum va_x87_stack_effect {VA_X87_UNCHANGED,VA_X87_PUSH,VA_X87_CONDITIONAL_PUSH,
 VA_X87_POP,VA_X87_POP_TWICE,VA_X87_INCREMENT_TOP,VA_X87_DECREMENT_TOP,VA_X87_RESET,VA_X87_RESTORE};
/* Effect on TOP after successful execution, including conditional pushes. */
int32_t va_x87_stack(const va_instruction *view,uint32_t *effect);
enum va_x87_condition_mask {VA_X87_C0=0x100,VA_X87_C1=0x200,VA_X87_C2=0x400,
 VA_X87_C3=0x4000,VA_X87_ALL=0x4700};
enum va_x87_c1_source {VA_X87_C1_NONE,VA_X87_C1_ROUNDING,VA_X87_C1_STACK_OVERFLOW,
 VA_X87_C1_STACK_FAULT,VA_X87_C1_SIGN,VA_X87_C1_QUOTIENT,VA_X87_C1_RESTORED,VA_X87_C1_UNSPECIFIED};
/* Nominal ESC and WAIT status-word effects. written excludes cleared.
   if_complete selects results usable only when output C2 is zero.
   c1 names a va_x87_c1_source. STACK_OVERFLOW sets C1 on overflow, clearing
   it otherwise. STACK_FAULT describes only the applicable fault cases.
   VA_UNSUPPORTED leaves out unchanged, including on unverified selectors. */
typedef struct {
    uint16_t read,written,cleared,undefined,if_complete;
    uint8_t c1,reserved;
} va_x87_condition_info;
int32_t va_x87_condition(const va_instruction *view,va_x87_condition_info *out);
/* Per-form effects coverage, as va_arm_audit. Each category has a
   va_x86_coverage_kind. KNOWN names in detail the va_x86_effect_source query
   that reports the category, UNKNOWN names a va_x86_effect_gap, and NONE has
   detail zero. complete is set when no category is unknown. Unavailable
   forms report their nominal effects. */
enum va_x86_coverage_kind {
 VA_X86_COVERAGE_NONE, VA_X86_COVERAGE_KNOWN, VA_X86_COVERAGE_UNKNOWN
};
enum va_x86_effect_source {
 VA_X86_SOURCE_USAGE=1, VA_X86_SOURCE_FLAGS, VA_X86_SOURCE_X87, VA_X86_SOURCE_MXCSR
};
enum va_x86_effect_gap {
 VA_X86_GAP_INTERRUPT=1, VA_X86_GAP_FAR_TRANSFER, VA_X86_GAP_SYSTEM_CALL,
 VA_X86_GAP_VM_TRANSFER, VA_X86_GAP_ENCLAVE, VA_X86_GAP_SMM, VA_X86_GAP_XSTATE,
 VA_X86_GAP_TRANSACTION, VA_X86_GAP_SNP, VA_X86_GAP_MSR_LIST, VA_X86_GAP_BOUNDS_TABLE,
 VA_X86_GAP_BIT_STRING, VA_X86_GAP_TILE, VA_X86_GAP_LWP, VA_X86_GAP_HIDDEN_STATE,
 VA_X86_GAP_SHADOW_STACK, VA_X86_GAP_PADLOCK, VA_X86_GAP_HISTORICAL, VA_X86_GAP_REPEAT_F2,
 VA_X86_GAP_KNC, VA_X86_GAP_CACHE_LINE, VA_X86_GAP_UNCLASSIFIED
};
typedef struct { uint8_t kind,detail; } va_x86_coverage;
typedef struct {
 va_x86_coverage registers,memory,stack,flags,x87,mxcsr;
 uint8_t complete,reserved[3];
} va_x86_effect_audit;
int32_t va_x86_audit(const va_instruction *view,va_x86_effect_audit *out);
/* MXCSR uses of an SSE, AVX or AVX-512 floating-point form on successful
   execution. rounding means RC selects the rounding, daz that DAZ applies
   to the inputs and ftz that FTZ applies to tiny results, also under SAE.
   VCVTPS2PH can underflow but ignores FTZ. exceptions holds the
   VA_X86_MXCSR_* flags the operation can set, each read from its mask bit.
   image is a va_x86_access for a transfer of the whole register, or zero.
   VA_UNSUPPORTED means no MXCSR use or an unclassified form. */
enum va_x86_mxcsr_exception {
 VA_X86_MXCSR_IE=1, VA_X86_MXCSR_DE=2, VA_X86_MXCSR_ZE=4, VA_X86_MXCSR_OE=8,
 VA_X86_MXCSR_UE=16, VA_X86_MXCSR_PE=32
};
typedef struct { uint8_t rounding,daz,ftz,exceptions,image; } va_x86_mxcsr;
int32_t va_x86_mxcsr_query(const va_instruction *view,va_x86_mxcsr *out);
/* Uses of the x87 control word, of the tag word beyond the tag of a pushed
   or popped register, and of the exception status. Each is a va_x86_access
   or zero. top_reset marks MMX forms, which set TOP to zero. TOP and C0-C3
   have va_x87_stack and va_x87_condition. VA_UNSUPPORTED means no x87 use. */
typedef struct { uint8_t control,tags,status,top_reset; } va_x87_state;
int32_t va_x87_state_query(const va_instruction *view,va_x87_state *out);

typedef struct {const uint8_t *data; size_t len;} va_span;
typedef struct {uint64_t old_offset,new_offset;} va_offset;

/* CIL value builders. Initialize out->size. Successful construction has
   len=0 and no original bytes. advance is the selected encoding length.
   The simple and reference selectors use the standard wire ID (e.g. FE06
   for ldftn). Compact variable and constant forms are selected by value.
   Pass I4 and I8 as sign-extended integers cast to uint64_t, R4 and R8
   as exact unsigned IEEE bit patterns. Branch targets are absolute. */
enum va_cil_constant_kind { VA_CIL_I4,VA_CIL_I8,VA_CIL_R4,VA_CIL_R8 };
enum va_cil_variable_kind {
 VA_CIL_LDARG,VA_CIL_LDARGA,VA_CIL_STARG,VA_CIL_LDLOC,VA_CIL_LDLOCA,VA_CIL_STLOC
};
enum va_cil_branch_kind {
 VA_CIL_BR=0x2b,VA_CIL_BRFALSE,VA_CIL_BRTRUE,VA_CIL_BEQ,VA_CIL_BGE,VA_CIL_BGT,
 VA_CIL_BLE,VA_CIL_BLT,VA_CIL_BNE_UN,VA_CIL_BGE_UN,VA_CIL_BGT_UN,VA_CIL_BLE_UN,
 VA_CIL_BLT_UN,VA_CIL_LEAVE=0xde
};
enum va_cil_branch_width { VA_CIL_SHORT,VA_CIL_LONG };
enum va_cil_reference_kind {
 VA_CIL_JMP=0x27,VA_CIL_CALL,VA_CIL_CALLI,VA_CIL_CALLVIRT=0x6f,VA_CIL_CPOBJ,
 VA_CIL_LDOBJ,VA_CIL_LDSTR,VA_CIL_NEWOBJ,VA_CIL_CASTCLASS,VA_CIL_ISINST,
 VA_CIL_UNBOX=0x79,VA_CIL_LDFLD=0x7b,VA_CIL_LDFLDA,VA_CIL_STFLD,VA_CIL_LDSFLD,
 VA_CIL_LDSFLDA,VA_CIL_STSFLD,VA_CIL_STOBJ,VA_CIL_BOX=0x8c,VA_CIL_NEWARR,
 VA_CIL_LDELEMA=0x8f,VA_CIL_LDELEM=0xa3,VA_CIL_STELEM,VA_CIL_UNBOX_ANY,
 VA_CIL_REFANYVAL=0xc2,VA_CIL_MKREFANY=0xc6,VA_CIL_LDTOKEN=0xd0,
 VA_CIL_LDFTN=0xfe06,VA_CIL_LDVIRTFTN,VA_CIL_INITOBJ=0xfe15,VA_CIL_SIZEOF=0xfe1c
};
enum va_cil_prefix_kind {
 VA_CIL_UNALIGNED=0xfe12,VA_CIL_VOLATILE,VA_CIL_TAIL,VA_CIL_CONSTRAINED=0xfe16,
 VA_CIL_NO=0xfe19,VA_CIL_READONLY=0xfe1e
};
/* value is an alignment, type token or no. mask, otherwise zero. */
typedef struct { uint32_t code,value; } va_cil_prefix;
/* Look up the byte after F0. Unassigned slots return VA_UNSUPPORTED.
   The name is static. Width excludes both opcode bytes. Counts of -1
   need call-site context. The declared fields project opcode.def (ERROR
   becomes VA_TRAP). Normal fields use Varcha's effective semantics.
   DYN_CALL consumes two and produces zero in all five assigning JITs. */
typedef struct {
 va_span name;
 int32_t pop,push,declared_pop,declared_push;
 uint8_t width,flow,declared_flow;
} va_cil_mono_info;
int32_t va_cil_mono_operator(va_profile p,uint8_t subopcode,va_cil_mono_info *out);
/* All 219 standard identities plus this dialect's F0 assignments, sorted by
   full ID. Prefixes are standalone only in raw-prefix mode. Width counts bytes
   following the opcode, excluding switch arms. Token is a va_cil_token_kind
   or zero. Names are static. Capacity and count are in entries. */
enum va_cil_argument {
 VA_CIL_ARG_NONE,VA_CIL_ARG_SIGNED,VA_CIL_ARG_FLOAT_BITS,VA_CIL_ARG_VARIABLE,
 VA_CIL_ARG_TARGET,VA_CIL_ARG_SWITCH,VA_CIL_ARG_TOKEN,VA_CIL_ARG_ALIGNMENT,
 VA_CIL_ARG_CHECKS,VA_CIL_ARG_CONVERSION,VA_CIL_ARG_RUNTIME_INDEX
};
typedef struct {
 va_name name; uint32_t code; uint8_t argument,width,token,prefix,standalone;
} va_cil_operator;
int32_t va_cil_operators(va_profile p,va_cil_operator *dest,size_t cap,size_t *count);
int32_t va_cil_simple(va_profile p,uint32_t code,va_instruction *out);
int32_t va_cil_constant(va_profile p,uint32_t kind,uint64_t bits,va_instruction *out);
int32_t va_cil_variable(va_profile p,uint32_t kind,uint32_t slot,va_instruction *out);
int32_t va_cil_branch(va_profile p,uint32_t kind,uint32_t width,uint64_t target,va_instruction *out);
int32_t va_cil_reference(va_profile p,uint32_t code,uint32_t token,va_instruction *out);
int32_t va_cil_raw_prefix(va_profile p,va_cil_prefix prefix,va_instruction *out);
/* Payload builders write only to storage and out on success. Query with
   zero capacity first. VA_CAPACITY reports required bytes via needed.
   Switch storage holds four bytes per absolute target, relative to the
   end of the whole table. Prefix storage holds encoded prefix bytes.
   Keep storage alive and immutable while the resulting view or any
   layout inputs use it. Editors also borrow the original instruction
   span for source mapping. Supply new storage disjoint from all inputs.
   An empty prefix list clears the group. Switch instructions never accept
   this prefix editor, even with an empty list. */
int32_t va_cil_switch(va_profile p,uint64_t ip,const uint64_t *targets,size_t count,
 uint8_t *storage,size_t cap,size_t *needed,va_instruction *out);
/* Exact mnemonic. Provide no operands for compact forms, VA_SIGNED for
   integer constants, VA_INDEX for variables, tokens and runtime indices,
   VA_TARGET for each absolute branch or switch arm, VA_IMM otherwise.
   The switch count is inferred. Direct branch range is checked at placement.
   Only switch consumes storage. All payload builders require out->size. */
int32_t va_cil_select(va_profile p,va_name name,uint64_t ip,const va_operand *args,size_t count,
 uint8_t *storage,size_t cap,size_t *needed,va_instruction *out);
int32_t va_cil_with_switch_targets(const va_instruction *view,const uint64_t *targets,size_t count,
 uint8_t *storage,size_t cap,size_t *needed,va_instruction *out);
int32_t va_cil_with_prefixes(const va_instruction *view,const va_cil_prefix *prefixes,size_t count,
 uint8_t *storage,size_t cap,size_t *needed,va_instruction *out);
/* Replace every token of a reference-bearing instruction in va_cil_tokens
   order. Grouped prefix bytes use storage, as for va_cil_with_prefixes. */
int32_t va_cil_with_tokens(const va_instruction *view,const uint32_t *values,size_t count,
 uint8_t *storage,size_t cap,size_t *needed,va_instruction *out);
/* Accessors inspect effective operands. Count and cap are in entries.
   A standalone raw prefix contributes one entry. On short output only
   count is updated. Switch targets are absolute at view->origin.ip. */
int32_t va_cil_switch_targets(const va_instruction *view,uint64_t *dest,size_t cap,size_t *count);
int32_t va_cil_prefixes(const va_instruction *view,va_cil_prefix *dest,size_t cap,size_t *count);

/* CIL method offsets are relative to the first code byte. Read accepts a
   method at the start of a longer array, validates grouped instructions and
   returns the consumed length. Set method.size before calling. VA_CAPACITY
   supplies the method and both required counts without writing either array. */
enum va_cil_handler { VA_CIL_CATCH=0, VA_CIL_FILTER=1, VA_CIL_FINALLY=2, VA_CIL_FAULT=4 };
enum va_cil_branches { VA_CIL_PLACED=0, VA_CIL_REMAP=1 };
/* Stack-relevant fields from an ECMA metadata signature. An implicit
   receiver is additional to parameters. The three flags are boolean. */
typedef struct {
 uint16_t parameters;
 uint8_t has_this,explicit_this,returns_value;
} va_cil_signature;
enum va_cil_token_kind {
 VA_CIL_TYPE=1,VA_CIL_METHOD,VA_CIL_FIELD,VA_CIL_STRING,
 VA_CIL_SIGNATURE,VA_CIL_HANDLE,VA_CIL_LOCAL_SIGNATURE
};
typedef struct { uint32_t value; uint8_t kind; } va_cil_token;
typedef struct { size_t offset; va_cil_token token; } va_cil_token_site;
int32_t va_cil_parse_signature(va_span blob,va_cil_signature *out);
/* va_cil_tokens and va_cil_effects validate current code, profile, modifiers
   and operands at origin.ip, including edits and constructed instructions.
   Set size and available=1 as for va_encode. Keep operand spans live.
   Original bytes and cached effects do not override the supplied fields.
   va_cil_tokens includes a grouped constrained. token before the main operand. Query
   count with null storage and zero capacity, then retry on VA_CAPACITY. */
int32_t va_cil_tokens(const va_instruction *view,va_cil_token *out,size_t cap,size_t *count);
/* Supply a resolved call-site signature and/or enclosing method signature.
   Either can be null. Supply -1 when the incoming stack height is unknown. */
int32_t va_cil_effects(const va_instruction *view,const va_cil_signature *callee,
 const va_cil_signature *owner,int32_t height,va_effects *out);
int32_t va_cil_method_tokens(va_profile profile,va_span input,va_cil_token *out,
 size_t cap,size_t *count);
/* Sites follow token enumeration order. Instruction offsets start at the
   first prefix. Method offsets start at the method header. Method ordering
   is local signature, catch clauses, then code, independent of byte order.
   Provide one replacement value per occurrence. Validate old and new tags
   before output. Only token bytes change. Recheck signatures separately. */
int32_t va_cil_token_sites(const va_instruction *view,va_cil_token_site *out,size_t cap,size_t *count);
int32_t va_cil_method_token_sites(va_profile profile,va_span input,va_cil_token_site *out,
 size_t cap,size_t *count);
int32_t va_cil_method_replace_tokens(va_profile profile,va_span input,const uint32_t *values,
 size_t count,uint8_t *out,size_t cap,size_t *needed);
typedef struct { uint32_t token; va_cil_signature signature; } va_cil_resolution;
typedef struct { uint32_t offset; uint16_t height; } va_cil_entry;
typedef struct { size_t reachable; uint16_t maximum; } va_cil_stack;
/* Sorted unique call-site token to signature entries. No foreign callbacks.
   The stack entries are ordered by code-relative byte offset and describe
   the incoming height of each reachable instruction. VA_CAPACITY supplies
   reachable and maximum while leaving the entries array unchanged. */
int32_t va_cil_analyze_stack(va_profile profile,va_span input,const va_cil_signature *owner,
 const va_cil_resolution *resolutions,size_t count,va_cil_entry *entries,size_t cap,va_cil_stack *stack);
typedef struct {
 uint32_t size, local_signature;
 size_t len, code_offset, code_len, instructions, sections, clauses;
 uint16_t max_stack;
 uint8_t fat, init_locals;
} va_cil_method;
typedef struct { size_t offset,len,first_clause,clauses; uint8_t fat; } va_cil_section;
/* data holds the catch token, filter start or zero. Ends are exclusive. */
typedef struct { uint32_t try_start,try_end,handler_start,handler_end,kind,data; } va_cil_clause;
int32_t va_cil_read(va_profile profile,va_span input,va_cil_method *method,
 va_cil_section *sections,size_t section_capacity,va_cil_clause *clauses,size_t clause_capacity);
/* Supply sorted old boundaries with nondecreasing destinations, including EH
   endpoints and filter starts. VA_CIL_REMAP also requires all original transfer
   sites and targets. VA_CIL_PLACED uses the new displacements verbatim.
   The result contains exactly one method, preserving the original stack limit. */
int32_t va_cil_replace(va_profile profile,va_span input,va_span code,const va_offset *map,
 size_t count,uint32_t branches,uint8_t *out,size_t cap,size_t *needed);
int32_t va_cil_parse_local_signature(va_span blob,uint16_t *local_count);
typedef struct {
 uint32_t token,rva;
 uint16_t impl_flags,method_flags;
 va_name name;
 va_span signature;
} va_cil_method_def;
/* Inspect ECMA-335 PE32/PE32+ CLI images without copying or allocating.
   Borrowed name and signature slices refer directly into pe. token_or_rid
   accepts either a 1-based MethodDef row ID or a 0x06xxxxxx token. */
int32_t va_cil_pe_methods(va_span pe,va_cil_method_def *out,size_t cap,size_t *count);
int32_t va_cil_pe_method_body(va_span pe,uint32_t token_or_rid,va_span *body_out);
int32_t va_cil_pe_token_name(va_span pe,va_cil_token token,va_name *name_out);
int32_t va_cil_pe_analyze_method(va_profile profile,va_span pe,uint32_t token_or_rid,
 va_cil_entry *entries,size_t cap,va_cil_stack *stack);
/* Verify ECMA-335 Partition III evaluation-stack types for a MethodDef row.
   strict 0 checks execution-engine validity; strict 1 requires verifiable IL. */
int32_t va_cil_pe_verify_method(va_profile profile,va_span pe,uint32_t token_or_rid,
 uint8_t strict,va_cil_entry *entries,size_t cap,va_cil_stack *stack);
/* Supply local_count in 0..=65535 to check local slot bounds, or -1 if unknown. */
int32_t va_cil_analyze_stack_locals(va_profile profile,va_span input,const va_cil_signature *owner,
 int32_t local_count,const va_cil_resolution *resolutions,size_t count,
 va_cil_entry *entries,size_t cap,va_cil_stack *stack);

typedef struct {
 va_effects effects;
 uint32_t default_flags;
 uint8_t condition,taken;
} va_x86_condition;
/* A64 V-register and general-purpose register masks. */
typedef struct { uint32_t vector_read,vector_written,gpr_read,gpr_written; } va_arm_vector;
/* The five fields are op0, op1, CRn, CRm and op2. The name borrows static
   storage. A zero length means the selected direction has no known name. */
typedef struct { va_name name; uint16_t id; uint8_t fields[5]; } va_arm_system;
int32_t va_arm_vector_effects(const va_instruction *view,va_arm_vector *detail);
/* A64 view IDs mirror FpView. Every view shares the underlying V0..V31. */
enum va_arm_fp_view {
 VA_ARM_FP_B,VA_ARM_FP_H,VA_ARM_FP_S,VA_ARM_FP_D,VA_ARM_FP_Q,
 VA_ARM_FP_V8B,VA_ARM_FP_V16B,VA_ARM_FP_V4H,VA_ARM_FP_V8H,
 VA_ARM_FP_V2S,VA_ARM_FP_V4S,VA_ARM_FP_V1D,VA_ARM_FP_V2D,VA_ARM_FP_V1Q,VA_ARM_FP_V2H
};
typedef struct { uint8_t view,index; } va_arm_fp_ref;
int32_t va_arm_fp_register(uint8_t view,uint8_t index,va_operand *out);
int32_t va_arm_fp_identify(uint16_t id,va_arm_fp_ref *out);
/* A64 scalar FP. Use VA_ARM_FP_H/S/D for the corresponding register view
   and FP constants. Constants must be exactly encodable FMOV immediates.
   FCMP/E against zero takes VA_IMM 0. For a transfer to or from Vn.D[1],
   use VA_ARM_FP_V2D and a trailing VA_IMM 1. GPR IDs 0..31 are W0..WZR,
   32..63 are X0..XZR. The mnemonic is case insensitive. FCCMP/E takes
   a third immediate NZCV nibble. Supply condition 0..15 for FCCMP/E
   and FCSEL, -1 for other operations. Initialize out->size for assembly. */
int32_t va_arm_fp_constant(uint8_t view,double value,va_operand *out);
int32_t va_arm_fp_assemble(va_profile profile,uint64_t ip,va_name name,int32_t condition,
                           const va_operand *args,size_t count,va_instruction *out);
/* Query the original bytes or a checked byte-free template. Supply incoming
   NZCV in 0..15 (N=8, Z=4, C=2, V=1) or VA_ARM_NZCV_UNKNOWN. The result
   reports data dependencies. condition is UINT8_MAX for unconditional forms.
   Read condition_passed only when condition_known is set. Errors leave all
   output objects unchanged. These functions are additive ABI 4 exports. */
typedef struct {
 va_arm_vector registers;
 va_effects effects;
 uint8_t condition,condition_known,condition_passed,reserved;
} va_arm_fp_info;
int32_t va_arm_fp_query(const va_instruction *view,int32_t nzcv,va_arm_fp_info *out);
/* Implicit state assuming execution is permitted. Control dependencies
   and possible sticky flags remain inspectable on unavailable forms.
   options is a VA_ARM option bit, zero for base scalar FP. An unresolved
   predicate includes both paths. fpsr_may_set is an upper bound. An
   existing status bit is never cleared. merge_operand names a zero-based
   input when IsMerging holds, or UINT8_MAX for no FPCR-controlled merge. */
enum va_arm_fpcr_read {
 VA_ARM_FPCR_NONE=0,VA_ARM_FPCR_CONDITIONAL=1,VA_ARM_FPCR_ALWAYS=2
};
enum va_arm_fpsr_flag {
 VA_ARM_FPSR_IOC=1,VA_ARM_FPSR_DZC=2,VA_ARM_FPSR_OFC=4,
 VA_ARM_FPSR_UFC=8,VA_ARM_FPSR_IXC=16,VA_ARM_FPSR_IDC=128,
 VA_ARM_FPSR_QC=1<<27
};
typedef struct {
 uint64_t options;
 uint8_t available,fpcr_read,fpsr_may_set,merge_operand,reserved[4];
} va_arm_fp_status;
int32_t va_arm_fp_status_query(const va_instruction *view,int32_t nzcv,va_arm_fp_status *out);
/* Unified scalar and fixed-width FP dependencies. NZCV and merge_operand
   follow va_arm_fp_status_query. options and extensions are required profile
   masks. fpmr_read identifies consulted fields or subfields. Only inspect
   fpsr_may_set if fpsr_known is set. A clear fpsr_known means unresolved. */
#define VA_ARM_FPMR_F8S1 UINT64_C(7)
#define VA_ARM_FPMR_F8S2 (UINT64_C(7) << 3)
#define VA_ARM_FPMR_F8D (UINT64_C(7) << 6)
#define VA_ARM_FPMR_OSM (UINT64_C(1) << 14)
#define VA_ARM_FPMR_OSC (UINT64_C(1) << 15)
#define VA_ARM_FPMR_LSCALE (UINT64_C(127) << 16)
#define VA_ARM_FPMR_NSCALE (UINT64_C(255) << 24)
#define VA_ARM_FPMR_LSCALE2 (UINT64_C(63) << 32)
typedef struct {
 uint64_t options,extensions,fpmr_read;
 uint8_t available,fpcr_read,fpsr_known,fpsr_may_set,merge_operand,reserved[3];
} va_arm_fp_controls;
int32_t va_arm_fp_controls_query(const va_instruction *view,int32_t nzcv,va_arm_fp_controls *out);
/* SVE and SME floating-point forms. Each element follows the scalar or
   Advanced SIMD operation of the same name. merge_operand is UINT8_MAX.
   An SME ZA destination uses the accumulator width and sets no FPSR flag.
   VA_UNSUPPORTED covers other forms and the unclassified BFSCALE, BF16 to
   FP8 and BFMMLA groups of the effects ledger (backends/arm/EFFECTS.md). */
int32_t va_arm_sve_fp_controls_query(const va_instruction *view,va_arm_fp_controls *out);
int32_t va_arm_sme_fp_controls_query(const va_instruction *view,va_arm_fp_controls *out);
/* Streaming SVE mode legality of a fixed-width SIMD&FP form, independent of
   PSTATE.SM and availability. LEGAL covers scalar FP, single or pair SIMD&FP
   transfers, SMOV and UMOV from lane 0, and scalar FMULX, FRECPS, FRSQRTS,
   FRECPE, FRSQRTE and FRECPX. Other Advanced SIMD requires FEAT_SME_FA64.
   The 36 single-width scalar Advanced SIMD integer/FP conversions (SCVTF,
   UCVTF, FCVTZS, FCVTZU, FCVTAS, FCVTAU, FCVTMS, FCVTMU, FCVTNS, FCVTNU,
   FCVTPS and FCVTPU) also become legal with FEAT_FPRCVT. VA_UNSUPPORTED means
   another class (backends/arm/EFFECTS.md). */
enum va_arm_streaming { VA_ARM_STREAMING_LEGAL=1, VA_ARM_STREAMING_REQUIRES_FA64=2,
 VA_ARM_STREAMING_REQUIRES_FA64_OR_FPRCVT=3 };
int32_t va_arm_streaming_query(const va_instruction *view,uint32_t *out);
/* Fixed-width A64 SIMD saturation, including scalar forms. fpsr_may_set
   is VA_ARM_FPSR_QC or zero. Prior QC is preserved. Use available before
   assuming execution. Lane ranges start at source_start in operand 1 and
   result_start in operand 0, each of length lanes. indexed_lane is UINT8_MAX
   unless operand 2 is indexed. accumulator marks arithmetic input from
   operand 0. A nonzero result_start preserves the low half.
   Query original bytes or a checked byte-free template. Construction takes
   a canonical form code and operands in printed order. */
typedef struct {
 uint64_t options;
 va_arm_vector registers;
 uint32_t fpsr_may_set;
 uint8_t source_bits,result_bits,lanes,source_start;
 uint8_t result_start,indexed_lane,accumulator,available;
 uint32_t reserved;
} va_arm_saturation;
int32_t va_arm_saturation_query(const va_instruction *view,va_arm_saturation *out);
int32_t va_arm_saturation_make(va_profile profile,uint64_t ip,uint32_t code,
                               const va_operand *args,size_t count,va_instruction *out);
/* Standard A64 FP and Advanced SIMD operations, including FP register
   transfers. Use the fixed form ID, explicit operands in decode order and
   absolute memory targets for literal loads. Copies use canonical unused
   bits. Use va_arm_fp_assemble for conditions and va_encode to preserve
   ignored fields of a decoded record. Crypto also handles GPR CRC32. */
int32_t va_arm_simd_make(va_profile profile,uint64_t ip,uint32_t code,
                         const va_operand *args,size_t count,va_instruction *out);
int32_t va_arm_crypto_make(va_profile profile,uint64_t ip,uint32_t code,
                           const va_operand *args,size_t count,va_instruction *out);
/* A64 crypto and CRC32 catalog. options is the required option bit. Use
   the decoded form ID with from_code. Enumeration ends at VA_END. */
typedef struct { va_name name; uint64_t options; uint32_t code,reserved; } va_arm_crypto_form;
int32_t va_arm_crypto_at(size_t index,va_arm_crypto_form *out);
int32_t va_arm_crypto_from_code(uint32_t code,va_arm_crypto_form *out);
/* Fixed-width BF16 products and complex arithmetic. Each inputs[k] holds
   masks of the source lanes consumed for result k. Bit j names component j
   of Vd, Vn or Vm. Unused rows are zero. BF16 uses 32-bit Vd and 16-bit Vn
   and Vm. Rotation is in degrees. indexed_lane is a Vm pair for BFDOT or
   FCMLA, one Vm element for BFMLALB/T, or UINT8_MAX for non-indexed forms. */
typedef struct { uint8_t vd,vn,vm; } va_arm_fp_lane_inputs;
enum va_arm_bf16_op {
 VA_ARM_BF16_DOT=0,VA_ARM_BF16_MATRIX=1,VA_ARM_BF16_BOTTOM=2,VA_ARM_BF16_TOP=3
};
typedef struct {
 va_arm_fp_status status;
 va_arm_vector registers;
 uint8_t operation,result_lanes,indexed_lane,reserved;
 va_arm_fp_lane_inputs inputs[4];
} va_arm_fp_bf16;
typedef struct {
 va_arm_fp_status status;
 va_arm_vector registers;
 uint16_t rotation;
 uint8_t element_bits,result_lanes,indexed_lane,accumulator,reserved[2];
 va_arm_fp_lane_inputs inputs[8];
} va_arm_fp_complex;
int32_t va_arm_fp_bf16_query(const va_instruction *view,va_arm_fp_bf16 *out);
int32_t va_arm_fp_complex_query(const va_instruction *view,va_arm_fp_complex *out);
/* Fixed-width SIMD arithmetic, comparisons, estimates and reductions.
   source_lanes counts lanes of Vn. indexed_lane is a Vm broadcast lane or
   UINT8_MAX. Registers describe unconditional dependencies. FPCR-controlled
   scalar upper-bit merges are reported separately in status.merge_operand.
   Use va_arm_simd_make to construct these instructions. */
enum va_arm_fp_layout {
 VA_ARM_FP_ELEMENTWISE=0,VA_ARM_FP_PAIRWISE=1,VA_ARM_FP_ACROSS=2
};
typedef struct {
 va_arm_fp_status status;
 va_arm_vector registers;
 uint8_t layout,element_bits,source_lanes,result_lanes;
 uint8_t indexed_lane,accumulator,compare_zero,reserved;
} va_arm_fp_arithmetic;
int32_t va_arm_fp_arithmetic_query(const va_instruction *view,va_arm_fp_arithmetic *out);
/* Fixed-width A64 SIMD FP conversions, rounding and widening products.
   Lane ranges and indexed_lane follow va_arm_saturation. Registers include
   unconditional reads. status.merge_operand separately describes any upper
   V bits read under FPCR control. scale counts fractional bits. integer_limit
   is the FRINT32/64 signed range width, or zero. BFloat uses FPCR rounding
   unless effective AH forces nearest-even and suppresses FP exceptions. */
enum va_arm_fp_rounding {
 VA_ARM_FP_ROUND_FPCR=0,VA_ARM_FP_ROUND_NEAREST_EVEN=1,VA_ARM_FP_ROUND_NEAREST_AWAY=2,
 VA_ARM_FP_ROUND_POSITIVE_INFINITY=3,VA_ARM_FP_ROUND_NEGATIVE_INFINITY=4,
 VA_ARM_FP_ROUND_ZERO=5,VA_ARM_FP_ROUND_ODD=6,VA_ARM_FP_ROUND_BFLOAT=7
};
typedef struct {
 va_arm_fp_status status;
 va_arm_vector registers;
 uint8_t rounding,source_bits,result_bits,lanes,source_start,result_start;
 uint8_t indexed_lane,accumulator,scale,integer_limit,reserved[6];
} va_arm_fp_conversion;
int32_t va_arm_fp_conversion_query(const va_instruction *view,va_arm_fp_conversion *out);
int32_t va_arm_fp_conversion_make(va_profile profile,uint64_t ip,uint32_t code,
                                  const va_operand *args,size_t count,va_instruction *out);
enum va_arm_mixed_operation {
 VA_ARM_MIXED_FCVTNS=1,VA_ARM_MIXED_FCVTNU,VA_ARM_MIXED_FCVTPS,VA_ARM_MIXED_FCVTPU,
 VA_ARM_MIXED_FCVTMS,VA_ARM_MIXED_FCVTMU,VA_ARM_MIXED_FCVTZS,VA_ARM_MIXED_FCVTZU,
 VA_ARM_MIXED_FCVTAS,VA_ARM_MIXED_FCVTAU,VA_ARM_MIXED_SCVTF,VA_ARM_MIXED_UCVTF,
 VA_ARM_MIXED_LUTI2,VA_ARM_MIXED_LUTI4,VA_ARM_MIXED_FAMAX,VA_ARM_MIXED_FAMIN,
 VA_ARM_MIXED_FSCALE,VA_ARM_MIXED_FCVTN,VA_ARM_MIXED_FCVTN2,
 VA_ARM_MIXED_F1CVTL,VA_ARM_MIXED_F1CVTL2,VA_ARM_MIXED_F2CVTL,VA_ARM_MIXED_F2CVTL2,
 VA_ARM_MIXED_BF1CVTL,VA_ARM_MIXED_BF1CVTL2,VA_ARM_MIXED_BF2CVTL,VA_ARM_MIXED_BF2CVTL2,
 VA_ARM_MIXED_FDOT,VA_ARM_MIXED_FMLALB,VA_ARM_MIXED_FMLALT,VA_ARM_MIXED_FMLALLBB,
 VA_ARM_MIXED_FMLALLBT,VA_ARM_MIXED_FMLALLTB,VA_ARM_MIXED_FMLALLTT,VA_ARM_MIXED_FMMLA
};
enum va_arm_mixed_shape {
 VA_ARM_MIXED_PAIR=1,VA_ARM_MIXED_THREE,VA_ARM_MIXED_INDEXED,VA_ARM_MIXED_LOOKUP
};
enum va_arm_mixed_destination {
 VA_ARM_MIXED_REPLACE,VA_ARM_MIXED_ACCUMULATE,VA_ARM_MIXED_PRESERVE_LOW64,
 VA_ARM_MIXED_MERGE_IF_ENABLED
};
/* Original form or checked byte-free template. Name is static. Feature is
   the required A64 option mask (zero for extension-only forms).
   Use va_arm_mixed_extensions for Profile.extensions.
   dst and src are the Rd and Rn views. For
   INDEXED, element_bytes describes one selected byte or dot-product group.
   LOOKUP exposes the table length in registers and number of segments.
   Unused descriptor fields are zero. VA_END terminates enumeration. */
typedef struct {
 va_name name;
 uint64_t options;
 uint32_t code;
 uint8_t operation,shape,dst,src,destination,uses_fpcr,uses_fpmr;
 uint8_t element_bytes,table_count,segments,reserved[2];
} va_arm_mixed_form;
int32_t va_arm_mixed_at(size_t index,va_arm_mixed_form *out);
int32_t va_arm_mixed_from_code(uint32_t code,va_arm_mixed_form *out);
int32_t va_arm_mixed_extensions(uint32_t code,uint64_t *out);
/* indexed=1 only for FDOT or FMLAL* by element. Pass 0 for LUTI. */
int32_t va_arm_mixed_select(uint8_t operation,uint8_t dst,uint8_t src,uint8_t indexed,
                            va_arm_mixed_form *out);
int32_t va_arm_mixed_query(const va_instruction *view,va_arm_mixed_form *out);
/* Numbered registers. PAIR uses d,n. THREE adds m. INDEXED adds index.
   LOOKUP uses n for first table register, m for packed indices and index
   for the segment number. Unused and reserved fields must be zero.
   Set out->size first. Success writes a byte-free four-byte template. */
typedef struct { uint8_t shape,d,n,m,index,reserved[3]; } va_arm_mixed_registers;
int32_t va_arm_mixed_assemble(va_profile p,uint64_t ip,uint32_t code,
                              va_arm_mixed_registers fields,va_instruction *out);
/* Exact operand alternative. For INDEXED use Rd,Rn,Vm.16B,imm(index).
   For LOOKUP use Rd,Rn,imm(table_count),Qm,imm(segment). */
int32_t va_arm_mixed_make(va_profile p,uint64_t ip,uint32_t code,
                          const va_operand *args,size_t count,va_instruction *out);
/* Original SVE or SVE2 operation, including unavailable forms. Bit n denotes
   Zn, Pn or general register n (31 means SP). options is the option mask.
   Use va_arm_sve_query_ex for extension bits and the alternative SME path.
   Pass vl_bits=0 for static metadata or a multiple of 128 in [128,2048].
   transfer_bytes counts all lanes before predication or faults. footprint
   gives the maximum contiguous size in bytes and is zero for gather/scatter.
   byte_offset resolves the MUL VL displacement only. All three are zero for
   unknown VL. The memory operand holds the index, scale and displacement.
   extend applies to the index. signed_load describes the data separately. */
enum va_arm_sve_policy {
 VA_SVE_NONE=0,VA_SVE_MERGE,VA_SVE_ZERO,VA_SVE_SELECT,VA_SVE_FILTER
};
enum va_arm_sve_address {
 VA_SVE_NO_ADDRESS=0,VA_SVE_SCALAR,VA_SVE_SCALED,
 VA_SVE_VECTOR_OFFSET,VA_SVE_VECTOR_BASE,VA_SVE_VECTOR_SCALAR,VA_SVE_IMMEDIATE
};
enum va_arm_sve_extend {
 VA_SVE_NO_EXTEND=0,VA_SVE_UXTW,VA_SVE_SXTW
};
typedef struct {
 uint64_t options;
 int64_t byte_offset;
 uint32_t footprint,vector_read,vector_written,gpr_read,gpr_written;
 uint16_t predicate_read,predicate_written,element_bits[4],memory_bits;
 uint8_t immediate_shift,policy,ffr_read,ffr_written,first_fault,address,registers,divisor;
 uint16_t transfer_bytes;
 uint8_t address_bits,extend,signed_load,non_temporal;
} va_arm_sve_info;
int32_t va_arm_sve_query(const va_instruction *view,uint16_t vl_bits,va_arm_sve_info *detail);
/* The primary route uses info.options with extensions. If streaming_options
   is nonzero, streaming_options with streaming_extensions also suffices.
   prefetch is the raw four-bit hint or VA_SVE_NOT_PREFETCH. No data bytes
   are transferred by hints. replicate_bytes is the fixed source block
   size, zero on other forms. VL zero queries metadata only. A supplied length must reach
   minimum_vl (bits), including LD1RO, LUTI4/6 and Q-element ZIP, UZP and TRN. */
#define VA_SVE_NOT_PREFETCH UINT8_MAX
#define VA_SVE_NO_PREDICATE UINT8_MAX
typedef struct {
 va_arm_sve_info info;
 uint64_t extensions,streaming_options,streaming_extensions;
 uint8_t prefetch,replicate_bytes;
 uint16_t minimum_vl;
 uint8_t reserved[4];
} va_arm_sve_info_ex;
int32_t va_arm_sve_query_ex(const va_instruction *view,uint16_t vl_bits,va_arm_sve_info_ex *out);

/* Numeric fields in assembly order. PAIR is the even first Z register.
   LANE is an index within a 128-bit segment. FLOAT_BITS takes exact
   element bits, including the fixed positive zero on compares. */
enum va_arm_sve_fp_field {
 VA_SVE_FP_END=0,VA_SVE_FP_Z,VA_SVE_FP_PAIR,VA_SVE_FP_PREDICATE,
 VA_SVE_FP_SCALAR,VA_SVE_FP_VECTOR128,VA_SVE_FP_LANE,VA_SVE_FP_DEGREES,
 VA_SVE_FP_UNSIGNED,VA_SVE_FP_FLOAT_BITS
};
typedef struct {
 va_name name;
 uint64_t options,extensions,streaming_options,streaming_extensions;
 uint32_t code;
 uint16_t element_bits[5];
 uint8_t fields[5],policy,reads,writes,lanes,reads_fpmr;
} va_arm_sve_fp_form;
/* Iterate to VA_END. Reads and writes are operand masks. Query uses original
   bytes, even when disabled, or validates a byte-free template. Supply
   register numbers, repeat tied sources and set out->size for construction. */
int32_t va_arm_sve_fp_at(size_t index,va_arm_sve_fp_form *out);
int32_t va_arm_sve_fp_from_code(uint32_t code,va_arm_sve_fp_form *out);
int32_t va_arm_sve_fp_query(const va_instruction *view,va_arm_sve_fp_form *out);
int32_t va_arm_sve_fp_make(va_profile profile,uint64_t ip,uint32_t code,
                           const uint64_t *values,size_t count,va_instruction *out);
/* Integer forms in the SVE unpredicated multiply, indexed, widening,
   constructive, accumulate and narrowing groups. Pass widths of Zd
   and the first input in bits. indexed is 1 for a bracketed index.
   Enumerate templates with out->size initialized until VA_END.
   Use the returned code with va_arm_sve_make for checked assembly. */
int32_t va_arm_sve_intx_select(va_name mnemonic,uint16_t destination_bits,uint16_t source_bits,
                               uint8_t indexed,uint32_t *code);
int32_t va_arm_sve_intx_at(size_t index,va_instruction *out);
/* SVE predicated arithmetic. Select by mnemonic, destination width and
   source shape. Pass Zd, Pg, Zn and either Zm or an unsigned shift amount
   to va_arm_sve_make. TIED, WIDE and IMMEDIATE require Zn equal to Zd.
   WIDE uses a 64-bit lane for Zm. MULTIPLY reads Zd as an accumulator or
   multiplicand. INDEPENDENT describes SEL and HISTCNT. */
enum va_arm_sve_arithmetic_shape {
 VA_SVE_ARITH_TIED=0,VA_SVE_ARITH_WIDE,VA_SVE_ARITH_IMMEDIATE,
 VA_SVE_ARITH_MULTIPLY,VA_SVE_ARITH_INDEPENDENT
};
typedef struct {
 uint16_t element_bits;
 uint8_t shape,policy,tied,reserved[3];
} va_arm_sve_arithmetic;
int32_t va_arm_sve_arithmetic_info(uint32_t code,va_arm_sve_arithmetic *out);
int32_t va_arm_sve_arithmetic_select(va_name mnemonic,uint16_t element_bits,uint8_t shape,uint32_t *code);
int32_t va_arm_sve_arithmetic_at(size_t index,va_instruction *out);
/* Permutation, vector ADR and logical-immediate templates. Use VA_END to
   stop enumeration. Pass the selected code to va_arm_sve_make together
   with all operands including list counts, ties and portion indices. */
enum va_arm_sve_perm_shape {
 VA_SVE_PERM_PLAIN=0,VA_SVE_PERM_SXTW,VA_SVE_PERM_UXTW,VA_SVE_PERM_DESTRUCTIVE,
 VA_SVE_PERM_CONSTRUCTIVE,VA_SVE_PERM_TABLE_PAIR,VA_SVE_PERM_TO_PREDICATE,
 VA_SVE_PERM_TO_VECTOR
};
/* alternative_extensions is an alternative SVE extension path to the
   primary SVE+F64MM feature set. Zero when no such path exists. */
typedef struct {
 uint64_t alternative_extensions;
 uint16_t element_bits,minimum_vl_bits;
 uint8_t shape,reserved[3];
} va_arm_sve_perm;
int32_t va_arm_sve_perm_info(uint32_t code,va_arm_sve_perm *out);
int32_t va_arm_sve_perm_select(va_name mnemonic,uint16_t element_bits,uint8_t shape,uint32_t *code);
int32_t va_arm_sve_perm_at(size_t index,va_instruction *out);
/* Exact mnemonic and transfer shape. element_bits is the data lane
   width (zero for prefetch and whole registers). Scale is the byte
   multiplier for an index, zero otherwise. predicate is 1 only for
   whole P transfers. Set reserved to zero. */
typedef struct {
 uint16_t element_bits;
 uint8_t address,address_bits,extend,scale,predicate,reserved;
} va_arm_sve_shape;
/* Predicated Zd, Pg, Zn forms. Widths are in bits. Use VA_SVE_MERGE,
   VA_SVE_ZERO or VA_SVE_FILTER, and supply all three registers to va_arm_sve_make. */
int32_t va_arm_sve_unary_at(size_t index,va_instruction *out);
/* Lookup, cryptographic, predicate count, quad reduction, pointer arithmetic
   and pairwise integer templates. A group operand names its first register. */
int32_t va_arm_sve_extra_at(size_t index,va_instruction *out);
int32_t va_arm_sve_unary_select(va_name mnemonic,uint16_t dst,uint16_t src,
                               uint8_t policy,uint32_t *code);
int32_t va_arm_sve_transfer_select(va_name mnemonic,va_arm_sve_shape shape,uint32_t *code);
/* Set out->size for templates and builds. Enumerate to VA_END. */
int32_t va_arm_sve_transfer_at(size_t index,va_instruction *out);
/* Base and index use register IDs. Pass index 0 for an immediate address.
   Use the printed multiplier for VA_SVE_SCALED, bytes for other modes. */
int32_t va_arm_sve_memory(uint32_t code,uint16_t base,uint16_t index,int64_t displacement,
                          va_operand *out);
/* first is a Z/P number or PRF hint. pg is 0..7, or VA_SVE_NO_PREDICATE
   on a whole-register LDR/STR. The form supplies any list count. */
int32_t va_arm_sve_transfer_build(va_profile p,uint64_t ip,uint32_t code,uint8_t first,
                                  uint8_t pg,const va_operand *address,va_instruction *out);
/* Select common scalable forms by element size in bits. For SADDLB and SADDLT
   specify the widened result size. Any supported decoded form's code
   also works with va_arm_sve_make. Supply tied operands explicitly.
   va_arm_sve_register uses predicate 0 for Z0..31 and 1 for P0..15. */
enum va_arm_sve_kind {
 VA_SVE_PTRUE=0,VA_SVE_WHILELO_W,VA_SVE_WHILELO_X,VA_SVE_INDEX_IMM,
 VA_SVE_COUNT,VA_SVE_INCREMENT,VA_SVE_ADD,VA_SVE_ADD_MERGE,VA_SVE_SEL,
 VA_SVE_SADDLB,VA_SVE_SADDLT,VA_SVE_LD1,VA_SVE_LD1_INDEX,VA_SVE_ST1,VA_SVE_ST1_INDEX,
 VA_SVE_FEXPA, /* 16, 32 or 64 bits. SVE or SME2 with ssve-fexpa. */
 /* CPY Zd, Pg, signed byte. Pass the unshifted value even with LSL8.
    LSL8 requires at least 16 bits per element. */
 VA_SVE_CPY_IMM_ZERO,VA_SVE_CPY_IMM_MERGE,
 VA_SVE_CPY_IMM_ZERO_LSL8,VA_SVE_CPY_IMM_MERGE_LSL8,
 /* BRKA and BRKB take Pd, Pg, Pn with element_bits=8. */
 VA_SVE_BRKA_ZERO,VA_SVE_BRKA_MERGE,VA_SVE_BRKB_ZERO,VA_SVE_BRKB_MERGE
};
int32_t va_arm_sve_register(uint8_t index,uint8_t predicate,va_operand *out);
int32_t va_arm_sve_form(uint8_t kind,uint16_t element_bits,uint32_t *code);
int32_t va_arm_sve_make(va_profile profile,uint64_t ip,uint32_t code,
                        const va_operand *args,size_t count,va_instruction *out);
/* A64 SVE MOVPRFX. For VA_SVE_NONE set the other fields to zero.
   VA_SVE_MERGE and VA_SVE_ZERO take 8/16/32/64 bits and P0..P7.
   Source and destination are Z indices in 0..31. */
typedef struct { uint16_t element_bits; uint8_t policy,predicate; } va_arm_movprfx_kind;
enum va_arm_movprfx_verdict {
 VA_ARM_MOVPRFX_COMPATIBLE, VA_ARM_MOVPRFX_REJECTED, VA_ARM_MOVPRFX_UNVERIFIED
};
enum va_arm_movprfx_violation {
 VA_ARM_MOVPRFX_NONE, VA_ARM_MOVPRFX_FOLLOWER, VA_ARM_MOVPRFX_DESTINATION,
 VA_ARM_MOVPRFX_SOURCE_OVERLAP, VA_ARM_MOVPRFX_UNPREDICATED_REQUIRED,
 VA_ARM_MOVPRFX_PREDICATE, VA_ARM_MOVPRFX_ELEMENT_SIZE
};
/* Rejected pairs have a violation. Only SOURCE_OVERLAP has a zero-based
   consumer operand index. All other results set operand to UINT8_MAX. */
typedef struct { uint8_t verdict,violation,operand,reserved; } va_arm_movprfx_info;
/* Make builds a standalone prefix. Prepend checks the pair and returns only
   the prefix, using the existing consumer's destination and IP minus four.
   Initialize out->size for both functions. All views use current edits. */
int32_t va_arm_movprfx_make(va_profile profile,uint64_t ip,va_arm_movprfx_kind kind,
                            uint8_t dst,uint8_t source,va_instruction *out);
int32_t va_arm_movprfx_prepend(va_arm_movprfx_kind kind,uint8_t source,
                               const va_instruction *consumer,va_instruction *out);
/* Query needs adjacent instructions on one enabled profile. VA_OK includes
   all three verdicts. Prepend and encode_pair require COMPATIBLE, returning
   VA_CONTEXT for rejected pairs and VA_UNSUPPORTED for unverified pairs.
   Errors leave out unchanged. Encode reports needed=8 on success or
   VA_CAPACITY (including a NULL,0 size probe), zero on pair failure.
   VA_ARGUMENT leaves needed unchanged. */
int32_t va_arm_movprfx_query(const va_instruction *prefix,const va_instruction *consumer,
                             va_arm_movprfx_info *out);
int32_t va_arm_movprfx_encode_pair(const va_instruction *prefix,const va_instruction *consumer,
                                   uint8_t *out,size_t cap,size_t *needed);
/* Seven-bit A64 architectural HINT. Unknown selectors keep their number. */
int32_t va_arm_hint_make(va_profile profile,uint64_t ip,uint8_t selector,va_instruction *out);
/* Describe a HINT selector 0..127 or the hint of a decoded instruction.
   name and keyword are static, keyword as in PSB CSYNC. Unassigned selectors
   have assigned=0 and empty names. VA_RANGE rejects a selector above 127. */
typedef struct { va_name name,keyword; uint8_t selector,assigned,reserved[6]; } va_arm_hint;
int32_t va_arm_hint_at(uint8_t selector,va_arm_hint *out);
int32_t va_arm_hint_query(const va_instruction *view,va_arm_hint *out);
/* System templates carry the required profile option or extension.
   MSR immediate uses [field, value]. SYSP uses [op1, (CRn<<4)|CRm, op2,
   Xt, Xt2] with the CR pair stored as VA_INDEX. */
int32_t va_arm_system64_at(size_t index,va_instruction *out);
int32_t va_arm_system64_make(va_profile profile,uint64_t ip,uint32_t code,
                             const va_operand *args,size_t count,va_instruction *out);
/* Assigned SYS, SYSL and SYSP aliases. Operation code includes the selector.
   Use an architectural X number in rt, 31 when the register is omitted.
   Append "nxs" to option if nxs is set. Query reads the original instruction. */
enum { VA_ARM_SYS_OMITTED=0, VA_ARM_SYS_SOURCE=1, VA_ARM_SYS_DESTINATION=2, VA_ARM_SYS_PAIR=3 };
typedef struct {
    va_name name, option;
    uint32_t code;
    uint8_t arguments, nxs;
    uint16_t reserved;
} va_arm_system_op;
int32_t va_arm_system_op_at(size_t index,va_arm_system_op *out);
int32_t va_arm_system_op_query(const va_instruction *view,va_arm_system_op *out);
int32_t va_arm_system_op_make(va_profile profile,uint64_t ip,uint32_t code,uint8_t rt,va_instruction *out);
/* A64 branch catalog. Supply absolute VA_TARGET destinations. Only B.cond
   and BC.cond take condition 0..15. Pass -1 otherwise. For CMPBR, compare_bits
   gives the input width and va_arm_compare_branch accepts alias spellings. */
typedef struct {
 va_name name;
 uint64_t options;
 uint32_t code;
 uint8_t uses_condition,compare_bits,reserved[2];
} va_arm_branch64_form;
/* Select by ASCII A64 mnemonic. Use -1 for no condition or 0..15 for a
   separate condition field. Targets are absolute. Scalar floating point
   uses the register views and operands of va_arm_fp_assemble.
   GPR MOV selects one instruction. Immediate values must fit the
   destination width as VA_IMM (unsigned) or VA_SIGNED (signed).
   CSET, CSETM, CINC, CINV and CNEG require condition 0..13.
   Advanced SIMD uses explicit views and lane indexes after registers.
   MOVI and MVNI on V2S/V4S with shift 8 or 16 return VA_CONTEXT.
   Choose LSL or MSL with va_arm_simd_make.
   Scalable counts use a mnemonic suffix and default to ALL, MUL #1.
   RDVL, RDSVL and the ADD length instructions take VA_SIGNED.
   SMSTART/SMSTOP take no operands or an immediate state mask (1..3).
   BRKA, BRKB and a predicated MOV with three P registers require
   explicit inactive-lane policy. Use va_arm_sve_make.
   For VA_MEM use element width in bits and displacement in bytes.
   Structure transfers use the total transfer width in bits.
   Nonzero scale specifies a W or X index, including W0 at index zero.
   VA_TARGET is accepted for PC-relative LDR, LDRSW and PRFM.
   SYSP uses VA_INDEX for the packed CRn and CRm fields.
   Only successful selection changes the initialized destination. */
int32_t va_arm_select(va_profile profile,uint64_t ip,va_name name,int32_t condition,
                      const va_operand *args,size_t count,va_instruction *out);
/* Explicit transfer addressing. PRE_INDEX and POST_INDEX choose the base
   updating form of integer and SIMD&FP single, pair and structure transfers,
   LRCPC3, LSUI, LDRAA/LDRAB and memory tagging stores. A post-indexed
   structure takes an immediate equal to the transfer size or an index with
   scale 1. INDEX selects a register offset with an explicit extend and
   shifted=1 for a shift by the element size, 0 for none, including an
   explicit zero shift on byte transfers. Set extend and shifted to zero for
   the other kinds and reserved to zero. PLAIN matches va_arm_select. A
   request that matches two forms returns VA_CONTEXT. LDUR, LDTR, literal and
   non-temporal spellings reject the other kinds with VA_OPERAND. */
enum va_arm_addressing_kind {
 VA_ARM_ADDRESS_PLAIN=0, VA_ARM_ADDRESS_PRE_INDEX, VA_ARM_ADDRESS_POST_INDEX, VA_ARM_ADDRESS_INDEX
};
enum va_arm_index_extend {
 VA_ARM_EXTEND_UXTW=2, VA_ARM_EXTEND_LSL=3, VA_ARM_EXTEND_SXTW=6, VA_ARM_EXTEND_SXTX=7
};
typedef struct { uint8_t kind,extend,shifted,reserved; } va_arm_addressing;
int32_t va_arm_select_with(va_profile profile,uint64_t ip,va_name name,int32_t condition,
                           const va_operand *args,size_t count,va_arm_addressing addressing,
                           va_instruction *out);
/* Element arrangement of an SVE or SME request, as assembly writes it.
   element_bits holds each operand's suffix width in bits, zero for none, so
   z0.s, p0/m, z0.s, z1.s is {32,0,32,32,0}. uniform=1 applies element_bits[0]
   to every sized operand and needs the others zero. Each VA_ARM_ARRANGE_*
   bit in require adds one constraint: predicate (VA_SVE_MERGE or
   VA_SVE_ZERO), shift (an LSL amount in bits), registers and stride per
   operand ({z0.s-z3.s} is 4 with stride 1), vgx and slices of a ZA array,
   za_bits of the ZA view, orientation (va_arm_sme_orientation), or extend
   (va_arm_sve_extend) with address_bits. Zero the fields of absent
   constraints and reserved, or the call returns VA_ARGUMENT. */
enum va_arm_arrange {
 VA_ARM_ARRANGE_PREDICATE=1, VA_ARM_ARRANGE_SHIFT=2, VA_ARM_ARRANGE_REGISTERS=4,
 VA_ARM_ARRANGE_GROUP=8, VA_ARM_ARRANGE_ZA=16, VA_ARM_ARRANGE_ORIENTATION=32,
 VA_ARM_ARRANGE_EXTEND=64
};
typedef struct {
 uint16_t element_bits[5],za_bits;
 uint8_t registers[5],stride[5];
 uint8_t require,uniform,predicate,shift,vgx,slices,orientation,extend,address_bits,reserved[3];
} va_arm_arrangement;
/* Select an SVE or SME form by case-insensitive name, operands and
   arrangement. Exactly one form must match: VA_CONTEXT reports several and
   VA_UNSUPPORTED a name without scalable forms. The library builds a sorted
   index of the scalable forms on first use. */
int32_t va_arm_select_arranged(va_profile profile,uint64_t ip,va_name name,const va_operand *args,
                               size_t count,const va_arm_arrangement *arrangement,
                               va_instruction *out);
/* The arrangement of a decoded or built scalable instruction, with every
   qualifier that distinguishes its form. Other forms return VA_UNSUPPORTED. */
int32_t va_arm_arrangement_query(const va_instruction *view,va_arm_arrangement *out);
/* Scalable form IDs with a canonical name, or all of them for a NULL name,
   sorted by name and then ID. Query with NULL,0 first. On VA_CAPACITY only
   needed changes. */
int32_t va_arm_scalable_forms(const va_name *name,uint32_t *codes,size_t capacity,size_t *needed);
int32_t va_arm_branch64_at(size_t index,va_arm_branch64_form *out);
/* Catalog entry of a decoded branch form ID, and an editable example at IP
   zero whose profile enables the form's feature. Set out->size first. */
int32_t va_arm_branch64_from_code(uint32_t code,va_arm_branch64_form *out);
int32_t va_arm_branch64_example(uint32_t code,va_instruction *out);
int32_t va_arm_branch64_make(va_profile profile,uint64_t ip,uint32_t code,int32_t condition,
                            const va_operand *args,size_t count,va_instruction *out);
int32_t va_arm_compare_branch(va_profile profile,uint64_t ip,va_name name,uint16_t lhs,
                              va_operand rhs,uint64_t target,va_instruction *out);
/* A64 pointer authentication. Dedicated forms have unique codes. For
   compatible HINT aliases use the selector with va_arm_hint_make.
   A label is an absolute VA_TARGET modifier address. LDRAA/B take a
   VA_MEM of width 64. Use X0..X30 = 32..62, XZR = 63 and SP = 64. */
typedef struct {
 va_name name;
 uint64_t options;
 uint32_t code;
 uint8_t arity,is_load,writeback,has_label;
} va_arm_pauth_form;
typedef struct { va_name name; uint8_t selector,reserved[7]; } va_arm_pauth_hint;
/* Bit 31 represents SP. XZR is absent from both physical masks. PACM
   reads are additional to the unconditional masks. An inactive hint
   acts as NOP. Dedicated forms describe nominal accesses even when
   the decoded instruction is unavailable on the selected profile. */
typedef struct {
 uint64_t options;
 uint32_t gpr_read,gpr_written,gpr_read_if_pacm;
 uint8_t read_bytes,pc_read,pc_read_if_pacm,pacm_written;
 uint8_t exception_return,inactive_hint,reserved[6];
} va_arm_pauth_info;
int32_t va_arm_pauth_at(size_t index,va_arm_pauth_form *out);
int32_t va_arm_pauth_from_code(uint32_t code,va_arm_pauth_form *out);
int32_t va_arm_pauth_named(va_name name,uint8_t writeback,va_arm_pauth_form *out);
int32_t va_arm_pauth_hint_at(size_t index,va_arm_pauth_hint *out);
int32_t va_arm_pauth_example(uint32_t code,va_instruction *out);
int32_t va_arm_pauth_make(va_profile profile,uint64_t ip,uint32_t code,
                          const va_operand *args,size_t count,va_instruction *out);
int32_t va_arm_pauth_query(const va_instruction *view,va_arm_pauth_info *out);
/* Nonzero Should-Be-Zero bits in SB, CFINV, XAFLAG, AXFLAG, TENTER or a
   TIndex immediate. The original bytes remain available for inspection. */
#define VA_ARM_SYSTEM_SBZ (UINT64_C(1) << 45)
/* SMULH or UMULH with a Should-Be-One bit clear in Ra. */
#define VA_ARM_INTEGER_SBO (UINT64_C(1) << 48)
/* FCMP or FCMPE against zero with a nonzero Should-Be-Zero Rm field. */
#define VA_ARM_FP_SBZ (UINT64_C(1) << 49)
/* Enumerate the A64 integer subset in arm::integer. Feature zero denotes
   a base form. Conditional forms take an Arm condition 0..15, others -1.
   Ids 0..31 are W registers (31 is WZR), 32..63 X registers (63 is XZR).
   SP is 64 and WSP is 65. ADR and ADRP take an absolute VA_TARGET after
   the destination. Supply explicit zero shifts and expanded mask values. */
typedef struct {
 va_name name;
 uint64_t options;
 uint32_t code;
 uint8_t conditional,reserved[3];
} va_arm_integer_form;
int32_t va_arm_integer_at(size_t index,va_arm_integer_form *out);
/* Catalog entry of a decoded integer form ID. VA_UNSUPPORTED otherwise. */
int32_t va_arm_integer_from_code(uint32_t code,va_arm_integer_form *out);
int32_t va_arm_integer_make(va_profile profile,uint64_t ip,uint32_t code,int32_t condition,
                           const va_operand *args,size_t count,va_instruction *out);
/* Enumerate A64 integer transfer forms as editable examples at IP zero.
   The GPR masks use bits 0..30 for Wn/Xn and bit 31 for SP. Byte counts
   cover the entire transfer. Prefetch has no architectural data transfer.
   LS64 uses a 512-bit memory operand and the first even X register (0..22)
   in a block of eight. ST64BV and ST64BV0 put a status register first.
   GCSSTR and GCSSTTR use a 64-bit memory operand. See profile.extensions.
   Memory width is in bits per element. A literal uses base 66 and a target. */
typedef struct {
 uint32_t gpr_read,gpr_written;
 uint8_t read_bytes,written_bytes,prefetch,constrained;
} va_arm_load_info;
int32_t va_arm_load_at(size_t index,va_instruction *out);
int32_t va_arm_load_make(va_profile profile,uint64_t ip,uint32_t code,
                        const va_operand *args,size_t count,va_instruction *out);
/* Also accepts authenticated loads, A64 fixed-width FP/SIMD, ordered,
   exclusive, atomic and LSUI transfers. Byte counts are nominal. Check
   the dedicated operation metadata for conditional writes and ordering.
   Structure byte counts cover the full contiguous list or lane access.
   If constrained is set, accesses are nominal. Check view->available before
   emitting. va_arm_vector_effects provides the separate vector masks. */
int32_t va_arm_load_query(const va_instruction *view,va_arm_load_info *out);
/* First byte and optional base writeback for va_arm_load_at forms, A64
   FP/SIMD, ordered, exclusive, atomic and LSUI transfers. A structure register post-increment
   takes the X register in index. Authenticated loads return VA_UNSUPPORTED.
   Pass pre-instruction register values or NULL if unknown. Literals, ZR
   and immediate offsets require no corresponding input. An index alias
   may reuse the base. VA_CONTEXT indicates missing or conflicting values.
   No checks for faults. With no writeback both writeback fields are zero. */
typedef struct va_arm_resolved_address {
 uint64_t address,writeback;
 uint16_t writeback_reg;
 uint8_t reserved[6];
} va_arm_resolved_address;
int32_t va_arm_load_address(const va_instruction *view,const uint64_t *base,
                            const uint64_t *index,va_arm_resolved_address *out);
/* A64 Read-Check-Write transfers. Operation and order share the va_arm_atomic_*
   enums. The required bits belong in profile.extensions. The sample uses
   X0, X2 and base X4. The registers constructor takes numbers 0..31, where
   31 is XZR for data and SP for the address. For CASP pass even pair starts.
   The explicit builder takes all members of both CASP pairs. */
typedef struct {
 uint64_t extensions;
 uint32_t gpr_read,gpr_written;
 uint8_t operation,order,effective_order,element_bits,elements;
 uint8_t conditional_write,constrained,tagchecked,soft,reserved[7];
} va_arm_rcw_info;
int32_t va_arm_rcw_at(size_t index,va_instruction *out);
int32_t va_arm_rcw_registers(va_profile profile,uint64_t ip,uint32_t code,
                            uint8_t first,uint8_t second,uint8_t base,va_instruction *out);
int32_t va_arm_rcw_make(va_profile profile,uint64_t ip,uint32_t code,
                       const va_operand *args,size_t count,va_instruction *out);
int32_t va_arm_rcw_query(const va_instruction *view,va_arm_rcw_info *out);
/* A64 FEAT_LSFE, profile.extensions bit "lsfe". Every operation reads
   and writes memory. Both BF16 and F16 use H registers. Order uses the
   va_arm_atomic_order values. GPR bit 31 is SP, V bit 31 is V31. */
enum va_arm_fpatomic_operation {
 VA_ARM_FPATOMIC_ADD=0,VA_ARM_FPATOMIC_MAX,VA_ARM_FPATOMIC_MIN,
 VA_ARM_FPATOMIC_MAX_NUM,VA_ARM_FPATOMIC_MIN_NUM
};
enum va_arm_fpatomic_precision {
 VA_ARM_FPATOMIC_BF16=0,VA_ARM_FPATOMIC_F16,VA_ARM_FPATOMIC_F32,VA_ARM_FPATOMIC_F64
};
enum va_arm_fpatomic_access {
 VA_ARM_FPATOMIC_LOAD=0,VA_ARM_FPATOMIC_LOAD_ACQUIRE,VA_ARM_FPATOMIC_LOAD_RELEASE,
 VA_ARM_FPATOMIC_LOAD_ACQ_REL,VA_ARM_FPATOMIC_STORE,VA_ARM_FPATOMIC_STORE_RELEASE
};
typedef struct {
 uint64_t extensions;
 uint32_t code,gpr_read,v_read,v_written;
 uint8_t operation,precision,access,order,element_bits,returns_old;
 uint8_t tagchecked,reads_fpcr,writes_fpsr,reserved[7];
} va_arm_fpatomic_info;
/* Editable examples use source V0, optional result V1 and base X2. */
int32_t va_arm_fpatomic_at(size_t index,va_instruction *out);
int32_t va_arm_fpatomic_select(uint8_t operation,uint8_t precision,uint8_t access,uint32_t *code);
/* Use destination 0..31 for loads and -1 for stores. Register numbers
   0..31 select the scalar FP views and the Xn or SP address base. */
int32_t va_arm_fpatomic_registers(va_profile profile,uint64_t ip,uint32_t code,
                                 uint8_t source,int32_t destination,uint8_t base,va_instruction *out);
/* Supply source, optional destination and a base-only memory operand.
   The element width is 16, 32 or 64 bits. */
int32_t va_arm_fpatomic_make(va_profile profile,uint64_t ip,uint32_t code,
                            const va_operand *args,size_t count,va_instruction *out);
/* Read original decoded bytes or the current fields of a byte-free template. */
int32_t va_arm_fpatomic_query(const va_instruction *view,va_arm_fpatomic_info *out);
/* FEAT_LRCPC3 and FEAT_LSCP ordered pairs, writeback and floating-point transfers.
   Orders use va_arm_atomic_order. GPR bit 31 is SP, vector bit 31 is V31.
   For a D-lane transfer, pass Vt.2D, list length 1, memory and lane 0 or 1. */
typedef struct {
 uint32_t gpr_read,gpr_written,vector_read,vector_written;
 uint8_t order,effective_order,element_bits,elements,writeback,constrained,tagchecked,reserved;
} va_arm_ordered_info;
int32_t va_arm_ordered_at(size_t index,va_instruction *out);
int32_t va_arm_ordered_make(va_profile profile,uint64_t ip,uint32_t code,
                         const va_operand *args,size_t count,va_instruction *out);
int32_t va_arm_ordered_query(const va_instruction *view,va_arm_ordered_info *out);
/* FEAT_LSUI unprivileged transfers. Reuse va_arm_atomic_operation and
   va_arm_atomic_order. BASE applies to atomics and exclusives. The other
   addresses take two X or two Q registers, relaxed order and byte offsets.
   The element width is in bits. The vector forms additionally require FP.
   Register masks use bit 31 for SP and V31 respectively. Omit WZR and XZR
   from these masks, but pass both registers of each pair to CASPT. */
enum va_arm_lsui_address {
 VA_ARM_LSUI_BASE, VA_ARM_LSUI_NON_TEMPORAL, VA_ARM_LSUI_POST_INDEX,
 VA_ARM_LSUI_OFFSET, VA_ARM_LSUI_PRE_INDEX
};
typedef struct {
 uint64_t extensions;
 uint32_t gpr_read,gpr_written,vector_read,vector_written;
 uint8_t operation,order,effective_order,element_bits,elements,read_bytes,written_bytes,address;
 uint8_t vector,writeback,non_temporal,conditional_write,constrained,tagchecked,reserved[2];
} va_arm_lsui_info;
int32_t va_arm_lsui_at(size_t index,va_instruction *out);
int32_t va_arm_lsui_select(uint8_t operation,uint8_t order,uint8_t element_bits,
                           uint8_t elements,uint8_t address,uint32_t *code);
int32_t va_arm_lsui_make(va_profile profile,uint64_t ip,uint32_t code,
                         const va_operand *args,size_t count,va_instruction *out);
int32_t va_arm_lsui_query(const va_instruction *view,va_arm_lsui_info *out);
/* Standalone A64 memory tagging. Address describes the displacement field.
   Use OFFSET for LDG, POST_INDEX/OFFSET/PRE_INDEX for STG, STZG, ST2G,
   STZ2G or STGP, and NO_OFFSET for the remaining forms, including blocks. */
enum va_arm_mte_operation {
 VA_ARM_MTE_ADDG=1,VA_ARM_MTE_SUBG,VA_ARM_MTE_SUBP,VA_ARM_MTE_SUBPS,
 VA_ARM_MTE_IRG,VA_ARM_MTE_GMI,VA_ARM_MTE_LDG,VA_ARM_MTE_STG,VA_ARM_MTE_STZG,
 VA_ARM_MTE_ST2G,VA_ARM_MTE_STZ2G,VA_ARM_MTE_STGP,VA_ARM_MTE_LDGM,
 VA_ARM_MTE_STGM,VA_ARM_MTE_STZGM
};
enum va_arm_mte_address {
 VA_ARM_MTE_NO_OFFSET,VA_ARM_MTE_POST_INDEX,VA_ARM_MTE_OFFSET,VA_ARM_MTE_PRE_INDEX
};
enum va_arm_mte_tags {
 VA_ARM_MTE_TAG_NONE,VA_ARM_MTE_TAG_LOAD,VA_ARM_MTE_TAG_STORE,
 VA_ARM_MTE_TAG_STORE_ADDRESS,VA_ARM_MTE_TAG_LOAD_PACKED,
 VA_ARM_MTE_TAG_STORE_PACKED,VA_ARM_MTE_TAG_STORE_LOW_NIBBLE
};
enum va_arm_mte_block {
 VA_ARM_MTE_BLOCK_NONE,VA_ARM_MTE_BLOCK_ONE,VA_ARM_MTE_BLOCK_TWO,
 VA_ARM_MTE_BLOCK_GMID,VA_ARM_MTE_BLOCK_DCZID
};
enum va_arm_mte_data_write {
 VA_ARM_MTE_DATA_NONE,VA_ARM_MTE_DATA_ZERO,VA_ARM_MTE_DATA_PAIR
};
#define VA_ARM_MTE_DYNAMIC UINT8_MAX
#define VA_ARM_MTE_SBZ (UINT64_C(1) << 43)
typedef struct {
 va_name name;
 uint64_t options;
 uint32_t code;
 uint8_t operation,address,reserved[2];
} va_arm_mte_form;
/* Bit 31 is SP, XZR is omitted. Each allocation tag covers 16 bytes.
   written_bytes excludes tags. VA_ARM_MTE_DYNAMIC indicates an unknown
   runtime count for granules or written_bytes. constrained denotes a
   nonzero Should-Be-Zero field in ADDG or SUBG (VA_ARM_MTE_SBZ). */
typedef struct {
 va_arm_mte_form form;
 uint32_t gpr_read,gpr_written;
 uint8_t tags,block,data_write,reads_exclude,privileged,constrained,granules,written_bytes;
} va_arm_mte_info;
/* Set out->size for instruction outputs. The catalog yields editable
   byte-free examples up to VA_END. options is the minimum option bit. */
int32_t va_arm_mte_at(size_t index,va_instruction *out);
int32_t va_arm_mte_select(uint8_t operation,uint8_t address,va_arm_mte_form *out);
int32_t va_arm_mte_from_code(uint32_t code,va_arm_mte_form *out);
/* Base IDs 32..62 are X0..X30, 64 is SP. Use a byte displacement in
   multiples of 16, zero for block operations. Width counts data bits. */
int32_t va_arm_mte_memory(uint32_t code,uint16_t base,int64_t displacement,va_operand *out);
int32_t va_arm_mte_make(va_profile profile,uint64_t ip,uint32_t code,
                        const va_operand *args,size_t count,va_instruction *out);
/* Inspect original bytes (including unavailable forms) or check a template. */
int32_t va_arm_mte_query(const va_instruction *view,va_arm_mte_info *out);
/* First covered data byte, 16-byte tag count and ordinary data bytes
   written. writeback_reg is zero for no writeback. */
typedef struct {
 uint64_t address,writeback;
 uint16_t writeback_reg,written_bytes;
 uint8_t granules,reserved[3];
} va_arm_mte_resolved_address;
/* Pass the original Xn or SP value. bs is NULL except for LDGM and STGM
   (GMID_EL1.BS, 2..6) and STZGM (DCZID_EL0.BS, 2..9). */
int32_t va_arm_mte_resolve(const va_instruction *view,uint64_t base,const uint8_t *bs,
                           va_arm_mte_resolved_address *out);
/* A64 memory copy and set. Minimum gates are split between profile.options
   and profile.extensions. MTE2 also enables MTE and MOPS_GO enables MOPS. */
enum va_arm_mops_operation {
 VA_ARM_MOPS_COPY_FORWARD, VA_ARM_MOPS_COPY, VA_ARM_MOPS_SET,
 VA_ARM_MOPS_SET_TAGGED, VA_ARM_MOPS_SET_TAGS
};
enum va_arm_mops_stage {VA_ARM_MOPS_PROLOGUE, VA_ARM_MOPS_MAIN, VA_ARM_MOPS_EPILOGUE};
enum va_arm_mops_access {
 VA_ARM_MOPS_NORMAL, VA_ARM_MOPS_UNPRIVILEGED, VA_ARM_MOPS_NON_TEMPORAL,
 VA_ARM_MOPS_UNPRIVILEGED_NON_TEMPORAL, VA_ARM_MOPS_NO_READ=255
};
#define VA_ARM_MOPS_NO_SOURCE UINT8_MAX
#define VA_ARM_MOPS_SBO (UINT64_C(1) << 44)
typedef struct {
 va_name name;
 uint64_t options,extensions;
 uint32_t code;
 uint8_t operation,stage,read_access,write_access;
} va_arm_mops_form;
/* Use distinct X register numbers 0..30. Source may be 31 (XZR) on SET
   and SETG. Use VA_ARM_MOPS_NO_SOURCE on SETGO. Set reserved to zero. */
typedef struct { uint8_t destination,count,source,reserved; } va_arm_mops_registers;
/* GPR bit n denotes Xn, excluding XZR. The subset option_b_only identifies
   writes unique to implementation option B. granule is a byte unit, not
   the number of bytes transferred. Only nominal roles apply if constrained. */
typedef struct {
 va_arm_mops_form form;
 uint32_t gpr_read,gpr_written,option_b_only;
 va_arm_mops_registers registers;
 uint8_t reads_data,writes_data,writes_tags,granule,constrained,reserved[3];
} va_arm_mops_info;
/* Set size on every instruction output. Enumerate byte-free examples up
   to VA_END. Use VA_ARM_MOPS_NO_READ for SET, SETG and SETGO. */
int32_t va_arm_mops_at(size_t index,va_instruction *out);
int32_t va_arm_mops_select(uint8_t operation,uint8_t stage,uint8_t read_access,
                          uint8_t write_access,va_arm_mops_form *out);
int32_t va_arm_mops_named(va_name mnemonic,va_arm_mops_form *out);
int32_t va_arm_mops_from_code(uint32_t code,va_arm_mops_form *out);
/* Query the original bytes, including unavailable forms, or check a template. */
int32_t va_arm_mops_query(const va_instruction *view,va_arm_mops_info *out);
/* Explicit operands use base-only memory and A64 register IDs 32..63.
   build and sequence take architectural register numbers instead. */
int32_t va_arm_mops_make(va_profile profile,uint64_t ip,uint32_t code,
                         const va_operand *args,size_t count,va_instruction *out);
int32_t va_arm_mops_build(va_profile profile,uint64_t ip,uint32_t code,
                          va_arm_mops_registers regs,va_instruction *out);
/* Supply three outputs with size initialized. Only a prologue starts a
   sequence. decode_group borrows the first 12 bytes and reports additional
   bytes required via needed on VA_MORE. On error the group is unchanged. */
int32_t va_arm_mops_sequence(va_profile profile,uint64_t ip,uint32_t prologue,
                             va_arm_mops_registers regs,va_instruction out[3]);
int32_t va_arm_mops_decode_group(va_profile profile,uint64_t ip,const uint8_t *bytes,
                                size_t len,uint8_t last,va_instruction out[3],size_t *needed);
/* All three functions below inspect current edits. check_group verifies
   one triplet. scan checks a stream including ordinary instructions and
   reports the pending next IP and code (both zero outside a triplet).
   Set last to reject an unfinished triplet. Checks accept disabled forms. */
int32_t va_arm_mops_check_group(const va_instruction *views,size_t count);
int32_t va_arm_mops_scan(const va_instruction *views,size_t count,uint8_t last,
                         uint64_t *next_ip,uint32_t *next_code);
/* Relocate a complete, enabled triplet. VA_CAPACITY reports 12 in needed. */
int32_t va_arm_mops_encode_group(const va_instruction *views,size_t count,uint64_t ip,
                                 uint8_t *out,size_t cap,size_t *needed);
/* SME and SME2. The state bits describe SVCR, independently of profile
   availability. ZA masks use one bit per ZA0.Q through ZA15.Q alias tile.
   registers and stride count Z registers per operand. Supply svl_bits=0 for
   static metadata, or a power of two in 128..2048. Unknown scalable sizes
   and offsets are zero. ZT0 has fixed size. byte_offset resolves MUL VL.
   An invalid incoming state or missing state requirement yields VA_CONTEXT. */
enum va_arm_sme_state {VA_SME_SM=1, VA_SME_ZA_ENABLED=2};
enum va_arm_sme_orientation {VA_SME_NONE, VA_SME_HORIZONTAL, VA_SME_VERTICAL};
enum va_arm_sme_register {VA_SME_ZA=688, VA_SME_ZT0=689};
#define VA_SME_SMSTART UINT32_C(0xd503417f)
#define VA_SME_SMSTOP UINT32_C(0xd503407f)
#define VA_SME_ZERO UINT32_C(0xc0080000)
#define VA_SME_ZERO_ZT0 UINT32_C(0xc0480001)
#define VA_SME_ADDSVL UINT32_C(0x04205800)
#define VA_SME_ADDSPL UINT32_C(0x04605800)
#define VA_SME_RDSVL UINT32_C(0x04bf5800)
typedef struct {
 uint64_t options;
 int64_t byte_offset;
 uint32_t vector_read,vector_written,gpr_read,gpr_written,transfer_bytes;
 uint16_t predicate_read,predicate_written,za_read,za_written;
 uint16_t element_bits[5],za_bits,memory_bits;
 uint8_t registers[5],stride[5],zt0_read,zt0_written;
 uint8_t state_required,state_written,state_value,orientation;
 uint8_t za_slices,vgx,memory_vectors,scaled,non_temporal,reserved;
} va_arm_sme_info;
/* If reset_sve is set, the SM change clears Z, P and FFR and replaces
   FPSR and (where implemented) FPMR with the values below. FPCR is
   unchanged. An instruction's own arithmetic effects are separate. */
#define VA_SME_FPSR_RESET UINT32_C(0x0800009f)
#define VA_SME_FPMR_RESET UINT64_C(0)
typedef struct { uint8_t state,reset_sve,zero_za,invalidate_za; } va_arm_sme_change;
int32_t va_arm_sme_query(const va_instruction *view,uint16_t svl_bits,va_arm_sme_info *out);
/* Preserve the ABI 4 size of va_arm_sme_info. The extended query reports
   minimum profile.options in info.options and additional profile.extensions
   in extensions. SME2 satisfies SME and SME_F8F16 satisfies SME_F8F32.
   ZA.H FADD/FSUB report the SME2 plus SME_F8F16 route when enabled
   without SME_F16F16. Otherwise they report SME2 with SME_F16F16.
   SME2P3 includes SME2P2 and SME2P1. SME2P2 includes SME2P1. The revision
   and SME_LUTV2 bits require SME2 in options for the corresponding forms.
   The instruction's available field accounts for these implications. */
typedef struct { va_arm_sme_info info; uint64_t extensions; } va_arm_sme_info_ex;
int32_t va_arm_sme_query_ex(const va_instruction *view,uint16_t svl_bits,va_arm_sme_info_ex *out);
/* Minimum streaming vector length in bits for this operand shape.
   Compare it separately with the actual SVL. Querying the metadata of a
   disabled form or requesting a smaller transfer scale remains valid.
   As with query_ex, decoded views use the original bytes. */
int32_t va_arm_sme_minimum_svl(const va_instruction *view,uint16_t *out);
/* Whether an SME form accepts a streaming vector length in bits: a power of
   two from 128 to 2048, or any multiple of 128 where SVE2.1 also applies. */
int32_t va_arm_sme_accepts_length(const va_instruction *view,uint16_t bits,uint8_t *accepted);
int32_t va_arm_sme_transition(const va_instruction *view,uint8_t incoming,va_arm_sme_change *out);
int32_t va_arm_sme_tile(uint8_t index,va_operand *out);
/* The tile number of a ZA tile register ID, or VA_OPERAND. */
int32_t va_arm_sme_tile_index(uint16_t id,uint8_t *index);
/* Tile operations. Enumerate to VA_END. ZA width is in bits. Use
   VA_SME_HORIZONTAL and width 0 for LDR/STR of a whole row. ADDHA,
   ADDVA and ZA.D array moves use VA_SME_NONE. Count is the Z group
   size on moves and 1 otherwise. MOV and MOVA select the same form.
   Query uses original bytes, also for disabled words, or a checked
   byte-free template. Example supplies a valid operand list and minimum
   profile. Set out->size for example. Use va_arm_sme_make for edits. */
enum va_arm_sme_tile_shape {
 VA_SME_TILE_ADD=0,VA_SME_TILE_LOAD,VA_SME_TILE_STORE,VA_SME_TILE_TO_ZA,VA_SME_TILE_FROM_ZA
};
typedef struct {
 va_name name;
 uint32_t code;
 uint16_t za_bits;
 uint8_t orientation,count,shape,reserved[7];
} va_arm_sme_tile_form;
int32_t va_arm_sme_tile_at(size_t index,va_arm_sme_tile_form *out);
int32_t va_arm_sme_tile_from_code(uint32_t code,va_arm_sme_tile_form *out);
int32_t va_arm_sme_tile_query(const va_instruction *view,va_arm_sme_tile_form *out);
int32_t va_arm_sme_tile_select(va_name mnemonic,uint16_t za_bits,uint8_t orientation,
                              uint8_t count,uint8_t shape,va_arm_sme_tile_form *out);
int32_t va_arm_sme_tile_example(uint32_t code,va_instruction *out);
/* Use a decoded matrix form code or a VA_SME_* code. SMSTART and SMSTOP
   take one immediate state mask. Use va_arm_sve_register for Z and P operands. */
int32_t va_arm_sme_make(va_profile profile,uint64_t ip,uint32_t code,
                        const va_operand *args,size_t count,va_instruction *out);
/* Enumerate up to VA_END. A code has all variable operand fields clear.
   Group sizes belong to the form. Query uses original bytes, also for
   disabled operations, or validates a byte-free template. */
enum va_arm_sme_outer_layout {
 VA_SME_OUTER_PREDICATED=0, VA_SME_OUTER_QUARTER=1, VA_SME_OUTER_SPARSE=2
};
typedef struct {
 va_name name;
 uint64_t options,extensions;
 uint32_t code;
 uint16_t tile_bits,source_bits;
 uint8_t layout,left_count,right_count,reserved[5];
} va_arm_sme_outer_form;
/* Supply register numbers, using the first Z number of each group.
   Predicated uses pn,pm in 0..7. Quarter uses even zn in 0..14 and even
   zm in 16..30. Sparse uses even zn, zk in 20..23 or 28..31, index 0..3.
   The layout must match the code. Zero unused fields and set out->size. */
typedef struct { uint8_t layout,za,zn,zm,pn,pm,zk,index; } va_arm_sme_outer_args;
int32_t va_arm_sme_outer_at(size_t index,va_arm_sme_outer_form *out);
int32_t va_arm_sme_outer_from_code(uint32_t code,va_arm_sme_outer_form *out);
int32_t va_arm_sme_outer_query(const va_instruction *view,va_arm_sme_outer_form *out);
int32_t va_arm_sme_outer_make(va_profile profile,uint64_t ip,uint32_t code,
                              va_arm_sme_outer_args args,va_instruction *out);
/* ZA array arithmetic. Select by mnemonic (ASCII case-insensitive), ZA
   and input element sizes, VGx (0 for a single source, 2 or 4) and shape.
   Use the fixed code for identity. Enumerate to VA_END. Query uses original
   decoded bytes, even on a disabled profile, or validates a checked template.
   va_arm_sme_make takes W8..W11, first ZA offset (an immediate), first Z,
   optional second Z and optional immediate lane (0..lanes-1). UNARY omits
   the second Z. Only INDEXED takes a lane. Supply Z register IDs at group
   starts. When left_aligned is set the left start is a multiple of
   left_count. The right group is always aligned. */
enum va_arm_sme_array_shape {
 VA_SME_ARRAY_UNARY=0,VA_SME_ARRAY_VECTOR,VA_SME_ARRAY_GROUP,VA_SME_ARRAY_INDEXED
};
typedef struct {
 va_name name;
 uint32_t code;
 uint16_t za_bits,source_bits;
 uint8_t vgx,shape,slices,left_count,right_count,lanes,left_aligned,reserved;
} va_arm_sme_array_form;
int32_t va_arm_sme_array_at(size_t index,va_arm_sme_array_form *out);
int32_t va_arm_sme_array_from_code(uint32_t code,va_arm_sme_array_form *out);
int32_t va_arm_sme_array_query(const va_instruction *view,va_arm_sme_array_form *out);
int32_t va_arm_sme_array_select(va_name mnemonic,uint16_t za_bits,uint16_t source_bits,
                               uint8_t vgx,uint8_t shape,va_arm_sme_array_form *out);
/* Grouped Z transfers. Count 2 allows register strides 1 or 8, count 4
   allows 1 or 4. Consecutive groups require SME2 or SVE2.1, strided groups
   require SME2. Group stride does not change the contiguous memory layout.
   Enumerate up to VA_END. Use the fixed code for identity. Query uses
   original decoded bytes (including disabled words) or a checked template. */
enum va_arm_sme_transfer_address { VA_SME_TRANSFER_INDEX=1, VA_SME_TRANSFER_SCALED=2 };
typedef struct {
 va_name name;
 uint32_t code;
 uint16_t element_bits;
 uint8_t count,stride,address,store,non_temporal,reserved[5];
} va_arm_sme_transfer_form;
int32_t va_arm_sme_transfer_at(size_t index,va_arm_sme_transfer_form *out);
int32_t va_arm_sme_transfer_from_code(uint32_t code,va_arm_sme_transfer_form *out);
int32_t va_arm_sme_transfer_query(const va_instruction *view,va_arm_sme_transfer_form *out);
int32_t va_arm_sme_transfer_select(va_name mnemonic,uint8_t count,uint8_t stride,
                                  uint8_t address,va_arm_sme_transfer_form *out);
/* Base is an X or SP register ID. INDEX takes an X or XZR ID and zero
   displacement. SCALED takes index 0 and the printed signed MUL VL
   multiplier, a multiple of count. Both helpers validate before writing.
   Build takes the first Z number (0..31), PN number (8..15) and a memory
   operand. Set out->size for build. */
int32_t va_arm_sme_transfer_memory(uint32_t code,uint16_t base,uint16_t index,
                                  int64_t displacement,va_operand *out);
int32_t va_arm_sme_transfer_build(va_profile profile,uint64_t ip,uint32_t code,
                                 uint8_t first,uint8_t pn,const va_operand *address,
                                 va_instruction *out);
int32_t va_arm_system_register(uint16_t id,uint8_t read,va_arm_system *detail);
/* Pair transfers have their own smaller spelling set. The selector fields
   are returned even when there is no corresponding symbolic name. */
int32_t va_arm_system_pair_register(uint16_t id,va_arm_system *detail);
/* Look up an MRS (read=1) or MSR (read=0) symbolic operand, ignoring ASCII case. */
int32_t va_arm_system_register_named(va_profile profile,uint8_t read,va_name name,va_arm_system *detail);
/* Resolve architecture and optional vendor names under an A64 profile. */
int32_t va_arm_system_register_for(va_profile profile,uint16_t id,uint8_t read,va_arm_system *detail);
int32_t va_arm_system_id(uint8_t op0,uint8_t op1,uint8_t crn,uint8_t crm,uint8_t op2,uint16_t *id);
/* A64 integer, transfer, branch, CRC and system GPR effects. System register
   selectors remain in the operand masks only. Supply NZCV
   as a nibble (N=8, Z=4, C=2, V=1) or VA_ARM_NZCV_UNKNOWN for the query.
   Uses original decoded bytes or checks a byte-free template. W/X masks
   include integer transfer address inputs, writeback and LS64 lists.
   Bit 31 is WSP or SP. Zero registers contribute no GPR bits.
   gpr_written includes implicit X30 writes.
   Use has_link and condition_known before reading link and condition_passed.
   On failure the output is unchanged. */
#define VA_ARM_NZCV_UNKNOWN (-1)
typedef struct {
 uint64_t link;
 va_effects effects;
 uint32_t w_read,x_read,w_written,x_written,implicit_x_written,gpr_read,gpr_written;
 uint8_t flow,has_link,pc_relative,pc_read,condition_known,condition_passed,reserved[2];
} va_arm_scalar64_info;
int32_t va_arm_scalar64_query(const va_instruction *view,int32_t nzcv,va_arm_scalar64_info *out);
int32_t va_arm_condition_holds(uint32_t condition,uint32_t nzcv,uint8_t *out);
/* Condition field 0..15 of B.cond, BC.cond, CSEL, CCMP, FCSEL and the other
   conditional A64 forms. VA_UNSUPPORTED for unconditional instructions. */
int32_t va_arm_condition(const va_instruction *view,uint32_t *out);
/* Decoded A64 modifier bits in va_instruction.modifiers. WRITEBACK and
   POST_INDEX describe base updates, PAGE an ADRP-style page address, LINK a
   link register write, INDEXED a memory index even for register zero,
   SCALABLE an SVE form and MATRIX an SME form. COPY_UNUSED keeps ignored
   DUP and INS bits. The SBZ, SBO and UNPRIVILEGED bits are listed separately. */
#define VA_ARM_MOD_WRITEBACK (UINT64_C(1) << 8)
#define VA_ARM_MOD_POST_INDEX (UINT64_C(1) << 9)
#define VA_ARM_MOD_PAGE (UINT64_C(1) << 11)
#define VA_ARM_MOD_SCALABLE (UINT64_C(1) << 14)
#define VA_ARM_MOD_LINK (UINT64_C(1) << 15)
#define VA_ARM_MOD_INDEXED (UINT64_C(1) << 28)
#define VA_ARM_MOD_COPY_UNUSED (UINT64_C(31) << 32)
#define VA_ARM_MOD_MATRIX (UINT64_C(1) << 42)
/* Per-form coverage of A64 effects, gate B2. coverage[c] and detail[c] use
   va_arm_effect_category indices. NONE means the form has no effect in the
   category. KNOWN names in detail the va_arm_effect_source query that
   reports it, even if empty for a particular instruction. UNKNOWN gives the
   va_arm_effect_gap reason. detail is zero for NONE. complete is set when no
   category is UNKNOWN. The answer depends on the form ID alone, including
   for unavailable instructions. See backends/arm/EFFECTS.md for the ledger. */
enum va_arm_effect_category {
 VA_ARM_EFFECT_REGISTERS, VA_ARM_EFFECT_MEMORY, VA_ARM_EFFECT_FLAGS,
 VA_ARM_EFFECT_FP_STATUS, VA_ARM_EFFECT_PREDICATES, VA_ARM_EFFECT_MATRIX
};
enum va_arm_effect_coverage {
 VA_ARM_COVERAGE_NONE, VA_ARM_COVERAGE_KNOWN, VA_ARM_COVERAGE_UNKNOWN
};
/* OPERANDS: operand roles, NZCV fields of va_instruction.effects and fixed
   system register operands. The others name va_arm_scalar64_query,
   va_arm_vector_effects, va_arm_fp_controls_query, va_arm_saturation_query,
   va_arm_streaming_query, va_arm_load_query, va_arm_fpatomic_query,
   va_arm_mops_query, va_arm_mte_query, va_arm_pauth_query, va_arm_sve_query,
   va_arm_sme_query, the SVE and SME FP controls queries and va_arm_amx_effects. */
enum va_arm_effect_source {
 VA_ARM_SOURCE_OPERANDS=1, VA_ARM_SOURCE_SCALAR64, VA_ARM_SOURCE_SIMD,
 VA_ARM_SOURCE_FP_CONTROLS, VA_ARM_SOURCE_SATURATION, VA_ARM_SOURCE_STREAMING,
 VA_ARM_SOURCE_LOAD, VA_ARM_SOURCE_FPATOMIC, VA_ARM_SOURCE_MOPS, VA_ARM_SOURCE_MTE,
 VA_ARM_SOURCE_PAUTH, VA_ARM_SOURCE_SVE, VA_ARM_SOURCE_SME,
 VA_ARM_SOURCE_SVE_FP_CONTROLS, VA_ARM_SOURCE_SME_FP_CONTROLS, VA_ARM_SOURCE_APPLE
};
enum va_arm_effect_gap {
 VA_ARM_GAP_EXCEPTION=1, VA_ARM_GAP_SYSTEM_OPERATION, VA_ARM_GAP_HINT,
 VA_ARM_GAP_VENDOR, VA_ARM_GAP_UNCLASSIFIED
};
typedef struct { uint8_t coverage[6],detail[6],complete,reserved[3]; } va_arm_effect_audit;
int32_t va_arm_audit(const va_instruction *view,va_arm_effect_audit *out);

/* The AArch32 VFP catalog returns examples in mode 16 or 32 on an
   A-profile with FP16, BF16 and JSCVT. Core and IT predicates follow the
   media conventions below. writeback counts signed bytes for lists.
   A-profile feature requirements are separate from bank and profile checks. */
#define VA_ARM_APSR_NZCV UINT16_C(704)
#define VA_ARM_FPSCR_NZCV UINT32_C(7680)
#define VA_ARM_FPSCR_CONTROL UINT32_C(8192)
#define VA_ARM_FPSCR_EXCEPTIONS UINT32_C(16384)
typedef struct {
 uint64_t options;
 double immediate;
 int16_t writeback;
 uint8_t predicable,has_immediate,has_list,reserved[3];
} va_arm_vfp_info;
/* A-profile CP14/CP15 system transfers. MCR/MRC take index(cp), imm(opc1),
   GPR or APSR_NZCV, index((CRn << 4) | CRm), imm(opc2). For MCRR/MRRC
   replace the last two fields with the second GPR and index(CRm).
   LDC/STC use index(14), index(5), memory(32 bits) and optional imm(option). */
int32_t va_arm_coprocessor_at(uint32_t mode,size_t index,va_instruction *out);
int32_t va_arm_coprocessor_make(va_profile profile,va_cursor origin,uint32_t code,uint8_t condition,
                               const va_operand *args,size_t count,va_instruction *out);
int32_t va_arm_vfp_at(uint32_t mode,size_t index,va_instruction *out);
int32_t va_arm_vfp_register(uint8_t bits,uint8_t index,va_operand *out);
int32_t va_arm_vfp_make(va_profile profile,va_cursor origin,uint32_t code,uint8_t condition,
                        const va_operand *args,size_t count,va_instruction *out);
int32_t va_arm_vfp_query(const va_instruction *view,va_arm_vfp_info *out);
/* A-profile Advanced SIMD data processing, mode 32 or 16. The catalog
   enables every required optional feature. Register widths 32, 64 and
   128 select Sn, Dn and Qn respectively. A32 forms are unconditional.
   For T32 an incoming IT predicate belongs in origin.a. Pass zero for
   unused state words. Suffix excludes the dot. options contains the
   extra option bits. undefined_registers is a D-register mask, including
   both halves of any arbitrary Q result. immediate is the numeric VMOV.F32
   constant when has_immediate is set. Other constants stay in args. */
#define VA_ARM_FPSCR_QC UINT32_C(32768)
typedef struct {
 va_name suffix;
 uint64_t options;
 double immediate;
 uint32_t a32_code,t32_code,undefined_registers;
 uint8_t allows_it,has_immediate,reserved[2];
} va_arm_neon_info;
int32_t va_arm_neon_at(uint32_t mode,size_t index,va_instruction *out);
int32_t va_arm_neon_register(uint8_t bits,uint8_t index,va_operand *out);
int32_t va_arm_neon_make(va_profile profile,va_cursor origin,uint32_t code,
                         const va_operand *args,size_t count,va_instruction *out);
int32_t va_arm_neon_query(const va_instruction *view,va_arm_neon_info *out);
/* A-profile structure transfers. The operand sequence is first D register,
   count, memory and (only for a lane) the zero-based element index. Use
   origin.a for the incoming Thumb IT state and zero for other state words.
   The alignment is in bits, zero for unspecified. Keep reserved bytes zero. */
enum va_arm_structure_kind {
 VA_ARM_STRUCTURE_MULTIPLE,VA_ARM_STRUCTURE_LANE,VA_ARM_STRUCTURE_REPLICATE
};
enum va_arm_structure_update {
 VA_ARM_STRUCTURE_NONE,VA_ARM_STRUCTURE_IMMEDIATE,VA_ARM_STRUCTURE_REGISTER
};
typedef struct {
 uint16_t alignment_bits;
 uint8_t kind,update,load,fields,element_bits,registers,stride,reserved[3];
} va_arm_structure_form;
typedef struct {
 va_arm_structure_form form;
 uint32_t a32_code,t32_code,register_mask; /* bit n covers Dn */
 uint8_t transfer_bytes,reserved[3];
} va_arm_structure_info;
int32_t va_arm_structure_at(uint32_t mode,size_t index,va_instruction *out);
int32_t va_arm_structure_select(uint32_t mode,const va_arm_structure_form *form,uint32_t *code);
/* A post-index register uses its number, including 0. Otherwise pass -1.
   A nonzero displacement is the writeback after the transfer. */
int32_t va_arm_structure_memory(uint32_t code,uint8_t base,int32_t index,va_operand *out);
int32_t va_arm_structure_make(va_profile profile,va_cursor origin,uint32_t code,
                              const va_operand *args,size_t count,va_instruction *out);
int32_t va_arm_structure_query(const va_instruction *view,va_arm_structure_info *out);
/* MRS/MSR for A32, T32 and Mainline. A form key requires its profile.
   The status operand is VA_REG with register_id. Pass both operands in
   assembly order. A32 takes condition 0..14, Thumb uses 14 and origin.a. */
enum va_arm_status_action {
 VA_ARM_STATUS_READ=0, VA_ARM_STATUS_WRITE=1, VA_ARM_STATUS_IMMEDIATE=2
};
enum va_arm_status_bank {
 VA_ARM_STATUS_CURRENT=0, VA_ARM_STATUS_SAVED=1,
 VA_ARM_STATUS_BANKED=2, VA_ARM_STATUS_MAINLINE=3
};
typedef struct {
 va_name name;
 uint32_t code;
 uint16_t register_id;
 uint8_t action,bank,selector,mask,requires_dsp,requires_security,requires_pacbti,reserved[3];
} va_arm_status_form;
int32_t va_arm_status_at(va_profile profile,size_t index,va_arm_status_form *out);
int32_t va_arm_status_query(const va_instruction *view,va_arm_status_form *out);
int32_t va_arm_status_make(va_profile profile,va_cursor origin,uint32_t code,uint8_t condition,
                          const va_operand *args,size_t count,va_instruction *out);
/* Wide Thumb immediate data processing. Use VA_REG with numbers 0..14,
   VA_IMM with expanded unsigned values, or VA_TARGET with the absolute
   32-bit address for ADR.W. The incoming IT state belongs in origin.a. */
typedef struct { va_name name; uint32_t code,reserved; } va_arm_thumb_imm_form;
int32_t va_arm_thumb_imm_at(size_t index,va_arm_thumb_imm_form *out);
int32_t va_arm_thumb_imm_make(va_profile profile,va_cursor origin,uint32_t code,
                             const va_operand *args,size_t count,va_instruction *out);
/* Wide Thumb register arithmetic and logic. Supply registers in assembly
   order, then optionally two VA_IMM operands for shift type and count.
   Types 0..3 select LSL, LSR, ASR and ROR. Use (3,0) for RRX, count 32
   for LSR/ASR by 32, and omit both fields for the unshifted value. */
typedef va_arm_thumb_imm_form va_arm_thumb_shift_form;
int32_t va_arm_thumb_shift_at(size_t index,va_arm_thumb_shift_form *out);
int32_t va_arm_thumb_shift_make(va_profile profile,va_cursor origin,uint32_t code,
                               const va_operand *args,size_t count,va_instruction *out);
/* AArch32 control forms. Names are case-insensitive, including .w where
   applicable. Use the operand count to distinguish CPSIE/CPSID variants.
   Pass condition 14 for Thumb and place incoming IT state in origin.a. */
typedef struct {
 va_name name;
 uint32_t code;
 uint8_t arity,allows_predicate,available,no_effect;
} va_arm_control32_form;
int32_t va_arm_control32_at(va_profile profile,size_t index,va_arm_control32_form *out);
int32_t va_arm_control32_from_code(va_profile profile,uint32_t code,va_arm_control32_form *out);
int32_t va_arm_control32_named(va_profile profile,va_name name,size_t arity,va_arm_control32_form *out);
int32_t va_arm_control32_query(const va_instruction *view,va_arm_control32_form *out);
int32_t va_arm_control32_make(va_profile profile,va_cursor origin,uint32_t code,uint8_t condition,
                             const va_operand *args,size_t count,va_instruction *out);
/* Armv8-R AArch32 DMB, DSB and the DFB alias of DSB #12.
   DFB is a zero-operand control32 construction alias. The underlying
   instruction retains the editable DSB option. Supply EL (0..2), HCR.BSU
   (0..3) and whether this implementation supports the selected optional
   encoding (0 or 1). SY, DFB and reserved options ignore implemented. */
enum { VA_ARM_R_DMB=0, VA_ARM_R_DSB=1, VA_ARM_R_DFB=2 };
enum { VA_ARM_R_NSH=0, VA_ARM_R_ISH=1, VA_ARM_R_OSH=2, VA_ARM_R_SY=3 };
enum { VA_ARM_R_READS=1, VA_ARM_R_WRITES=2, VA_ARM_R_ALL_ACCESSES=3 };
enum { VA_ARM_R_SAME_VMID=0, VA_ARM_R_EL2=1, VA_ARM_R_ALL_LEVELS=2 };
typedef struct {
 uint8_t kind,option,reserved_option,optional,domain,access,scope;
} va_arm_r_barrier;
int32_t va_arm_r_barrier_query(const va_instruction *view,uint8_t el,uint8_t hcr_bsu,
                               uint8_t implemented,va_arm_r_barrier *out);
/* A32 ADR takes R0..R14, an absolute target and an A32 condition (14 for AL).
   For wide Thumb ADR use va_arm_thumb_imm_make. */
int32_t va_arm_adr32(va_profile profile,va_cursor origin,uint8_t condition,uint8_t rd,
                     uint32_t target,va_instruction *out);
enum va_arm_prefetch_hint { VA_ARM_PLD,VA_ARM_PLDW,VA_ARM_PLI };
enum va_arm_prefetch_address {
 VA_ARM_PREFETCH_IMMEDIATE,VA_ARM_PREFETCH_LITERAL,VA_ARM_PREFETCH_REGISTER
};
enum va_arm_shift32 { VA_ARM_LSL,VA_ARM_LSR,VA_ARM_ASR,VA_ARM_ROR };
/* Zero unused fields. Immediate uses base and signed byte displacement.
   Literal uses only target, an absolute 32-bit address. Register uses
   base,index,subtract (0 or 1),shift,amount. ROR by zero denotes RRX. */
typedef struct {
 uint8_t hint,address,base,index,subtract,shift,amount,reserved;
 int32_t displacement;
 uint32_t target;
} va_arm_prefetch_op;
typedef struct {
 va_arm_prefetch_op op;
 uint16_t gpr_read;
 uint8_t negative_zero,reserved;
} va_arm_prefetch_info;
/* Select checks the form. Make checks literal range against origin and
   emits positive zero for a zero displacement. PC reads set bit 15. */
int32_t va_arm_prefetch_select(va_profile profile,const va_arm_prefetch_op *op,uint32_t *code);
int32_t va_arm_prefetch_make(va_profile profile,va_cursor origin,const va_arm_prefetch_op *op,
                            va_instruction *out);
int32_t va_arm_prefetch_query(const va_instruction *view,va_arm_prefetch_info *out);
/* T32 wide scalar memory operations. All displacements are signed bytes.
   Use an absolute address in target for literals. Set inactive fields to
   zero. rt2 is required for LDRD/STRD, where 0 means r0. */
enum va_arm_thumb_mem_kind {
 VA_ARM_TM_STRB,VA_ARM_TM_LDRB,VA_ARM_TM_STRH,VA_ARM_TM_LDRH,VA_ARM_TM_STR,
 VA_ARM_TM_LDR,VA_ARM_TM_LDRSB,VA_ARM_TM_LDRSH,VA_ARM_TM_STRD,VA_ARM_TM_LDRD
};
enum va_arm_thumb_mem_address {
 VA_ARM_TM_OFFSET,VA_ARM_TM_PRE,VA_ARM_TM_POST,VA_ARM_TM_REGISTER,
 VA_ARM_TM_UNPRIVILEGED,VA_ARM_TM_LITERAL
};
enum va_arm_thumb_mem_stack { VA_ARM_TM_NO_STACK,VA_ARM_TM_PUSH,VA_ARM_TM_POP };
typedef struct {
 uint8_t kind,address,rt,rt2,base,index,lsl,reserved;
 int32_t displacement;
 uint32_t target;
} va_arm_thumb_mem_op;
/* GPR masks include SP and PC. updates_base distinguishes zero writeback
   from no update. negative_zero identifies an original subtract-zero.
   Masks are nominal when constrained is set. */
typedef struct {
 va_arm_thumb_mem_op op;
 uint16_t gpr_read,gpr_written;
 int32_t writeback;
 uint8_t bytes,load,signed_load,stack,negative_zero,updates_base,constrained,reserved;
} va_arm_thumb_mem_info;
int32_t va_arm_thumb_mem_make(va_profile profile,va_cursor origin,const va_arm_thumb_mem_op *op,
                              va_instruction *out);
int32_t va_arm_thumb_mem_query(const va_instruction *view,va_arm_thumb_mem_info *out);
/* A32 and wide T32 integer media. A zero a32_code denotes Thumb only.
   The condition field accepts 0..14 for A32. For Thumb pass 14 and put
   the incoming IT state in origin.a. Pass zero for unused state words. */
typedef struct {
 va_name name;
 uint32_t a32_code,t32_code;
 uint8_t requires_dsp,reserved[3];
} va_arm_media_form;
#define VA_ARM_Q UINT32_C(16)
#define VA_ARM_GE UINT32_C(480)
int32_t va_arm_media_at(size_t index,va_arm_media_form *out);
int32_t va_arm_media_make(va_profile profile,va_cursor origin,uint32_t code,uint8_t condition,
                         const va_operand *args,size_t count,va_instruction *out);

/* M-profile status and FP context operations. origin.a carries the incoming
 * IT state. Selectors are 1 FPSCR, 2 FPSCR_nzcvqc, 12 VPR, 13 P0, 14 FPCXT_NS,
 * 15 FPCXT_S or zero for lazy transfers and VSCCLRM. FPSCR and VPR masks use
 * architectural bit positions. Lazy memory_bytes is an upper bound. */
typedef struct va_arm_mstate_info {
 uint32_t s_read,s_written,fpscr_read,fpscr_written,vpr_read,vpr_written;
 uint16_t gpr_read,gpr_written,memory_bytes;
 uint8_t selector,sfpa_read,sfpa_written,fpdscr_ns_read,memory_read,memory_written;
 uint8_t secure_only,privileged,requires_v81,context_dependent,inactive_nop,constrained;
 uint8_t reserved[2];
} va_arm_mstate_info;
int32_t va_arm_mstate_at(size_t index,va_instruction *out);
int32_t va_arm_mstate_make(va_profile profile,va_cursor origin,uint32_t code,
                          const va_operand *args,size_t count,va_instruction *out);
int32_t va_arm_mstate_query(const va_instruction *view,va_arm_mstate_info *out);

/* M-profile vector instructions. origin.b carries the incoming VPT state.
 * Register 31 denotes ZR in a scalar compare. Q0..Q7 use IDs 160..167.
 * mask_after is the state for the next instruction. */
typedef struct va_arm_mve_info {
 uint16_t gpr_read, gpr_written;
 uint8_t q_read, q_written, p0_read, p0_written, may_set_qc, floating_point;
 uint8_t mask_before, mask_after, constrained, element_bits;
} va_arm_mve_info;
int32_t va_arm_mve_at(size_t index,va_instruction *out);
int32_t va_arm_mve_make(va_profile profile,va_cursor origin,uint32_t code,
                        const va_operand *args,size_t count,va_instruction *out);
int32_t va_arm_mve_query(const va_instruction *view,va_arm_mve_info *out);
/* Armv8.1-M LOB. Use T32 M-profile with v8.1m or MVE. Labels are even
 * absolute VA_TARGET addresses. BFCSEL takes point,target,alternate,condition.
 * The condition is VA_IMM 0..13. Use VA_REG 14 for an explicit LR.
 * cache describes a possible LO_BRANCH_INFO change. link_bytes describes
 * the deferred return offset, separate from immediate register writes.
 * ltpsize_write is 0..3 for tail predication, 4 to disable, 255 if absent. */
enum va_arm_loop_cache {
 VA_ARM_LOOP_NONE=0, VA_ARM_LOOP_COUNTED=1, VA_ARM_LOOP_FOREVER=2,
 VA_ARM_LOOP_CLEAR=3, VA_ARM_LOOP_FUTURE=4
};
typedef struct va_arm_loop_info {
 uint16_t gpr_read, gpr_written, conditional_gpr_write;
 uint8_t cache, cache_read, ltpsize_read, ltpsize_write;
 uint8_t conditional_ltpsize_write, link_bytes, set_bti, constrained;
 uint8_t element_bits, needs_mve, allows_it, reserved;
} va_arm_loop_info;
int32_t va_arm_loop_at(size_t index,va_instruction *out);
int32_t va_arm_loop_make(va_profile profile,va_cursor origin,uint32_t code,
                         const va_operand *args,size_t count,va_instruction *out);
int32_t va_arm_loop_query(const va_instruction *view,va_arm_loop_info *out);
/* Available two-byte forms at IP zero, then VA_END. Build conditional B
   (0xd000) with condition 0..13. All other forms take condition 14.
   IT takes first condition and mask as VA_IMM. Pass current IT in origin.a. */
int32_t va_arm_thumb16_at(va_profile profile,size_t index,va_instruction *out);
int32_t va_arm_thumb16_make(va_profile profile,va_cursor origin,uint32_t code,
                            uint8_t condition,const va_operand *args,size_t count,
                            va_instruction *out);
/* Stable selector IDs for A32 and wide T32. Pass a single VA_TARGET
 * (absolute address) or VA_REG for BX, BLX register and BXJ.
 * A32 uses encoded condition 0..14 except unconditional BLX immediate.
 * B_COND_W uses 0..13. All other wide branches take 14 and inherit
 * their predicate from origin.a in a final IT slot. */
#define VA_ARM_BRANCH32_B UINT32_C(0x0a000000)
#define VA_ARM_BRANCH32_BL UINT32_C(0x0b000000)
#define VA_ARM_BRANCH32_BLX_IMM UINT32_C(0xfa000000)
#define VA_ARM_BRANCH32_BX UINT32_C(0x012fff10)
#define VA_ARM_BRANCH32_BLX UINT32_C(0x012fff30)
#define VA_ARM_BRANCH32_BXJ UINT32_C(0x012fff20)
#define VA_ARM_BRANCH32_B_COND_W UINT32_C(0xf0008000)
#define VA_ARM_BRANCH32_B_W UINT32_C(0xf0009000)
#define VA_ARM_BRANCH32_BL_T UINT32_C(0xf000d000)
#define VA_ARM_BRANCH32_BLX_T UINT32_C(0xf000c000)
#define VA_ARM_BRANCH32_BXJ_T UINT32_C(0xf3c08f00)
int32_t va_arm_branch32_make(va_profile profile,va_cursor origin,uint32_t code,
                             uint8_t condition,const va_operand *args,size_t count,
                             va_instruction *out);
enum va_arm_predicate_kind {
    VA_ARM_PRED_IT=1, VA_ARM_PRED_VPT, VA_ARM_PRED_VPST,
    VA_ARM_PRED_SCALAR, VA_ARM_PRED_VECTOR
};
typedef struct {
    va_cursor next; /* origin with IP, byte position and state advanced */
    uint8_t kind,slots_after,condition,vector_then,invert_p0,reserved[3];
} va_arm_predicate_info;
/* Group heads and members only. 255 denotes an absent condition or
 * vector_then. invert_p0 reports the inversion at a T/E transition. */
int32_t va_arm_predicate_query(const va_instruction *view,va_arm_predicate_info *out);
/* Reinterpret one checked slot using a new incoming state. A decoded
 * instruction retains its source bytes and their original lifetime. */
int32_t va_arm_predicate_with_state(const va_instruction *view,uint64_t it,uint64_t vpt,
                                    va_instruction *out);
/* One complete IT, VPT or VPST group with 1..4 members. No partial writes. */
int32_t va_arm_predicate_encode_group(const va_instruction *views,size_t count,uint64_t ip,
                                      uint8_t *out,size_t cap,size_t *needed);
/* CDEv1 uses profile.extensions_1 bits 8..15 for p0..p7. The operands
 * are index(cp), destination, class_id-1 register sources and imm(selector).
 * A pair destination encodes the low register only. Its high register is
 * implicit in the GPR masks. The S masks track S0..S31, including D/Q aliases. */
enum va_arm_cde_bank {
 VA_ARM_CDE_CORE=0, VA_ARM_CDE_PAIR, VA_ARM_CDE_S, VA_ARM_CDE_D, VA_ARM_CDE_Q
};
typedef struct va_arm_cde_info {
 uint32_t s_read, s_written;
 uint16_t gpr_read, gpr_written, immediate;
 uint8_t coprocessor, bank, class_id, accumulate, immediate_bits;
 uint8_t mask_before, mask_after, constrained, p0_read, reserved;
} va_arm_cde_info;
int32_t va_arm_cde_at(size_t index,va_instruction *out);
int32_t va_arm_cde_select(uint8_t bank,uint8_t class_id,uint8_t accumulate,uint32_t *code);
int32_t va_arm_cde_make(va_profile profile,va_cursor origin,uint32_t code,
                        const va_operand *args,size_t count,va_instruction *out);
int32_t va_arm_cde_query(const va_instruction *view,va_arm_cde_info *out);
/* Mainline generic coprocessors. VA_INDEX(cp) chooses p0..p7 outside
   the configured CDE slots. CDP and MCR/MRC pack CRn:CRm into VA_INDEX.
   The long bit is passed to the coprocessor. It does not fix a word count. */
enum va_arm_mcp_kind {
 VA_ARM_MCP_CDP=0, VA_ARM_MCP_MCR, VA_ARM_MCP_MRC, VA_ARM_MCP_MCRR,
 VA_ARM_MCP_MRRC, VA_ARM_MCP_LDC, VA_ARM_MCP_STC
};
enum va_arm_mcp_address {
 VA_ARM_MCP_REGISTERS=0, VA_ARM_MCP_OFFSET, VA_ARM_MCP_PRE,
 VA_ARM_MCP_POST, VA_ARM_MCP_UNINDEXED, VA_ARM_MCP_LITERAL
};
typedef struct va_arm_mcp_info {
 uint16_t gpr_read,gpr_written;
 uint8_t coprocessor,kind,address,second,long_transfer,writeback,constrained,reserved_cp;
} va_arm_mcp_info;
int32_t va_arm_mcp_at(size_t index,va_instruction *out);
int32_t va_arm_mcp_select(uint8_t kind,uint8_t second,uint8_t long_transfer,uint8_t address,
                          uint32_t *code);
int32_t va_arm_mcp_make(va_profile profile,va_cursor origin,uint32_t code,
                        const va_operand *args,size_t count,va_instruction *out);
int32_t va_arm_mcp_query(const va_instruction *view,va_arm_mcp_info *out);

/* AArch32 LDM, STM, PUSH, POP, RFE and SRS. Bit n identifies register n.
   The banked_sp mode is UINT8_MAX except on SRS. Base offsets and writeback
   are signed byte counts. unknown_store marks an UNKNOWN word in STM. */
#define VA_ARM_USER_BANK (UINT64_C(1) << 38)
#define VA_ARM_EXCEPTION_RETURN (UINT64_C(1) << 39)

#define VA_ARM_BANKED_SP (UINT64_C(1) << 41)
enum va_arm_transfer_address {
 VA_ARM_DECREMENT_AFTER=0,VA_ARM_INCREMENT_AFTER,VA_ARM_DECREMENT_BEFORE,VA_ARM_INCREMENT_BEFORE
};
typedef struct {
 uint16_t gpr_read,gpr_written,user_read,user_written,unknown_store;
 uint8_t addressing,base,banked_sp,load,reads_spsr,restores_cpsr,bytes;
 int8_t first_offset,writeback;
 uint8_t reserved;
} va_arm_transfer_info;
int32_t va_arm_transfer_query(const va_instruction *view,va_arm_transfer_info *detail);
/* Compute the TBB/TBH target from an unsigned entry supplied by the caller.
   Neither query accesses target memory. Both use the original instruction. */
int32_t va_arm_table_target(const va_instruction *view,uint16_t entry,uint32_t *target);

/* Form ID of an MSR (immediate) word whose op1, op2 and CRm select no PSTATE
   field. Decoding keeps the word with available=0 and VA_TRAP flow, operands
   op1, CRm, op2 and XZR, and the generic s0_<op1>_c4_c<CRm>_<op2> spelling.
   No profile enables it. va_encode and va_exact return VA_PROFILE for the
   unavailable record and VA_INVALID if available is set. */
#define VA_ARM_UNALLOCATED_PSTATE UINT32_C(0xd5004000)
/* Arm ordered and exclusive transfers and A64 atomic read-modify-write.
   Query a decoded instruction (including unavailable forms) or a checked
   construction. Feature
   is the minimum option bit or zero for a baseline transfer. A64 loads retain
   ordering with zero destinations. Discarded atomic update results can drop
   acquire ordering. Constrained marks a register restriction or
   Should-Be-One violation. Conditional refers to the new value being stored. */
#define VA_ARM_ATOMIC_SBO (UINT64_C(1) << 37)
enum va_arm_atomic_operation {
 VA_ARM_ATOMIC_LOAD=0,VA_ARM_ATOMIC_STORE,VA_ARM_ATOMIC_LOAD_EXCLUSIVE,VA_ARM_ATOMIC_STORE_EXCLUSIVE,
 VA_ARM_ATOMIC_COMPARE_SWAP,VA_ARM_ATOMIC_SWAP,VA_ARM_ATOMIC_ADD,VA_ARM_ATOMIC_CLEAR,
 VA_ARM_ATOMIC_XOR,VA_ARM_ATOMIC_SET,VA_ARM_ATOMIC_SIGNED_MAX,VA_ARM_ATOMIC_SIGNED_MIN,
 VA_ARM_ATOMIC_UNSIGNED_MAX,VA_ARM_ATOMIC_UNSIGNED_MIN,VA_ARM_ATOMIC_LOAD_UNSCALED,
 VA_ARM_ATOMIC_STORE_UNSCALED,VA_ARM_ATOMIC_LOAD_SIGNED_WORD,VA_ARM_ATOMIC_LOAD_SIGNED_DOUBLE
};
enum va_arm_atomic_order {
 VA_ARM_RELAXED=0,VA_ARM_ACQUIRE,VA_ARM_RELEASE,VA_ARM_ACQ_REL,
 VA_ARM_ACQUIRE_PC,VA_ARM_LIMITED_ACQUIRE,VA_ARM_LIMITED_RELEASE
};
typedef struct {
 uint8_t operation,order,effective_order,element_bits,elements,conditional_write,constrained,reserved;
 uint64_t options;
} va_arm_atomic_info;
/* Catalog entries are byte-free examples with a sufficient profile. The
   index is build-local. Select by encoded order, memory width per element
   and element count (1 or 2). Supply both register pairs for CASP and the
   explicit zero-register result for store aliases. Address offsets use bytes. */
int32_t va_arm_atomic_at(size_t index,va_instruction *out);
int32_t va_arm_atomic_select(uint8_t operation,uint8_t order,uint8_t element_bits,
                             uint8_t elements,uint32_t *code);
int32_t va_arm_atomic_make(va_profile profile,uint64_t ip,uint32_t code,
                           const va_operand *args,size_t count,va_instruction *out);
int32_t va_arm_atomic_query(const va_instruction *view,va_arm_atomic_info *detail);
#define VA_ARM_UNPRIVILEGED (UINT64_C(1) << 40)
/* Apple AMX implicit bank masks are independent of A64 X and V registers.
   The effects are conservative until the packed Xt value is known. */
enum va_arm_amx_bank { VA_AMX_X=1,VA_AMX_Y=2,VA_AMX_Z=4 };
enum va_arm_amx_access { VA_AMX_NO_MEMORY=0,VA_AMX_LOAD=1,VA_AMX_STORE=2 };
typedef struct { uint8_t reads,writes,undefined,memory; } va_arm_amx;
/* second and half are UINT8_MAX when absent. Interleaved Z pairs select
   half 0 or 1. The transfer query never accesses the described address. */
typedef struct {
 uint64_t address;
 uint8_t bytes,access,bank,first,second,half;
} va_arm_amx_memory;
int32_t va_arm_amx_effects(const va_instruction *view,va_arm_amx *detail);
int32_t va_arm_amx_transfer(const va_instruction *view,uint64_t xt_value,va_arm_amx_memory *detail);
/* Apple AMX operations. Values equal the five-bit selector except CLR,
   which shares selector 17 with SET. The profile needs the Apple AMX option.
   xt is an X register number (31 is XZR), or -1 for SET and CLR. */
enum va_arm_amx_op {
 VA_AMX_LDX=0,VA_AMX_LDY,VA_AMX_STX,VA_AMX_STY,VA_AMX_LDZ,VA_AMX_STZ,VA_AMX_LDZI,VA_AMX_STZI,
 VA_AMX_EXTRX,VA_AMX_EXTRY,VA_AMX_FMA64,VA_AMX_FMS64,VA_AMX_FMA32,VA_AMX_FMS32,VA_AMX_MAC16,
 VA_AMX_FMA16,VA_AMX_FMS16,VA_AMX_SET,VA_AMX_VECINT,VA_AMX_VECFP,VA_AMX_MATINT,VA_AMX_MATFP,
 VA_AMX_GENLUT,VA_AMX_CLR
};
int32_t va_arm_amx_query(const va_instruction *view,uint32_t *op);
int32_t va_arm_amx_make(va_profile profile,uint64_t ip,uint32_t op,int32_t xt,va_instruction *out);
int32_t va_x86_conditional(const va_instruction *view,uint32_t rflags,va_x86_condition *detail);
/* Refine APX CMOVcc and CFCMOVcc operand accesses for these incoming flags. */
int32_t va_x86_conditional_move(const va_instruction *view,uint32_t rflags,va_effects *detail);

uint32_t va_version(void);
size_t va_instruction_size(void);
int32_t va_default(uint16_t target,va_profile *profile);
/* Check mode, feature conflicts and reserved fields without requiring input.
   VA_OK describes a usable profile, independent of instruction availability. */
int32_t va_check_profile(va_profile profile);
/* Indices start at zero and end at VA_END. Names are borrowed UTF-8, static
   for the life of the library, without a NUL. Do not persist the index. */
int32_t va_preset_at(uint16_t target,size_t index,va_name *name,va_profile *profile);
int32_t va_option_at(uint16_t target,size_t index,va_name *name,uint64_t *bit);
int32_t va_extension_at(uint16_t target,size_t index,va_name *name,uint64_t *bit);
int32_t va_extension_1_at(uint16_t target,size_t index,va_name *name,uint64_t *bit);
int32_t va_extension_2_at(uint16_t target,size_t index,va_name *name,uint64_t *bit);
/* Probe the next stream read without advancing cursor. Pass the suffix
   starting at cursor->position. VA_OK means a complete next instruction,
   VA_END means final EOF. On failure evidence_len names a prefix of bytes
   (at most 15 for x86, 4 for A64). It is never a recovery length.
   Needed is additional input for VA_MORE, zero otherwise. Both output
   pointers must be disjoint and non-null. VA_ARGUMENT writes neither. */
int32_t va_diagnose(va_profile profile,const uint8_t *bytes,size_t len,uint8_t final_input,
 const va_cursor *cursor,size_t *evidence_len,size_t *needed);
/* Verify position from the beginning of the entire buffer at base_ip.
   On success set out and offset to the requested boundary. On failure
   leave out untouched and report the first unaccepted instruction in offset
   (zero for a position beyond len). Needed is extra input for VA_MORE.
   All three output pointers are required and must be disjoint. */
int32_t va_seek(va_profile profile,const uint8_t *bytes,size_t len,uint8_t final_input,
 uint64_t base_ip,size_t position,va_cursor *out,size_t *offset,size_t *needed);
/* bytes points at the current instruction. Cursor advances only on success.
   Set instruction.size=sizeof(va_instruction). Needed is extra input for MORE. */
int32_t va_step(va_profile profile,const uint8_t *bytes,size_t len,uint8_t final_input,
 va_cursor *cursor,va_instruction *instruction,size_t *needed);
/* Batch input starts at cursor.position, as for va_step. Pass sizeof(*out)
   as stride. No slot initialization required. A zero capacity is a no-op.
   On a decode error, written includes the complete prefix and cursor points
   at the error. VA_MORE sets needed to the minimum extra input. VA_END
   signals empty final input. A successful nonempty prefix returns VA_OK
   when it fills the buffer or consumes the entire input.
   Instruction views borrow bytes. Summaries contain no borrowed fields. */
int32_t va_batch(va_profile profile,const uint8_t *bytes,size_t len,uint8_t final_input,
 va_cursor *cursor,va_instruction *out,size_t stride,size_t capacity,size_t *written,size_t *needed);
int32_t va_scan(va_profile profile,const uint8_t *bytes,size_t len,uint8_t final_input,
 va_cursor *cursor,va_summary *out,size_t stride,size_t capacity,size_t *written,size_t *needed);
/* Same cursor, stride and partial-result rules as va_scan. Use
   sizeof(va_x86_field_summary) as stride. No row borrows input. A valid
   non-x86 profile returns VA_UNSUPPORTED even at zero capacity. */
int32_t va_x86_scan_fields(va_profile profile,const uint8_t *bytes,size_t len,uint8_t final_input,
 va_cursor *cursor,va_x86_field_summary *out,size_t stride,size_t capacity,size_t *written,size_t *needed);
/* The x86 length scan: one length in bytes per instruction into lengths,
   with the cursor, partial-result and status rules of va_scan, and no
   stride. Lengths and errors are those of va_scan's summaries. The scan
   measures instructions ahead of the current one, so give it room for
   hundreds of lengths. A valid non-x86 profile returns VA_UNSUPPORTED even
   at zero capacity. */
int32_t va_x86_scan_lengths(va_profile profile,const uint8_t *bytes,size_t len,uint8_t final_input,
 va_cursor *cursor,uint8_t *lengths,size_t capacity,size_t *written,size_t *needed);
/* Packed x86 record holding all explicit operands. The library defines the
   layout. Copy and store records freely, since they borrow nothing. Decode
   with va_x86_decode, which follows the cursor, stride and partial-result
   rules of va_scan. Read header fields with va_x86_inst_header and operands
   with va_x86_inst_operands. va_x86_inst_usage reports uses directly.
   Formatting and encoding use the general record from va_x86_inst_expand. */
typedef struct { uint64_t opaque[6]; } va_x86_inst;
typedef struct {
 uint32_t size,code;
 uint64_t ip,modifiers;
 uint8_t len,opcode_offset,flow,available,mode,operand_count;
} va_x86_header;
int32_t va_x86_decode(va_profile profile,const uint8_t *bytes,size_t len,uint8_t final_input,
 va_cursor *cursor,va_x86_inst *out,size_t stride,size_t capacity,size_t *written,size_t *needed);
int32_t va_x86_inst_header(const va_x86_inst *inst,va_x86_header *out);
/* Writes at most capacity operands. count receives the number of explicit
   operands. VA_CAPACITY reports a count above the capacity. */
int32_t va_x86_inst_operands(const va_x86_inst *inst,va_operand *out,size_t capacity,size_t *count);
/* The text is static while the library stays loaded. */
int32_t va_x86_inst_mnemonic(const va_x86_inst *inst,va_name *out);
/* Expand into the general record including effects. Pass the original bytes,
   or NULL with len zero for an edited record. NULL origin means position zero
   at the record's IP. Set out->size first. */
int32_t va_x86_inst_expand(va_profile profile,const va_x86_inst *inst,const uint8_t *bytes,size_t len,
 const va_cursor *origin,va_instruction *out);
/* Uses of a packed record under the output rules of va_x86_usage. Equal to
   va_x86_usage_with_stack on the expansion, without expanding the common
   integer and SSE move forms. The profile supplies the options and must
   have the record's mode. stack_bits zero selects the code width. */
int32_t va_x86_inst_usage(va_profile profile,const va_x86_inst *inst,uint32_t stack_bits,
 va_x86_usage_info *info,va_x86_use *out,size_t capacity,size_t *needed);
/* Owned Arm record (A64, A32, T32 and Thumb-16). The four words come from the library. Decode with
   va_arm_decode, which follows the cursor, stride and partial-result rules of
   va_scan, then read it with the va_arm_inst_* accessors. Records that the
   library did not produce return VA_INVALID. */
typedef struct { uint64_t bits[4]; } va_arm_inst;
typedef struct {
 uint32_t size,code;
 uint64_t ip,modifiers;
 uint32_t word;
 uint8_t flow,available,operand_count,reserved;
} va_arm_header;
int32_t va_arm_decode(va_profile profile,const uint8_t *bytes,size_t len,uint8_t final_input,
 va_cursor *cursor,va_arm_inst *out,size_t stride,size_t capacity,size_t *written,size_t *needed);
int32_t va_arm_inst_header(const va_arm_inst *inst,va_arm_header *out);
int32_t va_arm_inst_operands(const va_arm_inst *inst,va_operand *out,size_t capacity,size_t *count);
int32_t va_arm_inst_mnemonic(const va_arm_inst *inst,va_name *out);
/* Expand into the general record including effects. Set out->size first. */
int32_t va_arm_inst_expand(va_profile profile,const va_arm_inst *inst,const uint8_t *bytes,size_t len,
 const va_cursor *origin,va_instruction *out);
/* Format the record without expanding it, with the (out, cap, needed)
   protocol of va_format. The text equals va_format on the record that
   va_arm_inst_expand gives under the same profile, which names system
   registers. A profile of another target returns VA_PROFILE. */
int32_t va_arm_inst_format(va_profile profile,const va_arm_inst *inst,uint8_t *out,size_t cap,
 size_t *needed);
/* Mnemonic of a form ID with its modifiers, as va_x86_inst_mnemonic reports
   it. VA_UNSUPPORTED means the profile has no such form. Static text. */
int32_t va_x86_form_name(va_profile profile,uint32_t code,uint64_t modifiers,va_name *out);
/* Pack the edited fields of a general record, keeping its IP and byte length.
   Effects are not retained. VA_OPERAND means no exact packed form exists. */
int32_t va_x86_inst_pack(const va_instruction *instruction,va_x86_inst *out);
/* Pack the current fields of a general Arm record into an owned 32-byte record. */
int32_t va_arm_inst_pack(const va_instruction *instruction,va_arm_inst *out);
/* Owned 32-byte CIL record for any non-switch ECMA-335 or Mono instruction.
   The four words come from the library. Decode with va_cil_decode, which
   follows the cursor, stride and partial-result rules of va_scan. Records
   that the library did not produce return VA_INVALID. */
typedef struct { uint64_t words[4]; } va_cil_inst;
typedef struct {
 uint32_t size,code;
 uint64_t ip,advance;
 uint8_t len,opcode_offset,flow,available,operand_count,reserved[3];
} va_cil_header;
int32_t va_cil_decode(va_profile profile,const uint8_t *bytes,size_t len,uint8_t final_input,
 va_cursor *cursor,va_cil_inst *out,size_t stride,size_t capacity,size_t *written,size_t *needed);
int32_t va_cil_inst_header(const va_cil_inst *inst,va_cil_header *out);
int32_t va_cil_inst_operands(const va_cil_inst *inst,va_operand *out,size_t capacity,size_t *count);
int32_t va_cil_inst_mnemonic(const va_cil_inst *inst,va_name *out);
/* Expand into the general record with effects. Set out->size first. */
int32_t va_cil_inst_expand(va_profile profile,const va_cil_inst *inst,const uint8_t *bytes,size_t len,
 const va_cursor *origin,va_instruction *out);
/* Pack a non-switch general CIL record into an owned 32-byte record. */
int32_t va_cil_inst_pack(const va_instruction *instruction,va_cil_inst *out);
/* Format an owned CIL record directly from its packed fields. */
int32_t va_cil_inst_format(const va_cil_inst *inst,uint8_t *out,size_t cap,size_t *needed);
/* Encode an owned CIL record at ip. Returns VA_CAPACITY if cap is too small. */
int32_t va_cil_inst_encode(const va_cil_inst *inst,uint64_t ip,uint8_t *out,size_t cap,
 size_t *written);
/* Decoded x86 modifier bits in va_instruction.modifiers and va_x86_header.
   They differ from the va_x86_select_flags request bits. SEGMENT holds the
   segment or hint prefix byte. The EVEX mask register, zeroing, broadcast
   and rounding fields are also read by va_x86_vector_options_query. SCC is
   the CCMP and CTEST source condition plus one and DFV their default flags.
   HINT bits mark 66, F2 and F3 prefixes kept as hints. INVALID_ENCODING
   marks a recognized form with a reserved field or forbidden combination. */
#define VA_X86_MOD_NF UINT64_C(1)
#define VA_X86_MOD_NDD UINT64_C(2)
#define VA_X86_MOD_REX2 UINT64_C(4)
#define VA_X86_MOD_EVEX UINT64_C(8)
#define VA_X86_MOD_LOCK UINT64_C(16)
#define VA_X86_MOD_ADDRESS_OVERRIDE UINT64_C(32)
#define VA_X86_MOD_REL_IP_OVERRIDE UINT64_C(64)
#define VA_X86_MOD_SEGMENT UINT64_C(0xff00)
#define VA_X86_MOD_MASK (UINT64_C(7) << 16)
#define VA_X86_MOD_ZEROING (UINT64_C(1) << 19)
#define VA_X86_MOD_BROADCAST (UINT64_C(1) << 20)
#define VA_X86_MOD_ROUNDING (UINT64_C(7) << 21)
#define VA_X86_MOD_PPX (UINT64_C(1) << 24)
#define VA_X86_MOD_ZU (UINT64_C(1) << 25)
#define VA_X86_MOD_SCC (UINT64_C(15) << 28)
#define VA_X86_MOD_DFV (UINT64_C(15) << 32)
#define VA_X86_MOD_HINT_F2 (UINT64_C(1) << 36)
#define VA_X86_MOD_HINT_F3 (UINT64_C(1) << 37)
#define VA_X86_MOD_HINT_66 (UINT64_C(1) << 38)
#define VA_X86_MOD_INVALID_ENCODING (UINT64_C(1) << 62)

/* Per-form metadata in the style of iced's OpCodeInfo, derived from
   Varcha's own recipes. Queries ignore the profile's CPU features and keep
   its dialect switches. Each query builds, encodes and decodes a few dozen
   representatives, so it is not meant for the decoding path.
   Enumerations below can gain values in later libraries. 255 marks a value
   this header does not name. */
enum va_x86_encoding {
 VA_X86_ENCODING_LEGACY, VA_X86_ENCODING_REX2, VA_X86_ENCODING_VEX, VA_X86_ENCODING_EVEX,
 VA_X86_ENCODING_XOP, VA_X86_ENCODING_3DNOW, VA_X86_ENCODING_MVEX
};
/* MAP_4 holds the APX promoted forms. MAP_0F0F is 3DNow!, whose opcode
   field is the trailing selector byte. */
enum va_x86_opcode_map {
 VA_X86_MAP_PRIMARY, VA_X86_MAP_0F, VA_X86_MAP_0F38, VA_X86_MAP_0F3A, VA_X86_MAP_4,
 VA_X86_MAP_5, VA_X86_MAP_6, VA_X86_MAP_7, VA_X86_MAP_XOP8, VA_X86_MAP_XOP9,
 VA_X86_MAP_XOPA, VA_X86_MAP_0F0F
};
/* NONE: no prefix selects the operation, or only an operand size does.
   NP: no prefix, and 66, F2 or F3 select another form or are invalid. */
enum va_x86_mandatory_prefix {
 VA_X86_PREFIX_NONE, VA_X86_PREFIX_NP, VA_X86_PREFIX_66, VA_X86_PREFIX_F3, VA_X86_PREFIX_F2
};
/* W of REX, REX2, VEX, EVEX, XOP or MVEX, and the vector length. NONE means
   the encoding has no such field. WIG and LIG mean the field is ignored. */
enum va_x86_w_bit { VA_X86_W_NONE, VA_X86_W0, VA_X86_W1, VA_X86_WIG };
enum va_x86_vector_length { VA_X86_L_NONE, VA_X86_L128, VA_X86_L256, VA_X86_L512, VA_X86_LIG };
enum va_x86_register_class {
 VA_X86_CLASS_NONE, VA_X86_CLASS_GPR8, VA_X86_CLASS_GPR16, VA_X86_CLASS_GPR32,
 VA_X86_CLASS_GPR64, VA_X86_CLASS_SEGMENT, VA_X86_CLASS_CONTROL, VA_X86_CLASS_DEBUG,
 VA_X86_CLASS_TEST, VA_X86_CLASS_ST, VA_X86_CLASS_MMX, VA_X86_CLASS_XMM, VA_X86_CLASS_YMM,
 VA_X86_CLASS_ZMM, VA_X86_CLASS_OPMASK, VA_X86_CLASS_BOUND, VA_X86_CLASS_TILE,
 VA_X86_CLASS_BLOCK_SCALE
};
/* VVVV includes the APX new data destination. IS4 is bits 7:4 of the
   trailing immediate. RM also marks the ModRM memory kinds. */
enum va_x86_field {
 VA_X86_FIELD_NONE, VA_X86_FIELD_REG, VA_X86_FIELD_RM, VA_X86_FIELD_VVVV,
 VA_X86_FIELD_OPCODE, VA_X86_FIELD_IS4
};
/* REGISTER uses register_class and field. REGISTER_OR_MEMORY is ModRM.rm.
   VECTOR_MEMORY is VSIB memory whose index has register_class. INDEXED_MEMORY
   needs a base and an index, as in BNDLDX. OFFSET is a moffs displacement.
   FIXED names the register ID in reg, with its class where it has one.
   IMPLICIT_MEMORY is string or XLAT memory. IMMEDIATE, SIGN_EXTENDED,
   RELATIVE and FAR_POINTER carry their width in bits. ONE is the shift
   count of D0-D3. ABSOLUTE is a 64-bit absolute branch target. */
enum va_x86_operand_kind {
 VA_X86_KIND_NONE, VA_X86_KIND_REGISTER, VA_X86_KIND_REGISTER_OR_MEMORY,
 VA_X86_KIND_MEMORY, VA_X86_KIND_VECTOR_MEMORY, VA_X86_KIND_INDEXED_MEMORY,
 VA_X86_KIND_OFFSET, VA_X86_KIND_FIXED, VA_X86_KIND_IMPLICIT_MEMORY,
 VA_X86_KIND_IMMEDIATE, VA_X86_KIND_SIGN_EXTENDED, VA_X86_KIND_ONE,
 VA_X86_KIND_RELATIVE, VA_X86_KIND_FAR_POINTER, VA_X86_KIND_ABSOLUTE
};
/* Prefix, decorator and privilege properties. MASK_REQUIRED means a mask
   other than k0 is mandatory. PRIVILEGED means CPL 0. NDD, NF and ZU are
   the APX new data destination, no-flags and zero-upper variants. */
enum va_x86_op_flag {
 VA_X86_OP_LOCK=1, VA_X86_OP_XACQUIRE=2, VA_X86_OP_XRELEASE=4, VA_X86_OP_REP=8,
 VA_X86_OP_REPNE=16, VA_X86_OP_BND=32, VA_X86_OP_BROADCAST=64, VA_X86_OP_ROUNDING=128,
 VA_X86_OP_SAE=256, VA_X86_OP_MASK=512, VA_X86_OP_MASK_REQUIRED=1024,
 VA_X86_OP_ZEROING=2048, VA_X86_OP_PRIVILEGED=4096, VA_X86_OP_NDD=8192,
 VA_X86_OP_NF=16384, VA_X86_OP_ZU=32768
};
enum va_x86_op_modes { VA_X86_MODE16=1, VA_X86_MODE32=2, VA_X86_MODE64=4 };
/* Representative operand shapes. A form without one shape uses the other. */
enum va_x86_operand_shape { VA_X86_SHAPE_REGISTER, VA_X86_SHAPE_MEMORY };
typedef struct {
 uint16_t reg;
 uint8_t kind,register_class,field,width,reserved[2];
} va_x86_op_kind;
/* Set size=sizeof(va_x86_op_info) before a query. profile, code, query and
   shape record the question, so the string, CPUID and representative
   queries below can derive the same record again. query holds the 67h and
   branch width modifiers of va_x86_op_info_for, zero for va_x86_op_info_from_code.
   mode is 16, 32 or 64. modes combines va_x86_op_modes. group and rm_group
   are ModRM.reg and ModRM.rm opcode extensions, 255 when absent. modrm is
   a completely fixed ModRM byte when has_modrm is set. operand_size and
   address_size are 16, 32 or 64 when they select the form, zero otherwise.
   memory_bits is zero without a memory operand. broadcast_bits is zero when
   broadcast is unavailable. Unused operand slots are zero. The mnemonic is
   static text. */
typedef struct {
 uint32_t size,code;
 va_profile profile;
 uint64_t query;
 va_name mnemonic;
 uint32_t flags;
 uint16_t memory_bits,broadcast_bits;
 uint8_t mode,modes,encoding,map,prefix,opcode,group,rm_group;
 uint8_t modrm,has_modrm,operand_size,address_size,w,l,operand_count,shape;
 va_x86_op_kind operands[5];
} va_x86_op_info;
/* Every form ID that the profile recognizes and the checked constructor
   builds, once each in ascending opcode key order. The walk takes about a second per profile,
   so cache the result. A capacity of 16384 exceeds every current profile.
   count receives the number of forms. On VA_CAPACITY only count changes.
   A valid non-x86 profile returns VA_UNSUPPORTED. */
int32_t va_x86_forms(va_profile profile,uint32_t *codes,size_t capacity,size_t *count);
/* Describe a form ID at the profile's native address size with the register
   representative. VA_UNSUPPORTED means the profile does not recognize it. */
int32_t va_x86_op_info_from_code(va_profile profile,uint32_t code,va_x86_op_info *out);
/* Describe the form of a decoded or checked constructed instruction,
   including the address size of its 67h modifier, the target width of a
   short branch and its operand shape. Errors leave out unchanged. */
int32_t va_x86_op_info_for(const va_instruction *view,va_x86_op_info *out);
/* Opcode notation such as "EVEX.512.66.0F38.W0 50 /r" and instruction
   notation such as "VPDPBUSD zmm1 {k1}{z}, zmm2, zmm3/m512/m32bcst", as
   UTF-8 without NUL. Use the (out,cap,needed) protocol of va_format. */
int32_t va_x86_op_code_string(const va_x86_op_info *info,uint8_t *out,size_t cap,size_t *needed);
int32_t va_x86_instruction_string(const va_x86_op_info *info,uint8_t *out,size_t cap,size_t *needed);
/* CPUID requirements of the form, with the rules and output of va_x86_cpuid. */
int32_t va_x86_op_cpuid(const va_x86_op_info *info,va_x86_cpuid_test *dst,size_t capacity,size_t *needed);
/* A representative instruction of a form with the requested va_x86_operand_shape.
   Registers use low numbers, memory uses BX, EBX or RBX. The result's profile
   enables every CPU feature. VA_OPERAND means no representative of that
   shape exists. Set out->size first. */
int32_t va_x86_representative(va_profile profile,uint32_t code,uint32_t shape,va_instruction *out);
/* Format the pristine view at its original context. Constructed instructions
   without source bytes use their effective operands. Output is UTF-8 without NUL. */
int32_t va_format(const va_instruction *instruction,uint32_t syntax,uint8_t *out,size_t cap,size_t *needed);
/* Semantic spans partition the UTF-8 output into byte ranges. operand is
   the original instruction slot, even in GAS order, or -1 for no slot. */
enum va_token_role {
 VA_T_SPACE, VA_T_PUNCTUATION, VA_T_MNEMONIC, VA_T_PREFIX, VA_T_REGISTER,
 VA_T_IMMEDIATE, VA_T_DISPLACEMENT, VA_T_SCALE, VA_T_ADDRESS, VA_T_SYMBOL,
 VA_T_INDEX, VA_T_DEPTH, VA_T_DECORATOR, VA_T_KEYWORD, VA_T_BYTES, VA_T_OPERATOR
};
enum va_radix { VA_NATIVE_RADIX, VA_DECIMAL, VA_HEX };
enum va_format_flags {
 VA_UPPER_MNEMONICS=1, VA_UPPER_REGISTERS=2, VA_NO_ALIASES=4, VA_TEXT_ONLY=8
};
typedef struct { size_t offset,len; uint8_t role; int8_t operand; } va_token;
typedef struct { uint64_t address; int64_t addend; va_span name; } va_address_name;
typedef struct {
 uint32_t size,syntax,radix,flags;
 const va_address_name *names;
 size_t name_count;
} va_format_options;
typedef struct { size_t bytes,tokens; } va_render_counts;
/* Set options.size. Supply names in ascending unique address order with
   nonempty UTF-8 names. Only explicit target, memory and switch addresses
   participate in lookup. Short buffers update both counts without writing
   either array. VA_TEXT_ONLY omits token storage and reports zero tokens. */
int32_t va_render(const va_instruction *instruction,const va_format_options *options,
 uint8_t *out,size_t capacity,va_token *tokens,size_t token_capacity,va_render_counts *counts);
/* x86 listing options with every field of the Rust x86::FormatOptions. Set
   size to sizeof(va_x86_format_options), fill the defaults of a syntax with
   va_x86_format_defaults, then change fields. Bit n of flags is option n
   below. Spans are borrowed UTF-8 for each call. The defaults point at static
   library text. A group size applies when digit_separator is nonempty. Each
   conditions byte selects a spelling of b, ae, e, ne, be, a, p, np, l, ge, le
   and g in that order: 0 is the name shown, 1 the second spelling (c, nb, z,
   nz, na, nbe, pe, po, nge, nl, ng, nle) and 2 the third (nae, nc). Reserved
   fields are zero. A later ABI 7 library may append fields behind a larger
   size and will accept this one. */
#define VA_X86_FMT_UPPERCASE_PREFIXES (1ull<<0)
#define VA_X86_FMT_UPPERCASE_MNEMONICS (1ull<<1)
#define VA_X86_FMT_UPPERCASE_REGISTERS (1ull<<2)
#define VA_X86_FMT_UPPERCASE_KEYWORDS (1ull<<3)
#define VA_X86_FMT_UPPERCASE_DECORATORS (1ull<<4)
#define VA_X86_FMT_SPACE_AFTER_OPERAND_SEPARATOR (1ull<<5)
#define VA_X86_FMT_SPACE_AFTER_MEMORY_BRACKET (1ull<<6)
#define VA_X86_FMT_SPACE_BETWEEN_MEMORY_ADD_OPERATORS (1ull<<7)
#define VA_X86_FMT_SPACE_BETWEEN_MEMORY_MUL_OPERATORS (1ull<<8)
#define VA_X86_FMT_SCALE_BEFORE_INDEX (1ull<<9)
#define VA_X86_FMT_ALWAYS_SHOW_SCALE (1ull<<10)
#define VA_X86_FMT_ALWAYS_SHOW_SEGMENT_REGISTER (1ull<<11)
#define VA_X86_FMT_SHOW_ZERO_DISPLACEMENTS (1ull<<12)
#define VA_X86_FMT_LEADING_ZEROS (1ull<<13)
#define VA_X86_FMT_UPPERCASE_HEX (1ull<<14)
#define VA_X86_FMT_SMALL_HEX_NUMBERS_IN_DECIMAL (1ull<<15)
#define VA_X86_FMT_ADD_LEADING_ZERO_TO_HEX_NUMBERS (1ull<<16)
#define VA_X86_FMT_BRANCH_LEADING_ZEROS (1ull<<17)
#define VA_X86_FMT_SIGNED_MEMORY_DISPLACEMENTS (1ull<<18)
#define VA_X86_FMT_DISPLACEMENT_LEADING_ZEROS (1ull<<19)
#define VA_X86_FMT_RIP_RELATIVE_ADDRESSES (1ull<<20)
#define VA_X86_FMT_SHOW_BRANCH_SIZE (1ull<<21)
#define VA_X86_FMT_USE_PSEUDO_OPS (1ull<<22)
#define VA_X86_FMT_SHOW_SYMBOL_ADDRESS (1ull<<23)
#define VA_X86_FMT_GAS_NAKED_REGISTERS (1ull<<24)
#define VA_X86_FMT_GAS_SHOW_MNEMONIC_SIZE_SUFFIX (1ull<<25)
#define VA_X86_FMT_GAS_SPACE_AFTER_MEMORY_OPERAND_COMMA (1ull<<26)
#define VA_X86_FMT_MASM_ADD_DS_PREFIX32 (1ull<<27)
#define VA_X86_FMT_MASM_SYMBOL_DISPL_IN_BRACKETS (1ull<<28)
#define VA_X86_FMT_MASM_DISPL_IN_BRACKETS (1ull<<29)
#define VA_X86_FMT_NASM_SHOW_SIGN_EXTENDED_IMMEDIATE_SIZE (1ull<<30)
#define VA_X86_FMT_PREFER_ST0 (1ull<<31)
#define VA_X86_FMT_SHOW_USELESS_PREFIXES (1ull<<32)
#define VA_X86_FMT_NO_ALIASES (1ull<<33)
#define VA_X86_FMT_DECIMAL_SYMBOL_ADDENDS (1ull<<34)
enum va_x86_number_base { VA_X86_BASE_HEX, VA_X86_BASE_DECIMAL, VA_X86_BASE_OCTAL, VA_X86_BASE_BINARY };
enum va_x86_immediates { VA_X86_IMM_NATURAL, VA_X86_IMM_SIGNED, VA_X86_IMM_UNSIGNED };
enum va_x86_memory_size { VA_X86_MEM_ALWAYS, VA_X86_MEM_DEFAULT, VA_X86_MEM_MINIMAL, VA_X86_MEM_NEVER };
typedef struct {
 uint32_t size,syntax;
 uint64_t flags;
 uint32_t first_operand_char_index,tab_size;
 va_span hex_prefix,hex_suffix,decimal_prefix,decimal_suffix,octal_prefix,octal_suffix;
 va_span binary_prefix,binary_suffix,digit_separator;
 uint8_t hex_group,decimal_group,octal_group,binary_group;
 uint8_t number_base,immediates,memory_size,reserved;
 uint8_t conditions[12];
 uint32_t reserved_tail;
} va_x86_format_options;
int32_t va_x86_format_defaults(uint32_t syntax,va_x86_format_options *out);
/* Format an x86 instruction with explicit options, with the (out,cap,needed)
   protocol of va_format. Other targets return VA_UNSUPPORTED. With the
   defaults of a syntax the text equals va_format's. */
int32_t va_format_with(const va_instruction *instruction,const va_x86_format_options *options,
 uint8_t *out,size_t cap,size_t *needed);
/* va_render with explicit x86 listing options, as Rust x86::render_with.
   The names table and VA_TEXT_ONLY come from options. The listing options
   replace its syntax, radix and case flags. Other targets return
   VA_UNSUPPORTED. */
int32_t va_render_with(const va_instruction *instruction,const va_format_options *options,
 const va_x86_format_options *x86,uint8_t *out,size_t capacity,va_token *tokens,
 size_t token_capacity,va_render_counts *counts);
/* Format a packed record without expanding it. Pass the original bytes, or
   NULL with len zero for an edited record. The text equals va_format_with on
   the record that va_x86_inst_expand gives under the default profile of the
   record's mode. Short bytes return VA_TRUNCATED. */
int32_t va_x86_inst_format_with(const va_x86_inst *inst,const uint8_t *bytes,size_t len,
 const va_x86_format_options *options,uint8_t *out,size_t cap,size_t *needed);
/* Encode the edited fields, or construct with size, code, profile, available=1,
   operands and modifiers. Zero initialize all other fields. */
int32_t va_encode(const va_instruction *instruction,uint64_t ip,uint8_t *out,size_t cap,size_t *needed);
/* Rebuild the edited form, refresh metadata and detach it from its source.
   Initialize both size fields to sizeof(va_instruction). Use disjoint records.
   Success clears all source pointers and lengths. Arm keeps origin.ip (and Thumb incoming predicate state) for
   address validation, x86 uses zero. CIL returns VA_UNSUPPORTED. Failure leaves out unchanged. */
int32_t va_exact(const va_instruction *instruction,va_instruction *out);
/* x86 operands that hold an absolute address a reference can bind to a
   label, as Rust x86::AddressField and x86::address_operand.
   VA_X86_ADDRESS_FIELD_MEMORY is memory without base, index or has_target:
   a ModRM disp16 or disp32 address or the moffs of an accumulator MOV,
   reduced to the address size. VA_X86_ADDRESS_FIELD_IMMEDIATE is an
   immediate that fills an immediate field of the checked form, as the
   operand-size value it supplies. The trailing control byte of 0F 3A, XOP,
   3DNow! and Knights Corner forms and the implicit count of a shift by one
   fill none. VA_X86_ADDRESS_FIELD_FAR_OFFSET is the offset of a direct far
   JMP or CALL pointer. Every other operand, direct and IP-relative targets
   included, returns VA_OPERAND, and other targets VA_UNSUPPORTED. These
   calls read the record's current fields, edits included. */
enum va_x86_address_field {VA_X86_ADDRESS_FIELD_MEMORY=1,VA_X86_ADDRESS_FIELD_IMMEDIATE,
                           VA_X86_ADDRESS_FIELD_FAR_OFFSET};
typedef struct { uint64_t address; uint8_t field,reserved[7]; } va_x86_address;
int32_t va_x86_address_operand(const va_instruction *view,size_t operand,va_x86_address *out);
/* Store address in such an operand, as x86::set_address. VA_RANGE means the
   field cannot hold it: a memory address beyond the address size, an
   immediate beyond its zero- or sign-extended field, or a far offset beyond
   16 or 32 bits. A sign-extended immediate takes the operand-size value, so
   0xffffff80 fits a byte of a 32-bit operation. A 64-bit ModRM address must
   also sign-extend from 32 bits, which va_encode and layout check. A far
   pointer keeps its selector. Set both size fields first. The result keeps
   the input's source span and origin as layout provenance. out may be the
   input record. */
int32_t va_x86_set_address(const va_instruction *view,size_t operand,uint64_t address,
                           va_instruction *out);
/* The bytes of such an operand within its encoding, as x86::address_span,
   from the field summary of the same encoding (va_x86_scan_fields or
   va_x86_encode_fields). A far pointer's span covers its offset alone. */
int32_t va_x86_address_span(const va_instruction *view,const va_x86_field_summary *fields,
                            size_t operand,uint8_t *offset,uint8_t *len);
/* Check an item before appending it to a typed block. A reference needs a
   target, memory with has_target or, on x86, an operand that
   va_x86_address_operand accepts. Alignment must be a nonzero power of two.
   Encoding, label resolution and final displacement checks occur at layout.
   Point the item at a va_exact result to omit the original source mapping. */
int32_t va_check_item(va_profile profile,const va_item *item);
/* Map capacity is the total number of items. result.size is required byte count
   on VA_CAPACITY. result.statement is the failing flattened item on errors. */
int32_t va_layout(const va_block *blocks,size_t count,va_mapping *map,size_t map_cap,
 uint8_t *out,size_t cap,va_result *result);
/* VA_CAPACITY reports both result.size and options.record_count. No output bytes,
   mappings or records are written until all three destination buffers fit. */
int32_t va_layout_ex(const va_block *blocks,size_t count,va_mapping *map,size_t map_cap,
 uint8_t *out,size_t cap,va_result *result,va_layout_options *options);
/* The pair list is explicit. Both members must use VA_INSTRUCTION.
   Both VA_FIELD_INSTRUCTION records carry the full address including addend.
   Their ip fields give the ADRP page and target page, respectively.
   With options=NULL this emits bytes and mappings without record collection. */
int32_t va_layout_pairs(const va_block *blocks,size_t count,va_mapping *map,size_t map_cap,
 uint8_t *out,size_t cap,va_result *result,va_layout_options *options,
 const va_page_pair *pairs,size_t pair_count);
/* One-call relocation. Each va_code_block decodes len bytes from ip under
   its profile and places the instructions at base. Keep a complete A64 MOPS
   group in one stream. The decoded instructions are then laid out as by
   va_layout_pairs, with the same options, records and outputs. Page pairs
   and result.statement count decoded instructions across all streams.
   result.mappings is the required map capacity, one per instruction. */
typedef struct { va_profile profile; const uint8_t *bytes; size_t len; uint64_t ip,base; } va_code_block;
int32_t va_relocate(const va_code_block *blocks,size_t count,va_mapping *map,size_t map_cap,
 uint8_t *out,size_t cap,va_result *result,va_layout_options *options,
 const va_page_pair *pairs,size_t pair_count);
/* Translate a boundary of a relocated source block to an offset in its
   output block. Pass the successful mapping prefix and the flattened block
   index. va_map_offset uses linear source addresses: offset is relative to
   old_base and the result to new_base. va_stream_map_offset follows one
   source stream, including 16- and 32-bit x86 IP wrap, and requires that
   block to hold exactly that stream's decoded instructions at base. The
   exclusive end is valid. Interior offsets and inconsistent maps return
   VA_CONTEXT. Only VA_OK writes out. */
int32_t va_map_offset(const va_mapping *map,size_t count,size_t block,uint64_t old_base,
                      uint64_t new_base,uint64_t offset,uint64_t *out);
int32_t va_stream_map_offset(va_profile profile,const uint8_t *bytes,size_t len,uint64_t ip,
                             uint64_t base,const va_mapping *map,size_t count,size_t block,
                             uint64_t offset,uint64_t *out);
/* --- ABI 9: EVM, Lua/LuaJIT, CPython, Wasm, and RISC-V --- */
/* Legacy EVM. The required depth includes the implicit DUP or SWAP source.
   The name is static. A known opcode can be unavailable on this fork. */
typedef struct {
 va_name name;
 uint32_t introduced;
 uint8_t available,depth,pop,push;
} va_evm_op;
int32_t va_evm_opcode(va_profile profile,uint8_t opcode,va_evm_op *op);
enum va_evm_kind {VA_EVM_SIMPLE,VA_EVM_DUP,VA_EVM_SWAP,VA_EVM_ADDRESS,VA_EVM_JUMP_ADDRESS};
/* SIMPLE takes the opcode as value. DUP and SWAP take 1 through 16.
   ADDRESS and JUMP_ADDRESS accept width zero for automatic selection or
   1..32 for an exact width. Layout requires a JUMP_ADDRESS to immediately
   precede a typed JUMP/JUMPI and name a typed JUMPDEST in this layout. */
int32_t va_evm_make(va_profile profile,uint32_t kind,uint64_t value,
 uint8_t width,va_instruction *out);
enum va_evm_dependency_kind {
 VA_EVM_INDEPENDENT, VA_EVM_JUMP, VA_EVM_JUMPI, VA_EVM_PC, VA_EVM_CODESIZE,
 VA_EVM_CODECOPY, VA_EVM_DECLARED_JUMP_ADDRESS, VA_EVM_SHORT_PUSH
};
int32_t va_evm_dependency(const va_instruction *view,uint8_t *kind);
/* Mark a complete decoded PUSH as the address of the following JUMP/JUMPI.
   The result borrows the original bytes and keeps the original address.
   automatic=0 retains its width. Set automatic=1 to allow width changes. */
int32_t va_evm_declare_jump(const va_instruction *view,uint8_t automatic,va_instruction *out);
/* The returned payload borrows data. Set minimal=1 to trim leading zeroes. */
int32_t va_evm_push(va_profile profile,const uint8_t *data,size_t len,
 uint8_t minimal,va_instruction *out);
/* Stack value of the current operands. Exactly 32 big-endian bytes. */
int32_t va_evm_value(const va_instruction *view,uint8_t out[32]);
int32_t va_evm_is_jumpdest(const uint8_t *data,size_t len,size_t offset,uint8_t *result);
typedef struct {
 size_t push_offset,jump_offset,target;
 uint8_t raw_target[32];
 uint8_t kind,has_target,status,pad;
} va_evm_static_jump;
typedef struct {
 size_t block_count;
 uint8_t may_underflow,may_overflow,has_dynamic_jump,evm_analysis_pad;
} va_evm_stack_analysis;
typedef struct {
 size_t block_start;
 uint8_t reachable;
 uint16_t entry_min,entry_max;
 uint8_t underflow,overflow,joined,evm_state_pad;
} va_evm_block_state;
typedef struct {
 uint8_t eof_inputs,eof_outputs;
 uint16_t max_stack_height;
} va_evm_eof_type;
typedef struct {
 size_t eof_types,eof_codes,eof_containers,eof_data_offset,eof_data_len;
} va_evm_eof_info;
int32_t va_evm_select(va_profile profile,va_name mnemonic,uint64_t ip,
 const va_operand *operands,size_t count,va_instruction *out);
int32_t va_evm_build_jumpdests(const uint8_t *data,size_t len,uint8_t *out,size_t cap,size_t *needed);
int32_t va_evm_validate_jumps(va_profile profile,const uint8_t *data,size_t len,
 va_evm_static_jump *out,size_t cap,size_t *needed);
int32_t va_evm_analyze_stack(va_profile profile,const uint8_t *data,size_t len,
 va_evm_stack_analysis *summary,va_evm_block_state *states,size_t cap,size_t *needed);
int32_t va_evm_parse_eof(va_span source,va_evm_eof_info *info,
 va_evm_eof_type *types,size_t type_cap,
 va_span *code_spans,size_t code_cap,
 va_span *container_spans,size_t container_cap,
 va_span *data_span);
int32_t va_evm_validate_eof(va_span source,uint32_t *error_code,size_t *error_detail);

/* CPython baseline or adaptive code-object metadata. Each span borrows an immutable byte
   array. A zero length is a known empty table. All offsets are relative to the
   start of co_code, in bytes. Ends are exclusive. -1 denotes a missing line
   or column. The caller supplies code, co_exceptiontable and co_linetable. */

typedef struct {
 va_profile profile;
 va_span code,exceptions,locations;
 uint32_t first_line;
} va_python_code;
typedef struct {uint64_t start,end,target; uint32_t depth; uint8_t lasti;} va_python_handler;
typedef struct {uint64_t start,end; int32_t line,end_line,column,end_column;} va_python_position;
typedef struct {size_t instructions,handlers,positions;} va_python_counts;
/* Set profile.options to VA_PYTHON_ADAPTIVE for runtime snapshots only.
   Add VA_PYTHON_MONITORING for instrumented CPython 3.12.10 snapshots.
   Names are static byte spans. fields[0..cache_count) describes native-order
   data immediately after the physical opcode, in two-byte code units.
   Unknown slots return VA_UNSUPPORTED. For monitored words 253 and 254
   the hidden family requires context. baseline is UINT32_MAX, cache_words
   is SIZE_MAX, baseline_name and fields are empty. */
enum va_python_option {VA_PYTHON_ADAPTIVE=1,VA_PYTHON_MONITORING=2};
typedef struct {va_name name; uint8_t words;} va_python_cache_field;
typedef struct {
 uint32_t code,baseline;
 va_name name,baseline_name;
 size_t cache_words,cache_count;
 va_python_cache_field fields[5];
} va_python_opcode;
int32_t va_python_opcode_info(va_profile profile,uint32_t code,va_python_opcode *out);
/* Visible sys.monitoring.events bit for a known physical opcode and its
   argument byte. Ordinary words return zero. Hidden events are unknown. */
enum va_python_event {
 VA_PYTHON_PY_START=1,VA_PYTHON_PY_RESUME=2,VA_PYTHON_PY_RETURN=4,
 VA_PYTHON_PY_YIELD=8,VA_PYTHON_CALL=16,VA_PYTHON_LINE=32,
 VA_PYTHON_INSTRUCTION=64,VA_PYTHON_JUMP=128,VA_PYTHON_BRANCH=256,
 VA_PYTHON_STOP_ITERATION=512
};
int32_t va_python_monitoring_event(va_profile profile,uint32_t code,uint32_t argument,
                                    uint32_t *event);
/* Replace only LINE and INSTRUCTION wrapper bytes using the matching
   co_code. Keep all other bytes and the same monitored profile. Preserve
   the original separately for replay. A structurally compatible baseline
   from another object cannot be distinguished. Supply disjoint output.
   On VA_CAPACITY needed contains the exact required size. */
int32_t va_python_resolve_monitoring(va_profile profile,va_span snapshot,va_span baseline,
                                     uint64_t ip,uint8_t *out,size_t cap,size_t *needed);
/* Source-free baseline instructions. Set out->size first. Pass zero for
   VA_PYTHON_NONE. OPARG takes the interpreter's packed argument. TARGET
   takes an absolute byte address. Placement determines jump width. */
enum va_python_arg_kind { VA_PYTHON_NONE,VA_PYTHON_OPARG,VA_PYTHON_TARGET };
enum va_python_comparison {
 VA_PYTHON_LT,VA_PYTHON_LE,VA_PYTHON_EQ,VA_PYTHON_NE,VA_PYTHON_GT,VA_PYTHON_GE
};
enum va_python_receiver {
 VA_PYTHON_OBJECT,VA_PYTHON_IMPLICIT_SUPER,VA_PYTHON_EXPLICIT_SUPER
};
int32_t va_python_make(va_profile profile,uint32_t code,uint32_t kind,uint64_t value,
                       va_instruction *out);
/* Split logical operands. CONSTANT, NAME, LOCAL and FREE use VA_INDEX.
   flags counts trailing one-bit VA_IMM operands in low-to-high order.
   comparison_mask indicates the optional 3.12 COMPARE_OP mask operand. */
enum va_python_operand_kind {
 VA_PYTHON_NO_OPERAND, VA_PYTHON_IMMEDIATE, VA_PYTHON_CONSTANT, VA_PYTHON_NAME,
 VA_PYTHON_LOCAL, VA_PYTHON_FREE, VA_PYTHON_DESTINATION
};
typedef struct { uint8_t kind,flags,comparison_mask; } va_python_operands;
int32_t va_python_operand_spec(va_profile profile,uint32_t code,va_python_operands *out);
/* Checked baseline selection by ASCII mnemonic. Canonicalization validates
   edited fields, clears unused bytes and releases minimum prefix constraints.
   Both return detached values. Initialize out->size before calling. */
int32_t va_python_select(va_profile profile,va_name mnemonic,const va_operand *operands,
                         size_t count,va_instruction *out);
int32_t va_python_canonical(const va_instruction *view,va_instruction *out);
/* CPython 3.12 compiler metadata for the baseline family, including retained
   items. This does not describe every peek or validate stack safety. */
typedef struct { uint32_t inputs,outputs; } va_python_window;
int32_t va_python_compiler_window(va_profile profile,uint32_t code,uint32_t oparg,
                                  va_python_window *out);
int32_t va_python_compare(va_profile profile,uint32_t predicate,va_instruction *out);
int32_t va_python_load_attr(va_profile profile,uint32_t index,uint32_t method,
                            uint32_t receiver,va_instruction *out);
/* Compiler stack transport for a physical opcode and packed argument.
   taken = -1 for no edge, 0 for fallthrough, 1 for the taken edge.
   VA_CONTEXT means the edge or hidden family is needed or the count exceeds 16 bits. */
typedef struct { uint16_t pop,push; } va_python_stack;
int32_t va_python_stack_io(va_profile profile,uint32_t code,uint32_t oparg,
                           int32_t taken,va_python_stack *out);
/* Convert an original adaptive snapshot to baseline bytes with identical
   offsets and cleared caches. Supply disjoint buffers. On VA_CAPACITY needed
   contains the exact length and no bytes are written. Decode the result with
   options=0 before editing. va_python_remap requires a baseline stream. */
int32_t va_python_deoptimize(const va_instruction *view,uint8_t *out,size_t cap,size_t *needed);
int32_t va_python_deoptimize_stream(va_profile profile,va_span stream,uint64_t ip,
                                   uint8_t *out,size_t cap,size_t *needed);
typedef struct {size_t exceptions,locations;} va_python_sizes;
/* Both calls validate structure first. VA_CAPACITY supplies both array counts
   or byte sizes without writing either array. Pass NULL for zero capacity. */
int32_t va_python_read(const va_python_code *code,
                       va_python_handler *handlers,size_t handler_capacity,
                       va_python_position *positions,size_t position_capacity,
                       va_python_counts *counts);
/* Rebuild both tables for an already assembled replacement stream.
   The map must be sorted by old_offset, preserve order and include the start,
   exclusive end, and all old table boundaries and handler targets.
   Fully deleted source runs disappear. Protected ranges must remain nonempty. */
int32_t va_python_remap(const va_python_code *code,va_span replacement,
                       const va_offset *map,size_t count,
                       uint8_t *exceptions,size_t exception_capacity,
                       uint8_t *locations,size_t location_capacity,
                       va_python_sizes *sizes);
typedef struct {size_t code,exceptions,locations;} va_python_splice_sizes;
/* Replace complete baseline groups in [start,end), measured in bytes.
   Branches inside replacement must target groups inside replacement.
   Existing jumps and handlers follow retained groups. Inserted words
   get no source coordinates. VA_CAPACITY reports all three exact lengths
   without writing any output bytes. Pass NULL for zero capacity. */
int32_t va_python_splice(const va_python_code *source,size_t start,size_t end,va_span replacement,
                        uint8_t *code,size_t code_capacity,
                        uint8_t *exceptions,size_t exception_capacity,
                        uint8_t *locations,size_t location_capacity,
                        va_python_splice_sizes *sizes);
typedef struct {
 va_profile pyc_profile;
 uint8_t pyc_magic[4];
 uint32_t pyc_flags,mtime,source_size;
 uint8_t check_source,is_hash,hash_bytes[8];
} va_python_pyc_info;
typedef struct {
 va_profile co_profile;
 uint32_t co_argcount,co_posonlyargcount,co_kwonlyargcount,co_nlocals;
 uint32_t co_stacksize,co_flags,co_firstlineno;
 va_span co_code,co_exceptions,co_locations,co_filename,co_name,co_qualname;
} va_python_code_object;
typedef struct { uint64_t py_offset; uint32_t py_height; } va_python_stack_entry;
typedef struct { uint32_t py_max_stack; size_t py_reachable,py_total; } va_python_stack_summary;
int32_t va_python_pyc_header(va_span source,va_python_pyc_info *out);
int32_t va_python_pyc_codes(va_span source,va_python_code_object *out,size_t cap,size_t *count);
int32_t va_python_analyze_stack(const va_python_code *code,uint32_t stacksize,
 va_python_stack_entry *entries,size_t entry_cap,va_python_stack_summary *out);


/* Every offset is a byte position from the start of input. Section and body
   spans include their headers. Locals include the declaration vector count.
   The body index is the ordinal among defined functions, excluding imports. */
typedef struct { uint32_t size; size_t sections,bodies; } va_wasm_module;
typedef struct { size_t offset,len,payload_offset,payload_len; uint8_t id; } va_wasm_section;
typedef struct {
 size_t offset,len,locals_offset,locals_len,expression_offset,expression_len;
 uint32_t index;
} va_wasm_body;
typedef struct {
 size_t offset;
 uint32_t function;
 uint8_t section,has_function,replacement,valid;
} va_wasm_diagnostic;

/* Build a fresh instruction from exactly one encoded operator. Set out->size.
   The record has no source span. Variable operand data can borrow the input.
   Pass bytes made by va_wasm_gc_make, va_wasm_ref_eq or va_wasm_exception
   here for assembly. For inspection with exact source bytes use va_step. */
int32_t va_wasm_from_encoding(va_profile profile,va_span wire,va_instruction *out);

/* Immediate roles, in binary order. Use VA_SIGNED or VA_BYTES for a block,
   VA_DEPTH for a single depth, VA_BYTES for DEPTHS, CATCHES, VALUE_TYPE,
   VECTOR and SHUFFLE, VA_INDEX for TYPE through FIELD, VA_SIGNED for INTEGER,
   VA_IMM or VA_INDEX for HEAP, and VA_IMM for remaining scalar values.
   Byte vectors omit length prefixes. An abstract heap uses its one-byte ID. */
enum va_wasm_argument {
 VA_WASM_ARG_BLOCK=1,VA_WASM_ARG_DEPTH,
 VA_WASM_ARG_DEPTHS,VA_WASM_ARG_CATCHES,VA_WASM_ARG_VALUE_TYPE, /* bytes */
 VA_WASM_ARG_TYPE,VA_WASM_ARG_FUNCTION,VA_WASM_ARG_GLOBAL,VA_WASM_ARG_LOCAL,
 VA_WASM_ARG_TABLE,VA_WASM_ARG_MEMORY,VA_WASM_ARG_ELEMENT,VA_WASM_ARG_DATA,
 VA_WASM_ARG_TAG,VA_WASM_ARG_FIELD,
 VA_WASM_ARG_ALIGNMENT,VA_WASM_ARG_OFFSET,VA_WASM_ARG_COUNT,VA_WASM_ARG_LANE,
 VA_WASM_ARG_VECTOR,VA_WASM_ARG_SHUFFLE, /* bytes */
 VA_WASM_ARG_INTEGER,VA_WASM_ARG_FLOAT_BITS,VA_WASM_ARG_HEAP,VA_WASM_ARG_CAST_FLAGS
};
typedef struct {
 va_name name; uint32_t code; uint8_t available; int8_t max_align;
 uint8_t lanes,count,arguments[4];
} va_wasm_operator;
/* Static names, ascending full IDs, including disabled operators. Availability
   concerns the identity only. max_align is log2 bytes (-1 if absent, exact
   for atomics). lanes is the exclusive limit, or zero when absent.
   Count and capacity are in descriptors. A short output is unchanged. */
int32_t va_wasm_operators(va_profile profile,va_wasm_operator *dest,size_t cap,size_t *count);
/* Pin code or use -1 for automatic selection. ref.test and ref.cast require
   explicit IDs for nullability. Set out->size. Variable operands are copied
   to caller storage and the result borrows only that storage. Capacity and
   needed are bytes. A short buffer leaves storage and out unchanged.
   Validate enclosing indices, block nesting and types at module level. */
int32_t va_wasm_select(va_profile profile,va_name name,int32_t code,const va_operand *operands,
 size_t count,uint8_t *storage,size_t cap,size_t *needed,va_instruction *out);

enum va_wasm_space {
 VA_WASM_TYPE,VA_WASM_FUNCTION,VA_WASM_GLOBAL,VA_WASM_LOCAL,VA_WASM_TABLE,
 VA_WASM_MEMORY,VA_WASM_ELEMENT,VA_WASM_DATA,VA_WASM_TAG
};
typedef struct { uint32_t space,old_index,new_index; } va_wasm_index_edit;
/* Effective depths in wire order, including the final default of br_table
   or one per catch of try_table. Capacity and count are in entries. */
int32_t va_wasm_depths(const va_instruction *view,uint32_t *dest,size_t cap,size_t *count);
/* Set out->size. Supply disjoint buffers. On VA_CAPACITY, needed gives the
   exact operand payload size in bytes and storage and out are unchanged.
   The result borrows storage and, for edits of decoded records, the original
   source span. Keep both alive. br_table stores only the variable arm list.
   with_depths can resize that list (last value is the required default).
   Other branches and try_table preserve their number of depths.
   remap accepts sparse, unordered, unique (space,old_index) keys. Indices
   absent from the map, field ordinals and label depths remain unchanged.
   Use module validation to check enclosing control and index bounds. */
int32_t va_wasm_br_table(va_profile profile,const uint32_t *arms,size_t count,uint32_t default_depth,
 uint8_t *storage,size_t cap,size_t *needed,va_instruction *out);
int32_t va_wasm_with_depths(const va_instruction *view,const uint32_t *values,size_t count,
 uint8_t *storage,size_t cap,size_t *needed,va_instruction *out);
/* Resolve symbolic IDs in the active scope, function label first. Innermost
   match wins. Use the enclosing scope for try_table (omit its own label).
   Supply targets in va_wasm_depths order. Storage rules as for with_depths. */
int32_t va_wasm_with_labels(const va_instruction *view,const uint32_t *scope,size_t scope_len,
 const uint32_t *targets,size_t count,uint8_t *storage,size_t cap,size_t *needed,va_instruction *out);
int32_t va_wasm_remap(const va_instruction *view,const va_wasm_index_edit *edits,size_t count,
 uint8_t *storage,size_t cap,size_t *needed,va_instruction *out);

/* Reads module framing only. Set module.size before calling. VA_CAPACITY
   supplies the required counts without writing either array. */
int32_t va_wasm_read(va_profile profile,va_span input,va_wasm_module *module,
 va_wasm_section *sections,size_t section_capacity,va_wasm_body *bodies,size_t body_capacity);
/* Structural expression and branch-depth checks on either profile. */
int32_t va_wasm_check_body(va_profile profile,va_span input,uint32_t index);
/* Type-check every section and function using the selected profile. The optional
   diagnostic is valid only when valid is nonzero. Its offset is relative to
   the module unless replacement is set. The status identifies the error. */
int32_t va_wasm_validate(va_profile profile,va_span input,va_wasm_diagnostic *diagnostic);
enum va_wasm_check { VA_WASM_STRUCTURE=0, VA_WASM_MVP=1, VA_WASM_TYPED=2 };
/* Replace a complete expression including its final end. VA_WASM_STRUCTURE
   checks replacement framing only. VA_WASM_TYPED validates the entire proposed
   module. VA_WASM_MVP additionally requires the MVP profile.
   All preserve locals and opaque sections. On VA_CAPACITY, needed
   reports the exact output length and the output remains unchanged. */
int32_t va_wasm_replace(va_profile profile,va_span input,uint32_t index,
 va_span expression,uint32_t check,uint8_t *out,size_t cap,size_t *needed,
 va_wasm_diagnostic *diagnostic);

/* Abstract heap bytes, also the nullable value-type abbreviations. */
enum va_wasm_reference {
 VA_WASM_EXNREF=0x69, VA_WASM_ARRAYREF=0x6a, VA_WASM_STRUCTREF=0x6b,
 VA_WASM_I31REF=0x6c, VA_WASM_EQREF=0x6d, VA_WASM_ANYREF=0x6e,
 VA_WASM_EXTERNREF=0x6f, VA_WASM_FUNCREF=0x70, VA_WASM_NULLREF=0x71,
 VA_WASM_NULLEXTERNREF=0x72, VA_WASM_NULLFUNCREF=0x73, VA_WASM_NULLEXNREF=0x74
};
/* Core 3.0 GC. The descriptor takes the subopcode following 0xfb, in 0..30.
   The name is static. A negative stack count depends on context or operands. */
enum va_wasm_gc_shape {
 VA_GC_NONE, VA_GC_TYPE, VA_GC_FIELD, VA_GC_FIXED, VA_GC_DATA, VA_GC_ELEMENT,
 VA_GC_COPY, VA_GC_HEAP, VA_GC_BRANCH
};
typedef struct { va_name name; uint32_t code,shape; int32_t pop,push; } va_wasm_gc_operator;
int32_t va_wasm_gc(uint32_t subopcode,va_wasm_gc_operator *out);
/* abstract_type is a va_wasm_reference byte with index zero, or zero with a
   concrete type index (including zero). Nullable is 0 or 1 for a branch. */
typedef struct { uint32_t abstract_type,index,nullable; } va_wasm_heap;
/* Set shape and only the fields listed here. All unused fields must be zero.
   TYPE uses type_index. FIELD, FIXED, DATA, ELEMENT and COPY add field, count,
   data, element or source_type respectively. For COPY, type_index names the
   destination. HEAP uses target only, with nullable=0 because the subopcode
   determines nullability. BRANCH uses depth, source and target. */
typedef struct {
 uint32_t shape,type_index,field,count,data,element,source_type,depth;
 va_wasm_heap source,target;
} va_wasm_gc_immediate;
/* Inspect the effective operands, including edits and disabled forms.
   The caller supplies module context separately to va_wasm_validate. */
int32_t va_wasm_gc_immediate_of(const va_instruction *view,va_wasm_gc_immediate *out);
/* Emit canonical bytes under the given profile. VA_CAPACITY reports the
   exact length and leaves the output unchanged. ref.eq is unprefixed 0xd3. */
int32_t va_wasm_gc_make(va_profile profile,uint32_t subopcode,va_wasm_gc_immediate arg,
 uint8_t *out,size_t cap,size_t *needed);
int32_t va_wasm_ref_eq(va_profile profile,uint8_t *out,size_t cap,size_t *needed);
enum va_wasm_catch_kind { VA_WASM_CATCH,VA_WASM_CATCH_REF,VA_WASM_CATCH_ALL,VA_WASM_CATCH_ALL_REF };
typedef struct { uint32_t kind,tag,depth; } va_wasm_catch;
/* Read an edited or decoded try_table. Clauses are in wire order, with
   depth zero naming the label enclosing try_table. Neither list function
   writes a partial list. Capacity and count are in entries. */
int32_t va_wasm_catches(const va_instruction *view,va_wasm_catch *out,size_t cap,size_t *count);
/* Construct an operator into caller-owned bytes. Code 8 takes VA_INDEX
   (throw), 10 takes VA_NONE (throw_ref), 31 takes a VA_SIGNED block type
   (-64 for empty) or VA_BYTES for an explicit reference type. With
   function-references enabled this accepts 63 or 64 (hex) followed by
   a heap type, including a nonnegative type index encoded as signed LEB33.
   Only 31 takes clauses. The tag must be zero for either catch_all variant.
   VA_CAPACITY reports the required byte length without writing any output. */
int32_t va_wasm_exception(va_profile profile,uint32_t code,va_operand immediate,
 const va_wasm_catch *clauses,size_t count,uint8_t *out,size_t cap,size_t *needed);
/* Read the defined type indices in section 13, excluding imported tags.
   Replacing that existing section validates the entire proposed module.
   Replacement offsets are relative to the encoded section payload. */
int32_t va_wasm_tag_types(va_profile profile,va_span input,uint32_t *out,size_t cap,size_t *count);
int32_t va_wasm_replace_tags(va_profile profile,va_span input,const uint32_t *types,size_t count,
 uint8_t *out,size_t cap,size_t *needed,va_wasm_diagnostic *diagnostic);
enum va_stack_type {VA_NO_VALUE,VA_ADDRESS,VA_I32,VA_I64,VA_F32,VA_F64,VA_V128};
enum va_simd_shape {VA_SIMD_PLAIN,VA_SIMD_VECTOR,VA_SIMD_SHUFFLE,VA_SIMD_LANE,VA_SIMD_MEMORY};
typedef struct {
 va_name name;
 uint32_t code;
 uint8_t inputs[3],result,shape,lanes,max_align;
} va_simd_operator;
enum va_atomic_kind {
 VA_ATOMIC_NOTIFY, VA_ATOMIC_WAIT32, VA_ATOMIC_WAIT64, VA_ATOMIC_FENCE,
 VA_ATOMIC_LOAD, VA_ATOMIC_STORE, VA_ATOMIC_ADD, VA_ATOMIC_SUB, VA_ATOMIC_AND,
 VA_ATOMIC_OR, VA_ATOMIC_XOR, VA_ATOMIC_XCHG, VA_ATOMIC_CMPXCHG
};
typedef struct {
 va_name name;
 uint32_t code;
 uint8_t inputs[3],result,kind,align;
} va_atomic_operator;
/* Wire subopcode after FE. Inputs are bottom-to-top, zero padded.
   align is the required log2 byte alignment or 255 for atomic.fence.
   VA_ADDRESS resolves to VA_I32 or VA_I64 from the selected memory. */
int32_t va_wasm_atomic(uint32_t subopcode,va_atomic_operator *detail);
/* The instruction detail calls inspect the pristine bytes. VA_UNSUPPORTED means there is
   no corresponding detail. The Wasm SIMD query uses the wire subopcode after FD.
   Inputs are bottom-to-top, zero padded. max_align is a log2 exponent. */

int32_t va_wasm_simd(uint32_t subopcode,va_simd_operator *detail);


/* PUC Lua 5.1 through 5.4 binary chunks. All spans, including instruction
   operands, borrow input. A null span denotes an absent string. Prototype
   indexes are zero-based in preorder. SIZE_MAX denotes the root's parent. */
enum va_lua_kind { VA_LUA_NIL,VA_LUA_BOOLEAN,VA_LUA_INTEGER,VA_LUA_NUMBER,VA_LUA_STRING };
enum va_lua_debug { VA_LUA_PRESERVE,VA_LUA_DROP_LOCATIONS };
typedef struct { int64_t integer; double number; va_span text; uint8_t kind; } va_lua_constant;
typedef struct { va_span name; size_t start,end; } va_lua_local;
typedef struct { va_instruction instruction; size_t line; uint8_t has_line; } va_lua_row;
typedef struct { uint8_t in_stack,index,kind; } va_lua_capture;
typedef struct {
 uint32_t size;
 va_profile profile;
 va_span source;
 size_t prototypes,parent,first_line,last_line,code_offset,code_len;
 size_t constants,children,upvalues,names,locals,rows;
 uint8_t parameters,vararg,stack_size;
} va_lua_proto;
typedef struct {
 va_lua_constant *constants; size_t constant_capacity;
 size_t *children; size_t child_capacity;
 va_span *names; size_t name_capacity;
 va_lua_local *locals; size_t local_capacity;
 va_lua_row *rows; size_t row_capacity;
} va_lua_tables;
/* Set info.size before calling. Pass NULL tables to request counts only.
   VA_CAPACITY updates counts without writing any table. Code offsets refer
   to the input file. Local ranges, instruction IPs and edit boundaries are
   bytes relative to the selected prototype's code, with exclusive ends. */
int32_t va_lua_read(va_span input,size_t prototype,va_lua_proto *info,const va_lua_tables *tables);
/* Pass SIZE_MAX for site to read a direct 5.2+ upvalue descriptor, or the
   offset of a CLOSURE in its parent to resolve a capture on any version. */
int32_t va_lua_capture_at(va_span input,size_t prototype,size_t site,size_t slot,va_lua_capture *out);
/* Resolve a Lua 5.4 pair at the first (fast) word. Inputs are in source
   order with kinds VA_REG, VA_INDEX (constant pool) or VA_SIGNED. The
   event is the TMS number and metamethod is a static name in the library.
   Both this and va_lua_for_loop leave out unchanged on failure. */
enum va_lua_event {
 VA_LUA_ADD=6, VA_LUA_SUB, VA_LUA_MUL, VA_LUA_MOD, VA_LUA_POW, VA_LUA_DIV,
 VA_LUA_IDIV, VA_LUA_BAND, VA_LUA_BOR, VA_LUA_BXOR, VA_LUA_SHL, VA_LUA_SHR
};
typedef struct { uint32_t kind; int32_t value; } va_lua_input;
typedef struct {
 va_name metamethod;
 va_lua_input left,right;
 uint8_t event,destination;
} va_lua_arithmetic_info;
int32_t va_lua_arithmetic(va_span input,size_t prototype,size_t offset,va_lua_arithmetic_info *out);
/* Query the setup or either step word of a 5.1-5.4 loop. Offsets in bytes
   are relative to prototype code. body==step for an empty body. Mode is
   51..54. results is zero for a numeric loop, otherwise the generator's
   result count. [base,register_end) includes iterator scratch registers. */
typedef struct {
 size_t prep,body,step,exit;
 uint32_t mode;
 uint16_t register_end;
 uint8_t base,results;
} va_lua_for_loop_info;
int32_t va_lua_for_loop(va_span input,size_t prototype,size_t offset,va_lua_for_loop_info *out);
/* One source line per physical word, including payloads. An absent line
   table returns VA_OK with needed=0. Capacity and needed count size_t
   elements. VA_CAPACITY updates needed without writing the output. */
int32_t va_lua_word_lines(va_span input,size_t prototype,size_t *out,size_t cap,size_t *needed);
/* Splice grouped instructions in [start,end), retarget surviving branches,
   and rebuild the chunk. To resize with location metadata, use the debug
   splice below or VA_LUA_DROP_LOCATIONS. On VA_CAPACITY only needed is updated. */
int32_t va_lua_splice(va_span input,size_t prototype,size_t start,size_t end,va_span replacement,
 uint32_t policy,uint8_t *out,size_t cap,size_t *needed);
/* Supply one absolute source line per replacement word if the prototype
   has line info, otherwise none. Local endpoints at or before start remain
   fixed except that a scope covering exactly a loop body follows its
   step, even for an empty body. Later endpoints move by the byte length change. Removing an
   interior endpoint returns VA_CONTEXT. All edit outputs are entire chunks,
   with cap and needed in bytes. No failure writes the destination. */
int32_t va_lua_splice_with_debug(va_span input,size_t prototype,size_t start,size_t end,
 va_span replacement,const size_t *lines,size_t line_count,uint8_t *out,size_t cap,size_t *needed);
/* Supply linked code and complete location tables. Zero entries omit a
   table. A present line table covers every physical word. Local names are
   required, with byte ranges sorted by start. Source, function definition
   lines, nested prototypes and upvalue names are preserved. */
int32_t va_lua_rewrite_with_debug(va_span input,size_t prototype,va_span code,
 const size_t *lines,size_t line_count,const va_lua_local *locals,size_t local_count,
 uint8_t *out,size_t cap,size_t *needed);
int32_t va_lua_select(va_profile profile,va_name mnemonic,const va_operand *operands,
 size_t count,va_instruction *out);
int32_t va_lua_verify(va_span source,size_t index);


/* LuaJIT binary dump v2. Serialized prototypes are in postorder. Pass
   SIZE_MAX as the prototype to select the root. Parent and child indexes
   use this same postorder. SIZE_MAX as a parent identifies the root. */
enum va_jit_kind {
 VA_JIT_NIL,VA_JIT_BOOLEAN,VA_JIT_INTEGER,VA_JIT_NUMBER,VA_JIT_STRING,
 VA_JIT_CHILD,VA_JIT_TABLE,VA_JIT_I64,VA_JIT_U64,VA_JIT_COMPLEX
};
enum va_jit_flags {
 VA_JIT_BIG_ENDIAN=1,VA_JIT_STRIP=2,VA_JIT_FFI=4,VA_JIT_FR2=8,VA_JIT_BITOP=16
};
enum va_jit_proto_flags {
 VA_JIT_P_CHILD=1,VA_JIT_P_VARARG=2,VA_JIT_P_FFI=4,VA_JIT_P_BITOP=128
};
/* Boolean, integer and signed cdata use integer. Unsigned cdata uses
   uinteger. Complex cdata uses number and imag. For a table, entries[first]
   starts array_count values followed by hash_count key/value pairs. */
typedef struct {
 int64_t integer;
 uint64_t uinteger;
 double number,imag;
 va_span text;
 size_t child,first,array_count,hash_count;
 uint8_t kind;
} va_jit_value;
typedef struct { va_span name; uint8_t in_stack,immutable,index; } va_jit_upvalue;
typedef va_lua_local va_jit_local;
typedef va_lua_row va_jit_row;
typedef struct {
 uint32_t size;
 va_profile profile;
 va_span source;
 size_t prototypes,index,parent,first_line,last_line,code_offset,code_len;
 size_t gc_count,numbers,entries,children,upvalues,locals,rows;
 uint8_t flags,proto_flags,parameters,stack_size,has_debug;
} va_jit_proto;
typedef struct {
 va_jit_value *gc; size_t gc_capacity;
 va_jit_value *numbers; size_t number_capacity;
 va_jit_value *entries; size_t entry_capacity;
 size_t *children; size_t child_capacity;
 va_jit_upvalue *upvalues; size_t upvalue_capacity;
 va_jit_local *locals; size_t local_capacity;
 va_jit_row *rows; size_t row_capacity;
} va_jit_tables;
/* Set info.size before calling. NULL tables requests counts. VA_CAPACITY
   updates info without writing any table. All arrays are in operand index
   order. Spans borrow input except fixed compiler names in static storage.
   Null spans denote absent names. All local and instruction offsets are
   zero-based bytes in the selected code slice, omitting the function header. */
int32_t va_jit_read(va_span input,size_t prototype,va_jit_proto *info,const va_jit_tables *tables);
/* Copied LuaJIT prototype words. PC 0 is the loader header. Trace records
   are strictly increasing by trace number (1..65534), one per active root
   patch in this prototype, including a JFUNCF header. Numeric words always
   have the opcode in the low byte, regardless of snapshot byte order. */
typedef struct { size_t pc; uint32_t trace,word; } va_jit_trace_start;
enum va_jit_patch_kind {
 VA_JIT_PLAIN, VA_JIT_INTERPRETER, VA_JIT_NUMERIC_SETUP, VA_JIT_TRACE
};
/* trace=0 means original is known. A nonzero trace requires startins
   from the caller and original is zero. Select the runtime opcode dialect. */
typedef struct {
 uint32_t original;
 uint16_t trace;
 uint8_t kind,header;
} va_jit_patch_info;
int32_t va_jit_patch(va_profile runtime,uint32_t word,va_jit_patch_info *out);
/* Snapshot includes PC 0. Output omits it, retains the runtime byte order
   and is suitable for bytecode inspection. fr2 is 0 or 1. The second form
   checks against an original dump and uses the dump's frame layout.
   Both write only after successful validation. Capacity and size are bytes. */
int32_t va_jit_recover_snapshot(va_profile runtime,uint32_t fr2,va_span snapshot,
 const va_jit_trace_start *starts,size_t count,uint8_t *out,size_t cap,size_t *needed);
int32_t va_jit_snapshot_for(va_profile runtime,va_span dump,size_t prototype,va_span snapshot,
 const va_jit_trace_start *starts,size_t count,uint8_t *out,size_t cap,size_t *needed);
/* Resolve a numeric or generic loop at its setup or either step word.
   The four anchors are code-relative byte offsets. results is zero for a
   numeric loop. specialized denotes ISNEXT/ITERN. [base,register_end)
   includes iterator scratch and the FR2 frame gap where applicable. */
typedef struct {
 size_t prep,body,step,exit;
 uint16_t register_end;
 uint8_t base,results,specialized,fr2;
} va_jit_for_loop_info;
int32_t va_jit_for_loop(va_span input,size_t prototype,size_t offset,va_jit_for_loop_info *out);
/* Exact half-open debug PCs include the implicit header at PC 0. PC 1 is
   the first stored word. special=1 denotes one of the six compact control
   variable names. Returned name spans borrow input or library storage.
   cap and needed count records. VA_CAPACITY writes only the count. */
typedef struct {
 va_span name;
 size_t start_pc,end_pc;
 uint8_t special;
} va_jit_debug_local;
int32_t va_jit_debug_locals(va_span input,size_t prototype,va_jit_debug_local *out,
 size_t cap,size_t *needed);
typedef struct {
 size_t first_line,line_span;
 const size_t *lines; size_t line_count;
 const va_span *upvalue_names; size_t upvalue_count;
 const va_jit_debug_local *locals; size_t local_count;
} va_jit_debug_info;
/* Splice [start,end), retarget surviving branches and rebuild the dump.
   VA_LUA_PRESERVE requires equal code length if debug information exists.
   VA_LUA_DROP_LOCATIONS drops the selected prototype's entire debug record,
   including upvalue names. VA_CAPACITY writes only the required length. */
int32_t va_jit_splice(va_span input,size_t prototype,size_t start,size_t end,va_span replacement,
 uint32_t policy,uint8_t *out,size_t cap,size_t *needed);
/* Keep the original definition interval and upvalue names. Supply one
   absolute source line per replacement word if debug data exists, otherwise
   none. An interior local endpoint requires a complete rewrite. An endpoint
   at an insertion stays fixed, except an exact loop-body scope follows its
   step. Both edit calls write a complete dump, with cap and needed in bytes.
   On failure destination bytes are unchanged. */
int32_t va_jit_splice_with_debug(va_span input,size_t prototype,size_t start,size_t end,
 va_span replacement,const size_t *lines,size_t line_count,uint8_t *out,size_t cap,size_t *needed);
/* Supply linked code, one absolute line per word in the definition
   interval, one name per upvalue, and sorted local records. The interval
   includes first_line and first_line+line_span. Names exclude NULs.
   VA_JIT_STRIP at the file level precludes adding debug data. */
int32_t va_jit_rewrite_with_debug(va_span input,size_t prototype,va_span code,
 const va_jit_debug_info *info,uint8_t *out,size_t cap,size_t *needed);
int32_t va_jit_verify(va_span source,size_t index);

/* RISC-V selection, pseudo-instruction pairs, name lookup, and side effects. */
typedef struct {
 uint32_t gpr_read,gpr_write,fpr_read,fpr_write;
 uint16_t mem_bits;
 uint8_t mem_read,mem_write,atomic,ordering;
 uint16_t csr_id;
 uint8_t has_csr,csr_read,csr_write,reads_fcsr,writes_fcsr,fence,rv_flow;
} va_riscv_effect;
typedef struct {
 uint32_t rv_word;
 uint8_t is_compressed;
 uint16_t rv_rd;
 uint8_t has_rd,raw_rs1,has_rs1,raw_rs2,has_rs2,raw_rs3,has_rs3;
 uint16_t rv_csr;
 uint8_t has_rv_csr;
 int64_t rv_imm;
 uint8_t has_imm;
} va_riscv_fields;
int32_t va_riscv_select(va_profile profile,uint64_t ip,va_name mnemonic,
 const va_operand *operands,size_t count,va_instruction *out);
int32_t va_riscv_auipc_addi(va_profile profile,uint64_t ip,uint16_t rd,uint64_t target,
 va_instruction *out0,va_instruction *out1);
int32_t va_riscv_auipc_jalr(va_profile profile,uint64_t ip,uint16_t rd,uint16_t temp,uint64_t target,
 va_instruction *out0,va_instruction *out1);
int32_t va_riscv_reg_name(uint16_t reg,uint8_t abi,va_name *out);
int32_t va_riscv_csr_name(uint32_t csr,va_name *out);
int32_t va_riscv_effects(const va_instruction *view,va_riscv_effect *out);

/* Owned 32-byte records for EVM, Lua/LuaJIT, CPython, WebAssembly, and RISC-V. */
typedef struct { uint64_t evm_words[4]; } va_evm_inst;
typedef struct {
 uint32_t evm_size,evm_code;
 uint64_t evm_ip,evm_advance;
 uint8_t evm_len,evm_raw_len,evm_fork,evm_flow,evm_available,evm_short,evm_operand_count,evm_reserved;
} va_evm_header;
int32_t va_evm_decode(va_profile profile,const uint8_t *bytes,size_t len,uint8_t last,
 va_cursor *cursor,va_evm_inst *out,size_t stride,size_t capacity,size_t *written,size_t *needed);
int32_t va_evm_inst_header(const va_evm_inst *inst,va_evm_header *out);
int32_t va_evm_inst_operands(const va_evm_inst *inst,va_operand *out,size_t capacity,size_t *count);
int32_t va_evm_inst_mnemonic(const va_evm_inst *inst,va_name *out);
int32_t va_evm_inst_expand(va_profile profile,const va_evm_inst *inst,const uint8_t *bytes,size_t len,
 const va_cursor *origin,va_instruction *out);
int32_t va_evm_inst_pack(const va_instruction *view,va_evm_inst *out);
int32_t va_evm_inst_to_bits(const va_evm_inst *inst,uint64_t *out);
int32_t va_evm_inst_from_bits(const uint64_t *words,va_evm_inst *out);
int32_t va_evm_inst_effects(const va_evm_inst *inst,va_effects *out);
int32_t va_evm_inst_format(const va_evm_inst *inst,uint8_t *out,size_t cap,size_t *needed);
int32_t va_evm_inst_encode(const va_evm_inst *inst,uint64_t ip,uint8_t *out,size_t cap,size_t *written);
int32_t va_evm_inst_push_value(const va_evm_inst *inst,uint8_t *out);
int32_t va_evm_inst_is_short(const va_evm_inst *inst,uint8_t *out);

typedef struct { uint64_t lua_words[4]; } va_lua_inst;
typedef struct {
 uint32_t lua_size,lua_code;
 uint64_t lua_ip,lua_advance,lua_modifiers;
 uint8_t lua_len,lua_opcode,lua_flow,lua_available,lua_operand_count,lua_extra_words,lua_reserved[2];
} va_lua_header;
int32_t va_lua_decode(va_profile profile,const uint8_t *bytes,size_t len,uint8_t last,
 va_cursor *cursor,va_lua_inst *out,size_t stride,size_t capacity,size_t *written,size_t *needed);
int32_t va_lua_inst_header(const va_lua_inst *inst,va_lua_header *out);
int32_t va_lua_inst_operands(const va_lua_inst *inst,va_operand *out,size_t capacity,size_t *count);
int32_t va_lua_inst_mnemonic(const va_lua_inst *inst,va_name *out);
int32_t va_lua_inst_expand(va_profile profile,const va_lua_inst *inst,const uint8_t *bytes,size_t len,
 const va_cursor *origin,va_instruction *out);
int32_t va_lua_inst_pack(const va_instruction *view,va_lua_inst *out);
int32_t va_lua_inst_to_bits(const va_lua_inst *inst,uint64_t *out);
int32_t va_lua_inst_from_bits(const uint64_t *words,va_lua_inst *out);
int32_t va_lua_inst_effects(const va_lua_inst *inst,va_effects *out);
int32_t va_lua_inst_format(const va_lua_inst *inst,uint8_t *out,size_t cap,size_t *needed);
int32_t va_lua_inst_encode(const va_lua_inst *inst,uint64_t ip,uint8_t *out,size_t cap,size_t *written);
int32_t va_lua_inst_capture_bytes(const va_lua_inst *inst,uint8_t *out,size_t *len);
int32_t va_lua_inst_companion_word(const va_lua_inst *inst,uint8_t *has_word,uint32_t *out);

typedef struct { uint64_t cpython_words[4]; } va_cpython_inst;
typedef struct {
 uint32_t cpython_size,cpython_code,cpython_baseline;
 uint64_t cpython_ip,cpython_advance,cpython_modifiers;
 uint8_t cpython_len,cpython_opcode_offset,cpython_flow,cpython_available,cpython_operand_count,cpython_reserved[3];
 size_t cpython_cache_words;
} va_cpython_header;
int32_t va_cpython_decode(va_profile profile,const uint8_t *bytes,size_t len,uint8_t last,
 va_cursor *cursor,va_cpython_inst *out,size_t stride,size_t capacity,size_t *written,size_t *needed);
int32_t va_cpython_inst_header(const va_cpython_inst *inst,va_cpython_header *out);
int32_t va_cpython_inst_operands(const va_cpython_inst *inst,va_operand *out,size_t capacity,size_t *count);
int32_t va_cpython_inst_mnemonic(const va_cpython_inst *inst,va_name *out);
int32_t va_cpython_inst_expand(va_profile profile,const va_cpython_inst *inst,const uint8_t *bytes,size_t len,
 const va_cursor *origin,va_instruction *out);
int32_t va_cpython_inst_pack(const va_instruction *view,va_cpython_inst *out);
int32_t va_cpython_inst_to_bits(const va_cpython_inst *inst,uint64_t *out);
int32_t va_cpython_inst_from_bits(const uint64_t *words,va_cpython_inst *out);
int32_t va_cpython_inst_effects(const va_cpython_inst *inst,va_effects *out);
int32_t va_cpython_inst_format(const va_cpython_inst *inst,uint8_t *out,size_t cap,size_t *needed);
int32_t va_cpython_inst_encode(const va_cpython_inst *inst,uint64_t ip,uint8_t *out,size_t cap,size_t *written);
int32_t va_cpython_inst_cache_bytes(const va_cpython_inst *inst,uint8_t *out,size_t cap,size_t *needed);
int32_t va_cpython_inst_reconstruct_bytes(const va_cpython_inst *inst,uint8_t *out,size_t *len);
int32_t va_cpython_inst_arg(const va_cpython_inst *inst,uint8_t *has_arg,uint32_t *out);
int32_t va_cpython_inst_target(const va_cpython_inst *inst,uint8_t *has_target,uint64_t *out);

typedef struct { uint64_t wasm_words[4]; } va_wasm_inst;
typedef struct {
 uint32_t wasm_size,wasm_code;
 uint64_t wasm_ip,wasm_advance,wasm_modifiers;
 uint8_t wasm_len,wasm_opcode_offset,wasm_flow,wasm_available,wasm_operand_count,wasm_reserved[3];
} va_wasm_header;
int32_t va_wasm_decode(va_profile profile,const uint8_t *bytes,size_t len,uint8_t last,
 va_cursor *cursor,va_wasm_inst *out,size_t stride,size_t capacity,size_t *written,size_t *needed);
int32_t va_wasm_inst_header(const va_wasm_inst *inst,va_wasm_header *out);
int32_t va_wasm_inst_operands(const va_wasm_inst *inst,va_operand *out,size_t capacity,size_t *count,
 uint8_t *storage,size_t storage_cap,size_t *storage_needed);
int32_t va_wasm_inst_mnemonic(const va_wasm_inst *inst,va_name *out);
int32_t va_wasm_inst_expand(va_profile profile,const va_wasm_inst *inst,const uint8_t *bytes,size_t len,
 const va_cursor *origin,uint8_t *storage,size_t storage_cap,size_t *storage_needed,va_instruction *out);
int32_t va_wasm_inst_pack(const va_instruction *view,va_wasm_inst *out);
int32_t va_wasm_inst_to_bits(const va_wasm_inst *inst,uint64_t *out);
int32_t va_wasm_inst_from_bits(const uint64_t *words,va_wasm_inst *out);
int32_t va_wasm_inst_effects(const va_wasm_inst *inst,va_effects *out);
int32_t va_wasm_inst_format(const va_wasm_inst *inst,uint8_t *out,size_t cap,size_t *needed);
int32_t va_wasm_inst_encode(const va_wasm_inst *inst,uint64_t ip,uint8_t *out,size_t cap,size_t *written);

typedef struct { uint64_t riscv_words[4]; } va_riscv_inst;
typedef struct {
 uint32_t riscv_size,riscv_code;
 uint64_t riscv_ip,riscv_advance,riscv_modifiers;
 uint32_t riscv_word;
 uint8_t riscv_len,riscv_flow,riscv_available,riscv_operand_count,riscv_compressed,riscv_reserved[3];
} va_riscv_header;
int32_t va_riscv_decode(va_profile profile,const uint8_t *bytes,size_t len,uint8_t last,
 va_cursor *cursor,va_riscv_inst *out,size_t stride,size_t capacity,size_t *written,size_t *needed);
int32_t va_riscv_inst_header(const va_riscv_inst *inst,va_riscv_header *out);
int32_t va_riscv_inst_fields(const va_riscv_inst *inst,va_riscv_fields *out);
int32_t va_riscv_inst_operands(const va_riscv_inst *inst,va_operand *out,size_t capacity,size_t *count);
int32_t va_riscv_inst_mnemonic(const va_riscv_inst *inst,va_name *out);
int32_t va_riscv_inst_expand(va_profile profile,const va_riscv_inst *inst,const uint8_t *bytes,size_t len,
 const va_cursor *origin,va_instruction *out);
int32_t va_riscv_inst_pack(const va_instruction *view,va_riscv_inst *out);
int32_t va_riscv_inst_to_bits(const va_riscv_inst *inst,uint64_t *out);
int32_t va_riscv_inst_from_bits(const uint64_t *words,va_riscv_inst *out);
int32_t va_riscv_inst_effects(const va_riscv_inst *inst,va_riscv_effect *out);
int32_t va_riscv_inst_format(const va_riscv_inst *inst,uint8_t *out,size_t cap,size_t *needed);
int32_t va_riscv_inst_encode(const va_riscv_inst *inst,uint64_t ip,uint8_t *out,size_t cap,size_t *written);

/* FPR masks include both physical halves of a register pair. Control masks
   name the explicitly transferred register, FCC masks include aliases. */
typedef struct {
 uint32_t fpr_read,fpr_written,gpr_read,gpr_written,control_read,control_written;
 uint8_t fcc_read,fcc_written;
} va_mips_fp;
enum va_mips_fp_kind { VA_MIPS_WORD=1,VA_MIPS_DOUBLE,VA_MIPS_PAIR,VA_MIPS_FCC,VA_MIPS_CONTROL };
/* The name is a borrowed static string for control registers, otherwise empty. */
typedef struct { va_name name; uint16_t id; uint8_t kind,index; } va_mips_register;
int32_t va_mips_fp_effects(const va_instruction *view,va_mips_fp *detail);
/* FCSR dependencies, in physical FCSR bit positions including FENR/FEXR
   and pre-R6 FCCR. Written fields are assigned on completion. Conditional
   fields can additionally change. Exceptions gives possible IEEE classes
   independent of the current enable values. No runtime trap prediction. */
enum va_mips_fcsr_field {
 VA_MIPS_FCSR_RM=3, VA_MIPS_FCSR_FLAGS=0x7c, VA_MIPS_FCSR_ENABLES=0xf80,
 VA_MIPS_FCSR_CAUSE=0x3f000, VA_MIPS_FCSR_NAN2008=1<<18, VA_MIPS_FCSR_ABS2008=1<<19,
 VA_MIPS_FCSR_IMPLEMENTATION=3<<21, VA_MIPS_FCSR_FS=1<<24
};
#define VA_MIPS_FCSR_FCC UINT32_C(0xfe800000)
enum va_mips_fp_exception {
 VA_MIPS_INEXACT=1, VA_MIPS_UNDERFLOW=2, VA_MIPS_OVERFLOW=4, VA_MIPS_DIV_ZERO=8, VA_MIPS_INVALID=16
};
enum va_mips_fp_rounding {
 VA_MIPS_ROUND_NONE=0, VA_MIPS_ROUND_CURRENT, VA_MIPS_ROUND_NEAREST_EVEN,
 VA_MIPS_ROUND_TOWARD_ZERO, VA_MIPS_ROUND_TOWARD_POSITIVE, VA_MIPS_ROUND_TOWARD_NEGATIVE,
 VA_MIPS_ROUND_IMPLEMENTATION
};
typedef struct {
 uint32_t read,written,conditional;
 uint8_t exceptions,rounding,reserved[2];
} va_mips_fcsr;
int32_t va_mips_fcsr_effects(const va_instruction *view,va_mips_fcsr *detail);
int32_t va_mips_fp_register(uint16_t id,va_mips_register *detail);
int32_t va_mips_fpr(va_profile profile,uint8_t index,uint16_t bits,uint16_t *id);

/* Standard MIPS32/64. A decoded code and at most four typed operands
   build the same form without retaining any argument storage. PCREL takes
   an absolute data address including for AUIPC and ALUIPC. */
#define VA_MIPS_COP2 (UINT64_C(1)<<17)
#define VA_MIPS_LLB (UINT64_C(1)<<18)
#define VA_MIPS_XPA (UINT64_C(1)<<19)
#define VA_MIPS_TLBINV (UINT64_C(1)<<20)
#define VA_MIPS_ADDIUPC UINT32_C(0xec000000)
#define VA_MIPS_LWPC UINT32_C(0xec080000)
#define VA_MIPS_LWUPC UINT32_C(0xec100000)
#define VA_MIPS_LDPC UINT32_C(0xec180000)
#define VA_MIPS_AUIPC UINT32_C(0xec1e0000)
#define VA_MIPS_ALUIPC UINT32_C(0xec1f0000)
/* For microMIPS use the same PCREL selectors. Form IDs for micro_make
   carry narrow fixed bits in the high halfword and use at most four operands.
   Masks omit GPR 0 except in register_mask, which records data registers of
   lists, pairs and paired reservations. Partial accesses give full widths. */
typedef struct {
 uint32_t gpr_read,gpr_written,register_mask;
 uint16_t memory_bits,element_bits;
 uint8_t count,memory_read,memory_written,partial,unpredictable,reserved[3];
} va_mips_micro_access;
/* Standard MIPS uses the same footprint and excludes MIPS16 and microMIPS.
   Implicit link writes include GPR 31. JALR uses its actual destination. */
typedef va_mips_micro_access va_mips_standard_access;
int32_t va_mips_standard_effects(const va_instruction *view,va_mips_standard_access *out);
int32_t va_mips_micro_effects(const va_instruction *view,va_mips_micro_access *out);
int32_t va_mips_micro_make(va_profile profile,uint64_t ip,uint32_t code,const va_operand *args,size_t count,va_instruction *out);
int32_t va_mips_micro_multiple(va_profile profile,uint64_t ip,uint32_t code,uint32_t mask,uint8_t base,int16_t displacement,va_instruction *out);
enum va_mips_bank {
 VA_MIPS_HWR=168,VA_MIPS_CP0=200,VA_MIPS_CP2=232,VA_MIPS_CP2_CONTROL=264,
 VA_MIPS_SHADOW=296,VA_MIPS_CP2_CONDITION=328
};
int32_t va_mips_standard_make(va_profile profile,uint64_t ip,uint32_t code,const va_operand *args,size_t count,va_instruction *out);
int32_t va_mips_pc_relative(va_profile profile,uint64_t ip,uint32_t code,uint8_t rt,uint64_t target,va_instruction *out);
int32_t va_mips_bank_id(uint16_t bank,uint8_t index,uint16_t *id);
int32_t va_mips_bank_register(uint16_t id,uint16_t *bank,uint8_t *index);

/* MIPS32 MIPS16e. Addresses are untagged byte addresses. OR VA_MIPS16_EXTEND
   with an extensible short form, or use extended_code from the catalog.
   The catalog returns VA_END after the last base form. size is the number
   of bytes before extension, and extended_code is zero when inapplicable. */
#define VA_MIPS16_EXTEND UINT32_C(0xf0000000)
enum va_mips16_form {
 VA_MIPS16_ADDIU_SP=0,VA_MIPS16_ADDIU_PC=0x0800,VA_MIPS16_B=0x1000,
 VA_MIPS16_JAL=0x18000000,VA_MIPS16_JALX=0x1c000000,
 VA_MIPS16_BEQZ=0x2000,VA_MIPS16_BNEZ=0x2800,
 VA_MIPS16_SLL=0x3000,VA_MIPS16_SRL=0x3002,VA_MIPS16_SRA=0x3003,
 VA_MIPS16_ADDIU3=0x4000,VA_MIPS16_ADDIU=0x4800,VA_MIPS16_SLTI=0x5000,VA_MIPS16_SLTIU=0x5800,
 VA_MIPS16_BTEQZ=0x6000,VA_MIPS16_BTNEZ=0x6100,VA_MIPS16_SW_RA=0x6200,VA_MIPS16_ADJUST_SP=0x6300,
 VA_MIPS16_RESTORE=0x6400,VA_MIPS16_SAVE=0x6480,VA_MIPS16_MOVE_TO=0x6500,VA_MIPS16_MOVE_FROM=0x6700,
 VA_MIPS16_LI=0x6800,VA_MIPS16_CMPI=0x7000,VA_MIPS16_LB=0x8000,VA_MIPS16_LH=0x8800,
 VA_MIPS16_LW_SP=0x9000,VA_MIPS16_LW=0x9800,VA_MIPS16_LBU=0xa000,VA_MIPS16_LHU=0xa800,
 VA_MIPS16_LW_PC=0xb000,VA_MIPS16_SB=0xc000,VA_MIPS16_SH=0xc800,VA_MIPS16_SW_SP=0xd000,VA_MIPS16_SW=0xd800,
 VA_MIPS16_ADDU=0xe001,VA_MIPS16_SUBU=0xe003,
 VA_MIPS16_JR=0xe800,VA_MIPS16_JR_RA=0xe820,VA_MIPS16_JALR=0xe840,
 VA_MIPS16_JRC=0xe880,VA_MIPS16_JRC_RA=0xe8a0,VA_MIPS16_JALRC=0xe8c0,
 VA_MIPS16_SDBBP=0xe801,VA_MIPS16_SLT=0xe802,VA_MIPS16_SLTU=0xe803,VA_MIPS16_SLLV=0xe804,
 VA_MIPS16_BREAK=0xe805,VA_MIPS16_SRLV=0xe806,VA_MIPS16_SRAV=0xe807,VA_MIPS16_CMP=0xe80a,
 VA_MIPS16_NEG=0xe80b,VA_MIPS16_AND=0xe80c,VA_MIPS16_OR=0xe80d,VA_MIPS16_XOR=0xe80e,VA_MIPS16_NOT=0xe80f,
 VA_MIPS16_MFHI=0xe810,VA_MIPS16_MFLO=0xe812,VA_MIPS16_ZEB=0xe811,VA_MIPS16_ZEH=0xe831,
 VA_MIPS16_SEB=0xe891,VA_MIPS16_SEH=0xe8b1,VA_MIPS16_MULT=0xe818,VA_MIPS16_MULTU=0xe819,
 VA_MIPS16_DIV=0xe81a,VA_MIPS16_DIVU=0xe81b
};
enum va_mips16_test { VA_MIPS16_ALWAYS,VA_MIPS16_ZERO,VA_MIPS16_NONZERO,VA_MIPS16_T_ZERO,VA_MIPS16_T_NONZERO };
typedef struct {
 va_name name; uint32_t code,extended_code; uint8_t size,reserved[3];
} va_mips16_form_info;
/* Set reserved to zero. arguments and registers are architectural GPR masks.
   Transfers appear in architectural order at byte offsets from the original SP. */
typedef struct { uint32_t arguments,registers; uint16_t bytes,reserved; } va_mips16_frame;
typedef struct { int16_t offset; uint8_t reg,reserved; } va_mips16_transfer;
typedef struct {
 uint32_t gpr_read,gpr_written,link,slot_origin;
 int16_t stack_adjustment;
 uint8_t hi_read,lo_read,hi_written,lo_written,memory_read,memory_written,reads_pc,exchange,mode_from_register;
 uint8_t has_link,has_slot_origin,has_stack_adjustment,has_frame,transfer_count;
 va_mips16_frame frame;
 va_mips16_transfer transfers[14];
} va_mips16_access;
int32_t va_mips16_form_at(size_t index,va_mips16_form_info *out);
/* All constructors return records with empty source spans. Initialize size
   on each output. Flags are 0 or 1. Use reg=0 for ALWAYS and the T tests. */
int32_t va_mips16_make(va_profile profile,uint64_t ip,uint32_t code,const va_operand *args,size_t count,va_instruction *out);
int32_t va_mips16_branch(va_profile profile,uint64_t ip,uint64_t target,uint8_t test,uint8_t reg,uint8_t extended,va_instruction *out);
int32_t va_mips16_jump(va_profile profile,uint64_t ip,uint64_t target,uint8_t exchange,va_instruction *out);
int32_t va_mips16_register_jump(va_profile profile,uint64_t ip,uint8_t source,uint8_t link,uint8_t no_delay,va_instruction *out);
int32_t va_mips16_stack(va_profile profile,uint64_t ip,va_mips16_frame frame,uint8_t restore,uint8_t extended,va_instruction *out);
/* Supply a delayed jump and a short follower. Both fresh outputs are set
   together. Keep the two records adjacent for layout and preserve slot origin. */
int32_t va_mips16_with_slot(const va_instruction *jump,uint32_t code,const va_operand *args,size_t count,
                            va_instruction *out_jump,va_instruction *out_slot);
/* Rechecks the effective fields and incoming delay state. Memory counts are
   in bytes. A present link includes the ISA bit. slot_origin is the jump IP. */
int32_t va_mips16_effects(const va_instruction *view,va_mips16_access *out);

/* The mips16e2 and mips16e2-mt profiles retain the preceding base forms.
   These additional IDs already include EXTEND. Use va_mips16_make with
   untagged GPRs, VA_INDEX for CP0/HWR numbers and VA_IMM for CP0 select.
   The CACHE and PREF memory operands have width zero and carry addresses. */
#define VA_MIPS16E2_ADDIU_GP UINT32_C(0xf0000020)
#define VA_MIPS16E2_LUI UINT32_C(0xf0006820)
#define VA_MIPS16E2_ORI UINT32_C(0xf0006840)
#define VA_MIPS16E2_ANDI UINT32_C(0xf0006860)
#define VA_MIPS16E2_XORI UINT32_C(0xf0006880)
#define VA_MIPS16E2_LW_GP UINT32_C(0xf0009020)
#define VA_MIPS16E2_LH_GP UINT32_C(0xf0009040)
#define VA_MIPS16E2_LB_GP UINT32_C(0xf0009060)
#define VA_MIPS16E2_LHU_GP UINT32_C(0xf0009080)
#define VA_MIPS16E2_LBU_GP UINT32_C(0xf00090a0)
#define VA_MIPS16E2_SW_GP UINT32_C(0xf000d020)
#define VA_MIPS16E2_SH_GP UINT32_C(0xf000d040)
#define VA_MIPS16E2_SB_GP UINT32_C(0xf000d060)
#define VA_MIPS16E2_LL UINT32_C(0xf00090c0)
#define VA_MIPS16E2_LWL UINT32_C(0xf00090e0)
#define VA_MIPS16E2_LWR UINT32_C(0xf01090e0)
#define VA_MIPS16E2_SC UINT32_C(0xf000d0c0)
#define VA_MIPS16E2_SWL UINT32_C(0xf000d0e0)
#define VA_MIPS16E2_SWR UINT32_C(0xf010d0e0)
#define VA_MIPS16E2_PREF UINT32_C(0xf000d080)
#define VA_MIPS16E2_CACHE UINT32_C(0xf000d0a0)
#define VA_MIPS16E2_EXT UINT32_C(0xf0203008)
#define VA_MIPS16E2_INS UINT32_C(0xf0203004)
#define VA_MIPS16E2_INS_ZERO UINT32_C(0xf0003004)
#define VA_MIPS16E2_MOVN UINT32_C(0xf020300a)
#define VA_MIPS16E2_MOVN_ZERO UINT32_C(0xf000300a)
#define VA_MIPS16E2_MOVZ UINT32_C(0xf0203006)
#define VA_MIPS16E2_MOVZ_ZERO UINT32_C(0xf0003006)
#define VA_MIPS16E2_MOVTN UINT32_C(0xf020301a)
#define VA_MIPS16E2_MOVTN_ZERO UINT32_C(0xf000301a)
#define VA_MIPS16E2_MOVTZ UINT32_C(0xf0203016)
#define VA_MIPS16E2_MOVTZ_ZERO UINT32_C(0xf0003016)
#define VA_MIPS16E2_EHB UINT32_C(0xf0c03010)
#define VA_MIPS16E2_PAUSE UINT32_C(0xf1403018)
#define VA_MIPS16E2_SYNC UINT32_C(0xf0003014)
#define VA_MIPS16E2_RDHWR UINT32_C(0xf000300c)
#define VA_MIPS16E2_MFC0 UINT32_C(0xf0006700)
#define VA_MIPS16E2_MTC0 UINT32_C(0xf0016700)
#define VA_MIPS16E2_DI UINT32_C(0xf006670c)
#define VA_MIPS16E2_DI_REG UINT32_C(0xf002670c)
#define VA_MIPS16E2_EI UINT32_C(0xf007670c)
#define VA_MIPS16E2_EI_REG UINT32_C(0xf003670c)
#define VA_MIPS16E2_DMT UINT32_C(0xf0266701)
#define VA_MIPS16E2_DMT_REG UINT32_C(0xf0226701)
#define VA_MIPS16E2_EMT UINT32_C(0xf0276701)
#define VA_MIPS16E2_EMT_REG UINT32_C(0xf0236701)
#define VA_MIPS16E2_DVPE UINT32_C(0xf0266700)
#define VA_MIPS16E2_DVPE_REG UINT32_C(0xf0226700)
#define VA_MIPS16E2_EVPE UINT32_C(0xf0276700)
#define VA_MIPS16E2_EVPE_REG UINT32_C(0xf0236700)
typedef struct { va_name name; uint32_t code; uint8_t requires_mt,reserved[3]; } va_mips16e2_form_info;
enum va_mips16e2_condition { VA_MIPS16E2_ALWAYS,VA_MIPS16E2_ZERO,VA_MIPS16E2_NONZERO };
enum va_mips16e2_control {
 VA_MIPS16E2_NO_CONTROL,VA_MIPS16E2_READ_CP0,VA_MIPS16E2_WRITE_CP0,
 VA_MIPS16E2_UPDATE_CP0,VA_MIPS16E2_READ_HWR
};
enum va_mips16e2_reservation { VA_MIPS16E2_NO_RESERVATION,VA_MIPS16E2_LINKED,VA_MIPS16E2_CONDITIONAL,VA_MIPS16E2_WAIT };
enum va_mips16e2_merge { VA_MIPS16E2_NO_MERGE,VA_MIPS16E2_LEFT,VA_MIPS16E2_RIGHT };
enum va_mips16e2_address { VA_MIPS16E2_NO_HINT,VA_MIPS16E2_CACHE_OP,VA_MIPS16E2_PREFETCH };
enum va_mips16e2_barrier { VA_MIPS16E2_NO_BARRIER,VA_MIPS16E2_EXECUTION,VA_MIPS16E2_MEMORY };
/* va_mips16_effects gives possible GPR writes and memory byte upper bounds.
   merge_bytes[effective_address & 3] gives the exact partial word byte count
   in this profile's byte order when merge != VA_MIPS16E2_NO_MERGE. */
typedef struct {
 uint32_t conditional_gpr;
 uint8_t condition,condition_register,control,register_id,select,reservation,merge,merge_bytes[4];
 uint8_t address_use,hint,barrier,sync_type,minimum_read,minimum_written,reserved[3];
} va_mips16e2_detail;
int32_t va_mips16e2_form_at(size_t index,va_mips16e2_form_info *out);
int32_t va_mips16e2_example(va_profile profile,uint64_t ip,uint32_t code,va_instruction *out);
int32_t va_mips16e2_effects(const va_instruction *view,va_mips16e2_detail *out);

typedef struct {
 uint32_t gpr_read,gpr_written,fpr_read,fpr_written;
 uint64_t fpscr_read,fpscr_written,fpscr_undefined;
} va_power_fp;
/* Power integer masks include register pairs and implicit ranges. A dynamic
   string count gives a union of possible accesses. Undefined writes are
   included in gpr_written. */
typedef struct {
 uint32_t gpr_read,gpr_written,gpr_undefined;
 uint8_t byte_count_from_xer;
} va_power_integer;
int32_t va_power_integer_effects(const va_instruction *view,va_power_integer *detail);
/* Exact classic scalar forms. Set size first on instruction results.
   prefix_relative selects R=1 on scalar POWER10 prefixes only. Relative
   branches take a VA_TARGET with prefix_relative=0. PC-relative memory
   uses base=32, has_target=1 and value=address, displacement=0. */
int32_t va_power_classic_at(size_t index,va_instruction *out);
int32_t va_power_classic_select(va_name mnemonic,uint8_t prefix_relative,uint32_t *code);
int32_t va_power_classic_make(va_profile p,uint64_t ip,uint32_t code,
                             const va_operand *args,size_t count,va_instruction *out);
enum va_power_branch_destination {
 VA_POWER_BRANCH_RELATIVE,VA_POWER_BRANCH_ABSOLUTE,VA_POWER_BRANCH_LR,
 VA_POWER_BRANCH_CTR,VA_POWER_BRANCH_TAR
};
enum va_power_branch_prediction {
 VA_POWER_PREDICT_NONE,VA_POWER_PREDICT_RESERVED,VA_POWER_PREDICT_UNLIKELY,VA_POWER_PREDICT_LIKELY
};
enum va_power_branch_test {VA_POWER_IGNORE,VA_POWER_IF_FALSE,VA_POWER_IF_TRUE};
/* Includes BCTAR[L]. cr_test selects CR[BI] clear or set. ctr_test selects
   decremented CTR nonzero or zero. bh=255 if absent. link_address is valid
   if link, including on conditional fallthrough. */
typedef struct {
 uint64_t link_address;
 uint8_t destination,cr_test,ctr_test,prediction,bh,reserved_hint,return_hint,link;
} va_power_branch_info;
int32_t va_power_branch_query(const va_instruction *view,va_power_branch_info *out);
/* Fixed-point ALU, logical, shift, count and bit permutation catalog.
   The exact base spelling includes any OE suffix and Rc dot.
   Set out->size first on instruction results. The catalog ends with VA_END.
   ADDPCIS operand 1 is the absolute VA_TARGET, relative to the next IP.
   XER masks use conventional low-word bit positions. */
#define VA_POWER_XER_SO   UINT32_C(0x80000000)
#define VA_POWER_XER_OV   UINT32_C(0x40000000)
#define VA_POWER_XER_CA   UINT32_C(0x20000000)
#define VA_POWER_XER_OV32 UINT32_C(0x00080000)
#define VA_POWER_XER_CA32 UINT32_C(0x00040000)
typedef struct {
    uint64_t result_undefined;
    uint32_t xer_read,xer_written;
    uint8_t may_be_undefined,overflow_enabled,record,reserved[5];
} va_power_alu_info;
int32_t va_power_alu_at(size_t index,va_instruction *out);
int32_t va_power_alu_select(va_name mnemonic,uint32_t *code);
int32_t va_power_alu_make(va_profile p,uint64_t ip,uint32_t code,
                          const va_operand *args,size_t count,va_instruction *out);
int32_t va_power_alu_query(const va_instruction *view,va_power_alu_info *out);
/* Decimal FP, VSX binary quad and Book I control. A pair bit selects an
   operand slot. FPR register IDs are 64..95 and VR IDs 96..127. */
enum va_power_extended_family {
    VA_POWER_DECIMAL=1, VA_POWER_BINARY_QUAD=2, VA_POWER_CONTROL=3
};
enum va_power_special {
    VA_POWER_TAR=1, VA_POWER_LR=2, VA_POWER_CTR=4, VA_POWER_MSR=8,
    VA_POWER_SRR0=16, VA_POWER_SRR1=32, VA_POWER_EBBRR=64,
    VA_POWER_BESCR=128, VA_POWER_BHRB=256, VA_POWER_HASHKEYR=512,
    VA_POWER_HSRR0=1<<10, VA_POWER_HSRR1=1<<11, VA_POWER_USRR0=1<<12,
    VA_POWER_USRR1=1<<13, VA_POWER_PSSCR=1<<14, VA_POWER_HASHPKEYR=1<<15,
    VA_POWER_COPY_BUFFER=1<<16, VA_POWER_SLB=1<<17, VA_POWER_TLB=1<<18,
    VA_POWER_XER=1<<19, VA_POWER_MESSAGE=1<<20, VA_POWER_RESERVATION=1<<21,
    VA_POWER_AMOR=1<<22, VA_POWER_UAMOR=1<<23, VA_POWER_LPCR=1<<24,
    VA_POWER_LPIDR=1<<25, VA_POWER_TIME_BASE=1<<26
};
typedef struct {
    uint64_t vsr_read,vsr_written,fpscr_read,fpscr_written,fpscr_undefined,ctr_undefined;
    uint32_t fpr_read,fpr_written,special_read,special_written;
    uint8_t family,pair_operands,round_to_odd,conditional_trap,reserved_hint,reserved[3];
} va_power_extended_info;
/* Set out->size first on instruction results. The catalog ends with VA_END.
   PNOP uses one VA_IMM operand for the suffix word even when zero. */
int32_t va_power_extended_at(size_t index,va_instruction *out);
int32_t va_power_extended_select(va_name mnemonic,uint32_t *code);
int32_t va_power_extended_make(va_profile p,uint64_t ip,uint32_t code,
                               const va_operand *args,size_t count,va_instruction *out);
int32_t va_power_extended_query(const va_instruction *view,va_power_extended_info *out);
/* Book II/III control and storage, plus both SPR transfer directions.
   Privilege is the architectural access class, independent of host state. */
enum va_power_privilege {
    VA_POWER_UNASSIGNED=0, VA_POWER_PROBLEM=1, VA_POWER_SUPERVISOR=2,
    VA_POWER_HYPERVISOR=3, VA_POWER_ULTRAVISOR=4,
    VA_POWER_SUPERVISOR_OR_HYPERVISOR=5, VA_POWER_HYPERVISOR_OR_ULTRAVISOR=6
};
typedef struct {
    uint32_t special_read,special_written;
    uint16_t spr; /* UINT16_MAX unless MFSPR or MTSPR */
    uint8_t privilege,spr_read,spr_written,no_op,conditional_trap,address_only;
    uint8_t conditional_store,undefined_hint,implementation_specific,requires_sf,reserved[4];
} va_power_system_info;
typedef struct {
    va_name name; /* static storage, empty for assigned no-op selectors */
    uint16_t number;
    uint8_t bits,read_privilege,write_privilege,read_alias,write_alias,reserved;
} va_power_spr;
int32_t va_power_system_at(size_t index,va_instruction *out);
int32_t va_power_system_select(va_name mnemonic,uint32_t *code);
int32_t va_power_system_make(va_profile p,uint64_t ip,uint32_t code,
                            const va_operand *args,size_t count,va_instruction *out);
int32_t va_power_system_query(const va_instruction *view,va_power_system_info *out);
int32_t va_power_spr_at(size_t index,va_power_spr *out);
int32_t va_power_spr_query(uint16_t number,va_power_spr *out);
/* write=0 selects MFSPR. write=1 selects MTSPR. */
int32_t va_power_spr_select(va_name name,uint8_t write,va_power_spr *out);
int32_t va_power_spr_make(va_profile p,uint64_t ip,uint16_t number,uint8_t write,
                         uint8_t gpr,va_instruction *out);
/* VSR bits 0..31 overlap FPR0..31 and bits 32..63 alias VR0..31. */
typedef struct {
 uint32_t gpr_read,gpr_written;
 uint64_t vsr_read,vsr_written;
 uint32_t vscr_read,vscr_written;
 uint64_t fpscr_read,fpscr_written,fpscr_undefined;
} va_power_vector;
/* Big-endian 32-bit VLE. Width is the instruction size in bytes.
   The condition selector is semantic, distinct from the encoded BO. */
enum va_power_vle_width { VA_POWER_VLE_SHORT=2, VA_POWER_VLE_LONG=4 };
enum va_power_vle_condition {
 VA_POWER_VLE_ALWAYS=0, VA_POWER_VLE_CLEAR, VA_POWER_VLE_SET,
 VA_POWER_VLE_COUNTER_NONZERO, VA_POWER_VLE_COUNTER_ZERO
};
enum va_power_vle_group {
 VA_POWER_VLE_GPR=0, VA_POWER_VLE_SPR=1, VA_POWER_VLE_SRR=4,
 VA_POWER_VLE_CSRR=5, VA_POWER_VLE_DSRR=6, VA_POWER_VLE_MCSRR=7
};
typedef struct { uint8_t group,load; } va_power_vle_context;
/* Set out->size first. Pass the decoded ID and exact operands to rebuild a form.
   The result owns no bytes. An empty argument list permits a null pointer. */
int32_t va_power_vle_make(va_profile p,uint64_t ip,uint32_t code,const va_operand *args,
                          size_t count,va_instruction *out);
/* Target is an absolute byte address. BI is a CR bit for CLEAR and SET, zero
   otherwise. Only a long form can link conditionally. Link must be 0 or 1. */
int32_t va_power_vle_branch(va_profile p,uint64_t ip,uint64_t target,uint8_t width,
                            uint8_t condition,uint8_t bi,uint8_t link,va_instruction *out);
/* Identify a volatile transfer's implicit register group and direction.
   The memory operand holds the full width in bits. */
int32_t va_power_vle_context_query(const va_instruction *view,va_power_vle_context *out);
/* POWER9/10 fetch-and-operate forms. Function IDs select semantics. The
   raw five-bit FC can be ambiguous, e.g. 24 on a load versus a store. */
enum va_power_atomic_op {
 VA_POWER_LWAT=582,VA_POWER_LDAT=614,VA_POWER_STWAT=710,VA_POWER_STDAT=742
};
enum va_power_atomic_function {
 VA_POWER_ATOMIC_ADD=0,VA_POWER_ATOMIC_XOR,VA_POWER_ATOMIC_OR,VA_POWER_ATOMIC_AND,
 VA_POWER_ATOMIC_MAXIMUM_UNSIGNED,VA_POWER_ATOMIC_MAXIMUM_SIGNED,
 VA_POWER_ATOMIC_MINIMUM_UNSIGNED,VA_POWER_ATOMIC_MINIMUM_SIGNED,
 VA_POWER_ATOMIC_SWAP,VA_POWER_ATOMIC_COMPARE_AND_SWAP_NOT_EQUAL,
 VA_POWER_ATOMIC_INCREMENT_BOUNDED,VA_POWER_ATOMIC_INCREMENT_EQUAL,
 VA_POWER_ATOMIC_DECREMENT_BOUNDED,VA_POWER_ATOMIC_STORE_TWIN
};
/* Read span begins at EA + read_offset, write span at EA. Byte counts
   describe successful accesses. implicit_read names additional GPR inputs. */
typedef struct {
 uint32_t implicit_read;
 uint16_t operation,element_bits;
 uint8_t function,fc,returns_value;
 int8_t read_offset;
 uint8_t read_bytes,write_bytes,conditional_write;
} va_power_atomic_info;

/* POWER10 MMA. Accumulator register IDs are 192 through 199. Builders
   take indices 0 through 7 for ACC and 0 through 63 for VSR operands. */
enum va_power_move { VA_POWER_XXMFACC=0,VA_POWER_XXMTACC=1,VA_POWER_XXSETACCZ=3 };
enum va_power_ger_op {
 VA_POWER_XVI4GER8=35,VA_POWER_XVI4GER8PP=34,
 VA_POWER_XVI8GER4=3,VA_POWER_XVI8GER4PP=2,VA_POWER_XVI8GER4SPP=99,
 VA_POWER_XVI16GER2=75,VA_POWER_XVI16GER2PP=107,VA_POWER_XVI16GER2S=43,VA_POWER_XVI16GER2SPP=42,
 VA_POWER_XVBF16GER2=51,VA_POWER_XVBF16GER2PP=50,VA_POWER_XVBF16GER2PN=178,
 VA_POWER_XVBF16GER2NP=114,VA_POWER_XVBF16GER2NN=242,
 VA_POWER_XVF16GER2=19,VA_POWER_XVF16GER2PP=18,VA_POWER_XVF16GER2PN=146,
 VA_POWER_XVF16GER2NP=82,VA_POWER_XVF16GER2NN=210,
 VA_POWER_XVF32GER=27,VA_POWER_XVF32GERPP=26,VA_POWER_XVF32GERPN=154,
 VA_POWER_XVF32GERNP=90,VA_POWER_XVF32GERNN=218,
 VA_POWER_XVF64GER=59,VA_POWER_XVF64GERPP=58,VA_POWER_XVF64GERPN=186,
 VA_POWER_XVF64GERNP=122,VA_POWER_XVF64GERNN=250
};
/* Set has_products=1 for rank 2, 4 or 8. For rank one set both product
   fields to zero. A null masks argument selects the unprefixed form. */
typedef struct { uint8_t x,y,products,has_products; } va_power_mma_masks;
/* operation is a va_power_move when is_move, otherwise a va_power_ger_op.
   acc_* and vsr_* are bit sets. Mask values are valid only when masked. */
typedef struct {
 uint64_t vsr_read,vsr_written,vsr_undefined;
 uint8_t accumulator,acc_read,acc_written,acc_undefined;
 uint8_t operation,is_move,rank,columns,saturates,accumulates,floating_point,masked;
 va_power_mma_masks masks;
} va_power_mma_info;
/* Queries examine original bytes or a checked byte-free template.
   Unrelated forms and reserved FC return VA_UNSUPPORTED. */
int32_t va_power_atomic_query(const va_instruction *view,va_power_atomic_info *out);
int32_t va_power_mma_query(const va_instruction *view,va_power_mma_info *out);
/* Set out->size first. Success returns a template with no borrowed storage.
   Failed calls leave out unchanged. RA zero means the constant zero. */
int32_t va_power_atomic(va_profile p,uint64_t ip,uint16_t operation,uint8_t rt_rs,uint8_t ra,
                        uint8_t function,va_instruction *out);
int32_t va_power_move_acc(va_profile p,uint64_t ip,uint8_t operation,uint8_t acc,va_instruction *out);
int32_t va_power_ger(va_profile p,uint64_t ip,uint8_t operation,uint8_t acc,uint8_t xa,uint8_t xb,
                     const va_power_mma_masks *masks,va_instruction *out);

int32_t va_power_fp_effects(const va_instruction *view,va_power_fp *detail);
int32_t va_power_vector_effects(const va_instruction *view,va_power_vector *detail);

typedef struct { uint64_t mips_words[4]; } va_mips_inst;
typedef struct {
 uint32_t mips_size,mips_code;
 uint64_t mips_ip,mips_advance,mips_modifiers,mips_next_ip,mips_state_a,mips_state_b;
 uint8_t mips_len,mips_flow,mips_available,mips_operand_count,mips_wire[4];
} va_mips_header;
int32_t va_mips_select(va_profile profile,uint64_t ip,va_name mnemonic,
 const va_operand *operands,size_t count,va_instruction *out);
int32_t va_mips_decode(va_profile profile,const uint8_t *bytes,size_t len,uint8_t last,
 va_cursor *cursor,va_mips_inst *out,size_t stride,size_t capacity,size_t *written,size_t *needed);
int32_t va_mips_decode_state(va_profile profile,const uint8_t *bytes,size_t len,uint8_t last,
 va_cursor *cursor,va_mips_inst *out,size_t *needed);
int32_t va_mips_inst_header(const va_mips_inst *inst,va_mips_header *out);
int32_t va_mips_inst_profile(const va_mips_inst *inst,va_profile *out);
int32_t va_mips_inst_next_ip(const va_mips_inst *inst,uint64_t *out);
int32_t va_mips_inst_operand_count(const va_mips_inst *inst,size_t *out);
int32_t va_mips_inst_operands(const va_mips_inst *inst,va_operand *out,size_t capacity,size_t *count);
int32_t va_mips_inst_mnemonic(const va_mips_inst *inst,va_name *out);
int32_t va_mips_inst_expand(va_profile profile,const va_mips_inst *inst,const uint8_t *bytes,size_t len,
 const va_cursor *origin,va_instruction *out);
int32_t va_mips_inst_pack(const va_instruction *view,va_mips_inst *out);
int32_t va_mips_inst_to_bits(const va_mips_inst *inst,uint64_t *out);
int32_t va_mips_inst_from_bits(const uint64_t *words,va_mips_inst *out);
int32_t va_mips_inst_effects(const va_mips_inst *inst,va_effects *out);
int32_t va_mips_inst_format(const va_mips_inst *inst,uint8_t *out,size_t cap,size_t *needed);
int32_t va_mips_inst_encode(const va_mips_inst *inst,uint64_t ip,uint8_t *out,size_t cap,size_t *written);

typedef struct { uint64_t power_words[4]; } va_power_inst;
typedef struct {
 uint32_t power_size,power_code;
 uint64_t power_ip,power_advance,power_modifiers,power_next_ip;
 uint8_t power_len,power_flow,power_available,power_operand_count,power_reserved[4],power_wire[8];
} va_power_header;
int32_t va_power_select(va_profile profile,uint64_t ip,va_name mnemonic,
 const va_operand *operands,size_t count,va_instruction *out);
int32_t va_power_decode(va_profile profile,const uint8_t *bytes,size_t len,uint8_t last,
 va_cursor *cursor,va_power_inst *out,size_t stride,size_t capacity,size_t *written,size_t *needed);
int32_t va_power_inst_header(const va_power_inst *inst,va_power_header *out);
int32_t va_power_inst_profile(const va_power_inst *inst,va_profile *out);
int32_t va_power_inst_next_ip(const va_power_inst *inst,uint64_t *out);
int32_t va_power_inst_operand_count(const va_power_inst *inst,size_t *out);
int32_t va_power_inst_operands(const va_power_inst *inst,va_operand *out,size_t capacity,size_t *count);
int32_t va_power_inst_mnemonic(const va_power_inst *inst,va_name *out);
int32_t va_power_inst_expand(va_profile profile,const va_power_inst *inst,const uint8_t *bytes,size_t len,
 const va_cursor *origin,va_instruction *out);
int32_t va_power_inst_pack(const va_instruction *view,va_power_inst *out);
int32_t va_power_inst_to_bits(const va_power_inst *inst,uint64_t *out);
int32_t va_power_inst_from_bits(const uint64_t *words,va_power_inst *out);
int32_t va_power_inst_effects(const va_power_inst *inst,va_effects *out);
int32_t va_power_inst_format(const va_power_inst *inst,uint8_t *out,size_t cap,size_t *needed);
int32_t va_power_inst_encode(const va_power_inst *inst,uint64_t ip,uint8_t *out,size_t cap,size_t *written);
#ifdef __cplusplus
}
#endif
#endif
