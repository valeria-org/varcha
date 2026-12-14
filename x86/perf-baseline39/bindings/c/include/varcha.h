#ifndef VARCHA_H
#define VARCHA_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
#define VA_ABI_VERSION 4u
/* Check va_version()==VA_ABI_VERSION before exchanging structures.
   Inputs and returned views borrow immutable storage for each operation.
   Supply disjoint buffers and valid, aligned pointers. A NULL byte pointer is
   valid only at length zero. All output lengths are in bytes, excluding NUL. */
enum va_status {
 VA_OK=0, VA_MORE, VA_TRUNCATED, VA_INVALID, VA_UNSUPPORTED, VA_PROFILE,
 VA_OPERAND, VA_RANGE, VA_CAPACITY, VA_SCRATCH, VA_CONTEXT, VA_UNBOUND,
 VA_OVERLAP, VA_ALIGNMENT, VA_OVERFLOW, VA_ARGUMENT, VA_END
};
enum va_target {VA_X86=1, VA_ARM, VA_MIPS, VA_POWER, VA_EVM, VA_LUA, VA_CPYTHON, VA_WASM, VA_CIL};
enum va_operand_kind {VA_NONE, VA_REG, VA_IMM, VA_SIGNED, VA_TARGET, VA_MEM, VA_BYTES, VA_INDEX, VA_DEPTH};
enum va_flow {VA_NEXT,VA_BRANCH,VA_CONDITIONAL,VA_CALL,VA_RETURN,VA_INDIRECT,VA_TRAP,VA_STOP};
enum va_syntax {VA_DEFAULT, VA_INTEL, VA_GAS, VA_NASM, VA_MASM, VA_FAST};
/* Set reserved to zero. Each mask has its own discovery function, respectively
   va_option_at, va_extension_at, va_extension_hi_at and va_extension_2_at.
   Unknown bits in any extension word return VA_PROFILE. */
typedef struct { uint16_t target, reserved; uint32_t mode; uint64_t options, extensions, extensions_hi, extensions_2; } va_profile;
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

/* RELAX variants try equivalent short x86 branches before widening. */
enum va_branch_policy {VA_EXACT, VA_WIDEN, VA_DIRECT, VA_ALLOW_INDIRECT,
                       VA_RELAX, VA_RELAX_DIRECT, VA_RELAX_INDIRECT,
                       /* A64 only. Authorize X16 (IP0) or X17 (IP1) on taken
                          indirect paths. BTI variants require a compatible
                          BTI instruction in the supplied layout. */
                       VA_A64_VENEER_IP0, VA_A64_VENEER_IP1,
                       VA_A64_BTI_IP0, VA_A64_BTI_IP1};
enum va_expansion {VA_SINGLE,VA_COUNTED_DIRECT,VA_COUNTED_INDIRECT,VA_JUMP_INDIRECT,
 VA_CALL_INDIRECT,VA_CONDITIONAL_INDIRECT,VA_CONDITIONAL_DIRECT,
 VA_A64_PAGE_IP0,VA_A64_PAGE_IP1,VA_A64_WIDE_IP0,VA_A64_WIDE_IP1};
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
                          VA_X86_XACQUIRE=32,VA_X86_XRELEASE=64,
                          VA_X86_REP=256,VA_X86_REPNE=512,VA_X86_ADDRESS_OVERRIDE=1024,
                          VA_X86_BND=2048,VA_X86_BRANCH16=4096,
                          /* At most one explicit memory segment override. */
                          VA_X86_ES=0x2000,VA_X86_CS=0x4000,VA_X86_SS=0x8000,
                          VA_X86_DS=0x20000,VA_X86_FS=0x40000,VA_X86_GS=0x80000};
int32_t va_x86_mnemonic_at(size_t index,va_name *name);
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
int32_t va_x86_gpr(uint8_t index,uint16_t width,va_operand *out);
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
/* Segment register indices 0 through 5 select ES, CS, SS, DS, FS and GS. */
int32_t va_x86_segment(uint8_t index,va_operand *out);
int32_t va_x86_select(va_profile profile,va_name name,const va_operand *args,
                      size_t count,uint32_t flags,va_instruction *out);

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
 uint64_t extension;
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
typedef struct { uint64_t extension; uint8_t selector,reserved; } va_x86_d3now_info;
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
/* Undefined OF for measured register rotates. If operand_mask or carry is nonzero,
   XOR the selected bits of operand zero before execution, prior CF if carry
   is set, and invert. Supply NULL to leave inputs symbolic. Older queries
   return VA_UNSUPPORTED for an OF dependency they cannot represent. */
typedef struct {
    va_x86_result_observation result;
    uint64_t overflow_operand_mask;
    uint8_t overflow_carry,overflow_invert,reserved;
} va_x86_operand_observation;
int32_t va_x86_observe_operand(const va_instruction *view,uint32_t cpu,int32_t cl,
                               const uint32_t *prior,const uint64_t *product,
                               const uint64_t *result,const uint64_t *operand,
                               va_x86_operand_observation *out);

enum va_x87_stack_effect {VA_X87_UNCHANGED,VA_X87_PUSH,VA_X87_CONDITIONAL_PUSH,
 VA_X87_POP,VA_X87_POP_TWICE,VA_X87_INCREMENT_TOP,VA_X87_DECREMENT_TOP,VA_X87_RESET,VA_X87_RESTORE};
/* Effect on TOP after successful execution, including conditional pushes. */
int32_t va_x87_stack(const va_instruction *view,uint32_t *effect);

/* CPython baseline or adaptive code-object metadata. Each span borrows an immutable byte
   array. A zero length is a known empty table. All offsets are relative to the
   start of co_code, in bytes. Ends are exclusive. -1 denotes a missing line
   or column. The caller supplies code, co_exceptiontable and co_linetable. */
typedef struct {const uint8_t *data; size_t len;} va_span;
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
#include "varcha_wasm.h"
#include "varcha_lua.h"
#include "varcha_jit.h"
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
 va_effects effects;
 uint32_t default_flags;
 uint8_t condition,taken;
} va_x86_condition;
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
/* V-register masks in A64. For AArch32 floating-point, Advanced SIMD
   and crypto, the bits refer to the underlying D registers. Each Q
   operand occupies two adjacent bits. */
typedef struct { uint32_t vector_read,vector_written,gpr_read,gpr_written; } va_arm_vector;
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
 uint64_t feature;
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
   Zn, Pn or general register n (31 means SP). feature is the option mask.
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
 uint64_t feature;
 int64_t byte_offset;
 uint32_t footprint,vector_read,vector_written,gpr_read,gpr_written;
 uint16_t predicate_read,predicate_written,element_bits[4],memory_bits;
 uint8_t immediate_shift,policy,ffr_read,ffr_written,first_fault,address,registers,divisor;
 uint16_t transfer_bytes;
 uint8_t address_bits,extend,signed_load,non_temporal;
} va_arm_sve_info;
int32_t va_arm_sve_query(const va_instruction *view,uint16_t vl_bits,va_arm_sve_info *detail);
/* The primary route uses info.feature with extensions. If streaming_feature
   is nonzero, streaming_feature with streaming_extensions also suffices.
   prefetch is the raw four-bit hint or VA_SVE_NOT_PREFETCH. No data bytes
   are transferred by hints. replicate_bytes is the fixed source block
   size, zero on other forms. VL zero queries metadata only. A supplied length must reach
   minimum_vl (bits), including LD1RO, LUTI4/6 and Q-element ZIP, UZP and TRN. */
#define VA_SVE_NOT_PREFETCH UINT8_MAX
#define VA_SVE_NO_PREDICATE UINT8_MAX
typedef struct {
 va_arm_sve_info info;
 uint64_t extensions,streaming_feature,streaming_extensions;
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
 uint64_t feature,extensions,streaming_feature,streaming_extensions;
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
 VA_SVE_SADDLB,VA_SVE_SADDLT,VA_SVE_LD1,VA_SVE_LD1_INDEX,VA_SVE_ST1,VA_SVE_ST1_INDEX
};
int32_t va_arm_sve_register(uint8_t index,uint8_t predicate,va_operand *out);
int32_t va_arm_sve_form(uint8_t kind,uint16_t element_bits,uint32_t *code);
int32_t va_arm_sve_make(va_profile profile,uint64_t ip,uint32_t code,
                        const va_operand *args,size_t count,va_instruction *out);
/* Seven-bit A64 architectural HINT. Unknown selectors keep their number. */
int32_t va_arm_hint_make(va_profile profile,uint64_t ip,uint8_t selector,va_instruction *out);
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
 uint64_t feature;
 uint32_t code;
 uint8_t uses_condition,compare_bits,reserved[2];
} va_arm_branch64_form;
int32_t va_arm_branch64_at(size_t index,va_arm_branch64_form *out);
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
 uint64_t feature;
 uint32_t code;
 uint8_t arity,is_load,writeback,has_label;
} va_arm_pauth_form;
typedef struct { va_name name; uint8_t selector,reserved[7]; } va_arm_pauth_hint;
/* Bit 31 represents SP. XZR is absent from both physical masks. PACM
   reads are additional to the unconditional masks. An inactive hint
   acts as NOP. Dedicated forms describe nominal accesses even when
   the decoded instruction is unavailable on the selected profile. */
typedef struct {
 uint64_t feature;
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
/* Enumerate the A64 integer subset in arm::integer. Feature zero denotes
   a base form. Conditional forms take an Arm condition 0..15, others -1.
   Ids 0..31 are W registers (31 is WZR), 32..63 X registers (63 is XZR). */
typedef struct {
 va_name name;
 uint64_t feature;
 uint32_t code;
 uint8_t conditional,reserved[3];
} va_arm_integer_form;
int32_t va_arm_integer_at(size_t index,va_arm_integer_form *out);
int32_t va_arm_integer_make(va_profile profile,uint64_t ip,uint32_t code,int32_t condition,
                           const va_operand *args,size_t count,va_instruction *out);
/* The AArch32 VFP catalog returns examples in mode 16 or 32 on an
   A-profile with FP16, BF16 and JSCVT. Core and IT predicates follow the
   media conventions below. writeback counts signed bytes for lists.
   A-profile feature requirements are separate from bank and profile checks. */
#define VA_ARM_APSR_NZCV UINT16_C(704)
#define VA_ARM_FPSCR_NZCV UINT32_C(7680)
#define VA_ARM_FPSCR_CONTROL UINT32_C(8192)
#define VA_ARM_FPSCR_EXCEPTIONS UINT32_C(16384)
typedef struct {
 uint64_t feature;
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
   unused state words. Suffix excludes the dot. feature contains the
   extra option bits. undefined_registers is a D-register mask, including
   both halves of any arbitrary Q result. immediate is the numeric VMOV.F32
   constant when has_immediate is set. Other constants stay in args. */
#define VA_ARM_FPSCR_QC UINT32_C(32768)
typedef struct {
 va_name suffix;
 uint64_t feature;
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
/* CDEv1 uses profile.extensions_hi bits 8..15 for p0..p7. The operands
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
int32_t va_arm_load_make(va_profile profile,uint64_t ip,uint32_t code,
                        const va_operand *args,size_t count,va_instruction *out);
int32_t va_arm_load_query(const va_instruction *view,va_arm_load_info *out);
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
 uint64_t feature;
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
   byte-free examples up to VA_END. feature is the minimum option bit. */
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
 uint64_t option,extension;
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
 uint64_t feature;
 int64_t byte_offset;
 uint32_t vector_read,vector_written,gpr_read,gpr_written,transfer_bytes;
 uint16_t predicate_read,predicate_written,za_read,za_written;
 uint16_t element_bits[5],za_bits,memory_bits;
 uint8_t registers[5],stride[5],zt0_read,zt0_written;
 uint8_t state_required,state_written,state_value,orientation;
 uint8_t za_slices,vgx,memory_vectors,scaled,non_temporal,reserved;
} va_arm_sme_info;
typedef struct { uint8_t state,reset_sve,zero_za,invalidate_za; } va_arm_sme_change;
int32_t va_arm_sme_query(const va_instruction *view,uint16_t svl_bits,va_arm_sme_info *out);
/* Preserve the ABI 4 size of va_arm_sme_info. The extended query reports
   minimum profile.options in info.feature and additional profile.extensions
   in extensions. SME2 satisfies SME and SME_F8F16 satisfies SME_F8F32.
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
int32_t va_arm_sme_transition(const va_instruction *view,uint8_t incoming,va_arm_sme_change *out);
int32_t va_arm_sme_tile(uint8_t index,va_operand *out);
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
 uint64_t feature,extensions;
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
int32_t va_arm_system_register(uint16_t id,uint8_t read,va_arm_system *detail);
/* Pair transfers have their own smaller spelling set. The selector fields
   are returned even when there is no corresponding symbolic name. */
int32_t va_arm_system_pair_register(uint16_t id,va_arm_system *detail);
/* Look up an MRS (read=1) or MSR (read=0) symbolic operand, ignoring ASCII case. */
int32_t va_arm_system_register_named(va_profile profile,uint8_t read,va_name name,va_arm_system *detail);
/* Resolve architecture and optional vendor names under an A64 profile. */
int32_t va_arm_system_register_for(va_profile profile,uint16_t id,uint8_t read,va_arm_system *detail);
int32_t va_arm_system_id(uint8_t op0,uint8_t op1,uint8_t crn,uint8_t crm,uint8_t op2,uint16_t *id);
/* Arm ordered and exclusive transfers and A64 atomic read-modify-write.
   The query uses the original bytes, including unavailable forms. Feature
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
 uint64_t feature;
} va_arm_atomic_info;
int32_t va_arm_atomic_query(const va_instruction *view,va_arm_atomic_info *detail);
/* AArch32 LDM, STM, PUSH, POP, RFE and SRS. Bit n identifies register n.
   The banked_sp mode is UINT8_MAX except on SRS. Base offsets and writeback
   are signed byte counts. unknown_store marks an UNKNOWN word in STM. */
#define VA_ARM_USER_BANK (UINT64_C(1) << 38)
#define VA_ARM_EXCEPTION_RETURN (UINT64_C(1) << 39)
#define VA_ARM_UNPRIVILEGED (UINT64_C(1) << 40)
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
int32_t va_x86_conditional(const va_instruction *view,uint32_t rflags,va_x86_condition *detail);
/* Refine APX CMOVcc and CFCMOVcc operand accesses for these incoming flags. */
int32_t va_x86_conditional_move(const va_instruction *view,uint32_t rflags,va_effects *detail);
int32_t va_power_fp_effects(const va_instruction *view,va_power_fp *detail);
int32_t va_power_vector_effects(const va_instruction *view,va_power_vector *detail);
int32_t va_wasm_simd(uint32_t subopcode,va_simd_operator *detail);

uint32_t va_version(void);
size_t va_instruction_size(void);
int32_t va_default(uint16_t target,va_profile *profile);
/* Indices start at zero and end at VA_END. Names are borrowed UTF-8, static
   for the life of the library, without a NUL. Do not persist the index. */
int32_t va_preset_at(uint16_t target,size_t index,va_name *name,va_profile *profile);
int32_t va_option_at(uint16_t target,size_t index,va_name *name,uint64_t *bit);
int32_t va_extension_at(uint16_t target,size_t index,va_name *name,uint64_t *bit);
int32_t va_extension_hi_at(uint16_t target,size_t index,va_name *name,uint64_t *bit);
int32_t va_extension_2_at(uint16_t target,size_t index,va_name *name,uint64_t *bit);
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
/* Format the pristine view at its original context. Constructed CIL,
   EVM, Wasm, Lua and x86 values with no source span use their effective operands.
   Declared EVM jump addresses also use effective operands with a source span.
   Output is UTF-8 without NUL. */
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
/* Encode the edited fields, or construct with size, code, profile, available=1,
   operands and modifiers. Zero initialize all other fields. */
int32_t va_encode(const va_instruction *instruction,uint64_t ip,uint8_t *out,size_t cap,size_t *needed);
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
#ifdef __cplusplus
}
#endif
#endif
