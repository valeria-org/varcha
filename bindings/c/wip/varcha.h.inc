// Dormant portions of bindings/c/include/varcha.h. Preserve source order for future integration.

// Former lines 142..171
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

// Former lines 498..501
/* CPython baseline or adaptive code-object metadata. Each span borrows an immutable byte
   array. A zero length is a known empty table. All offsets are relative to the
   start of co_code, in bytes. Ends are exclusive. -1 denotes a missing line
   or column. The caller supplies code, co_exceptiontable and co_linetable. */

// Former lines 503..785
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


// Former lines 791..997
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

// Former lines 999..1205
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

// Former lines 1555..1761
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

// Former lines 1774..1905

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

// Former lines 2249..2253
/* AArch32 LDM, STM, PUSH, POP, RFE and SRS. Bit n identifies register n.
   The banked_sp mode is UINT8_MAX except on SRS. Base offsets and writeback
   are signed byte counts. unknown_store marks an UNKNOWN word in STM. */
#define VA_ARM_USER_BANK (UINT64_C(1) << 38)
#define VA_ARM_EXCEPTION_RETURN (UINT64_C(1) << 39)

// Former lines 2255..2268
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

// Former lines 2282..2305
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

// Former lines 2309..2311
int32_t va_power_fp_effects(const va_instruction *view,va_power_fp *detail);
int32_t va_power_vector_effects(const va_instruction *view,va_power_vector *detail);
int32_t va_wasm_simd(uint32_t subopcode,va_simd_operator *detail);

// Former lines 2338..2341
/* Format the pristine view at its original context. Constructed CIL,
   EVM, Wasm, Lua and x86 values with no source span use their effective operands.
   Declared EVM jump addresses also use effective operands with a source span.
   Output is UTF-8 without NUL. */
