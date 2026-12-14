#ifndef VARCHA_WASM_H
#define VARCHA_WASM_H
#include "varcha.h"
#ifdef __cplusplus
extern "C" {
#endif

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

#ifdef __cplusplus
}
#endif
#endif
