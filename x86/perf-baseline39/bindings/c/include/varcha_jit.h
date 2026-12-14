#ifndef VARCHA_JIT_H
#define VARCHA_JIT_H
#include "varcha.h"
#ifdef __cplusplus
extern "C" {
#endif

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
typedef struct { va_span name; size_t start,end; } va_jit_local;
typedef struct { va_instruction instruction; size_t line; uint8_t has_line; } va_jit_row;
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
#ifdef __cplusplus
}
#endif
#endif
