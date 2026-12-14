#ifndef VARCHA_LUA_H
#define VARCHA_LUA_H
#include "varcha.h"
#ifdef __cplusplus
extern "C" {
#endif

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
#ifdef __cplusplus
}
#endif
#endif
