/* Optional test only. Compile against each unmodified pinned source tree
 * with dead function elimination. No VM is created or executed. The only
 * writer input is the small, fixed collection of records below. */
#include <stdio.h>
#define LUA_CORE
#include "lj_obj.h"
/* Give the unrelated top-level writer internal linkage, so an optimizing
 * C compiler can omit it and its VM dependencies from this test. */
static int lj_bcwrite(lua_State *, GCproto *, lua_Writer, void *, uint32_t);
#include "lj_bcwrite.c"

#if !LJ_HASJIT || !LJ_GC64
#error This offline writer harness requires the pinned GC64 build.
#endif

static GG_State gg;
static GCtrace roots[3];
static GCRef refs[4];
static struct {
  GCproto proto;
  BCIns words[8];
} fixture;

static void compare(const BCIns *words, size_t count, BCIns first, BCIns second, BCIns third)
{
  BCWriteCtx ctx = {0};
  GCproto *pt = &fixture.proto;
  BCIns out[8];
  size_t pc;
  setmref(gg.L.glref, &gg.g);
  setsbufL(&ctx.sb, &gg.L);
  gg.J.trace = refs;
  roots[0].startins = first;
  roots[1].startins = second;
  roots[2].startins = third;
  for (pc = 0; pc < 3; pc++) setgcrefp(refs[pc + 1], &roots[pc]);
  pt->sizebc = (MSize)count;
  pt->trace = first != 0;
  pt->flags = PROTO_ILOOP;
  memcpy(proto_bc(pt), words, count * sizeof(BCIns));
  bcwrite_bytecode(&ctx, (char *)out, pt);
  printf("%u %u %u %u %u", (unsigned)BC_FUNCF, (unsigned)count,
         (unsigned)first, (unsigned)second, (unsigned)third);
  for (pc = 0; pc < count; pc++) printf(" %u", (unsigned)words[pc]);
  for (pc = 1; pc < count; pc++) printf(" %u", (unsigned)out[pc - 1]);
  putchar('\n');
}

#define RUN(row, a, b, c) compare(row, sizeof(row)/sizeof(BCIns), a, b, c)
#define F BCINS_AD(BC_FUNCF, 8, 0)
#define R BCINS_AD(BC_RET0, 0, 1)
#define GEN BCINS_ABC(BC_ITERC, 3, 3, 3)
#define NEXT BCINS_ABC(BC_ITERN, 3, 3, 3)
#define STEP BCINS_AJ(BC_ITERL, 3, -2)
int main(void)
{
  const BCIns numeric[] = {BCINS_AD(BC_IFUNCF,8,0),BCINS_AJ(BC_FORI,0,1),BCINS_AJ(BC_IFORL,0,-1),R};
  const BCIns iterator[] = {F,BCINS_AJ(BC_JMP,3,0),GEN,BCINS_AJ(BC_IITERL,3,-2),R};
  const BCIns loop[] = {BCINS_AD(BC_FUNCV,8,0),BCINS_AJ(BC_ILOOP,0,0),R};
  const BCIns traced[] = {BCINS_AD(BC_JFUNCF,8,2),BCINS_AJ(BC_JFORI,0,1),
                          BCINS_AD(BC_JFORL,0,1),BCINS_AD(BC_JLOOP,3,3)};
  const BCIns traced_it[] = {F,BCINS_AJ(BC_JMP,3,0),GEN,BCINS_AD(BC_JITERL,3,1),R};
  const BCIns traced_next[] = {F,BCINS_AJ(BC_ISNEXT,3,0),BCINS_AD(BC_JLOOP,7,1),STEP,R};
  const BCIns traced_loop[] = {F,BCINS_AD(BC_JLOOP,0,1),R};
  const BCIns traced_ret[] = {F,BCINS_AD(BC_JLOOP,4,1)};
  RUN(numeric,0,0,0);
  RUN(iterator,0,0,0);
  RUN(loop,0,0,0);
  RUN(traced,BCINS_AJ(BC_FORL,0,-1),F,R);
  RUN(traced_it,STEP,0,0);
  RUN(traced_next,NEXT,0,0);
  RUN(traced_loop,BCINS_AJ(BC_LOOP,0,0),0,0);
  RUN(traced_ret,BCINS_AD(BC_RET,1,3),0,0);
  RUN(traced_ret,BCINS_AD(BC_RET1,2,2),0,0);
  return 0;
}
