#include <varcha.h>
#include <stdio.h>
int main(void){
  va_name n; uint64_t bit; va_profile p;
  printf("abi %u\n", va_version());
  for(size_t i=0;;i++){ int r=va_option_at(VA_X86,i,&n,&bit); if(r) break; printf("opt %.*s %llx\n",(int)n.len,n.data,(unsigned long long)bit);}
  for(size_t i=0;;i++){ int r=va_preset_at(VA_X86,i,&n,&p); if(r) break; printf("preset %.*s mode=%u opt=%llx\n",(int)n.len,n.data,p.mode,(unsigned long long)p.options);}
  va_default(VA_X86,&p); printf("default mode=%u opt=%llx ext=%llx\n",p.mode,(unsigned long long)p.options,(unsigned long long)p.extensions);
  return 0;
}
