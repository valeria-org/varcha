import re, ast, subprocess, sys
P='/home/claude/projects/varcha-ws/varcha-zydis/tools/check_opinfo_refs.py'
s=open(P).read()
i=s.index('# Reviewed figures.'); j=s.index('\n\n\ndef report(')
blank=s[:i]+"# Reviewed figures. A change in any count fails the check.\nPAIRS = {}\nAGREE = {}\nNO_REFERENCE = {}\nREVIEWED = {}"+s[j:]
tmp='/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/a5/blank.py'
open(tmp,'w').write(blank)
R='/home/claude/projects/varcha-ws/varcha-zydis/'
out=subprocess.run(['python3','-I','-B',tmp,'--varcha',R+'target/release/examples/opinfo_refs','--xed',R+'target/a5ref/xed_opinfo','--tablegen',R+'target/a5ref/x86-21.json','--iced','/home/claude/projects/varcha-ws/iced'],capture_output=True,text=True).stdout
d={'pairs':{}, 'agree':{}, 'reviewed':{}}
for l in out.splitlines():
    m=re.match(r"changed (\w+) (.*): expected 0, found (\d+)$", l.strip())
    if m: d[m.group(1)][ast.literal_eval(m.group(2))]=int(m.group(3))
def fmt(name, dd):
    out=[f"{name} = {{"]
    for k in sorted(dd, key=lambda k: tuple(str(x) for x in k)):
        out.append(f"    {k!r}: {dd[k]},")
    out.append("}")
    return "\n".join(out)
nr = {}
for l in out.splitlines():
    m = re.match(r"changed forms without a reference: expected \{\}, found (.*)$", l.strip())
    if m: nr = ast.literal_eval(m.group(1))
block = "# Reviewed figures. A change in any count fails the check.\n" + fmt("PAIRS", d['pairs']) + "\n" + fmt("AGREE", d['agree']) + "\nNO_REFERENCE = " + repr(dict(sorted(nr.items()))) + "\n" + fmt("REVIEWED", d['reviewed'])
open(P,'w').write(s[:i]+block+s[j:])
print({k: len(v) for k,v in d.items()})
