import re,sys,collections
def L(f):
    d={};k=None
    for l in open(f,errors='replace'):
        if l.startswith('## '):k=int(l[3:]);d[k]=[]
        elif k:d[k].append(l.rstrip())
    return d
F=lambda d:{k:[re.sub(r'\bmain (?=lib|$)','',re.sub(r'/(ld-musl-x86_64.so.1|libc.so)','/LC',x+' ')).rstrip() if 'order' in x or 'LC' or 1 else x for x in v] for k,v in d.items()}
a,b=F(L('gr2-musl.txt')),F(L('gr2-crabc.txt'));bad=[k for k in a if a[k]!=b.get(k)]
print(len(a),len(b),"differ",len(bad))
for k in bad[:int(sys.argv[1])]:
    for i,(x,y) in enumerate(zip(a[k]+['']*9,b[k]+['']*9)):
        if x!=y:print(k,i,'\n  m',x[:230],'\n  c',y[:230]);break
