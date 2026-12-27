import random,sys,os
seed0=int(sys.argv[1]);n=int(sys.argv[2]);root='musl/work/gr2'
for g in range(seed0,seed0+n):
    R=random.Random(g);d=f'{root}/{g}';os.makedirs(d+'/sub',exist_ok=True);N=R.randint(3,9);cyc=R.random()<.3
    deps={i:[j for j in range(N) if j!=i and (j>i or cyc) and R.random()<.3] for i in range(N)}
    for v in deps.values():R.shuffle(v)
    mk=[];sub={i:R.random()<.25 for i in range(N)}
    P=lambda i:('sub/' if sub[i] else '')+f'libq{i}.so'
    for i in range(N):
        s=['#define _GNU_SOURCE\n#include <stdio.h>\n#include <dlfcn.h>\n#include <string.h>\n']
        s.append(f'const char*id{i}(void){{return "{i}";}}\n')
        kinds={}
        for sym in('who','whoa','whob'):
            k=R.choice(['no','no','strong','weak','hidden','protected','static']);kinds[sym]=k
            if k=='no':s.append(f'extern const char*{sym}(void)__attribute__((weak));\n')
            else:
                a={'strong':'','weak':'__attribute__((weak)) ','hidden':'__attribute__((visibility("hidden"))) ','protected':'__attribute__((visibility("protected"))) ','static':'static '}[k]
                s.append(f'{a}const char*{sym}(void){{return "{sym}@{i}";}}\n')
        if R.random()<.5:s.append(f'int val={i+100};\n')
        else:s.append('extern int val __attribute__((weak));\n')
        tl=R.choice(['def','ext','loc'])
        if tl=='def':s.append(f'__thread int tv={i+200};\n')
        elif tl=='loc':s.append(f'static __thread int tv={i+300};\n')
        else:s.append('extern __thread int tv __attribute__((weak));\n')
        if R.random()<.3:s.append(f'const char*ifn(void){{return "ifn@{i}";}}\n')
        else:s.append('extern const char*ifn(void)__attribute__((weak));\n')
        q=lambda f:f'({f}?{f}():"none")' 
        s.append(f'void call{i}(void){{const char*(*nx)(void)=(const char*(*)(void))dlsym(RTLD_NEXT,"who");printf("[{i}:%s %s %s v%d %s n%s] ",{",".join(q(x) for x in("who","whoa","whob"))},&val?val:-1,{q("ifn")},nx?nx():"none");'+(f'tv++;printf("t%d ",tv);' if tl!='ext' else '')+'}\n')
        pr=R.random()
        s.append(f'__attribute__((constructor{"(%d)"%R.randint(101,200) if pr<.3 else ""})) static void c1(void){{printf("+{i} ");{f"call{i}();" if R.random()<.5 else ""}}}\n__attribute__((destructor)) static void d1(void){{printf("-{i} ");fflush(stdout);}}\n')
        if R.random()<.3:s.append(f'__attribute__((constructor)) static void c2(void){{printf("+{i}b ");}} __attribute__((destructor)) static void d2(void){{printf("-{i}b ");fflush(stdout);}}\n')
        open(f'{d}/q{i}.c','w').write(''.join(s))
        fl=[]
        if R.random()<.8:fl.append(f'-Wl,-soname,libq{i}.so')
        if R.random()<.2:fl.append('-Wl,-Bsymbolic')
        if R.random()<.15:fl.append('-Wl,-z,nodelete')
        if R.random()<.1:fl.append('-Wl,-z,initfirst')
        if R.random()<.3:fl.append('-Wl,-z,now')
        if R.random()<.2:fl.append('-Wl,--hash-style='+R.choice(['sysv','gnu','both']))
        if R.random()<.5:fl.append("-Wl,-rpath,'$ORIGIN:$ORIGIN/sub:$ORIGIN/..'"+R.choice([' -Wl,--enable-new-dtags',' -Wl,--disable-new-dtags']))
        if R.random()<.2:fl.append('-mtls-dialect=gnu2')
        deps[i]=(deps[i],fl)
        # stub for cycles
        mk.append(f'echo "const char*id{i}(void){{return 0;}}" | gcc -xc - -shared -fPIC -w -Wl,-soname,libq{i}.so -o libq{i}.so')
    mk+=[f'gcc -w -O1 -fPIC -shared q{i}.c -o t{i} -Wl,--no-as-needed -L. {" ".join("-lq%d"%j for j in deps[i][0])} {" ".join(deps[i][1])} || echo bad{i}' for i in range(N)]
    mk+=[f'rm -f libq{i}.so; mv t{i} {P(i)}' for i in range(N)]
    top=[i for i in range(N) if R.random()<.35]
    m=['#define _GNU_SOURCE\n#include <stdio.h>\n#include <stdlib.h>\n#include <dlfcn.h>\n#include <link.h>\n#include <string.h>\nstatic void*h[20];static const char*E(void){const char*e=dlerror();return e?e:"-";}\nstatic int it(struct dl_phdr_info*i,size_t s,void*a){const char*p=strrchr(i->dlpi_name,\'/\');p=p?p+1:i->dlpi_name;if(!strncmp(p,"libq",4)||!*p)printf("%s ",*p?p:"main");return 0;}\n']
    if R.random()<.3:m.append('const char*who(void){return "who@main";}\n')
    if R.random()<.4:m.append('extern int val __attribute__((weak));\n#define V (&val?val:-1)\n')
    else:m.append('#define V 0\n')
    m.append('static void ph(void){printf("\\n  order: ");dl_iterate_phdr(it,0);puts("");}\nint main(void){setvbuf(stdout,0,_IOFBF,1<<16);printf("\\nmain v%d\\n",V);ph();void*p;Dl_info di;\n')
    H=0
    for o in range(R.randint(4,16)):
        k=R.random()
        if k<.4 or H==0:
            i=R.randrange(N+1) 
            fl=R.choice(['RTLD_NOW','RTLD_LAZY'])+R.choice(['','|RTLD_GLOBAL','|RTLD_GLOBAL','|RTLD_NODELETE','|RTLD_NOLOAD','|RTLD_NOLOAD|RTLD_GLOBAL'])
            nm=R.choice([f'./libq{i}.so',f'./sub/libq{i}.so',f'libq{i}.so',f'libq{i}.so'])
            if R.random()<.05:nm=None
            a='0' if nm is None else f'"{nm}"'
            m.append(f'h[{H}]=dlopen({a},{fl});printf("\\nopen {H} {nm} {fl}: %d %s\\n",!!h[{H}],h[{H}]?"-":E());\n')
            if nm:m.append(f'if(h[{H}]&&(p=dlsym(h[{H}],"call{i}")))((void(*)(void))p)();\n')
            H+=1
            if H>=20:break
        elif k<.75:
            t=R.choice(['who','whoa','whob','ifn','id0','id1','call2','nosuch','val','tv'])
            w=R.choice([f'h[{R.randrange(H)}]']*3+['RTLD_DEFAULT','RTLD_NEXT'])
            c='((const char*(*)(void))p)()' if t[0] in 'wi' else '"x"'
            m.append(f'p=0;if({w}||1){{int skip=0;'+(f'if(!{w})skip=1;' if w[0]=="h" else '')+f'if(!skip){{p=dlsym({w},"{t}");printf("sym {w} {t}: %s %s; ",p?{c}:"null",p?"":E());if(p){{int r=dladdr(p,&di);printf("addr %d %s %s\\n",r,r&&di.dli_sname?di.dli_sname:"-",r?(strrchr(di.dli_fname,47)?strrchr(di.dli_fname,47):di.dli_fname):"-");}}}}}}\n')
        elif k<.95:
            i=R.randrange(H);m.append(f'if(h[{i}]){{printf("close {i}: %d\\n",dlclose(h[{i}]));h[{i}]=0;}}\n')
        else:m.append('ph();\n')
    m.append('ph();puts("end");return 0;}\n')
    open(f'{d}/m.c','w').write(''.join(m))
    rp=R.choice(["-Wl,-rpath,'$ORIGIN:$ORIGIN/sub'"]*3+["-Wl,-rpath,'$ORIGIN'","-Wl,-rpath,'${ORIGIN}/sub'"])
    st=[f'gcc -w -O1 m.c -o m {R.choice(["-pie -fPIE","-no-pie","-pie -fPIE -rdynamic"])} -Wl,--no-as-needed -Wl,--allow-shlib-undefined {" ".join(P(i) if not sub[i] else "-Lsub -lq%d"%i if deps[i][1] and "soname" in deps[i][1][0] else "" for i in top)} {rp} -Wl,-rpath-link,.:sub || echo badmain']
    pre=R.random()
    env=[]
    if R.random()<.3:env.append('LD_LIBRARY_PATH='+R.choice(['.','sub','sub:.','/nope:.:']))
    if R.random()<.2:env.append('LD_PRELOAD='+R.choice([f'./{P(R.randrange(N))}',f'libq{R.randrange(N)}.so']))
    if R.random()<.15:env.append('LD_BIND_NOW=1')
    open(f'{d}/mk.sh','w').write('cd $(dirname $0)\n'+'\n'.join(mk+st)+'\n')
    open(f'{d}/run.sh','w').write(f'cd $(dirname $0); {" ".join(env)} timeout 10 ./m; echo "rc $?"\n')
