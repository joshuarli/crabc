import re,sys
def load(p,mem):
    out={};order=[];cur=None
    for l in open(p,errors='replace'):
        m=re.match(r'\d+\s+(.*)',l)
        if not m:continue
        s=m[1].rstrip()
        k=re.match(r'write\(-7, "(.*?)"(\.\.\.)?, \d+\)',s)
        if k:
            cur=k[1];n=cur;i=2
            while n in out:n=f'{cur}#{i}';i+=1
            cur=n;out[cur]=[];order.append(cur);continue
        if cur is None:continue
        if not mem and re.match(r'(mmap|munmap|mprotect|madvise|brk|mremap|<\.\.\. (mmap|munmap|mprotect|madvise))',s):continue
        s=re.sub(r'0x[0-9a-f]{6,}','PTR',s);s=re.sub(r'(tv_n?sec|tv_usec|st_atime_nsec|si_utime|si_stime|si_pid|child_tid|parent_tid|si_uid|_nsec)=\d+',r'\1=N',s)
        s=re.sub(r'\[?\b\d{2,5}\b(?= */\*)?','N',s) if re.match(r'(clone|wait|fork|vfork|\+\+\+|kill|tkill|tgkill|gettid|getpid|set_tid|exit|---|futex|rt_tgsig|<\.\.\.|strace)',s) else s
        s=re.sub(r'\b[A-Za-z0-9]{6}(ab)?(?=")','RND',s) if '/tmp/' in s else s
        out[cur].append(s)
    return out,order
a,o=load('musl/work/sc.tr',0);b,_=load('crabc/work/sc.tr',0)
n=0
for k in o:
    if a[k]!=b.get(k):
        n+=1;print('##',k[:90])
        x,y=a[k],b.get(k,[])
        import difflib
        for d in list(difflib.unified_diff(x,y,lineterm='',n=0))[2:]:
            if d[0] in'+-':print('  ',('musl  ' if d[0]=='-' else 'crabc ')+d[1:230])
print(len(o),'calls',n,'differ')
