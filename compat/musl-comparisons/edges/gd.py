import sys
for j in sys.argv[1:]:
    a=open(f'glx-musl-{j}.txt','rb').read().split(b'\n'); b=open(f'glx-crabc-{j}.txt','rb').read().split(b'\n')
    n=0;k={}
    for x,y in zip(a,b):
        if x!=y and b'CRASH' not in x:
            n+=1; t=(x.split() or [b'?'])[0]
            if k.setdefault(t,0)<6: print(x.decode()[:170]); print('   ',y.decode()[:170])
            k[t]+=1
    print(j,len(a),len(b),n,k)
