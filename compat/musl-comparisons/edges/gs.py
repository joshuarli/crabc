import sys,collections
for j in sys.argv[1:]:
    a=open(f'sfz-musl-{j}.txt','rb').read().split(b'\n'); b=open(f'sfz-crabc-{j}.txt','rb').read().split(b'\n')
    n=0;k=collections.Counter()
    for x,y in zip(a,b):
        if x!=y:
            n+=1; xs=x.split(b' ');ys=y.split(b' ')
            i=next((i for i,(p,q) in enumerate(zip(xs,ys)) if p!=q),-1)
            key=(xs[0],xs[i].split(b':')[0][:3],ys[i][-4:],xs[i][-4:]);k[key]+=1
            if k[key]<=1 and len(k)<9: print(b' '.join(xs[:4]+[b'...']+xs[max(4,i-4):i+2]).decode(),' ## ',b' '.join(ys[i:i+2]).decode())
    print(j,len(a),len(b),n,k.most_common(8))
