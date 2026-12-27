# cg.sh ROOT NAME CMD...: smallest container memory (MiB) that lets CMD succeed, by bisection
r=$1; n=$2; shift 2; lo=6; hi=600
while [ $((hi-lo)) -gt $((1+hi/25)) ]; do m=$(((lo+hi)/2)); if RARGS="--memory ${m}m --memory-swap ${m}m" timeout 60 bash rr.sh $r "$@" >/dev/null 2>&1; then hi=$m; else lo=$m; fi; done; echo "$n $r $hi"
