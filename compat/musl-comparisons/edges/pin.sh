# pin.sh NAME: build rw/musl/work/NAME.c statically against the pinned musl 1.2.6, into crabc/work/NAME126
. /home/user/scratch/ckf.sh; mkdir -p .work/x86_64/tmp/pin; cp ../rw/musl/work/$1.c .work/x86_64/tmp/pin/
../in.sh bash -c "cd /workspace; eval \$(python3 -B compat/x86_64/native_arch.py x86_64); cd $W/pin; \$oracle -static -no-pie -fno-pie -O1 -w $1.c -o ${1}126" 2>&1 | tail -4; cp .work/x86_64/tmp/pin/${1}126 ../rw/crabc/work/
