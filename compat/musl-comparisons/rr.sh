#!/bin/bash
# rr.sh ROOT CMD... : run in the container inside ROOT (musl|crabc), as root of the container only
r=$1; shift
CO=/home/user/scratch/sio exec env XARGS="-v /home/user/scratch/rw:/rw --tmpfs /rw/$r/tmp:exec -v /dev/null:/rw/$r/dev/null $RARGS" /home/user/scratch/in.sh env SHIM=1 bash -c '
r=$1; shift; cd /rw/$r; for d in null zero urandom random full tty; do [ -e dev/$d ] || { touch dev/$d; }; mount --bind /dev/$d dev/$d 2>/dev/null; done; mkdir -p dev/shm dev/pts; mount -t tmpfs tmpfs dev/shm; mount --bind /dev/pts dev/pts; [ -e dev/ptmx ] || ln -s pts/ptmx dev/ptmx; ln -sfn /proc/self/fd dev/fd; mount -t proc proc proc 2>/dev/null || mount --rbind /proc proc; exec chroot /rw/$r /usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin HOME=/work LC_ALL=${RLC:-C.UTF-8} TERM=xterm ${SHIM:+LD_PRELOAD=/usr/lib/libshim.so} "$@"' _ $r "$@"
