set -eu
w=$(mktemp -d "$TMPDIR/tsd-fork.XXXXXX")
src=compat/x86_64/libc_pthread_atfork_probe.c
/usr/local/bin/crabc-x86_64-musl-gcc -pthread -std=c11 -D_GNU_SOURCE -fno-builtin "$src" -o "$w/oracle"
env -i "$w/oracle" > "$w/expected"
for mode in static static-pie; do
    .work/x86_64/f3-tsd-static/bin/crabc-cc "-$mode" -pthread -std=c11 -D_GNU_SOURCE -fno-builtin "$src" -o "$w/$mode"
    env -i "$w/$mode" > "$w/$mode.stdout"
    cmp "$w/expected" "$w/$mode.stdout"
done
cat "$w/expected"
