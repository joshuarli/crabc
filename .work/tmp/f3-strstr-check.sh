set -eu
p=/workspace/.work/x86_64/f3-empty-final
w=$(mktemp -d "$TMPDIR/strstr-oracle.XXXXXX")
cp -a "$p" "$w/root"
src=tests/fixtures/strstr_regression_test.c
/usr/local/bin/crabc-x86_64-musl-gcc -std=c11 -D_GNU_SOURCE -fno-builtin "$src" -o "$w/oracle"
env -i "$w/oracle" > "$w/expected"
for mode in pie non-pie; do
    "$p/bin/crabc-cc-dynamic" "--dynamic-$mode" -std=c11 -D_GNU_SOURCE -fno-builtin "$src" -o "$w/root/probe-$mode"
    env -i /usr/sbin/chroot "$w/root" "/probe-$mode" > "$w/kernel-$mode"
    cmp "$w/expected" "$w/kernel-$mode"
    env -i /usr/sbin/chroot "$w/root" /lib/ld-musl-x86_64.so.1 "/probe-$mode" > "$w/direct-$mode"
    cmp "$w/expected" "$w/direct-$mode"
done
cat "$w/expected"
