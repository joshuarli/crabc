set -eu
p=/workspace/.work/x86_64/f3-format-product
w=$(mktemp -d "$TMPDIR/printf-matrix.XXXXXX")
cp -a "$p" "$w/root"
/usr/local/bin/crabc-x86_64-musl-gcc -std=c11 -pthread -fno-builtin -I/workspace/include compat/x86_64/owned_static_printf_probe.c -o "$w/oracle"
env -i "$w/oracle" --matrix > "$w/matrix.expected"
env -i "$w/oracle" "$w/output" > "$w/expected"
for mode in pie non-pie; do
    "$p/bin/crabc-cc-dynamic" "--dynamic-$mode" -std=c11 -fno-builtin compat/x86_64/owned_static_printf_probe.c -o "$w/root/probe-$mode"
    for entry in kernel direct; do
        if [ "$entry" = direct ]; then
            set -- /lib/ld-musl-x86_64.so.1 "/probe-$mode"
        else
            set -- "/probe-$mode"
        fi
        env -i /usr/sbin/chroot "$w/root" "$@" --matrix > "$w/matrix.$mode.$entry"
        cmp "$w/matrix.expected" "$w/matrix.$mode.$entry"
        env -i /usr/sbin/chroot "$w/root" "$@" /output > "$w/status.$mode.$entry"
        cmp "$w/expected" "$w/status.$mode.$entry"
        cmp "$w/output" "$w/root/output"
    done
done
wc -c "$w/matrix.expected"
