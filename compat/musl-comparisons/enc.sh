export LANG=C.UTF-8 HOME=/work; cd /work; rm -rf te; mkdir te; cd te
t(){ n=$1; shift; echo "[$n] $(timeout 20 "$@" 2>&1 </dev/null | head -5 | cut -c1-150)"; }
printf '<?xml version="1.0" encoding="ISO-8859-1"?>\n<a>caf\351</a>\n' > a.xml
printf '<?xml version="1.0" encoding="windows-1252"?>\n<a>\200 5</a>\n' > b.xml
t xmllint sh -c 'xmllint --encode UTF-8 a.xml; xmllint --encode UTF-8 b.xml'
t php php -r 'var_dump(iconv("ISO-8859-1","UTF-8","caf\xe9"), mb_convert_encoding("caf\xe9","UTF-8","ISO-8859-1"));'
printf 'caf\351\n' > l1.txt
t vim vim -u NONE -es -c 'set encoding=utf-8 fileencodings=utf-8,latin1' -c 'e l1.txt' -c 'set fenc=utf-8' -c 'w! u8.txt' -c 'q!'
t vim2 od -c u8.txt
t nvim sh -c 'nvim -u NONE --headless -c "e l1.txt" -c "set fenc=utf-8" -c "w! n8.txt" -c "q!"; od -c n8.txt'
printf 'From a@b Thu Jan  1 00:00:00 1970\nFrom: a@b\nSubject: =?iso-8859-1?q?caf=E9?=\nContent-Type: text/plain; charset=iso-8859-1\nContent-Transfer-Encoding: 8bit\n\nna\357ve\n' > m
t mutt sh -c 'mutt -F /dev/null -R -f m -e "set crypt_use_gpgme=no" -e "set pipe_decode" -e "push \"<pipe-message>cat>out<enter>q\"" >/dev/null; cat out'
t git sh -c 'git init -q g; cd g; git config user.name x; git config user.email x@y; echo a>a; git add a; printf "caf\351" | git -c i18n.commitEncoding=ISO-8859-1 commit -q -F -; git log --format=%s'
t python python3 -c 'print(b"caf\xe9".decode("latin1"))'
t perl perl -MEncode -e 'binmode STDOUT,":utf8"; print decode("iso-8859-1","caf\xe9"),"\n"'
t ruby ruby -e 'puts "caf\xe9".force_encoding("ISO-8859-1").encode("UTF-8")'
t glib python3 -c 'import ctypes; g=ctypes.CDLL("libglib-2.0.so.0"); g.g_convert.restype=ctypes.c_char_p; print(g.g_convert(b"caf\xe9",-1,b"UTF-8",b"ISO-8859-1",None,None,None))'
t bsdtar sh -c 'python3 -c "
import zipfile
z=zipfile.ZipFile(\"c.zip\",\"w\"); i=zipfile.ZipInfo(\"x\"); z.writestr(i,\"d\"); z.close()
b=open(\"c.zip\",\"rb\").read().replace(b\"x\",b\"\\x82\"); open(\"c.zip\",\"wb\").write(b)"; bsdtar --options hdrcharset=CP850 -tf c.zip'
t gawk iconv -f latin1 -t utf-8 l1.txt
t exiv ffmpeg -hide_banner -sub_charenc latin1 -i /dev/null 
t w3m sh -c 'curl --version >/dev/null; echo "<p>caf&eacute;" | w3m -T text/html -dump 2>&1 | head -2; psql --version'
