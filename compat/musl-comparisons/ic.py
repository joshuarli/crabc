import ctypes
l=ctypes.CDLL(None); l.iconv_open.restype=ctypes.c_void_p; l.iconv_open.argtypes=[ctypes.c_char_p]*2
l.iconv.restype=ctypes.c_size_t; l.iconv.argtypes=[ctypes.c_void_p]+[ctypes.c_void_p]*4
names="utf8 utf-8 char wchar_t ucs2 ucs2be ucs2le utf16 utf16be utf16le ucs4 ucs4be utf32 utf32be ucs4le utf32le ascii usascii us-ascii iso646 iso646us iso-8859-1 latin1 eucjp euc-jp shiftjis sjis cp932 iso2022jp gb18030 gbk gb2312 big5 bigfive cp950 big5hkscs euckr ksc5601 ksx1001 cp949 koi8r koi8u ibm1047 cp1047 utf7 utf-7 iso-ir-100 tcvn tis620 viscii".split()+["iso-8859-%d"%i for i in range(1,17)]+["latin%d"%i for i in range(1,11)]+["cp%d"%i for i in range(1,2000)]+["windows-%d"%i for i in range(1250,1259)]
import hashlib
for n in dict.fromkeys(names):
    r=[]
    for a,b in ((b"UTF-8",n.encode()),(n.encode(),b"UTF-8")):
        c=l.iconv_open(a,b)
        if c is None or c==ctypes.c_void_p(-1).value: r.append('-'); continue
        src=b''.join(bytes([i]) for i in range(1,256)) if a==b"UTF-8" else ''.join(chr(i) for i in list(range(1,0x3000))+list(range(0x4e00,0x5200))+list(range(0xff00,0xffff))).encode()
        out=b''; h=hashlib.md5()
        # char by char
        i=0; step=[src[j:j+1] for j in range(len(src))] if a==b"UTF-8" else [c_.encode() for c_ in src.decode()]
        for s_ in step:
            ib=ctypes.create_string_buffer(s_,len(s_)+1); ip=ctypes.c_char_p(ctypes.addressof(ib)); il=ctypes.c_size_t(len(s_)); ob=ctypes.create_string_buffer(16); op=ctypes.c_void_p(ctypes.addressof(ob)); ol=ctypes.c_size_t(16)
            x=l.iconv(c,ctypes.byref(ip),ctypes.byref(il),ctypes.byref(op),ctypes.byref(ol)); h.update(b"%d %d %s|"%(x if x<2**63 else x-2**64,il.value,ob.raw[:16-ol.value]))
        r.append(h.hexdigest()[:8])
    if r!=['-','-']: print(n,*r)
