// legacy formatting interfaces.
//
// fmtmsg follows musl's POSIX/XSI implementation, including MSGVERB's
// component selection and the separate console and fd 2 output routes.

const CABI_MM_PRINT: c_int = 256;
const CABI_MM_CONSOLE: c_int = 512;
const CABI_MM_NOTOK: c_int = -1;
const CABI_MM_NOMSG: c_int = 1;
const CABI_MM_NOCON: c_int = 4;

const CABI_MM_HALT: c_int = 1;
const CABI_MM_ERROR: c_int = 2;
const CABI_MM_WARNING: c_int = 3;
const CABI_MM_INFO: c_int = 4;

unsafe fn cabi_fmtmsg_component_mismatch(
    wanted: *const u8,
    actual: *const u8,
) -> bool {
    let mut i = 0usize;
    while *wanted.add(i) != 0 && *actual.add(i) != 0 && *actual.add(i) == *wanted.add(i) {
        i += 1;
    }
    *wanted.add(i) != 0 || (*actual.add(i) != 0 && *actual.add(i) != b':')
}

unsafe fn cabi_fmtmsg_verb_mask() -> c_int {
    static COMPONENTS: [&[u8]; 5] = [
        b"label\0",
        b"severity\0",
        b"text\0",
        b"action\0",
        b"tag\0",
    ];

    let mut verb = 0;
    let mut current = getenv(b"MSGVERB\0".as_ptr() as *const c_char);
    while !current.is_null() && *current != 0 {
        let mut component = 0usize;
        while component < COMPONENTS.len()
            && cabi_fmtmsg_component_mismatch(
                COMPONENTS[component].as_ptr(),
                current as *const u8,
            )
        {
            component += 1;
        }
        if component == COMPONENTS.len() {
            // musl treats an unrecognized component as a request for all
            // components, rather than discarding the complete message.
            return 0xff;
        }
        verb |= 1 << component;
        let colon = strchr(current as *const u8, b':' as c_int);
        current = if colon.is_null() {
            null_mut()
        } else {
            colon.add(1) as *mut c_char
        };
    }
    if verb == 0 { 0xff } else { verb }
}

// Keep fmtmsg's failure result meaningful even though the existing dprintf
// implementation is intentionally a count-only formatter.  POSIX requires
// MM_NOMSG/MM_NOCON to reflect a failed write, so this small piece writer
// retries short writes and reports the first write error to the caller.
unsafe fn cabi_fmtmsg_write(
    fd: c_int,
    pieces: [*const c_char; 9],
) -> c_int {
    for piece in pieces {
        let length = strlen(piece);
        let mut offset = 0usize;
        while offset < length {
            let written = write(
                fd,
                piece.add(offset) as *const c_void,
                length - offset,
            );
            if written <= 0 {
                return -1;
            }
            offset += written as usize;
        }
    }
    1
}

#[no_mangle]
pub unsafe extern "C" fn fmtmsg(
    classification: c_long,
    label: *const c_char,
    severity: c_int,
    text: *const c_char,
    action: *const c_char,
    tag: *const c_char,
) -> c_int {
    let mut result = 0;
    let severity_text = match severity {
        CABI_MM_HALT => b"HALT: \0".as_ptr() as *const c_char,
        CABI_MM_ERROR => b"ERROR: \0".as_ptr() as *const c_char,
        CABI_MM_WARNING => b"WARNING: \0".as_ptr() as *const c_char,
        CABI_MM_INFO => b"INFO: \0".as_ptr() as *const c_char,
        _ => b"\0".as_ptr() as *const c_char,
    } as *const c_char;

    if classification & CABI_MM_CONSOLE as c_long != 0 {
        let console_fd = open(b"/dev/console\0".as_ptr() as *const c_char, O_WRONLY, 0);
        if console_fd < 0 {
            result = CABI_MM_NOCON;
        } else {
            let written = cabi_fmtmsg_write(
                console_fd,
                [
                    if label.is_null() { b"\0".as_ptr() as *const c_char } else { label },
                    if label.is_null() { b"\0".as_ptr() as *const c_char } else { b": \0".as_ptr() as *const c_char },
                    if severity != 0 { severity_text } else { b"\0".as_ptr() as *const c_char },
                    if text.is_null() { b"\0".as_ptr() as *const c_char } else { text },
                    if action.is_null() { b"\0".as_ptr() as *const c_char } else { b"\nTO FIX: \0".as_ptr() as *const c_char },
                    if action.is_null() { b"\0".as_ptr() as *const c_char } else { action },
                    if action.is_null() { b"\0".as_ptr() as *const c_char } else { b" \0".as_ptr() as *const c_char },
                    if tag.is_null() { b"\0".as_ptr() as *const c_char } else { tag },
                    b"\n\0".as_ptr() as *const c_char,
                ],
            );
            if written < 1 {
                result = CABI_MM_NOCON;
            }
            let _ = close(console_fd);
        }
    }

    if classification & CABI_MM_PRINT as c_long != 0 {
        let verb = cabi_fmtmsg_verb_mask();
        let written = cabi_fmtmsg_write(
            2,
            [
                if verb & 1 != 0 && !label.is_null() { label } else { b"\0".as_ptr() as *const c_char },
                if verb & 1 != 0 && !label.is_null() { b": \0".as_ptr() as *const c_char } else { b"\0".as_ptr() as *const c_char },
                if verb & 2 != 0 && severity != 0 { severity_text } else { b"\0".as_ptr() as *const c_char },
                if verb & 4 != 0 && !text.is_null() { text } else { b"\0".as_ptr() as *const c_char },
                if verb & 8 != 0 && !action.is_null() { b"\nTO FIX: \0".as_ptr() as *const c_char } else { b"\0".as_ptr() as *const c_char },
                if verb & 8 != 0 && !action.is_null() { action } else { b"\0".as_ptr() as *const c_char },
                if verb & 8 != 0 && !action.is_null() { b" \0".as_ptr() as *const c_char } else { b"\0".as_ptr() as *const c_char },
                if verb & 16 != 0 && !tag.is_null() { tag } else { b"\0".as_ptr() as *const c_char },
                b"\n\0".as_ptr() as *const c_char,
            ],
        );
        if written < 1 {
            result |= CABI_MM_NOMSG;
        }
    }

    if result == (CABI_MM_NOCON | CABI_MM_NOMSG) {
        CABI_MM_NOTOK
    } else {
        result
    }
}
