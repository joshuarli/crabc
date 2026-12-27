//! Allocation-free owned netdb backends, translated from musl 1.2.6
//! `src/network/{lookup_name,lookup_ipliteral,lookup_serv,resolvconf}.c`.
//! Fixed release commit `9fa28ece75d8a2191de7c5bb53bed224c5947417`, MIT;
//! archive/license provenance is recorded in `compat/upstreams.toml`.
//! Conventional files use the owned stack FILE adapter. DNS framing and
//! bounded transport remain in crabc-core; there is no libc resolver-state
//! cache and these helpers never mutate h_errno. Source destination policy
//! remains scalar. Selected x86 C calls use the private one/two-request
//! `owned_resolver_batch`, whose pinned cleanup cells retire UDP and TCP
//! descriptors and whose cancellation points retain musl MASKED-to-DISABLE
//! and final-errno behavior. Its source-shaped total retry clock is confined
//! to this C ABI boundary; native Rust callers retain the strict core exchange
//! contract. The remaining resolver-family boundary is unqualified resolver
//! behavior outside this selected batch; this module does not claim family
//! closure. The native C lookup path has its own ordered answer callback below: it follows musl's
//! `__dns_parse` and `dns_parse_callback` stop boundary without changing the
//! shared `DnsResponse` or transport contract.
use core::{ffi::{c_char, c_int}, ptr};
use super::{c_status, errno, inet_address, integer_parse, interface_discovery,
    locale_multibyte, pthread_cancel, raw_syscall, stdio_standard};
use crabc_core::resolver::{self, ExchangeConfig, ExchangeError, NameServer, DnsResponse};
use crabc_core::time::KernelTimespec;

pub(super) const MAX_ADDRS: usize = 48;
pub(super) const V4_PREFIX: [u8; 12] = [0,0,0,0,0,0,0,0,0,0,255,255];
#[derive(Clone, Copy)]
pub(super) struct Address { pub family: c_int, pub scope: u32, pub bytes: [u8;16], key: i32 }
impl Address { pub const fn for_family(family: c_int) -> Self { Self { family, ..Self::EMPTY } } pub const EMPTY: Self = Self { family: 0, scope: 0, bytes: [0;16], key: 0 }; }
#[derive(Clone, Copy)]
pub(super) struct Service { pub port: u16, pub protocol: u8, pub socktype: u8 }
impl Service { pub const EMPTY: Self = Self { port: 0, protocol: 0, socktype: 0 }; }

pub(super) unsafe fn bytes<'a>(p: *const c_char) -> &'a [u8] {
    unsafe { core::ffi::CStr::from_ptr(p).to_bytes() }
}
pub(super) fn whitespace(c: u8) -> bool { c == b' ' || c.wrapping_sub(b'\t') < 5 }
pub(super) fn line_bytes(line: &[u8]) -> &[u8] { &line[..line.iter().position(|&c| c == 0).unwrap_or(line.len())] }
fn strip_comment(line: &mut [u8]) {
    if let Some(i) = line.iter().position(|&c| c == 0 || c == b'#') {
        if line[i] == 0 { return; }
        line[i] = b'\n'; if i+1 < line.len() { line[i+1] = 0; }
    }
}
fn valid_hostname(name: &[u8]) -> bool {
    if name.is_empty() || name.len() >= 255 { return false; }
    let mut value = [0u8;256]; value[..name.len()].copy_from_slice(name);
    (unsafe { locale_multibyte::mbstowcs(ptr::null_mut(), value.as_ptr().cast(), 0) != usize::MAX })
        && name.iter().all(|c| *c >= 128 || *c == b'.' || *c == b'-' || c.is_ascii_alphanumeric())
}
pub(super) fn copy_name(output: &mut [u8;256], name: &[u8]) {
    output[..name.len()].copy_from_slice(name); output[name.len()] = 0;
}
pub(super) fn linklocal(a: &[u8;16]) -> bool {
    a[0] == 0xfe && a[1] & 0xc0 == 0x80 || a[0] == 0xff && a[1] & 15 == 2
}

pub(super) unsafe fn numeric(out: &mut Address, name: *const c_char, family: c_int) -> c_int {
    let mut a = [0u8;16];
    if unsafe { inet_address::__inet_aton(name, a.as_mut_ptr().cast()) } > 0 {
        if family == 10 { return -5; }
        *out = Address { family: 2, bytes: a, ..Address::EMPTY }; return 1;
    }
    let text = unsafe { bytes(name) };
    let percent = text.iter().position(|&c| c == b'%');
    let mut temp = [0u8;64];
    let numeric_name = match percent {
        Some(p) if p < 64 => { temp[..p].copy_from_slice(&text[..p]); temp.as_ptr().cast() }
        _ => name,
    };
    if unsafe { inet_address::inet_pton(10, numeric_name, a.as_mut_ptr().cast()) } <= 0 { return 0; }
    if family == 2 { return -5; }
    let mut scope = 0u64;
    if let Some(p) = percent {
        let suffix = unsafe { name.add(p+1) };
        let mut end = unsafe { suffix.sub(1) } as *mut c_char;
        if text.get(p+1).is_some_and(u8::is_ascii_digit) {
            scope = unsafe { integer_parse::strtoull(suffix, &mut end, 10) };
        }
        if unsafe { *end } != 0 {
            if !linklocal(&a) { return -2; }
            scope = unsafe { interface_discovery::if_nametoindex(suffix) } as u64;
            if scope == 0 { return -2; }
        }
        if scope > u32::MAX as u64 { return -2; }
    }
    *out = Address { family: 10, scope: scope as u32, bytes: a, key: 0 }; 1
}

unsafe fn hosts(out: &mut [Address;MAX_ADDRS], canon: &mut [u8;256], name: &[u8], family: c_int) -> c_int {
    let mut count = 0; let mut bad_family = 0; let mut have_canon = false;
    let result = unsafe { stdio_standard::with_readonly_file(c"/etc/hosts".as_ptr(), 1024, |file| {
        let mut line = [0u8;512];
        while !stdio_standard::fgets(line.as_mut_ptr().cast(), 512, file).is_null() && count < MAX_ADDRS {
            strip_comment(&mut line);
            let data = line_bytes(&line);
            if !(1..data.len()).any(|p| whitespace(data[p-1])
                && data[p..].starts_with(name) && data.get(p+name.len()).is_some_and(|&c| whitespace(c))) { continue; }
            let end = data.iter().position(|&c| whitespace(c)).unwrap_or(data.len());
            line[end] = 0;
            match numeric(&mut out[count], line.as_ptr().cast(), family) {
                1 => count += 1, 0 => continue, _ => bad_family = -5,
            }
            if have_canon { continue; }
            let start = end+1;
            let rest = line_bytes(&line[start..]);
            let rest = &rest[rest.iter().position(|&c| !whitespace(c)).unwrap_or(rest.len())..];
            let canonical = &rest[..rest.iter().position(|&c| whitespace(c)).unwrap_or(rest.len())];
            if valid_hostname(canonical) { copy_name(canon, canonical); have_canon = true; }
        }
    }) };
    match result { Err(2|20|13) => 0, Err(_) => -11, Ok(()) if count > 0 => count as c_int, _ => bad_family }
}

pub(super) unsafe fn services(out: &mut [Service;2], name: *const c_char, mut proto: c_int, socktype: c_int, flags: c_int) -> c_int {
    match socktype {
        1 => { if proto == 0 { proto = 6; } if proto != 6 { return -8; } }
        2 => { if proto == 0 { proto = 17; } if proto != 17 { return -8; } }
        0 => (),
        _ => { if !name.is_null() { return -8; } out[0] = Service { port: 0, protocol: proto as u8, socktype: socktype as u8 }; return 1; }
    }
    let mut end = c"".as_ptr() as *mut c_char;
    let port = if name.is_null() { 0 } else {
        if unsafe { *name } == 0 { return -8; }
        unsafe { integer_parse::strtoul(name, &mut end, 10) }
    };
    let mut count = 0;
    if unsafe { *end } == 0 {
        if port > 65535 { return -8; }
        if proto != 17 { out[count] = Service { port: port as u16, protocol: 6, socktype: 1 }; count += 1; }
        if proto != 6 { out[count] = Service { port: port as u16, protocol: 17, socktype: 2 }; count += 1; }
        return count as c_int;
    }
    if flags & 0x400 != 0 { return -2; }
    let requested = unsafe { bytes(name) };
    let result = unsafe { stdio_standard::with_readonly_file(c"/etc/services".as_ptr(), 1024, |file| {
        let mut line = [0u8;128];
        while !stdio_standard::fgets(line.as_mut_ptr().cast(), 128, file).is_null() && count < 2 {
            strip_comment(&mut line);
            let data = line_bytes(&line);
            if !(0..data.len()).any(|p| (p == 0 || whitespace(data[p-1]))
                && data[p..].starts_with(requested)
                && data.get(p+requested.len()).is_none_or(|&c| whitespace(c))) { continue; }
            let p = data.iter().position(|&c| whitespace(c)).unwrap_or(data.len());
            let start = line.as_ptr().add(p).cast();
            let mut end = ptr::null_mut();
            let port = integer_parse::strtoul(start, &mut end, 10);
            if port > 65535 || end.cast_const() == start { continue; }
            let suffix = bytes(end);
            if suffix.starts_with(b"/udp") && proto != 6 { out[count] = Service { port: port as u16, protocol: 17, socktype: 2 }; count += 1; }
            if suffix.starts_with(b"/tcp") && proto != 17 { out[count] = Service { port: port as u16, protocol: 6, socktype: 1 }; count += 1; }
        }
    }) };
    match result { Err(2|20|13) => -8, Err(_) => -11, _ if count > 0 => count as c_int, _ => -8 }
}

pub(super) struct Config { pub exchange: ExchangeConfig, search: [u8;256], ndots: usize }
pub(super) unsafe fn configuration() -> Result<Config,c_int> {
    let mut conf = Config { exchange: ExchangeConfig::single(NameServer::ipv4([127,0,0,1]), 5000), search: [0;256], ndots: 1 };
    conf.exchange.attempts = 2;
    let mut count = 0;
    let result = unsafe { stdio_standard::with_readonly_file(c"/etc/resolv.conf".as_ptr(), 248, |file| {
        let mut line = [0u8;256];
        while !stdio_standard::fgets(line.as_mut_ptr().cast(), 256, file).is_null() {
            let data = line_bytes(&line);
            if !data.contains(&b'\n') && stdio_standard::feof(file) == 0 {
                loop { let c = stdio_standard::fgetc(file); if c == -1 || c == 10 { break; } }
                continue;
            }
            if data.starts_with(b"options") && data.get(7).is_some_and(|&c| whitespace(c)) {
                for (key, cap) in [(b"ndots:".as_slice(),15), (b"attempts:".as_slice(),10), (b"timeout:".as_slice(),60)] {
                    if let Some(p) = data.windows(key.len()).position(|window| window[0] == key[0] && window == key) {
                        let p = p+key.len();
                        if !data.get(p).is_some_and(|c| c.is_ascii_digit() || key == b"timeout:" && *c == b'.') { continue; }
                        let start = line.as_ptr().add(p).cast(); let mut end = ptr::null_mut();
                        let value = integer_parse::strtoul(start, &mut end, 10).min(cap);
                        if end.cast_const() != start {
                            match key { b"ndots:" => conf.ndots = value as usize, b"attempts:" => conf.exchange.attempts = value as u8, _ => conf.exchange.timeout_ms = value as u32 * 1000 }
                        }
                    }
                }
            } else if data.starts_with(b"nameserver") && data.get(10).is_some_and(|&c| whitespace(c)) {
                if count >= 3 { continue; }
                let start = (11..data.len()).find(|&i| !whitespace(data[i])).unwrap_or(data.len());
                let end = (start..data.len()).find(|&i| whitespace(data[i])).unwrap_or(data.len());
                line[end] = 0;
                let mut address = Address::EMPTY;
                if numeric(&mut address, line.as_ptr().add(start).cast(), 0) > 0 {
                    conf.exchange.nameservers[count] = NameServer { family: address.family as u16, address: address.bytes, port: 53, scope_id: address.scope }; count += 1;
                }
            } else if (data.starts_with(b"search") || data.starts_with(b"domain")) && data.get(6).is_some_and(|&c| whitespace(c)) {
                let start = (7..data.len()).find(|&i| !whitespace(data[i])).unwrap_or(data.len());
                copy_name(&mut conf.search, &data[start..]);
            }
        }
    }) };
    if let Err(error) = result { if !matches!(error, 2|20|13) { return Err(-1); } }
    conf.exchange.nameserver_count = count.max(1);
    Ok(conf)
}

pub(super) fn initial_query_id() -> u16 {
    const CLOCK_REALTIME: c_int = 0;
    let mut time = KernelTimespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: time is a writable Linux timespec for the duration of the clock read.
    unsafe { super::clock_gettime::__clock_gettime(CLOCK_REALTIME, ptr::from_mut(&mut time).cast()) };
    (time.tv_nsec + time.tv_nsec / 65536) as u16
}

pub(super) unsafe fn query(config: &Config, name: &[u8], kind: u16, answer: &mut [u8]) -> Result<(usize,u16), c_int> {
    let id = initial_query_id();
    let mut wire = [0u8;280];
    let length = resolver::encode_query(name, kind, id, &mut wire).map_err(|_| 0)?;
    let request = super::owned_resolver_batch::BatchRequest::new(&wire[..length], id, answer);
    let batch_config = super::owned_resolver_batch::CResolverBatchConfig::from_c_resolver(&config.exchange);
    let outcome = unsafe { super::owned_resolver_batch::exchange(&batch_config, super::owned_resolver_batch::BatchRequests::one(request)) };
    let result = match outcome.result {
        Ok(reply) if reply.stored_length(0).is_some_and(|length| length != 0) => Ok((reply.stored_length(0).unwrap(),id)),
        Ok(_) => Err(-3),
        Err(ExchangeError::Setup(error)) => { unsafe { errno::set_errno(error.raw()) }; Err(-11) }
        Err(ExchangeError::Transport(_)) => Err(-3),
    };
    if let Some(error) = outcome.last_errno { unsafe { errno::set_errno(error); } }
    result
}

unsafe fn dns(out: &mut [Address;MAX_ADDRS], canon: &mut [u8;256], name: &[u8], family: c_int, conf: &Config) -> c_int {
    let mut replies = [[0u8;4800];2]; let mut lengths = [0;2]; let mut ids = [0;2]; let mut kinds = [0;2]; let mut wires = [[0u8;280];2]; let mut wire_lengths = [0;2]; let mut nq = 0;
    let initial_id = initial_query_id();
    for (excluded, kind) in [(10,1), (2,28)] {
        if family == excluded { continue; }
        kinds[nq] = kind;
        let id = initial_id.wrapping_add(nq as u16);
        let length = match resolver::encode_query(name, kind, id, &mut wires[nq]) { Ok(length) => length, Err(_) => return 0 };
        ids[nq] = id; wire_lengths[nq] = length;
        nq += 1;
    }
    let batch_config = super::owned_resolver_batch::CResolverBatchConfig::from_c_resolver(&conf.exchange);
    let outcome = if nq == 1 {
        let request = super::owned_resolver_batch::BatchRequest::new(&wires[0][..wire_lengths[0]], ids[0], &mut replies[0]);
        unsafe { super::owned_resolver_batch::exchange(&batch_config, super::owned_resolver_batch::BatchRequests::one(request)) }
    } else {
        let (first, second) = replies.split_at_mut(1);
        let requests = super::owned_resolver_batch::BatchRequests::two(
            super::owned_resolver_batch::BatchRequest::new(&wires[0][..wire_lengths[0]], ids[0], &mut first[0]),
            super::owned_resolver_batch::BatchRequest::new(&wires[1][..wire_lengths[1]], ids[1], &mut second[0]),
        );
        unsafe { super::owned_resolver_batch::exchange(&batch_config, requests) }
    };
    match outcome.result {
        Ok(receipt) => for index in 0..nq { lengths[index] = receipt.stored_length(index).unwrap_or(0); },
        Err(ExchangeError::Setup(error)) => { unsafe { errno::set_errno(error.raw()) }; return -11; }
        Err(ExchangeError::Transport(_)) => return -3,
    }
    if let Some(error) = outcome.last_errno { unsafe { errno::set_errno(error); } }
    // musl inspects A before AAAA after collecting both outcomes. An earlier
    // NXDOMAIN therefore wins over a later timeout and permits search to
    // continue; the opposite order retains TRY_AGAIN.
    for i in 0..nq {
        if lengths[i] < 4 { return -3; }
        match replies[i][3] & 15 { 0 => (), 2 => return -3, 3 => return 0, _ => return -4 }
    }
    let mut count = 0;
    for i in (0..nq).rev() {
        let packet = &replies[i][..lengths[i]];
        if DnsResponse::parse(packet, name, kinds[i], ids[i]).is_ok() {
            source_ordered_answers(packet, kinds[i], out, &mut count, canon);
        }
    }
    if count > 0 { count as c_int } else { -5 }
}

/// Process one response in the exact source callback order.
///
/// This is the bounded x86 C-ABI translation of musl 1.2.6 release commit
/// `9fa28ece75d8a2191de7c5bb53bed224c5947417` (MIT):
/// `src/network/dns_parse.c::__dns_parse` walks questions then answer RRs;
/// `src/network/lookup_name.c::dns_parse_callback` handles CNAME before the
/// address cap and selected A/AAAA length check.  A bad selected address
/// length stops this scan after already completed callbacks, so later CNAMEs
/// cannot overwrite the retained canonical name. `DnsResponse::parse` above
/// keeps the existing shared response/question gate. The x86-owned transport
/// may pass a late physically incomplete RR after that gate, so this loop
/// returns with its completed callback prefix intact exactly at the source
/// `__dns_parse` boundary.
fn source_ordered_answers(
    packet: &[u8], selected_type: u16, out: &mut [Address; MAX_ADDRS],
    count: &mut usize, canon: &mut [u8; 256],
) {
    if packet.len() < 12 || packet[3] & 15 != 0 { return; }
    let end = packet.len();
    let mut cursor = 12usize;
    let mut questions = u16::from_be_bytes([packet[4], packet[5]]);
    let mut answers = u16::from_be_bytes([packet[6], packet[7]]);
    while questions != 0 {
        while cursor < end && packet[cursor].wrapping_sub(1) < 127 { cursor += 1; }
        if cursor > end - 6 { return; }
        cursor += 5 + usize::from(packet[cursor] != 0);
        questions -= 1;
    }
    while answers != 0 {
        while cursor < end && packet[cursor].wrapping_sub(1) < 127 { cursor += 1; }
        if cursor > end - 12 { return; }
        cursor += 1 + usize::from(packet[cursor] != 0);
        let length = u16::from_be_bytes([packet[cursor + 8], packet[cursor + 9]]) as usize;
        if length + 10 > end - cursor { return; }
        let rrtype = packet[cursor + 1];
        let data = cursor + 10;
        if rrtype == 5 {
            let mut cname = [0u8; 256];
            let expanded = unsafe { super::dn_expand::__dn_expand(
                packet.as_ptr(), packet.as_ptr().wrapping_add(end),
                packet.as_ptr().wrapping_add(data), cname.as_mut_ptr().cast(), cname.len() as c_int,
            ) };
            let name = line_bytes(&cname);
            if expanded > 0 && valid_hostname(name) { copy_name(canon, name); }
        } else if *count < MAX_ADDRS && rrtype as u16 == selected_type {
            let expected = if selected_type == 1 { 4 } else { 16 };
            if length != expected { return; }
            let mut address = Address::for_family(if selected_type == 1 { 2 } else { 10 });
            address.bytes[..length].copy_from_slice(&packet[data..data + length]);
            out[*count] = address;
            *count += 1;
        }
        cursor += 10 + length;
        answers -= 1;
    }
}

/// Process PTR responses in the exact source callback order.
///
/// musl's `getnameinfo.c::ptr_cb` overwrites the output for every completed
/// PTR answer, and clears it when `__dn_expand` fails. `__dns_parse` stops on
/// a physically incomplete late answer after the preceding callbacks, so this
/// scan returns without changing the retained output at that boundary.
pub(super) fn source_ordered_ptr(packet: &[u8], output: &mut [u8; 256]) {
    if packet.len() < 12 || packet[3] & 15 != 0 { return; }
    let end = packet.len();
    let mut cursor = 12usize;
    let mut questions = u16::from_be_bytes([packet[4], packet[5]]);
    let mut answers = u16::from_be_bytes([packet[6], packet[7]]);
    while questions != 0 {
        while cursor < end && packet[cursor].wrapping_sub(1) < 127 { cursor += 1; }
        if cursor > end - 6 { return; }
        cursor += 5 + usize::from(packet[cursor] != 0);
        questions -= 1;
    }
    while answers != 0 {
        while cursor < end && packet[cursor].wrapping_sub(1) < 127 { cursor += 1; }
        if cursor > end - 12 { return; }
        cursor += 1 + usize::from(packet[cursor] != 0);
        let length = u16::from_be_bytes([packet[cursor + 8], packet[cursor + 9]]) as usize;
        if length + 10 > end - cursor { return; }
        if packet[cursor + 1] == 12 {
            let data = cursor + 10;
            let expanded = unsafe { super::dn_expand::__dn_expand(
                packet.as_ptr(), packet.as_ptr().wrapping_add(end),
                packet.as_ptr().wrapping_add(data), output.as_mut_ptr().cast(), output.len() as c_int,
            ) };
            if expanded <= 0 { output[0] = 0; }
        }
        cursor += 10 + length;
        answers -= 1;
    }
}

unsafe fn dns_search(out: &mut [Address;MAX_ADDRS], canon: &mut [u8;256], name: &[u8], family: c_int) -> c_int {
    let conf = match unsafe { configuration() } { Ok(c) => c, Err(e) => return e };
    let mut length = name.len();
    let search = name.iter().filter(|&&c| c == b'.').count() < conf.ndots && name.last() != Some(&b'.');
    if name.last() == Some(&b'.') { length -= 1; }
    if length == 0 || name[length-1] == b'.' { return -2; }
    copy_name(canon, &name[..length]);
    if search {
        for suffix in line_bytes(&conf.search).split(|&c| whitespace(c)).filter(|s| !s.is_empty()) {
            if suffix.len() >= 255-length { continue; }
            canon[length] = b'.'; canon[length+1..length+1+suffix.len()].copy_from_slice(suffix); canon[length+1+suffix.len()] = 0;
            let request = *canon;
            let count = unsafe { dns(out, canon, line_bytes(&request), family, &conf) };
            if count != 0 { return count; }
        }
    }
    canon[length] = 0;
    unsafe { dns(out, canon, name, family, &conf) }
}

fn mapped(address: &Address) -> [u8;16] {
    if address.family == 10 { address.bytes } else {
        let mut result = [0u8;16]; result[..12].copy_from_slice(&V4_PREFIX); result[12..].copy_from_slice(&address.bytes[..4]); result
    }
}
fn policy(a: &[u8;16]) -> (i32,i32) {
    if *a == [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1] { (50,0) }
    else if a[..12] == V4_PREFIX { (35,4) }
    else if a[..2] == [0x20,2] { (30,2) }
    else if a[..4] == [0x20,1,0,0] { (5,5) }
    else if a[0] & 0xfe == 0xfc { (3,13) }
    else { (40,1) }
}
fn scope(a: &[u8;16]) -> i32 {
    if a[0] == 255 { (a[1]&15) as i32 }
    else if a[0] == 0xfe && a[1]&0xc0 == 0x80 || *a == [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1] { 2 }
    else if a[0] == 0xfe && a[1]&0xc0 == 0xc0 { 5 } else { 14 }
}
/// Initialized Linux sockaddr bytes, reused by source selection and netdb ABI.
pub(super) fn sockaddr(a: &Address, port: u16) -> ([u8;28],u32) {
    let mut s = [0u8;28]; s[..2].copy_from_slice(&(a.family as u16).to_ne_bytes()); s[2..4].copy_from_slice(&port.to_be_bytes());
    if a.family == 2 { s[4..8].copy_from_slice(&a.bytes[..4]); (s,16) }
    else { s[8..24].copy_from_slice(&a.bytes); s[24..28].copy_from_slice(&a.scope.to_ne_bytes()); (s,28) }
}
unsafe fn sort_addresses(addresses: &mut [Address]) {
    let mut cancel = 0;
    unsafe { pthread_cancel::pthread_setcancelstate(1, &mut cancel); }
    for (i, a) in addresses.iter_mut().enumerate() {
        let destination = mapped(a); let (precedence,label) = policy(&destination); let dscope = scope(&destination);
        let mut key = 0; let mut prefix = 0;
        let (destination_sa, length) = sockaddr(a,65535); let mut source_sa = [0u8;28]; let mut source_length = length;
        let fd = unsafe { c_status(raw_syscall::syscall3(raw_syscall::SYS_SOCKET, a.family as i64, 2|0x80000, 17)) };
        if fd >= 0 {
            if unsafe { c_status(raw_syscall::syscall3(raw_syscall::SYS_CONNECT, fd as i64, destination_sa.as_ptr() as i64, length as i64)) } == 0 {
                key |= 0x40000000;
                if unsafe { c_status(raw_syscall::syscall3(raw_syscall::SYS_GETSOCKNAME, fd as i64, source_sa.as_mut_ptr() as i64, &mut source_length as *mut u32 as i64)) } == 0 {
                    let mut source = [0u8;16];
                    if a.family == 2 { source[..12].copy_from_slice(&V4_PREFIX); source[12..].copy_from_slice(&source_sa[4..8]); }
                    else { source.copy_from_slice(&source_sa[8..24]); }
                    if dscope == scope(&source) { key |= 0x20000000; }
                    if label == policy(&source).1 { key |= 0x10000000; }
                    for bit in 0..128 { if (source[bit/8] ^ destination[bit/8]) & (128 >> (bit%8)) != 0 { break; } prefix += 1; }
                }
            }
            unsafe { c_status(raw_syscall::syscall1(raw_syscall::SYS_CLOSE, fd as i64)); }
        }
        a.key = key | precedence<<20 | (15-dscope)<<16 | prefix<<8 | (MAX_ADDRS-i) as i32;
    }
    addresses.sort_unstable_by(|a,b| b.key.cmp(&a.key));
    unsafe { pthread_cancel::pthread_setcancelstate(cancel, ptr::null_mut()); }
}

pub(super) unsafe fn names(out: &mut [Address;MAX_ADDRS], canon: &mut [u8;256], name: *const c_char, mut family: c_int, mut flags: c_int) -> c_int {
    canon[0] = 0;
    let text = if name.is_null() { &[][..] } else {
        let mut length = 0;
        while length < 255 && unsafe { *name.add(length) } != 0 { length += 1; }
        if length == 0 || length >= 255 { return -2; }
        let value = unsafe { core::slice::from_raw_parts(name.cast::<u8>(), length) }; copy_name(canon, value); value
    };
    if flags & 8 != 0 { if family == 10 { family = 0; } else { flags &= !8; } }
    let mut count = 0;
    if name.is_null() {
        for af in [2,10] {
            if af == 2 && family == 10 || af == 10 && family == 2 { continue; }
            let a = &mut out[count]; *a = Address { family: af, ..Address::EMPTY };
            if flags & 1 == 0 { if af == 2 { a.bytes[..4].copy_from_slice(&[127,0,0,1]); } else { a.bytes[15] = 1; } }
            count += 1;
        }
    } else {
        let mut result = unsafe { numeric(&mut out[0], name, family) };
        if result == 0 && flags & 4 == 0 {
            result = unsafe { hosts(out, canon, text, family) };
            if result == 0 { result = unsafe { dns_search(out, canon, text, family) }; }
        }
        if result <= 0 { return if result == 0 { -2 } else { result }; }
        count = result as usize;
    }
    if flags & 8 != 0 {
        if flags & 16 == 0 && out[..count].iter().any(|a| a.family == 10) {
            let mut n = 0; for i in 0..count { if out[i].family == 10 { out[n] = out[i]; n += 1; } } count = n;
        }
        for a in &mut out[..count] { if a.family == 2 { a.bytes = mapped(a); a.family = 10; } }
    }
    if count >= 2 && family != 2 && out[..count].iter().any(|a| a.family != 2) { unsafe { sort_addresses(&mut out[..count]); } }
    count as c_int
}
