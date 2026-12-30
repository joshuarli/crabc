//! `crypt` and `crypt_r` for the SHA-256 (`$5$`) and SHA-512 (`$6$`) schemes.
//!
//! The setting and result formats follow musl 1.2.6 release commit
//! `9fa28ece75d8a2191de7c5bb53bed224c5947417`, `src/crypt/crypt_r.c`,
//! `crypt_sha256.c` and `crypt_sha512.c`, under musl's MIT license. The hashing
//! is the `sha-crypt` crate's; nothing here implements a cryptographic primitive.
//!
//! The DES, MD5 and Blowfish schemes are not provided. They fail the way musl
//! fails a setting it cannot use, so no caller mistakes the result for a hash.

use core::cell::UnsafeCell;
use core::ffi::{c_char, CStr};
use core::hint::black_box;

use sha_crypt::{sha256_crypt, sha512_crypt, Params};

const KEY_MAX: usize = 256;
const SALT_MAX: usize = 16;
const ROUNDS_MAX: u32 = 9_999_999;

/// `$6$`, `rounds=9999999$`, a full salt, `$`, 86 characters and the terminator
/// take 123 bytes. This is also the size of musl's buffer for `crypt`.
const OUTPUT_SIZE: usize = 128;

const ALPHABET: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// The digest bytes in the order that the scheme encodes them, least
/// significant first.
const ORDER_256: [u8; 32] = [
    20, 10, 0, 11, 1, 21, 2, 22, 12, 23, 13, 3, 14, 4, 24, 5, 25, 15, 26, 16, 6, 17, 7, 27, 8, 28,
    18, 29, 19, 9, 30, 31,
];
const ORDER_512: [u8; 64] = [
    42, 21, 0, 1, 43, 22, 23, 2, 44, 45, 24, 3, 4, 46, 25, 26, 5, 47, 48, 27, 6, 7, 49, 28, 29, 8,
    50, 51, 30, 9, 10, 52, 31, 32, 11, 53, 54, 33, 12, 13, 55, 34, 35, 14, 56, 57, 36, 15, 16, 58,
    37, 38, 17, 59, 60, 39, 18, 19, 61, 40, 41, 20, 62, 63,
];

/// Musl's self-test key and the hash of it for each scheme.
const TEST_KEY: &[u8] = b"Xy01@#\x01\x02\x80\x7f\xff\r\n\x81\t !";
const TEST_256: &[u8] =
    b"$5$rounds=1234$abc0123456789$3VfDjPt05VHFn47C/ojFZ6KRPYrOjj1lLbH.dkF3bZ6";
const TEST_512: &[u8] = b"$6$rounds=1234$abc0123456789$BCpt8zLrc/RcyuXmCDOE1ALqMXB2MH6n1g891HhFj8.w7LxGv.FTkqq6Vxc/km3Y0jE0j24jY5PIv/oOu6reg1";

#[derive(Clone, Copy)]
enum Scheme {
    Sha256,
    Sha512,
}

struct Setting<'a> {
    scheme: Scheme,
    rounds: Option<u32>,
    salt: &'a [u8],
}

impl<'a> Setting<'a> {
    /// Read a setting or a complete stored hash, or `None` if musl refuses it.
    fn parse(text: &'a [u8]) -> Option<Self> {
        let (scheme, mut rest) = match text {
            [b'$', b'5', b'$', rest @ ..] => (Scheme::Sha256, rest),
            [b'$', b'6', b'$', rest @ ..] => (Scheme::Sha512, rest),
            _ => return None,
        };
        let mut rounds = None;
        if let Some(count) = rest.strip_prefix(b"rounds=") {
            let end = count.iter().position(|byte| !byte.is_ascii_digit())?;
            if end == 0 || count[end] != b'$' {
                return None;
            }
            let value = count[..end].iter().fold(0_u32, |value, digit| {
                value.saturating_mul(10).saturating_add(u32::from(digit - b'0'))
            });
            if value > ROUNDS_MAX {
                return None;
            }
            rounds = Some(value.max(Params::ROUNDS_MIN));
            rest = &count[end + 1..];
        }
        let end = rest.iter().take(SALT_MAX).position(|&byte| byte == b'$');
        let salt = &rest[..end.unwrap_or(rest.len().min(SALT_MAX))];
        if salt.iter().any(|byte| matches!(byte, b'\n' | b':')) {
            return None;
        }
        Some(Self { scheme, rounds, salt })
    }
}

/// A NUL-terminated result under construction.
struct Output {
    bytes: [u8; OUTPUT_SIZE],
    length: usize,
}

impl Output {
    fn text(&mut self, text: &[u8]) {
        self.bytes[self.length..self.length + text.len()].copy_from_slice(text);
        self.length += text.len();
    }

    fn number(&mut self, value: u32) {
        if value >= 10 {
            self.number(value / 10);
        }
        self.text(&[b'0' + (value % 10) as u8]);
    }

    /// Three bytes make four characters. A last group of two makes three, and
    /// one makes two.
    fn digest(&mut self, digest: &[u8], order: &[u8]) {
        for group in order.chunks(3) {
            let mut bits = 0_u32;
            for (place, &index) in group.iter().enumerate() {
                bits |= u32::from(digest[usize::from(index)]) << (8 * place);
            }
            for place in 0..=group.len() {
                self.text(&[ALPHABET[(bits >> (6 * place)) as usize & 63]]);
            }
        }
    }
}

/// Hash one key. `hash_and_clean` needs each call to use the same stack area.
#[inline(never)]
fn hash(key: &[u8], setting: &[u8]) -> Option<Output> {
    if key.len() > KEY_MAX {
        return None;
    }
    let setting = Setting::parse(setting)?;
    let params = Params::new(setting.rounds.unwrap_or(Params::RECOMMENDED_ROUNDS)).ok()?;
    let mut output = Output { bytes: [0; OUTPUT_SIZE], length: 0 };
    output.text(match setting.scheme {
        Scheme::Sha256 => b"$5$",
        Scheme::Sha512 => b"$6$",
    });
    if let Some(rounds) = setting.rounds {
        output.text(b"rounds=");
        output.number(rounds);
        output.text(b"$");
    }
    output.text(setting.salt);
    output.text(b"$");
    match setting.scheme {
        Scheme::Sha256 => output.digest(&sha256_crypt(key, setting.salt, params), &ORDER_256),
        Scheme::Sha512 => output.digest(&sha512_crypt(key, setting.salt, params), &ORDER_512),
    }
    Some(output)
}

/// Hash `key`, then hash musl's test key over the same stack area. The hashing
/// crate leaves key bytes in its frames, and the second call overwrites them. A
/// wrong test hash refuses the result.
fn hash_and_clean(key: &[u8], setting: &[u8]) -> Option<Output> {
    let made = hash(key, setting)?;
    let expected = if setting.starts_with(b"$5$") { TEST_256 } else { TEST_512 };
    let test = hash(black_box(TEST_KEY), black_box(expected))?;
    (test.bytes[..test.length] == *expected).then_some(made)
}

#[repr(transparent)]
struct ResultBuffer(UnsafeCell<[u8; OUTPUT_SIZE]>);

// SAFETY: `crypt` is the only user, and its contract makes the caller serialize
// calls and reads of the result.
unsafe impl Sync for ResultBuffer {}

static RESULT: ResultBuffer = ResultBuffer(UnsafeCell::new([0; OUTPUT_SIZE]));

/// Hash `key` as `setting` asks and store the result at `output`.
///
/// # Safety
///
/// `key` and `setting` must be readable NUL-terminated strings, and `output`
/// must be valid for writing `OUTPUT_SIZE` bytes. It may overlap either string.
unsafe fn hash_into(key: *const c_char, setting: *const c_char, output: *mut c_char) -> *mut c_char {
    // SAFETY: the caller passes two readable NUL-terminated strings, and the
    // borrows end before `output` is written.
    let (made, setting_starts_with_star) = unsafe {
        let setting = CStr::from_ptr(setting).to_bytes();
        (hash_and_clean(CStr::from_ptr(key).to_bytes(), setting), setting.starts_with(b"*"))
    };
    let made = made.unwrap_or_else(|| {
        // A failure must not equal the setting, so that comparing it with a
        // stored `*` never authenticates.
        let mut failure = Output { bytes: [0; OUTPUT_SIZE], length: 0 };
        failure.text(if setting_starts_with_star { b"x" } else { b"*" });
        failure
    });
    // SAFETY: the caller passes storage for OUTPUT_SIZE bytes, and `made` is a
    // separate local. The text always leaves room for its terminator.
    unsafe { core::ptr::copy_nonoverlapping(made.bytes.as_ptr(), output.cast(), made.length + 1) };
    output
}

// Musl's `src/crypt/crypt.c` object.
static_archive_member! { crypt_source {
    /// Hash `key` into process-global storage that the next call overwrites.
    ///
    /// The result is a `$5$` or `$6$` hash, or `*` (`x` when the setting starts
    /// with `*`) for a setting or key that is refused.
    ///
    /// # Safety
    ///
    /// Both arguments must be readable NUL-terminated strings. The caller must
    /// serialize calls, and must not use a result while another call runs.
    #[no_mangle]
    pub unsafe extern "C" fn crypt(key: *const c_char, setting: *const c_char) -> *mut c_char {
        // SAFETY: the caller's contract covers the strings and the exclusive use
        // of the one static buffer.
        unsafe { hash_into(key, setting, RESULT.0.get().cast()) }
    }
}}

// Musl's `src/crypt/crypt_r.c` object.
static_archive_member! { crypt_r_source {
    /// Hash `key` into `data` and return the text, which starts at `data`.
    ///
    /// Like musl, this uses the whole `struct crypt_data` as text and does not
    /// read `initialized`.
    ///
    /// # Safety
    ///
    /// Both strings must be readable and NUL-terminated, and `data` must be a
    /// writable `struct crypt_data` that nothing else uses during the call.
    #[no_mangle]
    pub unsafe extern "C" fn crypt_r(
        key: *const c_char, setting: *const c_char, data: *mut c_char,
    ) -> *mut c_char {
        // SAFETY: the structure has 260 bytes, more than OUTPUT_SIZE, and the
        // caller's contract covers the rest.
        unsafe { hash_into(key, setting, data) }
    }
}}
