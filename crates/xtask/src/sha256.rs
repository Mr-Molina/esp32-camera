//! Pure-Rust RFC 6234 compliant SHA-256 implementation.
//!
//! Provides zero-external-dependency SHA-256 cryptographic digest computation.

/// Initial hash values (RFC 6234 Section 6.2).
const INITIAL_H: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// SHA-256 round constants (RFC 6234 Section 4.2).
const K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

#[inline]
const fn ch(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (!x & z)
}

#[inline]
const fn maj(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (x & z) ^ (y & z)
}

#[inline]
const fn sigma0(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}

#[inline]
const fn sigma1(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}

#[inline]
const fn s0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}

#[inline]
const fn s1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

/// Maximum RFC 6234 / FIPS 180-4 message length in bytes (`2^61 - 1` bytes,
/// which is `2^64 - 8` bits, the largest whole-byte length strictly less than
/// `2^64` bits).
pub const MAX_MESSAGE_BYTES: u64 = u64::MAX >> 3;

/// Maximum 64-byte SHA-256 blocks accepted in a single [`Sha256::update`] call
/// (256 MiB, sized for host bootloader images).
const MAX_UPDATE_BLOCKS: usize = 4_194_304;

/// Error returned when a SHA-256 input exceeds the RFC 6234 maximum length
/// (`< 2^64` bits, i.e., `<= 2^61 - 1` bytes) or internal buffer invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sha256LengthError;

impl core::fmt::Display for Sha256LengthError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SHA-256 message length exceeds RFC 6234 maximum (2^61 - 1 bytes)")
    }
}

impl std::error::Error for Sha256LengthError {}

fn ensure_len(condition: bool) -> Result<(), Sha256LengthError> {
    if condition {
        Ok(())
    } else {
        Err(Sha256LengthError)
    }
}

/// Computes SHA-256 blocks incrementally.
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buf_len: usize,
    total_len_bytes: u64,
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// Constructs a new, blank [`Sha256`] hasher instance.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: INITIAL_H,
            buffer: [0u8; 64],
            buf_len: 0,
            total_len_bytes: 0,
        }
    }

    /// Feeds input bytes into the hasher.
    ///
    /// # Errors
    ///
    /// Returns [`Sha256LengthError`] without modifying the hasher state if the
    /// cumulative input length would exceed [`MAX_MESSAGE_BYTES`] (`2^61 - 1`
    /// bytes, i.e., `< 2^64` bits per RFC 6234 Section 6.2).
    pub fn update(&mut self, mut data: &[u8]) -> Result<(), Sha256LengthError> {
        ensure_len(self.buf_len < 64)?;
        ensure_len(self.total_len_bytes <= MAX_MESSAGE_BYTES)?;
        ensure_len(data.len() / 64 <= MAX_UPDATE_BLOCKS)?;
        let added = u64::try_from(data.len()).map_err(|_| Sha256LengthError)?;
        ensure_len(added <= MAX_MESSAGE_BYTES)?;
        let new_total = self
            .total_len_bytes
            .checked_add(added)
            .ok_or(Sha256LengthError)?;
        ensure_len(new_total <= MAX_MESSAGE_BYTES)?;
        ensure_len(new_total >= self.total_len_bytes)?;
        self.total_len_bytes = new_total;

        if self.buf_len > 0 {
            let needed = 64 - self.buf_len;
            ensure_len(needed > 0 && needed <= 64)?;
            if data.len() < needed {
                if let Some(dst) = self.buffer.get_mut(self.buf_len..self.buf_len + data.len()) {
                    dst.copy_from_slice(data);
                }
                self.buf_len += data.len();
                ensure_len(self.buf_len < 64)?;
                ensure_len(self.total_len_bytes == new_total)?;
                return Ok(());
            }
            if let (Some(dst), Some(src)) =
                (self.buffer.get_mut(self.buf_len..64), data.get(..needed))
            {
                dst.copy_from_slice(src);
            }
            Self::transform_block(&mut self.state, &self.buffer);
            self.buf_len = 0;
            data = data.get(needed..).unwrap_or(&[]);
            ensure_len(u64::try_from(data.len()).is_ok_and(|n| n < added))?;
        }

        ensure_len(self.buf_len == 0)?;
        ensure_len(u64::try_from(data.len()).is_ok_and(|n| n <= MAX_MESSAGE_BYTES))?;
        let (chunks, remainder) = data.as_chunks::<64>();
        ensure_len(remainder.len() < 64)?;
        Self::process_chunks(&mut self.state, chunks)?;

        if !remainder.is_empty() {
            ensure_len(remainder.len() < 64)?;
            ensure_len(!remainder.is_empty())?;
            if let Some(dst) = self.buffer.get_mut(..remainder.len()) {
                dst.copy_from_slice(remainder);
            }
            self.buf_len = remainder.len();
        }

        ensure_len(self.buf_len < 64)?;
        ensure_len(self.total_len_bytes <= MAX_MESSAGE_BYTES)?;
        ensure_len(self.total_len_bytes == new_total)?;
        Ok(())
    }

    fn process_chunks(state: &mut [u32; 8], chunks: &[[u8; 64]]) -> Result<(), Sha256LengthError> {
        ensure_len(chunks.len() <= MAX_UPDATE_BLOCKS)?;
        let mut processed_blocks: usize = 0;
        for i in 0..MAX_UPDATE_BLOCKS {
            let Some(chunk) = chunks.get(i) else {
                break;
            };
            Self::transform_block(state, chunk);
            processed_blocks += 1;
        }
        ensure_len(processed_blocks == chunks.len())?;
        Ok(())
    }

    fn expand_schedule(block: &[u8; 64], schedule: &mut [u32; 64]) {
        for (word, chunk) in schedule
            .iter_mut()
            .take(16)
            .zip(block.as_chunks::<4>().0.iter())
        {
            *word = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let (Some(&w2), Some(&w7), Some(&w15), Some(&w16)) = (
                schedule.get(i - 2),
                schedule.get(i - 7),
                schedule.get(i - 15),
                schedule.get(i - 16),
            ) else {
                break;
            };
            if let Some(slot) = schedule.get_mut(i) {
                *slot = s1(w2)
                    .wrapping_add(w7)
                    .wrapping_add(s0(w15))
                    .wrapping_add(w16);
            }
        }
    }

    fn transform_block(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut schedule = [0u32; 64];
        Self::expand_schedule(block, &mut schedule);

        let mut va = state[0];
        let mut vb = state[1];
        let mut vc = state[2];
        let mut vd = state[3];
        let mut ve = state[4];
        let mut vf = state[5];
        let mut vg = state[6];
        let mut vh = state[7];

        for (&k, &wi) in K.iter().zip(schedule.iter()) {
            let t1 = vh
                .wrapping_add(sigma1(ve))
                .wrapping_add(ch(ve, vf, vg))
                .wrapping_add(k)
                .wrapping_add(wi);
            let t2 = sigma0(va).wrapping_add(maj(va, vb, vc));
            vh = vg;
            vg = vf;
            vf = ve;
            ve = vd.wrapping_add(t1);
            vd = vc;
            vc = vb;
            vb = va;
            va = t1.wrapping_add(t2);
        }

        state[0] = state[0].wrapping_add(va);
        state[1] = state[1].wrapping_add(vb);
        state[2] = state[2].wrapping_add(vc);
        state[3] = state[3].wrapping_add(vd);
        state[4] = state[4].wrapping_add(ve);
        state[5] = state[5].wrapping_add(vf);
        state[6] = state[6].wrapping_add(vg);
        state[7] = state[7].wrapping_add(vh);

        schedule.fill(0);
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }

    // DEVIATION R9-1: SHA-256 hardware/fast unaligned block load.
    // Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: Volatile zeroization prevents dead-store elimination of
    // sensitive intermediate SHA-256 state on Drop.
    fn zeroize(&mut self) {
        for word in &mut self.state {
            // JUSTIFICATION: Volatile store prevents compiler from eliding wipe.
            // SAFETY: `word` is an exclusive, aligned, non-null reference to an
            // initialized `u32` owned by `self`.
            unsafe { core::ptr::write_volatile(word, 0) };
        }
        for byte in &mut self.buffer {
            // JUSTIFICATION: Volatile store prevents compiler from eliding wipe.
            // SAFETY: `byte` is an exclusive, aligned, non-null reference to an
            // initialized `u8` owned by `self`.
            unsafe { core::ptr::write_volatile(byte, 0) };
        }
        // JUSTIFICATION: Volatile store prevents compiler from eliding wipe.
        // SAFETY: `&mut self.buf_len` is an exclusive, aligned, non-null
        // reference to an initialized `usize` owned by `self`.
        unsafe { core::ptr::write_volatile(core::ptr::from_mut(&mut self.buf_len), 0) };
        // JUSTIFICATION: Volatile store prevents compiler from eliding wipe.
        // SAFETY: `&mut self.total_len_bytes` is an exclusive, aligned,
        // non-null reference to an initialized `u64` owned by `self`.
        unsafe { core::ptr::write_volatile(core::ptr::from_mut(&mut self.total_len_bytes), 0) };
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }

    /// Finalizes the hash and returns the 32-byte digest.
    ///
    /// # Errors
    ///
    /// Returns [`Sha256LengthError`] if the accumulated byte count exceeds
    /// [`MAX_MESSAGE_BYTES`] (so `total_len_bytes * 8` would overflow `u64`)
    /// or if the internal block buffer length is out of range.
    pub fn finalize(mut self) -> Result<[u8; 32], Sha256LengthError> {
        ensure_len(self.total_len_bytes <= MAX_MESSAGE_BYTES)?;
        ensure_len(self.buf_len < 64)?;
        let bit_len = self
            .total_len_bytes
            .checked_mul(8)
            .ok_or(Sha256LengthError)?;
        ensure_len(bit_len / 8 == self.total_len_bytes)?;
        let slot = self.buffer.get_mut(self.buf_len).ok_or(Sha256LengthError)?;
        *slot = 0x80;
        self.buf_len += 1;
        ensure_len(self.buf_len <= 64)?;

        if self.buf_len > 56 {
            if let Some(tail) = self.buffer.get_mut(self.buf_len..64) {
                tail.fill(0);
            }
            Self::transform_block(&mut self.state, &self.buffer);
            self.buf_len = 0;
        }
        ensure_len(self.buf_len <= 56)?;

        if let Some(tail) = self.buffer.get_mut(self.buf_len..56) {
            tail.fill(0);
        }
        self.buffer
            .get_mut(56..64)
            .ok_or(Sha256LengthError)?
            .copy_from_slice(&bit_len.to_be_bytes());
        Self::transform_block(&mut self.state, &self.buffer);

        let mut out = [0u8; 32];
        for (dst, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state.iter()) {
            *dst = word.to_be_bytes();
        }
        ensure_len(out.len() == 32)?;
        ensure_len(self.total_len_bytes <= MAX_MESSAGE_BYTES)?;
        ensure_len(self.buf_len <= 56)?;
        Ok(out)
    }

    fn encode_hex(digest: [u8; 32]) -> String {
        let mut hex = String::with_capacity(64);
        for byte in digest {
            use core::fmt::Write;
            let _ = write!(hex, "{byte:02x}");
        }
        hex
    }

    /// Fallible helper to compute the 32-byte digest of a byte slice.
    ///
    /// # Errors
    ///
    /// Returns [`Sha256LengthError`] if `data.len()` exceeds
    /// [`MAX_MESSAGE_BYTES`].
    pub fn try_digest(data: &[u8]) -> Result<[u8; 32], Sha256LengthError> {
        ensure_len(u64::try_from(data.len()).is_ok_and(|n| n <= MAX_MESSAGE_BYTES))?;
        let mut hasher = Self::new();
        ensure_len(hasher.buf_len == 0)?;
        ensure_len(hasher.total_len_bytes == 0)?;
        hasher.update(data)?;
        ensure_len(hasher.total_len_bytes == data.len() as u64)?;
        ensure_len(hasher.buf_len == (data.len() % 64))?;
        let digest = hasher.finalize()?;
        ensure_len(digest.len() == 32)?;
        Ok(digest)
    }

    /// Fallible helper to compute the lowercase hex string of a digest.
    ///
    /// # Errors
    ///
    /// Returns [`Sha256LengthError`] if `data.len()` exceeds
    /// [`MAX_MESSAGE_BYTES`].
    pub fn try_digest_hex(data: &[u8]) -> Result<String, Sha256LengthError> {
        ensure_len(u64::try_from(data.len()).is_ok_and(|n| n <= MAX_MESSAGE_BYTES))?;
        let digest = Self::try_digest(data)?;
        ensure_len(digest.len() == 32)?;
        let hex = Self::encode_hex(digest);
        ensure_len(hex.len() == 64)?;
        ensure_len(hex.is_ascii())?;
        ensure_len(!hex.is_empty())?;
        ensure_len(hex.bytes().all(|b| b.is_ascii_hexdigit()))?;
        Ok(hex)
    }

    /// Convenience helper to compute digest of a byte slice.
    ///
    /// # Panics
    ///
    /// Panics if `data.len()` exceeds [`MAX_MESSAGE_BYTES`] (`2^61 - 1` bytes).
    /// Use [`Self::try_digest`] for a fallible API.
    #[cfg(test)]
    #[must_use]
    pub fn digest(data: &[u8]) -> [u8; 32] {
        let result = Self::try_digest(data);
        assert!(
            result.is_ok(),
            "input slice exceeds RFC 6234 maximum length (2^61 - 1 bytes)"
        );
        result.unwrap_or([0u8; 32])
    }

    /// Convenience helper to compute lowercase hex string of digest.
    ///
    /// # Panics
    ///
    /// Panics if `data.len()` exceeds [`MAX_MESSAGE_BYTES`] (`2^61 - 1` bytes).
    /// Use [`Self::try_digest_hex`] for a fallible API.
    #[cfg(test)]
    #[must_use]
    pub fn digest_hex(data: &[u8]) -> String {
        Self::encode_hex(Self::digest(data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc6234_empty() {
        let digest = Sha256::digest(b"");
        assert_eq!(
            Sha256::digest_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(digest[0], 0xe3);
        assert_eq!(digest[31], 0x55);
    }

    #[test]
    fn test_rfc6234_abc() {
        assert_eq!(
            Sha256::digest_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_rfc6234_two_block_message() {
        let input = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(
            Sha256::digest_hex(input),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }
    /// Deterministic test message: byte `i` is `(i * 7 + 3) mod 256`.
    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 7 + 3) & 0xFF) as u8).collect()
    }

    /// Known-answer vectors for `pattern(len)`, precomputed with Python
    /// `hashlib.sha256(bytes((i*7+3)&0xff for i in range(n))).hexdigest()`.
    /// Lengths straddle every padding boundary (55/56: length field fits or
    /// spills, 63/64/65: block edge, 119/120: second-block boundary).
    const PATTERN_VECTORS: [(usize, &str); 9] = [
        (
            0,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            55,
            "e7313d333c272e639f790978283f9eb392e843d0f29b7016828bb1daa4aac70b",
        ),
        (
            56,
            "4324d65f3c103567f5589c710bc08f8523f929a9272e3af36fc968e52abc6c27",
        ),
        (
            63,
            "81c80242132f230c3bd41b3e63bbcff16107339549214a99614ff26664625055",
        ),
        (
            64,
            "39e3d7b6b5d075d37d053ad89b24b41bef4f3c29760c84447cab3f3be1882241",
        ),
        (
            65,
            "aacca6ff74fdbb296d165a45cecfa04e5127bc008770fbbdd48006f2d2fae95e",
        ),
        (
            119,
            "9ce7368e4daf32341631b492e80359dc9f594b48453cd0dd5bf0b19279cc177e",
        ),
        (
            120,
            "7836b787757e95e58b3ca5aec90b1b004e8deba1e50e9675af9cabf1a13a04b5",
        ),
        (
            1000,
            "1e9bc38cbf860b9ec31918b065f9b52476c549a782e0e7990bed8ce3868d2371",
        ),
    ];

    fn hex(digest: [u8; 32]) -> String {
        use core::fmt::Write;
        let mut out = String::with_capacity(64);
        for byte in digest {
            let _ = write!(out, "{byte:02x}");
        }
        out
    }

    #[test]
    fn test_padding_boundary_known_answers_one_shot() {
        for (len, expected) in PATTERN_VECTORS {
            assert_eq!(Sha256::digest_hex(&pattern(len)), expected, "len {len}");
        }
    }

    #[test]
    fn test_padding_boundary_known_answers_chunked_updates() {
        for chunk in [1usize, 3, 13, 55, 63, 64, 65, 127] {
            for (len, expected) in PATTERN_VECTORS {
                let msg = pattern(len);
                let mut hasher = Sha256::new();
                for part in msg.chunks(chunk) {
                    hasher
                        .update(part)
                        .expect("chunk update within length limit");
                }
                assert_eq!(
                    hex(hasher.finalize().expect("finalize within length limit")),
                    expected,
                    "len {len} chunk {chunk}"
                );
            }
        }
    }

    #[test]
    fn test_empty_updates_are_neutral() {
        let msg = pattern(120);
        let mut hasher = Sha256::new();
        hasher.update(&[]).expect("empty update");
        hasher.update(&msg[..64]).expect("first block update");
        hasher.update(&[]).expect("empty update");
        hasher.update(&msg[64..]).expect("second block update");
        hasher.update(&[]).expect("empty update");
        assert_eq!(
            hex(hasher.finalize().expect("finalize")),
            "7836b787757e95e58b3ca5aec90b1b004e8deba1e50e9675af9cabf1a13a04b5"
        );
    }

    #[test]
    fn test_fips180_one_million_a_streaming() {
        let block = [b'a'; 1000];
        let mut hasher = Sha256::new();
        for _ in 0..1000 {
            hasher.update(&block).expect("block update");
        }
        assert_eq!(
            hex(hasher.finalize().expect("finalize")),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn test_sha256_needs_drop_and_zeroizes_internal_state() {
        // Implementing Drop guarantees Sha256 is not Copy, preserving
        // finalize(mut self)
        // move semantics and ensuring Drop runs on scope exit.
        assert!(core::mem::needs_drop::<Sha256>());

        let mut hasher = Sha256::new();
        hasher
            .update(b"sensitive-intermediate-input")
            .expect("update");
        let cloned = hasher.clone();
        assert_eq!(
            hex(cloned.finalize().expect("finalize")),
            Sha256::digest_hex(b"sensitive-intermediate-input")
        );

        hasher.zeroize();
        assert_eq!(hasher.state, [0u32; 8]);
        assert_eq!(hasher.buffer, [0u8; 64]);
        assert_eq!(hasher.buf_len, 0);
        assert_eq!(hasher.total_len_bytes, 0);
    }

    #[test]
    fn test_update_rejects_rfc6234_length_overflow_without_mutating_state() {
        let mut hasher = Sha256::new();
        hasher.total_len_bytes = MAX_MESSAGE_BYTES - 3;

        // 4 bytes would push total_len_bytes to MAX_MESSAGE_BYTES + 1 (2^61
        // bytes).
        assert_eq!(hasher.update(b"abcd"), Err(Sha256LengthError));
        assert_eq!(hasher.total_len_bytes, MAX_MESSAGE_BYTES - 3);
        assert_eq!(hasher.buf_len, 0);

        // Exactly 3 bytes reaches MAX_MESSAGE_BYTES (2^61 - 1 bytes = 2^64 - 8
        // bits).
        assert_eq!(hasher.update(b"abc"), Ok(()));
        assert_eq!(hasher.total_len_bytes, MAX_MESSAGE_BYTES);
        assert_eq!(hasher.buf_len, 3);

        // Empty update at exact boundary remains valid; any non-empty update
        // fails.
        assert_eq!(hasher.update(b""), Ok(()));
        assert_eq!(hasher.update(b"x"), Err(Sha256LengthError));
        assert_eq!(hasher.total_len_bytes, MAX_MESSAGE_BYTES);
        assert_eq!(hasher.buf_len, 3);

        // Finalizing at the exact MAX_MESSAGE_BYTES boundary succeeds without
        // wraparound.
        assert!(hasher.finalize().is_ok());
    }

    #[test]
    fn test_update_rejects_u64_addition_overflow() {
        let mut hasher = Sha256::new();
        hasher.total_len_bytes = u64::MAX - 2;

        assert_eq!(hasher.update(b"abcd"), Err(Sha256LengthError));
        assert_eq!(hasher.total_len_bytes, u64::MAX - 2);
        assert_eq!(hasher.buf_len, 0);
    }

    #[test]
    fn test_finalize_and_update_reject_out_of_range_state() {
        let mut at_2_pow_61 = Sha256::new();
        at_2_pow_61.total_len_bytes = MAX_MESSAGE_BYTES + 1;
        assert_eq!(at_2_pow_61.finalize(), Err(Sha256LengthError));

        let mut at_u64_max = Sha256::new();
        at_u64_max.total_len_bytes = u64::MAX;
        assert_eq!(at_u64_max.finalize(), Err(Sha256LengthError));

        let mut bad_buf = Sha256::new();
        bad_buf.buf_len = 64;
        assert_eq!(bad_buf.update(b"a"), Err(Sha256LengthError));
        assert_eq!(bad_buf.finalize(), Err(Sha256LengthError));
    }

    #[test]
    fn test_try_digest_and_multi_block_buffer_transitions() {
        assert_eq!(
            Sha256::try_digest_hex(b"abc"),
            Ok("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".to_string())
        );
        assert_eq!(Sha256::try_digest(b"abc"), Ok(Sha256::digest(b"abc")));
        assert!(Sha256LengthError.to_string().contains("RFC 6234"));

        // Exercise partial buffer completion followed by multiple exact 64-byte
        // chunks
        // with both empty (192 total) and non-empty (193 total) remainders.
        for total_len in [192usize, 193usize] {
            let msg = pattern(total_len);
            let mut hasher = Sha256::new();
            hasher.update(&msg[..1]).expect("prefix byte");
            hasher.update(&msg[1..]).expect("multi-block tail");
            assert_eq!(
                hasher.finalize().expect("finalize"),
                Sha256::digest(&msg),
                "total_len {total_len}"
            );
        }
    }

    #[test]
    fn test_transform_block_and_direct_buffer_borrow_paths() {
        let mut block = [0u8; 64];
        block[..3].copy_from_slice(b"abc");
        block[3] = 0x80;
        block[56..64].copy_from_slice(&24u64.to_be_bytes());

        let mut state = INITIAL_H;
        Sha256::transform_block(&mut state, &block);
        let mut out = [0u8; 32];
        for (dst, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state.iter()) {
            *dst = word.to_be_bytes();
        }
        assert_eq!(out, Sha256::digest(b"abc"));

        // Exercise `update` completing a partial buffer and `finalize`
        // hitting both the two-block spill path (`buf_len > 56`) and single
        // final block path (`buf_len <= 56`).
        for total_len in [55usize, 56, 63, 64, 119, 120] {
            let msg = pattern(total_len);
            let mut hasher = Sha256::new();
            hasher.update(&msg[..10]).expect("prefix update");
            hasher.update(&msg[10..]).expect("tail update");
            assert_eq!(
                hasher.finalize().expect("finalize"),
                Sha256::digest(&msg),
                "total_len {total_len}"
            );
        }
    }
}
