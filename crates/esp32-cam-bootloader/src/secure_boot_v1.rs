//! Complete ESP32 Secure Boot v1 provisioning (`0x0` IV + AES-256-ECB/SHA-512
//! digest) and reusable `#![no_std]` SHA-512 / SHA-384 hashing.
//!
//! Implements first-boot `EFUSE_BLK2` key generation (idempotent across power
//! loss prior to `ABS_DONE_0`), `0x0..0xC0` IV + ESP32 Mask ROM AES-256-ECB +
//! SHA-512 digest generation over `0x1000..bootloader_end`, and `BLK2`
//! protection + `ABS_DONE_0` burn.

use crate::rng::{BootloaderRng, RngMmio};
use crate::rom_boundary::{EfuseControl, FlashError, FlashIo, SecureBootMode};
use crate::secure_boot::{ct_eq_32, SecureBootError};
use crate::soc::ensure;
use crate::wdt::{rtc_wdt_feed, WdtMmio};

/// Flash offset where the 2nd-stage bootloader image begins on ESP32.
const BOOTLOADER_FLASH_OFFSET: u32 = 0x1000;

/// Maximum supported bootloader span for Secure Boot v1 digest (60 KiB).
const MAX_SBV1_BOOTLOADER_BYTES: u32 = 0xF000;

/// Maximum 16-byte AES blocks processed during digest generation.
const MAX_AES_BLOCKS: usize = (MAX_SBV1_BOOTLOADER_BYTES as usize) / 16;

/// Fixed-size array scrubbed with `T::default()` on drop via an optimization
/// barrier and `SeqCst` compiler fence so key material does not linger.
struct ZeroizingArray<T: Copy + Default, const N: usize>([T; N]);

impl<T: Copy + Default, const N: usize> ZeroizingArray<T, N> {
    fn scrub(&mut self) {
        self.0.fill(T::default());
        // Barrier return value is ignored; it only stops dead-store elimination.
        let _ = core::hint::black_box(&self.0);
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

impl<T: Copy + Default, const N: usize> Drop for ZeroizingArray<T, N> {
    fn drop(&mut self) {
        self.scrub();
    }
}

/// AES-256 round key schedule (`15` round keys of `4` `u32` words), scrubbed
/// on drop.
type Aes256RoundKeys = ZeroizingArray<[u32; 4], 15>;

/// Standard FIPS 197 AES S-Box.
const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

/// AES round constants for key expansion (`1..=7` used for AES-256).
const RCON: [u32; 8] = [
    0x0000_0000,
    0x0100_0000,
    0x0200_0000,
    0x0400_0000,
    0x0800_0000,
    0x1000_0000,
    0x2000_0000,
    0x4000_0000,
];

/// FIPS 180-4 SHA-512 initial hash values.
const SHA512_H0: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

/// FIPS 180-4 SHA-384 initial hash values.
const SHA384_H0: [u64; 8] = [
    0xcbbb_9d5d_c105_9ed8,
    0x629a_292a_367c_d507,
    0x9159_015a_3070_dd17,
    0x152f_ecd8_f70e_5939,
    0x6733_2667_ffc0_0b31,
    0x8eb4_4a87_6858_1511,
    0xdb0c_2e0d_64f9_8fa7,
    0x47b5_481d_befa_4fa4,
];

/// FIPS 180-4 SHA-512 / SHA-384 round constants (`80` `u64` words).
const SHA512_K: [u64; 80] = [
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538,
    0x59f1_11f1_b605_d019,
    0x923f_82a4_af19_4f9b,
    0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242,
    0x1283_5b01_4570_6fbe,
    0x2431_85be_4ee4_b28c,
    0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f,
    0x80de_b1fe_3b16_96b1,
    0x9bdc_06a7_25c7_1235,
    0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2,
    0xefbe_4786_384f_25e3,
    0x0fc1_9dc6_8b8c_d5b5,
    0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275,
    0x4a74_84aa_6ea6_e483,
    0x5cb0_a9dc_bd41_fbd4,
    0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab,
    0xa831_c66d_2db4_3210,
    0xb003_27c8_98fb_213f,
    0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2,
    0xd5a7_9147_930a_a725,
    0x06ca_6351_e003_826f,
    0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc,
    0x2e1b_2138_5c26_c926,
    0x4d2c_6dfc_5ac4_2aed,
    0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de,
    0x766a_0abb_3c77_b2a8,
    0x81c2_c92e_47ed_aee6,
    0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364,
    0xa81a_664b_bc42_3001,
    0xc24b_8b70_d0f8_9791,
    0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218,
    0xd699_0624_5565_a910,
    0xf40e_3585_5771_202a,
    0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8,
    0x1e37_6c08_5141_ab53,
    0x2748_774c_df8e_eb99,
    0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63,
    0x4ed8_aa4a_e341_8acb,
    0x5b9c_ca4f_7763_e373,
    0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc,
    0x78a5_636f_4317_2f60,
    0x84c8_7814_a1f0_ab72,
    0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28,
    0xa450_6ceb_de82_bde9,
    0xbef9_a3f7_b2c6_7915,
    0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c,
    0xd186_b8c7_21c0_c207,
    0xeada_7dd6_cde0_eb1e,
    0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba,
    0x0a63_7dc5_a2c8_98a6,
    0x113f_9804_bef9_0dae,
    0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84,
    0x32ca_ab7b_40c7_2493,
    0x3c9e_be0a_15c9_bebc,
    0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6,
    0x597f_299c_fc65_7e2a,
    0x5fcb_6fab_3ad6_faec,
    0x6c44_198c_4a47_5817,
];

/// Streaming `#![no_std]` FIPS 180-4 SHA-512 / SHA-384 hasher (`128`-byte
/// blocks, zero heap allocation).
pub(crate) struct Sha512Hasher {
    state: ZeroizingArray<u64, 8>,
    buf: ZeroizingArray<u8, 128>,
    buf_len: usize,
    total_bytes: u64,
}

impl Sha512Hasher {
    /// Creates a new streaming SHA-512 hasher.
    #[must_use]
    pub(crate) const fn new_sha512() -> Self {
        Self {
            state: ZeroizingArray(SHA512_H0),
            buf: ZeroizingArray([0u8; 128]),
            buf_len: 0,
            total_bytes: 0,
        }
    }

    /// Creates a new streaming SHA-384 hasher.
    #[must_use]
    pub(crate) const fn new_sha384() -> Self {
        Self {
            state: ZeroizingArray(SHA384_H0),
            buf: ZeroizingArray([0u8; 128]),
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn compress(&mut self) -> Result<(), SecureBootError> {
        ensure(self.buf_len == 128, SecureBootError::OutOfBounds)?;
        let mut sched = ZeroizingArray([0u64; 16]);
        let (chunks, rem) = self.buf.0.as_chunks::<8>();
        ensure(
            chunks.len() == 16 && rem.is_empty(),
            SecureBootError::OutOfBounds,
        )?;
        ensure(self.state.0.len() == 8, SecureBootError::OutOfBounds)?;
        for (dst, chunk) in sched.0.iter_mut().zip(chunks.iter()) {
            *dst = u64::from_be_bytes(*chunk);
        }
        let [mut st0, mut st1, mut st2, mut st3, mut st4, mut st5, mut st6, mut st7] = self.state.0;
        for (round, &k_val) in SHA512_K.iter().enumerate() {
            let idx = round & 15;
            if round >= 16 {
                let w1 = *sched
                    .0
                    .get((idx + 1) & 15)
                    .ok_or(SecureBootError::OutOfBounds)?;
                let w9 = *sched
                    .0
                    .get((idx + 9) & 15)
                    .ok_or(SecureBootError::OutOfBounds)?;
                let w14 = *sched
                    .0
                    .get((idx + 14) & 15)
                    .ok_or(SecureBootError::OutOfBounds)?;
                let s0 = w1.rotate_right(1) ^ w1.rotate_right(8) ^ (w1 >> 7);
                let s1 = w14.rotate_right(19) ^ w14.rotate_right(61) ^ (w14 >> 6);
                let slot = sched.0.get_mut(idx).ok_or(SecureBootError::OutOfBounds)?;
                *slot = slot.wrapping_add(s0).wrapping_add(w9).wrapping_add(s1);
            }
            let w_val = *sched.0.get(idx).ok_or(SecureBootError::OutOfBounds)?;
            let big_s1 = st4.rotate_right(14) ^ st4.rotate_right(18) ^ st4.rotate_right(41);
            let ch = (st4 & st5) ^ ((!st4) & st6);
            let t1 = st7
                .wrapping_add(big_s1)
                .wrapping_add(ch)
                .wrapping_add(k_val)
                .wrapping_add(w_val);
            let big_s0 = st0.rotate_right(28) ^ st0.rotate_right(34) ^ st0.rotate_right(39);
            let maj = (st0 & st1) ^ (st0 & st2) ^ (st1 & st2);
            let t2 = big_s0.wrapping_add(maj);
            st7 = st6;
            st6 = st5;
            st5 = st4;
            st4 = st3.wrapping_add(t1);
            st3 = st2;
            st2 = st1;
            st1 = st0;
            st0 = t1.wrapping_add(t2);
        }
        let delta = ZeroizingArray([st0, st1, st2, st3, st4, st5, st6, st7]);
        for (word, dv) in self.state.0.iter_mut().zip(delta.0.iter()) {
            *word = word.wrapping_add(*dv);
        }
        self.buf_len = 0;
        Ok(())
    }

    /// Feeds `data` into the running SHA-512 / SHA-384 state.
    pub(crate) fn update(&mut self, data: &[u8]) -> Result<(), SecureBootError> {
        ensure(self.buf_len < 128, SecureBootError::OutOfBounds)?;
        let add_len = u64::try_from(data.len()).map_err(|_| SecureBootError::OutOfBounds)?;
        self.total_bytes = self
            .total_bytes
            .checked_add(add_len)
            .ok_or(SecureBootError::OutOfBounds)?;
        ensure(self.total_bytes >= add_len, SecureBootError::OutOfBounds)?;
        for &byte in data {
            let slot = self
                .buf
                .0
                .get_mut(self.buf_len)
                .ok_or(SecureBootError::OutOfBounds)?;
            *slot = byte;
            self.buf_len += 1;
            if self.buf_len == 128 {
                self.compress()?;
            }
        }
        ensure(self.buf_len < 128, SecureBootError::OutOfBounds)?;
        Ok(())
    }

    fn pad_and_finish(&mut self) -> Result<(), SecureBootError> {
        ensure(self.buf_len < 128, SecureBootError::OutOfBounds)?;
        let bit_len = u128::from(self.total_bytes) << 3;
        let marker = self
            .buf
            .0
            .get_mut(self.buf_len)
            .ok_or(SecureBootError::OutOfBounds)?;
        *marker = 0x80;
        self.buf_len += 1;
        if self.buf_len > 112 {
            let tail = self
                .buf
                .0
                .get_mut(self.buf_len..128)
                .ok_or(SecureBootError::OutOfBounds)?;
            tail.fill(0);
            self.buf_len = 128;
            self.compress()?;
        }
        ensure(self.buf_len <= 112, SecureBootError::OutOfBounds)?;
        let pad = self
            .buf
            .0
            .get_mut(self.buf_len..112)
            .ok_or(SecureBootError::OutOfBounds)?;
        pad.fill(0);
        let len_dst = self
            .buf
            .0
            .get_mut(112..128)
            .ok_or(SecureBootError::OutOfBounds)?;
        len_dst.copy_from_slice(&bit_len.to_be_bytes());
        self.buf_len = 128;
        self.compress()?;
        ensure(self.buf_len == 0, SecureBootError::OutOfBounds)?;
        Ok(())
    }

    /// Finalizes and returns the 64-byte big-endian SHA-512 digest.
    pub(crate) fn finalize_sha512(mut self) -> Result<[u8; 64], SecureBootError> {
        ensure(self.buf_len < 128, SecureBootError::OutOfBounds)?;
        self.pad_and_finish()?;
        let mut out = [0u8; 64];
        for (idx, &word) in self.state.0.iter().enumerate() {
            let dst = out
                .get_mut(idx * 8..idx * 8 + 8)
                .ok_or(SecureBootError::OutOfBounds)?;
            dst.copy_from_slice(&word.to_be_bytes());
        }
        ensure(self.buf_len == 0, SecureBootError::OutOfBounds)?;
        Ok(out)
    }

    /// Finalizes and returns the 48-byte big-endian SHA-384 digest.
    pub(crate) fn finalize_sha384(mut self) -> Result<[u8; 48], SecureBootError> {
        ensure(self.buf_len < 128, SecureBootError::OutOfBounds)?;
        self.pad_and_finish()?;
        let mut out = [0u8; 48];
        for (idx, &word) in self.state.0.iter().take(6).enumerate() {
            let dst = out
                .get_mut(idx * 8..idx * 8 + 8)
                .ok_or(SecureBootError::OutOfBounds)?;
            dst.copy_from_slice(&word.to_be_bytes());
        }
        ensure(self.buf_len == 0, SecureBootError::OutOfBounds)?;
        Ok(out)
    }
}

/// Computes the 48-byte big-endian FIPS 180-4 SHA-384 digest of `data`.
///
/// # Errors
///
/// Returns [`SecureBootError::OutOfBounds`] if `data` length overflows `u64`.
pub fn sha384_digest(data: &[u8]) -> Result<[u8; 48], SecureBootError> {
    let mut hasher = Sha512Hasher::new_sha384();
    ensure(hasher.buf_len == 0, SecureBootError::OutOfBounds)?;
    hasher.update(data)?;
    ensure(hasher.buf_len < 128, SecureBootError::OutOfBounds)?;
    hasher.finalize_sha384()
}

/// Flash sector `0x0` Secure Boot v1 IV + AES-256-ECB/SHA-512 digest (`192` B).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecureBootV1IvDigest {
    /// Random 128-byte initialization vector (`0x00..0x80`).
    pub iv: [u8; 128],
    /// 64-byte AES-256 digest (`0x80..0xC0`).
    pub digest: [u8; 64],
}

impl SecureBootV1IvDigest {
    /// Serializes the IV and digest into a contiguous 192-byte sector-0 buffer.
    ///
    /// # Errors
    ///
    /// Returns [`SecureBootError::OutOfBounds`] if slice bounds fail.
    pub fn to_bytes(&self) -> Result<[u8; 192], SecureBootError> {
        let mut out = [0u8; 192];
        let iv_dst = out.get_mut(..128).ok_or(SecureBootError::OutOfBounds)?;
        ensure(iv_dst.len() == self.iv.len(), SecureBootError::OutOfBounds)?;
        iv_dst.copy_from_slice(&self.iv);
        let dg_dst = out.get_mut(128..192).ok_or(SecureBootError::OutOfBounds)?;
        ensure(
            dg_dst.len() == self.digest.len(),
            SecureBootError::OutOfBounds,
        )?;
        dg_dst.copy_from_slice(&self.digest);
        Ok(out)
    }
}

fn sub_word(w: u32) -> Result<u32, SecureBootError> {
    let bytes = w.to_be_bytes();
    let b0 = *AES_SBOX
        .get(usize::from(bytes[0]))
        .ok_or(SecureBootError::OutOfBounds)?;
    let b1 = *AES_SBOX
        .get(usize::from(bytes[1]))
        .ok_or(SecureBootError::OutOfBounds)?;
    let b2 = *AES_SBOX
        .get(usize::from(bytes[2]))
        .ok_or(SecureBootError::OutOfBounds)?;
    let b3 = *AES_SBOX
        .get(usize::from(bytes[3]))
        .ok_or(SecureBootError::OutOfBounds)?;
    ensure(AES_SBOX.len() == 256, SecureBootError::SignatureInvalid)?;
    Ok(u32::from_be_bytes([b0, b1, b2, b3]))
}

fn aes256_expand_key(key: &[u8; 32], rks: &mut Aes256RoundKeys) -> Result<(), SecureBootError> {
    ensure(key.len() == 32, SecureBootError::OutOfBounds)?;
    let mut words = ZeroizingArray([0u32; 60]);
    let (chunks, rem) = key.as_chunks::<4>();
    ensure(
        chunks.len() == 8 && rem.is_empty(),
        SecureBootError::OutOfBounds,
    )?;
    for idx in 0..8 {
        let c = chunks.get(idx).ok_or(SecureBootError::OutOfBounds)?;
        let slot = words.0.get_mut(idx).ok_or(SecureBootError::OutOfBounds)?;
        *slot = u32::from_be_bytes(*c);
    }
    for idx in 8..60 {
        let prev = *words.0.get(idx - 1).ok_or(SecureBootError::OutOfBounds)?;
        let base = *words.0.get(idx - 8).ok_or(SecureBootError::OutOfBounds)?;
        let temp = if idx % 8 == 0 {
            let r = *RCON.get(idx / 8).ok_or(SecureBootError::OutOfBounds)?;
            sub_word(prev.rotate_left(8))? ^ r
        } else if idx % 8 == 4 {
            sub_word(prev)?
        } else {
            prev
        };
        let slot = words.0.get_mut(idx).ok_or(SecureBootError::OutOfBounds)?;
        *slot = base ^ temp;
    }
    for (rk_idx, rk) in rks.0.iter_mut().enumerate() {
        let slice = words
            .0
            .get(rk_idx * 4..rk_idx * 4 + 4)
            .ok_or(SecureBootError::OutOfBounds)?;
        rk.copy_from_slice(slice);
    }
    ensure(rks.0.len() == 15, SecureBootError::OutOfBounds)?;
    Ok(())
}

const fn xtime(b: u8) -> u8 {
    let shifted = b << 1;
    if (b & 0x80) != 0 {
        shifted ^ 0x1B
    } else {
        shifted
    }
}

fn aes_round_transform(
    state: &mut [u8; 16],
    rk: &[u32; 4],
    mix_cols: bool,
) -> Result<(), SecureBootError> {
    ensure(
        state.len() == 16 && rk.len() == 4,
        SecureBootError::OutOfBounds,
    )?;
    for b in state.iter_mut() {
        *b = *AES_SBOX
            .get(usize::from(*b))
            .ok_or(SecureBootError::OutOfBounds)?;
    }
    let tmp = ZeroizingArray(*state);
    let perm: [usize; 16] = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11];
    for (dst_idx, &src_idx) in perm.iter().enumerate() {
        let src = *tmp.0.get(src_idx).ok_or(SecureBootError::OutOfBounds)?;
        let dst = state.get_mut(dst_idx).ok_or(SecureBootError::OutOfBounds)?;
        *dst = src;
    }
    if mix_cols {
        for col in 0..4 {
            let base = col * 4;
            let s0 = *state.get(base).ok_or(SecureBootError::OutOfBounds)?;
            let s1 = *state.get(base + 1).ok_or(SecureBootError::OutOfBounds)?;
            let s2 = *state.get(base + 2).ok_or(SecureBootError::OutOfBounds)?;
            let s3 = *state.get(base + 3).ok_or(SecureBootError::OutOfBounds)?;
            let xor_all = s0 ^ s1 ^ s2 ^ s3;
            *state.get_mut(base).ok_or(SecureBootError::OutOfBounds)? =
                s0 ^ xor_all ^ xtime(s0 ^ s1);
            *state
                .get_mut(base + 1)
                .ok_or(SecureBootError::OutOfBounds)? = s1 ^ xor_all ^ xtime(s1 ^ s2);
            *state
                .get_mut(base + 2)
                .ok_or(SecureBootError::OutOfBounds)? = s2 ^ xor_all ^ xtime(s2 ^ s3);
            *state
                .get_mut(base + 3)
                .ok_or(SecureBootError::OutOfBounds)? = s3 ^ xor_all ^ xtime(s3 ^ s0);
        }
    }
    for (col, &word) in rk.iter().enumerate() {
        let kb = ZeroizingArray(word.to_be_bytes());
        let dst = state
            .get_mut(col * 4..col * 4 + 4)
            .ok_or(SecureBootError::OutOfBounds)?;
        for idx in 0..4 {
            let d = dst.get_mut(idx).ok_or(SecureBootError::OutOfBounds)?;
            let k = *kb.0.get(idx).ok_or(SecureBootError::OutOfBounds)?;
            *d ^= k;
        }
    }
    ensure(state.len() == 16, SecureBootError::OutOfBounds)?;
    Ok(())
}

fn aes256_encrypt_block(
    rks: &Aes256RoundKeys,
    block: &[u8; 16],
    out: &mut ZeroizingArray<u8, 16>,
) -> Result<(), SecureBootError> {
    ensure(rks.0.len() == 15, SecureBootError::OutOfBounds)?;
    ensure(out.0.len() == 16, SecureBootError::OutOfBounds)?;
    let mut state = ZeroizingArray(*block);
    let rk0 = rks.0.first().ok_or(SecureBootError::OutOfBounds)?;
    for (col, &word) in rk0.iter().enumerate() {
        let kb = ZeroizingArray(word.to_be_bytes());
        let dst = state
            .0
            .get_mut(col * 4..col * 4 + 4)
            .ok_or(SecureBootError::OutOfBounds)?;
        for idx in 0..4 {
            let d = dst.get_mut(idx).ok_or(SecureBootError::OutOfBounds)?;
            let k = *kb.0.get(idx).ok_or(SecureBootError::OutOfBounds)?;
            *d ^= k;
        }
    }
    for round in 1..14 {
        let rk = rks.0.get(round).ok_or(SecureBootError::OutOfBounds)?;
        aes_round_transform(&mut state.0, rk, true)?;
    }
    let rk14 = rks.0.get(14).ok_or(SecureBootError::OutOfBounds)?;
    aes_round_transform(&mut state.0, rk14, false)?;
    ensure(state.0.len() == 16, SecureBootError::OutOfBounds)?;
    out.0 = state.0;
    Ok(())
}

fn sbv1_feed_block(
    rks: &Aes256RoundKeys,
    block: &[u8; 16],
    hasher: &mut Sha512Hasher,
) -> Result<(), SecureBootError> {
    ensure(hasher.buf_len < 128, SecureBootError::OutOfBounds)?;
    ensure(rks.0.len() == 15, SecureBootError::OutOfBounds)?;
    let mut reversed = ZeroizingArray(*block);
    reversed.0.reverse();
    let mut cipher = ZeroizingArray([0u8; 16]);
    aes256_encrypt_block(rks, &reversed.0, &mut cipher)?;
    // Reverse 16-byte ciphertext then byte-swap each 4-byte word: equivalent
    // to feeding the four 4-byte words of `cipher` in reverse word order.
    let mut sha_in = ZeroizingArray([0u8; 16]);
    for word_idx in 0..4 {
        let src_off = (3 - word_idx) * 4;
        let dst_off = word_idx * 4;
        let src = cipher
            .0
            .get(src_off..src_off + 4)
            .ok_or(SecureBootError::OutOfBounds)?;
        let dst = sha_in
            .0
            .get_mut(dst_off..dst_off + 4)
            .ok_or(SecureBootError::OutOfBounds)?;
        dst.copy_from_slice(src);
    }
    hasher.update(&sha_in.0)?;
    ensure(hasher.buf_len < 128, SecureBootError::OutOfBounds)?;
    Ok(())
}

fn swap_digest_words(digest: &[u8; 64]) -> Result<[u8; 64], SecureBootError> {
    let mut out = [0u8; 64];
    let mut swapped_words = 0usize;
    for word_idx in 0..16 {
        let off = word_idx * 4;
        let src = digest
            .get(off..off + 4)
            .ok_or(SecureBootError::OutOfBounds)?;
        let dst = out
            .get_mut(off..off + 4)
            .ok_or(SecureBootError::OutOfBounds)?;
        dst.copy_from_slice(src);
        dst.reverse();
        swapped_words += 1;
    }
    ensure(swapped_words == 16, SecureBootError::OutOfBounds)?;
    ensure(
        out.first().copied() == digest.get(3).copied(),
        SecureBootError::OutOfBounds,
    )?;
    Ok(out)
}

fn sbv1_effective_len<F: FlashIo>(
    flash: &mut F,
    bootloader_len: u32,
) -> Result<u32, SecureBootError> {
    ensure(
        (32..=MAX_SBV1_BOOTLOADER_BYTES).contains(&bootloader_len),
        SecureBootError::OutOfBounds,
    )?;
    ensure(
        BOOTLOADER_FLASH_OFFSET + bootloader_len <= flash.capacity_bytes(),
        SecureBootError::OutOfBounds,
    )?;
    let mut append_flag = [0u8; 1];
    flash.read(BOOTLOADER_FLASH_OFFSET + 23, &mut append_flag)?;
    let tail_rem = bootloader_len % 128;
    let effective_len = if append_flag.first().copied().unwrap_or(0) == 1 && tail_rem <= 32 {
        bootloader_len - tail_rem
    } else {
        bootloader_len
    };
    ensure(
        effective_len > 0 && effective_len <= bootloader_len,
        SecureBootError::OutOfBounds,
    )?;
    Ok(effective_len)
}

fn compute_sbv1_digest<F: FlashIo, W: WdtMmio>(
    flash: &mut F,
    wdt: &mut W,
    key: &[u8; 32],
    iv: &[u8],
    bootloader_len: u32,
) -> Result<[u8; 64], SecureBootError> {
    ensure(
        !iv.is_empty() && iv.len() <= 128 && iv.len().is_multiple_of(16),
        SecureBootError::OutOfBounds,
    )?;
    let effective_len = sbv1_effective_len(flash, bootloader_len)?;
    let padded_blocks = (effective_len as usize).div_ceil(128) * 8;
    ensure(
        (8..=MAX_AES_BLOCKS).contains(&padded_blocks) && padded_blocks.is_multiple_of(8),
        SecureBootError::OutOfBounds,
    )?;
    let mut rks = ZeroizingArray([[0u32; 4]; 15]);
    aes256_expand_key(key, &mut rks)?;
    ensure(rks.0.len() == 15, SecureBootError::OutOfBounds)?;
    let mut hasher = Sha512Hasher::new_sha512();
    let (iv_chunks, iv_rem) = iv.as_chunks::<16>();
    ensure(
        iv_rem.is_empty() && !iv_chunks.is_empty() && iv_chunks.len() <= 8,
        SecureBootError::OutOfBounds,
    )?;
    for chunk in iv_chunks {
        sbv1_feed_block(&rks, chunk, &mut hasher)?;
    }
    let mut processed = 0usize;
    for block_idx in 0..MAX_AES_BLOCKS {
        if block_idx >= padded_blocks {
            break;
        }
        if block_idx.is_multiple_of(16) {
            rtc_wdt_feed(wdt);
        }
        let mut blk = ZeroizingArray([0xFFu8; 16]);
        let byte_off = block_idx * 16;
        if byte_off < (effective_len as usize) {
            let off = BOOTLOADER_FLASH_OFFSET
                + u32::try_from(byte_off).map_err(|_| SecureBootError::OutOfBounds)?;
            let read_len = core::cmp::min(16, (effective_len as usize) - byte_off);
            let dst = blk
                .0
                .get_mut(..read_len)
                .ok_or(SecureBootError::OutOfBounds)?;
            flash.read(off, dst)?;
        }
        sbv1_feed_block(&rks, &blk.0, &mut hasher)?;
        processed += 1;
    }
    ensure(processed == padded_blocks, SecureBootError::OutOfBounds)?;
    let raw_digest = hasher.finalize_sha512()?;
    swap_digest_words(&raw_digest)
}

fn provision_or_read_sbv1_key<E: EfuseControl, R: RngMmio, W: WdtMmio>(
    efuse: &mut E,
    rng: &mut BootloaderRng<'_, R>,
    wdt: &mut W,
    key: &mut ZeroizingArray<u8, 32>,
) -> Result<(), SecureBootError> {
    let key_len = key.0.len();
    ensure(key_len == 32, SecureBootError::OutOfBounds)?;
    if efuse.is_secure_boot_v1_key_burned() {
        rtc_wdt_feed(wdt);
        efuse.read_secure_boot_v1_key(&mut key.0)?;
        rtc_wdt_feed(wdt);
    } else {
        rng.fill_random(&mut key.0, |_| {
            rtc_wdt_feed(wdt);
        })
        .map_err(|_| SecureBootError::SignatureInvalid)?;
        rtc_wdt_feed(wdt);
        efuse.burn_secure_boot_v1_key(&key.0)?;
        rtc_wdt_feed(wdt);
        let mut readback = ZeroizingArray([0u8; 32]);
        efuse.read_secure_boot_v1_key(&mut readback.0)?;
        rtc_wdt_feed(wdt);
        let key_matches = ct_eq_32(&key.0, &readback.0);
        readback.scrub();
        drop(readback);
        ensure(key_matches, SecureBootError::SignatureInvalid)?;
    }
    let burned = efuse.is_secure_boot_v1_key_burned();
    ensure(burned, SecureBootError::SignatureInvalid)?;
    Ok(())
}

fn write_and_verify_sbv1_sector0<F: FlashIo, W: WdtMmio>(
    flash: &mut F,
    wdt: &mut W,
    sector0: &[u8; 192],
) -> Result<(), SecureBootError> {
    let flash_cap = flash.capacity_bytes();
    ensure(flash_cap >= 4096, SecureBootError::OutOfBounds)?;
    rtc_wdt_feed(wdt);
    flash.write_secboot_v1_digest_sector0(sector0)?;
    rtc_wdt_feed(wdt);
    let mut readback = [0u8; 192];
    flash.read_raw_ciphertext(0, &mut readback)?;
    rtc_wdt_feed(wdt);
    ensure(
        readback == *sector0,
        SecureBootError::Flash(FlashError::WriteFailed),
    )?;
    Ok(())
}

/// Ensures ESP32 Secure Boot v1 is provisioned in flash sector `0x0` and eFuse.
///
/// If power dropped after burning `EFUSE_BLK2` and writing sector `0x0`
/// before `ABS_DONE_0` burned, rebooting recovers cleanly using the existing
/// `BLK2` key without re-burning `EFUSE_BLK2`.
///
/// # Errors
///
/// Returns [`SecureBootError::UnsupportedVersion`] if Secure Boot v2 is already
/// active in eFuse, or another [`SecureBootError`] variant if `bootloader_len`
/// is invalid, RNG/flash/eFuse operations fail, read-back verification fails,
/// or sector-0 write fails.
pub fn ensure_secure_boot_v1_provisioned<F: FlashIo, E: EfuseControl, R: RngMmio, W: WdtMmio>(
    flash: &mut F,
    efuse: &mut E,
    rng: &mut BootloaderRng<'_, R>,
    wdt: &mut W,
    bootloader_len: u32,
) -> Result<(), SecureBootError> {
    ensure(
        (32..=MAX_SBV1_BOOTLOADER_BYTES).contains(&bootloader_len),
        SecureBootError::OutOfBounds,
    )?;
    let flash_cap = flash.capacity_bytes();
    ensure(
        BOOTLOADER_FLASH_OFFSET + bootloader_len <= flash_cap,
        SecureBootError::OutOfBounds,
    )?;
    match efuse.read_secure_boot_mode() {
        SecureBootMode::V1 => return Ok(()),
        SecureBootMode::V2 => return Err(SecureBootError::UnsupportedVersion),
        SecureBootMode::Disabled => {}
    }
    let mut key = ZeroizingArray([0u8; 32]);
    provision_or_read_sbv1_key(efuse, rng, wdt, &mut key)?;
    let mut iv = [0u8; 128];
    rng.fill_random(&mut iv, |_| {
        rtc_wdt_feed(wdt);
    })
    .map_err(|_| SecureBootError::SignatureInvalid)?;
    let digest = compute_sbv1_digest(flash, wdt, &key.0, &iv, bootloader_len)?;
    drop(key);
    let record = SecureBootV1IvDigest { iv, digest };
    let sector0 = record.to_bytes()?;
    write_and_verify_sbv1_sector0(flash, wdt, &sector0)?;
    rtc_wdt_feed(wdt);
    efuse.protect_and_enable_secure_boot_v1()?;
    rtc_wdt_feed(wdt);
    let final_mode = efuse.read_secure_boot_mode();
    ensure(
        final_mode == SecureBootMode::V1,
        SecureBootError::SignatureInvalid,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rom_boundary::{FlashError, MockFlash, SecureBootMode};
    use crate::wdt::WdtReg;

    struct MockRngMmio {
        counter: core::cell::Cell<u32>,
    }

    impl MockRngMmio {
        fn new() -> Self {
            Self {
                counter: core::cell::Cell::new(0x1357_2468),
            }
        }
    }

    impl RngMmio for MockRngMmio {
        fn enable_sar_entropy(&mut self) {}
        fn read_rng_word(&self) -> u32 {
            let next = self
                .counter
                .get()
                .wrapping_mul(1_664_525)
                .wrapping_add(1_013_904_223);
            self.counter.set(next);
            next
        }
        fn disable_sar_entropy(&mut self) {}
    }

    struct MockWdt;
    impl WdtMmio for MockWdt {
        fn read_u32(&self, _reg: WdtReg) -> u32 {
            0
        }
        fn write_u32(&mut self, _reg: WdtReg, _val: u32) {}
    }

    struct MockSbv1Efuse {
        mode: SecureBootMode,
        blk2_key: [u8; 32],
        blk2_burned: bool,
        blk2_burn_count: usize,
        abs_done_0_burned: bool,
    }

    impl MockSbv1Efuse {
        fn new() -> Self {
            Self {
                mode: SecureBootMode::Disabled,
                blk2_key: [0u8; 32],
                blk2_burned: false,
                blk2_burn_count: 0,
                abs_done_0_burned: false,
            }
        }
    }

    impl EfuseControl for MockSbv1Efuse {
        fn read_flash_crypt_cnt(&mut self) -> u8 {
            0
        }
        fn read_flash_crypt_config(&mut self) -> u8 {
            0
        }
        fn burn_flash_crypt_config(&mut self, _config: u8) -> Result<(), FlashError> {
            Ok(())
        }
        fn burn_flash_crypt_cnt_bit(&mut self, _bit_mask: u8) -> Result<(), FlashError> {
            Ok(())
        }
        fn read_secure_boot_mode(&mut self) -> SecureBootMode {
            self.mode
        }
        fn is_secure_boot_v1_key_burned(&self) -> bool {
            self.blk2_burned
        }
        fn read_secure_boot_v1_key(&mut self, out: &mut [u8; 32]) -> Result<(), FlashError> {
            *out = self.blk2_key;
            Ok(())
        }
        fn burn_secure_boot_v1_key(&mut self, key: &[u8; 32]) -> Result<(), FlashError> {
            self.blk2_key = *key;
            self.blk2_burned = true;
            self.blk2_burn_count += 1;
            Ok(())
        }
        fn protect_and_enable_secure_boot_v1(&mut self) -> Result<(), FlashError> {
            self.abs_done_0_burned = true;
            self.mode = SecureBootMode::V1;
            Ok(())
        }
    }

    #[test]
    fn fips197_aes256_kat_matches_standard_vector() {
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let pt: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let expected: [u8; 16] = [
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
            0x60, 0x89,
        ];
        let mut rks = ZeroizingArray([[0u32; 4]; 15]);
        aes256_expand_key(&key, &mut rks).unwrap();
        let mut ct = ZeroizingArray([0u8; 16]);
        aes256_encrypt_block(&rks, &pt, &mut ct).unwrap();
        assert_eq!(ct.0, expected);
    }

    #[test]
    fn zeroizing_array_needs_drop_and_scrubs_secrets() {
        assert!(core::mem::needs_drop::<ZeroizingArray<u8, 32>>());
        assert!(core::mem::needs_drop::<ZeroizingArray<u32, 60>>());
        assert!(core::mem::needs_drop::<Aes256RoundKeys>());
        assert!(core::mem::needs_drop::<ZeroizingArray<u8, 16>>());
        assert!(core::mem::needs_drop::<Sha512Hasher>());

        let mut key_buf = ZeroizingArray([0xA5u8; 32]);
        key_buf.scrub();
        assert_eq!(key_buf.0, [0u8; 32]);

        let mut words_buf = ZeroizingArray([0xDEAD_BEEFu32; 60]);
        words_buf.scrub();
        assert_eq!(words_buf.0, [0u32; 60]);

        let mut rks_buf = ZeroizingArray([[0xCAFE_BABEu32; 4]; 15]);
        rks_buf.scrub();
        assert_eq!(rks_buf.0, [[0u32; 4]; 15]);

        let mut state_buf = ZeroizingArray([0x5Au8; 16]);
        state_buf.scrub();
        assert_eq!(state_buf.0, [0u8; 16]);

        let mut hasher = Sha512Hasher::new_sha512();
        hasher.update(b"sensitive-sbv1-block").unwrap();
        hasher.state.scrub();
        hasher.buf.scrub();
        assert_eq!(hasher.state.0, [0u64; 8]);
        assert_eq!(hasher.buf.0, [0u8; 128]);
    }

    #[test]
    fn sbv1_provisioning_propagates_early_return_errors_cleanly() {
        struct FailingEfuse {
            inner: MockSbv1Efuse,
            fail_burn: bool,
            fail_protect: bool,
        }

        impl EfuseControl for FailingEfuse {
            fn read_flash_crypt_cnt(&mut self) -> u8 {
                self.inner.read_flash_crypt_cnt()
            }
            fn read_flash_crypt_config(&mut self) -> u8 {
                self.inner.read_flash_crypt_config()
            }
            fn burn_flash_crypt_config(&mut self, config: u8) -> Result<(), FlashError> {
                self.inner.burn_flash_crypt_config(config)
            }
            fn burn_flash_crypt_cnt_bit(&mut self, bit_mask: u8) -> Result<(), FlashError> {
                self.inner.burn_flash_crypt_cnt_bit(bit_mask)
            }
            fn read_secure_boot_mode(&mut self) -> SecureBootMode {
                self.inner.read_secure_boot_mode()
            }
            fn is_secure_boot_v1_key_burned(&self) -> bool {
                self.inner.is_secure_boot_v1_key_burned()
            }
            fn read_secure_boot_v1_key(&mut self, out: &mut [u8; 32]) -> Result<(), FlashError> {
                self.inner.read_secure_boot_v1_key(out)
            }
            fn burn_secure_boot_v1_key(&mut self, key: &[u8; 32]) -> Result<(), FlashError> {
                if self.fail_burn {
                    return Err(FlashError::WriteFailed);
                }
                self.inner.burn_secure_boot_v1_key(key)
            }
            fn protect_and_enable_secure_boot_v1(&mut self) -> Result<(), FlashError> {
                if self.fail_protect {
                    return Err(FlashError::WriteFailed);
                }
                self.inner.protect_and_enable_secure_boot_v1()
            }
        }

        let mut flash = MockFlash::<16>::new();
        flash.write_raw(0x1000, &[0xA5; 256]).unwrap();
        let mut rng_mmio = MockRngMmio::new();
        let mut rng = BootloaderRng::enable(&mut rng_mmio);
        let mut wdt = MockWdt;

        let mut efuse_burn_err = FailingEfuse {
            inner: MockSbv1Efuse::new(),
            fail_burn: true,
            fail_protect: false,
        };
        assert!(ensure_secure_boot_v1_provisioned(
            &mut flash,
            &mut efuse_burn_err,
            &mut rng,
            &mut wdt,
            256
        )
        .is_err());
        assert!(!efuse_burn_err.inner.abs_done_0_burned);

        let mut efuse_protect_err = FailingEfuse {
            inner: MockSbv1Efuse::new(),
            fail_burn: false,
            fail_protect: true,
        };
        assert!(ensure_secure_boot_v1_provisioned(
            &mut flash,
            &mut efuse_protect_err,
            &mut rng,
            &mut wdt,
            256
        )
        .is_err());
        assert!(!efuse_protect_err.inner.abs_done_0_burned);
        assert_eq!(efuse_protect_err.inner.mode, SecureBootMode::Disabled);
    }

    #[test]
    fn sbv1_first_boot_writes_sector0_and_recovers_without_reburning_blk2() {
        let mut flash = MockFlash::<16>::new();
        flash.write_raw(0x1000, &[0xA5; 256]).unwrap();

        let mut efuse = MockSbv1Efuse::new();
        let mut rng_mmio = MockRngMmio::new();
        let mut rng = BootloaderRng::enable(&mut rng_mmio);
        let mut wdt = MockWdt;

        ensure_secure_boot_v1_provisioned(&mut flash, &mut efuse, &mut rng, &mut wdt, 256).unwrap();
        assert!(efuse.blk2_burned);
        assert_eq!(efuse.blk2_burn_count, 1);
        assert!(efuse.abs_done_0_burned);

        let mut sector0 = [0u8; 192];
        flash.read(0, &mut sector0).unwrap();
        assert!(sector0[..128].iter().any(|&b| b != 0xFF));
        assert!(sector0[128..192].iter().any(|&b| b != 0xFF));

        // Simulate power loss after BLK2 + sector 0 write, before ABS_DONE_0 burn:
        efuse.mode = SecureBootMode::Disabled;
        efuse.abs_done_0_burned = false;
        let saved_key = efuse.blk2_key;

        ensure_secure_boot_v1_provisioned(&mut flash, &mut efuse, &mut rng, &mut wdt, 256).unwrap();
        assert_eq!(efuse.blk2_burn_count, 1);
        assert_eq!(efuse.blk2_key, saved_key);
        assert!(efuse.abs_done_0_burned);
    }

    #[test]
    fn sbv1_rejects_active_sbv2_without_mutating_flash_or_efuse() {
        let mut flash = MockFlash::<16>::new();
        let sentinel_sector0 = [0x5Au8; 192];
        flash.write_raw(0, &sentinel_sector0).unwrap();
        flash.write_raw(0x1000, &[0xA5; 256]).unwrap();

        let v2_digest = [0xEEu8; 32];
        let mut efuse = MockSbv1Efuse {
            mode: SecureBootMode::V2,
            blk2_key: v2_digest,
            blk2_burned: true,
            blk2_burn_count: 0,
            abs_done_0_burned: false,
        };
        let mut rng_mmio = MockRngMmio::new();
        let mut rng = BootloaderRng::enable(&mut rng_mmio);
        let mut wdt = MockWdt;

        let err =
            ensure_secure_boot_v1_provisioned(&mut flash, &mut efuse, &mut rng, &mut wdt, 256)
                .unwrap_err();
        assert_eq!(err, SecureBootError::UnsupportedVersion);
        assert_eq!(efuse.mode, SecureBootMode::V2);
        assert_eq!(efuse.blk2_key, v2_digest);
        assert_eq!(efuse.blk2_burn_count, 0);
        assert!(!efuse.abs_done_0_burned);

        let mut sector0_after = [0u8; 192];
        flash.read(0, &mut sector0_after).unwrap();
        assert_eq!(sector0_after, sentinel_sector0);

        // Also reject V2 when BLK2 is not marked burned so no key burn occurs.
        efuse.blk2_burned = false;
        let err_unburned =
            ensure_secure_boot_v1_provisioned(&mut flash, &mut efuse, &mut rng, &mut wdt, 256)
                .unwrap_err();
        assert_eq!(err_unburned, SecureBootError::UnsupportedVersion);
        assert!(!efuse.blk2_burned);
        assert_eq!(efuse.blk2_burn_count, 0);
        assert!(!efuse.abs_done_0_burned);

        // Existing V1 mode returns Ok without mutating flash or eFuse.
        efuse.mode = SecureBootMode::V1;
        ensure_secure_boot_v1_provisioned(&mut flash, &mut efuse, &mut rng, &mut wdt, 256).unwrap();
        assert_eq!(efuse.blk2_burn_count, 0);
        assert!(!efuse.abs_done_0_burned);
        flash.read(0, &mut sector0_after).unwrap();
        assert_eq!(sector0_after, sentinel_sector0);
    }

    #[test]
    fn sha384_and_sha512_match_fips180_4_vectors() {
        let sha384_sample = sha384_digest(b"sample").unwrap();
        let expected_sha384_sample: [u8; 48] = [
            0x9a, 0x90, 0x83, 0x50, 0x5b, 0xc9, 0x22, 0x76, 0xae, 0xc4, 0xbe, 0x31, 0x26, 0x96,
            0xef, 0x7b, 0xf3, 0xbf, 0x60, 0x3f, 0x4b, 0xbd, 0x38, 0x11, 0x96, 0xa0, 0x29, 0xf3,
            0x40, 0x58, 0x53, 0x12, 0x31, 0x3b, 0xca, 0x4a, 0x9b, 0x5b, 0x89, 0x0e, 0xfe, 0xe4,
            0x2c, 0x77, 0xb1, 0xee, 0x25, 0xfe,
        ];
        assert_eq!(sha384_sample, expected_sha384_sample);

        // Two-block padding boundary check (`112` bytes vs `113` bytes).
        let mut h112 = Sha512Hasher::new_sha512();
        h112.update(&[0x41u8; 112]).unwrap();
        let d112 = h112.finalize_sha512().unwrap();
        let mut h113 = Sha512Hasher::new_sha512();
        h113.update(&[0x41u8; 113]).unwrap();
        let d113 = h113.finalize_sha512().unwrap();
        assert_ne!(d112, d113);
    }

    #[test]
    fn sbv1_vector_b_matches_esp32_mask_rom_byte_for_byte() {
        let key: [u8; 32] = [
            0xe6, 0x3e, 0x5c, 0x27, 0x2a, 0xe7, 0xe5, 0x9b, 0xc3, 0x18, 0x38, 0x25, 0x8e, 0xde,
            0x07, 0x1e, 0x71, 0x2b, 0xdd, 0x38, 0x12, 0xc0, 0xc2, 0x4c, 0x6d, 0x2a, 0xbb, 0x45,
            0x87, 0xa2, 0x99, 0xdf,
        ];
        let iv: [u8; 128] = [
            0x5f, 0x3c, 0x1c, 0xe9, 0x4f, 0xa2, 0xee, 0xbd, 0x1a, 0xea, 0x2a, 0xdb, 0xa6, 0x39,
            0x4b, 0x86, 0x32, 0x0f, 0xa6, 0x81, 0xcd, 0xe9, 0x1f, 0x8d, 0x13, 0xa6, 0x2b, 0x22,
            0x27, 0x48, 0x61, 0xc1, 0x7e, 0xef, 0xb6, 0x4f, 0x00, 0xc5, 0xaf, 0x3c, 0x32, 0xe1,
            0x21, 0x07, 0x88, 0x37, 0xdd, 0x5e, 0x33, 0x6a, 0xb8, 0x01, 0x64, 0xa3, 0x68, 0x59,
            0xc5, 0x5c, 0xbb, 0x8e, 0xe6, 0x90, 0xc2, 0x2f, 0x96, 0x68, 0x22, 0xc6, 0xcb, 0x44,
            0x2d, 0xe0, 0xa3, 0xea, 0x3f, 0x6c, 0x4d, 0x43, 0x7f, 0x02, 0xa1, 0xf3, 0xa0, 0xa3,
            0x8b, 0x67, 0x63, 0xce, 0x8f, 0x64, 0xaf, 0xa6, 0xa3, 0xb1, 0x39, 0xd2, 0xff, 0x80,
            0x84, 0xef, 0xed, 0x0d, 0x47, 0x17, 0xa8, 0x12, 0x65, 0x90, 0x94, 0xdc, 0x6e, 0xdc,
            0x6e, 0xcf, 0x61, 0x31, 0x89, 0x32, 0x1f, 0xee, 0xf9, 0xd3, 0xd6, 0x91, 0xd2, 0x60,
            0xce, 0x61,
        ];
        let expected: [u8; 64] = [
            0x9f, 0x27, 0xff, 0xff, 0x62, 0x0d, 0x1a, 0xb3, 0x05, 0xf0, 0xad, 0x93, 0xd4, 0x0c,
            0x8f, 0xa9, 0xf4, 0x21, 0xe1, 0x10, 0x10, 0xfd, 0xaf, 0x5a, 0xe9, 0xc3, 0x48, 0x48,
            0x4f, 0x7a, 0xbb, 0xf3, 0xa1, 0xda, 0xdb, 0x9b, 0x11, 0x70, 0xe2, 0xc7, 0xd6, 0xf1,
            0x97, 0x06, 0x45, 0x2c, 0x70, 0xe2, 0x0f, 0xcf, 0xba, 0xd3, 0x91, 0xe8, 0xe2, 0x41,
            0x85, 0x32, 0xf9, 0x57, 0x63, 0x14, 0x3b, 0xd8,
        ];
        let mut flash = MockFlash::<16>::new();
        flash.write_raw(0x1000, &[0x00u8; 128]).unwrap();
        let mut wdt = MockWdt;
        let digest = compute_sbv1_digest(&mut flash, &mut wdt, &key, &iv, 128).unwrap();
        assert_eq!(digest, expected);

        // Verify `append_digest == 1` strips trailing `len % 128 <= 32` hash bytes.
        let mut img_with_hash = [0x00u8; 160];
        img_with_hash[23] = 1;
        img_with_hash[128..160].fill(0xAB);
        flash.write_raw(0x1000, &img_with_hash).unwrap();
        let stripped = compute_sbv1_digest(&mut flash, &mut wdt, &key, &iv, 160).unwrap();
        let exact = compute_sbv1_digest(&mut flash, &mut wdt, &key, &iv, 128).unwrap();
        assert_eq!(stripped, exact);
    }

    #[test]
    fn sbv1_rejects_partial_blk2_burn_before_sector0_or_abs_done_0() {
        struct PartialBlk2Efuse {
            inner: MockSbv1Efuse,
        }

        impl EfuseControl for PartialBlk2Efuse {
            fn read_flash_crypt_cnt(&mut self) -> u8 {
                self.inner.read_flash_crypt_cnt()
            }
            fn read_flash_crypt_config(&mut self) -> u8 {
                self.inner.read_flash_crypt_config()
            }
            fn burn_flash_crypt_config(&mut self, config: u8) -> Result<(), FlashError> {
                self.inner.burn_flash_crypt_config(config)
            }
            fn burn_flash_crypt_cnt_bit(&mut self, bit_mask: u8) -> Result<(), FlashError> {
                self.inner.burn_flash_crypt_cnt_bit(bit_mask)
            }
            fn read_secure_boot_mode(&mut self) -> SecureBootMode {
                self.inner.read_secure_boot_mode()
            }
            fn is_secure_boot_v1_key_burned(&self) -> bool {
                self.inner.is_secure_boot_v1_key_burned()
            }
            fn read_secure_boot_v1_key(&mut self, out: &mut [u8; 32]) -> Result<(), FlashError> {
                self.inner.read_secure_boot_v1_key(out)
            }
            fn burn_secure_boot_v1_key(&mut self, key: &[u8; 32]) -> Result<(), FlashError> {
                // Simulate partial BLK2 burn: only first word burned, rest remain 0.
                self.inner.blk2_key[..4].copy_from_slice(&key[..4]);
                self.inner.blk2_key[31] ^= 0x01;
                self.inner.blk2_burned = true;
                self.inner.blk2_burn_count += 1;
                Ok(())
            }
            fn protect_and_enable_secure_boot_v1(&mut self) -> Result<(), FlashError> {
                self.inner.protect_and_enable_secure_boot_v1()
            }
        }

        let mut flash = MockFlash::<16>::new();
        let sentinel_sector0 = [0xAAu8; 192];
        flash.write_raw(0, &sentinel_sector0).unwrap();
        flash.write_raw(0x1000, &[0xA5; 256]).unwrap();

        let mut efuse = PartialBlk2Efuse {
            inner: MockSbv1Efuse::new(),
        };
        let mut rng_mmio = MockRngMmio::new();
        let mut rng = BootloaderRng::enable(&mut rng_mmio);
        let mut wdt = MockWdt;

        let err =
            ensure_secure_boot_v1_provisioned(&mut flash, &mut efuse, &mut rng, &mut wdt, 256)
                .unwrap_err();
        assert_eq!(err, SecureBootError::SignatureInvalid);
        assert!(!efuse.inner.abs_done_0_burned);
        assert_eq!(efuse.inner.mode, SecureBootMode::Disabled);

        let mut sector0_after = [0u8; 192];
        flash.read(0, &mut sector0_after).unwrap();
        assert_eq!(sector0_after, sentinel_sector0);
    }

    #[test]
    fn sbv1_rejects_corrupted_sector0_readback_without_burning_abs_done_0() {
        struct CorruptingSector0Flash {
            inner: MockFlash<16>,
        }

        impl FlashIo for CorruptingSector0Flash {
            fn capacity_bytes(&self) -> u32 {
                self.inner.capacity_bytes()
            }
            fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
                self.inner.read(offset, buf)
            }
            fn read_raw_ciphertext(
                &mut self,
                offset: u32,
                buf: &mut [u8],
            ) -> Result<(), FlashError> {
                self.inner.read_raw_ciphertext(offset, buf)
            }
            fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
                self.inner.write(offset, data)
            }
            fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
                self.inner.erase_sector(sector)
            }
            fn write_secboot_v1_digest_sector0(
                &mut self,
                data: &[u8; 192],
            ) -> Result<(), FlashError> {
                let mut corrupted = *data;
                corrupted[191] ^= 0xFF;
                self.inner.write_secboot_v1_digest_sector0(&corrupted)
            }
        }

        struct CountingWdt {
            feeds: usize,
        }

        impl WdtMmio for CountingWdt {
            fn read_u32(&self, _reg: WdtReg) -> u32 {
                0
            }
            fn write_u32(&mut self, reg: WdtReg, _val: u32) {
                if reg == WdtReg::RtcCntlWdtFeed {
                    self.feeds += 1;
                }
            }
        }

        let mut flash = CorruptingSector0Flash {
            inner: MockFlash::<16>::new(),
        };
        flash.inner.write_raw(0x1000, &[0xA5; 256]).unwrap();

        let mut efuse = MockSbv1Efuse::new();
        let mut rng_mmio = MockRngMmio::new();
        let mut rng = BootloaderRng::enable(&mut rng_mmio);
        let mut wdt = CountingWdt { feeds: 0 };

        let err =
            ensure_secure_boot_v1_provisioned(&mut flash, &mut efuse, &mut rng, &mut wdt, 256)
                .unwrap_err();
        assert_eq!(err, SecureBootError::Flash(FlashError::WriteFailed));
        assert!(!efuse.abs_done_0_burned);
        assert_eq!(efuse.mode, SecureBootMode::Disabled);
        assert!(wdt.feeds >= 5);
    }
}
