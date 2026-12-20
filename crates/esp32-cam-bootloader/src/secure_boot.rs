//! Secure Boot v1/v2 signature verification and anti-rollback enforcement.
//!
//! Provides `#![no_std]` zero-heap verification for:
//! - Secure Boot v2 (RSA-3072 PSS with SHA-256 and eFuse BLK2 key digest)
//! - Secure Boot v1 (ECDSA P-256 via [`EcdsaP256Verifier`])
//! - Monotonic `SECURE_VERSION` anti-rollback via eFuse BLK3

// DEVIATION R5-1: 28672-byte flash limit prevents >= 2.0 ensure/fn.
// Approved by Jose Molina on 2026-12-12.

use crate::hw_crypto::{EccPointVerifier, EcdsaCurve, HwEcc};
use crate::image_verify::Sha256;
use crate::otadata::crc32_le;
use crate::rom_boundary::{EfuseControl, FlashError, FlashIo, SecureBootMode};

/// Magic byte for a Secure Boot v2 signature block (`0xE7`).
pub const SECURE_BOOT_V2_MAGIC: u8 = 0xE7;

/// Version byte for Secure Boot v2 RSA-3072 (`0x02`).
pub const SECURE_BOOT_V2_VERSION: u8 = 0x02;

/// Version byte for Secure Boot v2 ECDSA (`0x03`, ESP-IDF v5.5).
pub const SECURE_BOOT_V2_ECDSA_VERSION: u8 = 0x03;

/// `sha_version` byte for ECDSA P-192 / P-256 with SHA-256 (`0x00`).
pub const SECURE_BOOT_V2_SHA256: u8 = 0x00;

/// `sha_version` byte for ECDSA P-384 with SHA-384 (`0x01`).
pub const SECURE_BOOT_V2_SHA384: u8 = 0x01;

/// Maximum 64-byte flash chunks hashed in one span (`64 MiB` cap).
const MAX_FLASH_HASH_CHUNKS: usize = 1_048_576;

/// Version word for Secure Boot v1 (`0`).
pub const SECURE_BOOT_V1_VERSION: u32 = 0;

/// Byte length of a single Secure Boot v2 signature block (`1216` bytes).
pub const SECURE_BOOT_V2_SIG_BLOCK_BYTES: usize = 1216;

/// Maximum number of signature blocks in one 4 KiB Secure Boot v2 sector.
pub const SECURE_BOOT_V2_MAX_BLOCKS: usize = 3;

/// Size of a Secure Boot signature sector in flash (`4096` bytes).
pub const SECURE_BOOT_SIG_SECTOR_BYTES: u32 = 4096;

/// Byte length of the Secure Boot v2 RSA-3072 public key struct (`776` bytes).
pub const SECURE_BOOT_V2_PUBKEY_BYTES: usize = 776;

/// Number of 32-bit limbs in an RSA-3072 integer (`96`).
pub const RSA3072_WORDS: usize = 96;

/// Number of bytes in an RSA-3072 integer (`384`).
pub const RSA3072_BYTES: usize = 384;

/// Number of bytes in an ECDSA P-256 signature (`r || s`, `64` bytes).
pub const ECDSA_P256_SIG_BYTES: usize = 64;

/// Number of bytes in an uncompressed ECDSA P-256 public key (`Qx || Qy`).
pub const ECDSA_P256_PUBKEY_BYTES: usize = 64;

/// Magic word of `esp_app_desc_t` at offset 32 of an ESP-IDF app image.
pub const ESP_APP_DESC_MAGIC: u32 = 0xABCD_5432;

/// Offset of `esp_app_desc_t` from the start of an app partition (`24 + 8`).
pub const ESP_APP_DESC_OFFSET: u32 = 32;

/// Errors returned by Secure Boot and anti-rollback verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecureBootError {
    /// Underlying SPI flash read error.
    Flash(FlashError),
    /// Signature block magic byte did not match `0xE7` (v2) or format (v1).
    InvalidMagic,
    /// Signature block version is unsupported.
    UnsupportedVersion,
    /// Signature block CRC-32 did not match.
    CrcMismatch,
    /// Public key SHA-256 digest did not match eFuse BLK2.
    UntrustedKey,
    /// Signed image digest did not match computed SHA-256 digest.
    DigestMismatch,
    /// Cryptographic RSA-PSS or ECDSA signature verification failed.
    SignatureInvalid,
    /// Application `secure_version` is older than eFuse `SECURE_VERSION`.
    RollbackRejected,
    /// Application `secure_version` exceeds `SoC` `SECURE_VERSION` bit width.
    AntiRollbackViolation,
    /// Signature sector offset or length exceeded flash bounds.
    OutOfBounds,
}

impl From<FlashError> for SecureBootError {
    #[inline]
    fn from(err: FlashError) -> Self {
        Self::Flash(err)
    }
}

/// Computes standard IEEE 802.3 CRC-32 over `data`.
#[must_use]
pub const fn crc32_ieee(data: &[u8]) -> u32 {
    crc32_le(0xFFFF_FFFF, data)
}

/// Constant-time 32-byte slice equality check.
#[must_use]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (&x, &y)| acc | (x ^ y))
        == 0
}

/// Constant-time 16-byte prefix equality check (ESP32-C2 128-bit BLK2 digest).
#[must_use]
fn ct_eq_16(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter()
        .zip(b.iter())
        .take(16)
        .fold(0u8, |acc, (&x, &y)| acc | (x ^ y))
        == 0
}

/// Constant-time 48-byte SHA-384 digest equality check.
#[must_use]
fn ct_eq_48(a: &[u8; 48], b: &[u8; 48]) -> bool {
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (&x, &y)| acc | (x ^ y))
        == 0
}

/// Constant-time eFuse key-digest comparison parameterized by `SoC` family.
///
/// Compares the first `16` bytes on [`crate::soc::SocFamily::Esp32C2`]
/// (`128`-bit BLK2 key digest) and all `32` bytes on every other `SoC`.
#[must_use]
pub fn ct_eq_key_digest_for_soc(family: crate::soc::SocFamily, a: &[u8; 32], b: &[u8; 32]) -> bool {
    if matches!(family, crate::soc::SocFamily::Esp32C2) {
        ct_eq_16(a, b)
    } else {
        ct_eq_32(a, b)
    }
}

/// Constant-time eFuse key-digest comparison for `ACTIVE_SOC`.
#[must_use]
fn ct_eq_key_digest(a: &[u8; 32], b: &[u8; 32]) -> bool {
    ct_eq_key_digest_for_soc(crate::soc::ACTIVE_SOC.family, a, b)
}

const fn is_bare_metal_target() -> bool {
    // DEVIATION R8-8: Target architecture cfg gate for per-SoC IRAM slimming.
    // Approved by Jose Molina on 2026-12-13.
    cfg!(any(target_arch = "xtensa", target_arch = "riscv32"))
}

const fn feature_secboot_v1_enabled() -> bool {
    // DEVIATION R8-8: Compile-time profile gate for IRAM slimming.
    // Approved by Jose Molina on 2026-12-13.
    !is_bare_metal_target() || cfg!(feature = "profile-secboot-v1")
}

const fn feature_secboot_v2_enabled() -> bool {
    // DEVIATION R8-8: Compile-time profile gate for IRAM slimming.
    // Approved by Jose Molina on 2026-12-13.
    !is_bare_metal_target() || cfg!(feature = "profile-secboot-v2")
}

const fn soc_supports_sbv1() -> bool {
    if !is_bare_metal_target() {
        return true;
    }
    feature_secboot_v1_enabled()
        && matches!(crate::soc::ACTIVE_SOC.family, crate::soc::SocFamily::Esp32)
}

const fn soc_supports_v2_rsa() -> bool {
    if !is_bare_metal_target() {
        return true;
    }
    feature_secboot_v2_enabled()
        && !matches!(
            crate::soc::ACTIVE_SOC.family,
            crate::soc::SocFamily::Esp32C2
        )
}

const fn soc_supports_v2_ecdsa_p192() -> bool {
    if !is_bare_metal_target() {
        return true;
    }
    feature_secboot_v2_enabled()
        && matches!(
            crate::soc::ACTIVE_SOC.family,
            crate::soc::SocFamily::Esp32C2
        )
}

const fn soc_supports_v2_ecdsa_p256() -> bool {
    if !is_bare_metal_target() {
        return true;
    }
    feature_secboot_v2_enabled()
        && matches!(
            crate::soc::ACTIVE_SOC.family,
            crate::soc::SocFamily::Esp32C2
                | crate::soc::SocFamily::Esp32C5
                | crate::soc::SocFamily::Esp32C6
                | crate::soc::SocFamily::Esp32H2
                | crate::soc::SocFamily::Esp32P4
        )
}

const fn soc_supports_v2_ecdsa_p384() -> bool {
    if !is_bare_metal_target() {
        return true;
    }
    feature_secboot_v2_enabled()
        && matches!(
            crate::soc::ACTIVE_SOC.family,
            crate::soc::SocFamily::Esp32C5 | crate::soc::SocFamily::Esp32P4
        )
}

const fn soc_supports_v2_any() -> bool {
    soc_supports_v2_rsa()
        || soc_supports_v2_ecdsa_p192()
        || soc_supports_v2_ecdsa_p256()
        || soc_supports_v2_ecdsa_p384()
}

/// Parsed Secure Boot v2 RSA-3072 public key (`n`, `e`, `r_inv`, `m_dash`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rsa3072PubKey {
    /// Modulus `n` in little-endian 32-bit limbs.
    pub n: [u32; RSA3072_WORDS],
    /// Public exponent `e` (typically `65537`).
    pub e: u32,
    /// Montgomery `R^2 mod n` in little-endian 32-bit limbs.
    pub r_inv: [u32; RSA3072_WORDS],
    /// Montgomery `-n^-1 mod 2^32`.
    pub m_dash: u32,
}

/// Cryptographic algorithm encoded in a Secure Boot v2 signature block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecureBootV2Algo {
    /// RSA-3072 PSS-SHA256 (`1216`-byte block).
    Rsa3072Pss,
    /// ECDSA NIST P-192 (`curve_id = 1`).
    EcdsaP192,
    /// ECDSA NIST P-256 (`curve_id = 2`).
    EcdsaP256,
    /// ECDSA NIST P-384 (`curve_id = 3`).
    EcdsaP384,
}

/// Parsed Secure Boot v2 signature block (`1216` bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecureBootV2Block {
    /// Signature algorithm in this block.
    pub algo: SecureBootV2Algo,
    /// SHA-256 digest of the signed image/partition data (zeroed for P-384).
    pub image_digest: [u8; 32],
    /// SHA-384 digest of the signed image/partition data (populated for P-384).
    pub image_digest_sha384: [u8; 48],
    /// Embedded RSA-3072 public key (zeroed for ECDSA blocks).
    pub pubkey: Rsa3072PubKey,
    /// SHA-256 digest of the public key structure (`curve_id || point` for ECDSA).
    pub pubkey_digest: [u8; 32],
    /// RSA-3072 signature in little-endian 32-bit limbs (zeroed for ECDSA).
    pub signature: [u32; RSA3072_WORDS],
    /// Big-endian uncompressed ECDSA public key `Qx || Qy` (padded to `96` B).
    pub ecdsa_pubkey: [u8; 96],
    /// Big-endian ECDSA signature `r || s` (padded to `96` B).
    pub ecdsa_sig: [u8; 96],
}

fn read_le_u32_words<const N: usize>(src: &[u8], out: &mut [u32; N]) {
    for (dst, chunk) in out.iter_mut().zip(src.as_chunks::<4>().0.iter()) {
        *dst = u32::from_le_bytes(*chunk);
    }
}

fn read_le_u32_at(src: &[u8], offset: usize) -> Result<u32, SecureBootError> {
    let bytes: [u8; 4] = src
        .get(offset..offset + 4)
        .and_then(|s| s.try_into().ok())
        .ok_or(SecureBootError::OutOfBounds)?;
    Ok(u32::from_le_bytes(bytes))
}

fn copy_le_pair_to_be(
    src: &[u8],
    coord_len: usize,
    dst: &mut [u8; 96],
) -> Result<(), SecureBootError> {
    crate::soc::ensure(
        coord_len <= 48 && src.len() >= coord_len * 2,
        SecureBootError::OutOfBounds,
    )?;
    let first_src = src.get(..coord_len).ok_or(SecureBootError::OutOfBounds)?;
    let second_src = src
        .get(coord_len..coord_len * 2)
        .ok_or(SecureBootError::OutOfBounds)?;
    let first_dst = dst
        .get_mut(..coord_len)
        .ok_or(SecureBootError::OutOfBounds)?;
    first_dst.copy_from_slice(first_src);
    first_dst.reverse();
    let second_dst = dst
        .get_mut(coord_len..coord_len * 2)
        .ok_or(SecureBootError::OutOfBounds)?;
    second_dst.copy_from_slice(second_src);
    second_dst.reverse();
    Ok(())
}

fn zero_rsa_pubkey() -> Rsa3072PubKey {
    Rsa3072PubKey {
        n: [0u32; RSA3072_WORDS],
        e: 0,
        r_inv: [0u32; RSA3072_WORDS],
        m_dash: 0,
    }
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut sha = Sha256::new();
    sha.update(data);
    sha.finalize()
}

fn parse_ecdsa_sha256_v2_block(
    raw: &[u8; SECURE_BOOT_V2_SIG_BLOCK_BYTES],
) -> Result<SecureBootV2Block, SecureBootError> {
    let mut image_digest = [0u8; 32];
    image_digest.copy_from_slice(raw.get(4..36).ok_or(SecureBootError::OutOfBounds)?);
    let curve_id = *raw.get(36).ok_or(SecureBootError::OutOfBounds)?;
    let (algo, coord_len) = match curve_id {
        1 if soc_supports_v2_ecdsa_p192() => (SecureBootV2Algo::EcdsaP192, 24usize),
        2 if soc_supports_v2_ecdsa_p256() => (SecureBootV2Algo::EcdsaP256, 32usize),
        _ => return Err(SecureBootError::UnsupportedVersion),
    };
    let pubkey_raw = raw.get(36..101).ok_or(SecureBootError::OutOfBounds)?;
    let pubkey_digest = sha256_bytes(pubkey_raw);
    let point_raw = raw.get(37..101).ok_or(SecureBootError::OutOfBounds)?;
    let sig_raw = raw.get(101..165).ok_or(SecureBootError::OutOfBounds)?;
    let mut ecdsa_pubkey = [0u8; 96];
    let mut ecdsa_sig = [0u8; 96];
    copy_le_pair_to_be(point_raw, coord_len, &mut ecdsa_pubkey)?;
    copy_le_pair_to_be(sig_raw, coord_len, &mut ecdsa_sig)?;
    Ok(SecureBootV2Block {
        algo,
        image_digest,
        image_digest_sha384: [0u8; 48],
        pubkey: zero_rsa_pubkey(),
        pubkey_digest,
        signature: [0u32; RSA3072_WORDS],
        ecdsa_pubkey,
        ecdsa_sig,
    })
}

fn parse_ecdsa_sha384_v2_block(
    raw: &[u8; SECURE_BOOT_V2_SIG_BLOCK_BYTES],
) -> Result<SecureBootV2Block, SecureBootError> {
    let mut image_digest_sha384 = [0u8; 48];
    image_digest_sha384.copy_from_slice(raw.get(4..52).ok_or(SecureBootError::OutOfBounds)?);
    let curve_id = *raw.get(52).ok_or(SecureBootError::OutOfBounds)?;
    crate::soc::ensure(curve_id == 3, SecureBootError::UnsupportedVersion)?;
    let pubkey_raw = raw.get(52..149).ok_or(SecureBootError::OutOfBounds)?;
    let pubkey_digest = sha256_bytes(pubkey_raw);
    let point_raw = raw.get(53..149).ok_or(SecureBootError::OutOfBounds)?;
    let sig_raw = raw.get(149..245).ok_or(SecureBootError::OutOfBounds)?;
    let mut ecdsa_pubkey = [0u8; 96];
    let mut ecdsa_sig = [0u8; 96];
    copy_le_pair_to_be(point_raw, 48, &mut ecdsa_pubkey)?;
    copy_le_pair_to_be(sig_raw, 48, &mut ecdsa_sig)?;
    Ok(SecureBootV2Block {
        algo: SecureBootV2Algo::EcdsaP384,
        image_digest: [0u8; 32],
        image_digest_sha384,
        pubkey: zero_rsa_pubkey(),
        pubkey_digest,
        signature: [0u32; RSA3072_WORDS],
        ecdsa_pubkey,
        ecdsa_sig,
    })
}

fn parse_rsa_v2_block(
    raw: &[u8; SECURE_BOOT_V2_SIG_BLOCK_BYTES],
) -> Result<SecureBootV2Block, SecureBootError> {
    let mut image_digest = [0u8; 32];
    image_digest.copy_from_slice(raw.get(4..36).ok_or(SecureBootError::OutOfBounds)?);
    let e = read_le_u32_at(raw, 420)?;
    crate::soc::ensure(e != 0, SecureBootError::SignatureInvalid)?;
    let pubkey_raw = raw
        .get(36..36 + SECURE_BOOT_V2_PUBKEY_BYTES)
        .ok_or(SecureBootError::OutOfBounds)?;
    let pubkey_digest = sha256_bytes(pubkey_raw);
    let mut n = [0u32; RSA3072_WORDS];
    read_le_u32_words(
        raw.get(36..420).ok_or(SecureBootError::OutOfBounds)?,
        &mut n,
    );
    let mut r_inv = [0u32; RSA3072_WORDS];
    read_le_u32_words(
        raw.get(424..808).ok_or(SecureBootError::OutOfBounds)?,
        &mut r_inv,
    );
    let m_dash = read_le_u32_at(raw, 808)?;
    let mut signature = [0u32; RSA3072_WORDS];
    read_le_u32_words(
        raw.get(812..1196).ok_or(SecureBootError::OutOfBounds)?,
        &mut signature,
    );
    Ok(SecureBootV2Block {
        algo: SecureBootV2Algo::Rsa3072Pss,
        image_digest,
        image_digest_sha384: [0u8; 48],
        pubkey: Rsa3072PubKey {
            n,
            e,
            r_inv,
            m_dash,
        },
        pubkey_digest,
        signature,
        ecdsa_pubkey: [0u8; 96],
        ecdsa_sig: [0u8; 96],
    })
}

/// Parses and CRC-validates a raw 1216-byte Secure Boot v2 signature block.
///
/// Accepts ESP-IDF v5.5 RSA-3072 (`version = 0x02`) and ECDSA
/// (`version = 0x03`, `sha_version = 0x00` for P-192/P-256 and `0x01` for
/// P-384).
///
/// # Errors
///
/// Returns [`SecureBootError::InvalidMagic`] if byte 0 is not `0xE7`,
/// [`SecureBootError::UnsupportedVersion`] if version, `sha_version`, or
/// `curve_id` is unsupported for the active `SoC`, or
/// [`SecureBootError::CrcMismatch`] if the block CRC-32 fails.
pub fn parse_v2_sig_block(
    raw: &[u8; SECURE_BOOT_V2_SIG_BLOCK_BYTES],
) -> Result<SecureBootV2Block, SecureBootError> {
    let magic = raw.first().copied().ok_or(SecureBootError::OutOfBounds)?;
    crate::soc::ensure(magic == SECURE_BOOT_V2_MAGIC, SecureBootError::InvalidMagic)?;
    let version = raw.get(1).copied().ok_or(SecureBootError::OutOfBounds)?;
    crate::soc::ensure(
        version == SECURE_BOOT_V2_VERSION || version == SECURE_BOOT_V2_ECDSA_VERSION,
        SecureBootError::UnsupportedVersion,
    )?;
    let crc_payload = raw.get(..1196).ok_or(SecureBootError::OutOfBounds)?;
    let expected_crc = read_le_u32_at(raw, 1196)?;
    crate::soc::ensure(
        crc32_ieee(crc_payload) == expected_crc,
        SecureBootError::CrcMismatch,
    )?;
    if version == SECURE_BOOT_V2_VERSION {
        if soc_supports_v2_rsa() {
            parse_rsa_v2_block(raw)
        } else {
            Err(SecureBootError::UnsupportedVersion)
        }
    } else {
        let sha_ver = raw.get(2).copied().ok_or(SecureBootError::OutOfBounds)?;
        match sha_ver {
            SECURE_BOOT_V2_SHA256
                if soc_supports_v2_ecdsa_p192() || soc_supports_v2_ecdsa_p256() =>
            {
                parse_ecdsa_sha256_v2_block(raw)
            }
            SECURE_BOOT_V2_SHA384 if soc_supports_v2_ecdsa_p384() => {
                parse_ecdsa_sha384_v2_block(raw)
            }
            _ => Err(SecureBootError::UnsupportedVersion),
        }
    }
}

/// Hardware-independent RSA-3072 modular exponentiation (`sig^e mod n`).
pub trait RsaModExp {
    /// Computes `out = sig^e mod n` using Montgomery parameters `r_inv` and
    /// `m_dash`.
    ///
    /// # Errors
    ///
    /// Returns [`SecureBootError::SignatureInvalid`] if `e == 0`, `n` is even,
    /// `sig >= n`, `out >= n`, or hardware RSA execution times out.
    fn modexp_3072(
        &mut self,
        sig: &[u32; RSA3072_WORDS],
        n: &[u32; RSA3072_WORDS],
        r_inv: &[u32; RSA3072_WORDS],
        m_dash: u32,
        e: u32,
        out: &mut [u32; RSA3072_WORDS],
    ) -> Result<(), SecureBootError>;
}

/// Pure-Rust Montgomery modular exponentiation for host tests and non-Xtensa.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SoftwareRsa;

impl SoftwareRsa {
    #[inline]
    const fn lo_u32(val: u64) -> u32 {
        let [b0, b1, b2, b3, ..] = val.to_le_bytes();
        u32::from_le_bytes([b0, b1, b2, b3])
    }

    #[inline]
    const fn hi_u32(val: u64) -> u32 {
        let [_, _, _, _, b4, b5, b6, b7] = val.to_le_bytes();
        u32::from_le_bytes([b4, b5, b6, b7])
    }

    /// Compares two 3072-bit little-endian integers (`lhs >= rhs`).
    fn gte(lhs: &[u32; RSA3072_WORDS], rhs: &[u32; RSA3072_WORDS]) -> bool {
        let mut idx = RSA3072_WORDS;
        while idx > 0 {
            idx -= 1;
            let lv = lhs.get(idx).copied().unwrap_or(0);
            let rv = rhs.get(idx).copied().unwrap_or(0);
            if lv != rv {
                return lv > rv;
            }
        }
        true
    }

    /// Subtracts `rhs` from `lhs` in place (`lhs -= rhs`).
    fn sub_in_place(lhs: &mut [u32; RSA3072_WORDS], rhs: &[u32; RSA3072_WORDS]) {
        let mut borrow: u64 = 0;
        let mut idx = 0usize;
        while idx < RSA3072_WORDS {
            let lv = u64::from(lhs.get(idx).copied().unwrap_or(0));
            let rv = u64::from(rhs.get(idx).copied().unwrap_or(0)) + borrow;
            if lv >= rv {
                if let Some(slot) = lhs.get_mut(idx) {
                    *slot = Self::lo_u32(lv - rv);
                }
                borrow = 0;
            } else {
                if let Some(slot) = lhs.get_mut(idx) {
                    *slot = Self::lo_u32((1u64 << 32) + lv - rv);
                }
                borrow = 1;
            }
            idx += 1;
        }
    }

    /// Executes one outer-loop limb iteration of CIOS Montgomery multiplication.
    fn mont_mul_step(
        acc: &mut [u32; RSA3072_WORDS + 2],
        lhs_limb: u64,
        rhs: &[u32; RSA3072_WORDS],
        modulus: &[u32; RSA3072_WORDS],
        m_dash: u32,
    ) {
        let mut carry: u64 = 0;
        for (jdx, &rhs_limb) in rhs.iter().enumerate() {
            let acc_j = u64::from(acc.get(jdx).copied().unwrap_or(0));
            let prod = acc_j + lhs_limb * u64::from(rhs_limb) + carry;
            if let Some(slot) = acc.get_mut(jdx) {
                *slot = Self::lo_u32(prod);
            }
            carry = prod >> 32;
        }
        let sum = u64::from(acc.get(RSA3072_WORDS).copied().unwrap_or(0)) + carry;
        if let Some(slot) = acc.get_mut(RSA3072_WORDS) {
            *slot = Self::lo_u32(sum);
        }
        if let Some(slot) = acc.get_mut(RSA3072_WORDS + 1) {
            *slot = Self::hi_u32(sum);
        }

        let acc0 = acc.first().copied().unwrap_or(0);
        let factor = u64::from(acc0.wrapping_mul(m_dash));
        let mod0 = u64::from(modulus.first().copied().unwrap_or(0));
        let mut red_carry = (u64::from(acc0) + factor * mod0) >> 32;

        for kdx in 1..RSA3072_WORDS {
            let acc_k = u64::from(acc.get(kdx).copied().unwrap_or(0));
            let mod_k = u64::from(modulus.get(kdx).copied().unwrap_or(0));
            let prod = acc_k + factor * mod_k + red_carry;
            if let Some(slot) = acc.get_mut(kdx - 1) {
                *slot = Self::lo_u32(prod);
            }
            red_carry = prod >> 32;
        }
        let tail = u64::from(acc.get(RSA3072_WORDS).copied().unwrap_or(0)) + red_carry;
        if let Some(slot) = acc.get_mut(RSA3072_WORDS - 1) {
            *slot = Self::lo_u32(tail);
        }
        let top = u64::from(acc.get(RSA3072_WORDS + 1).copied().unwrap_or(0)) + (tail >> 32);
        if let Some(slot) = acc.get_mut(RSA3072_WORDS) {
            *slot = Self::lo_u32(top);
        }
        if let Some(slot) = acc.get_mut(RSA3072_WORDS + 1) {
            *slot = 0;
        }
    }

    /// CIOS Montgomery multiplication: `out = lhs * rhs * R^-1 mod modulus`.
    pub(crate) fn mont_mul(
        lhs: &[u32; RSA3072_WORDS],
        rhs: &[u32; RSA3072_WORDS],
        modulus: &[u32; RSA3072_WORDS],
        m_dash: u32,
        out: &mut [u32; RSA3072_WORDS],
    ) {
        let mut acc = [0u32; RSA3072_WORDS + 2];
        for &lhs_limb in lhs {
            Self::mont_mul_step(&mut acc, u64::from(lhs_limb), rhs, modulus, m_dash);
        }
        for (dst, src) in out.iter_mut().zip(acc.iter().take(RSA3072_WORDS)) {
            *dst = *src;
        }
        let extra = acc.get(RSA3072_WORDS).copied().unwrap_or(0);
        if extra != 0 || Self::gte(out, modulus) {
            Self::sub_in_place(out, modulus);
        }
    }
}

impl RsaModExp for SoftwareRsa {
    fn modexp_3072(
        &mut self,
        sig: &[u32; RSA3072_WORDS],
        n: &[u32; RSA3072_WORDS],
        r_inv: &[u32; RSA3072_WORDS],
        m_dash: u32,
        e: u32,
        out: &mut [u32; RSA3072_WORDS],
    ) -> Result<(), SecureBootError> {
        crate::soc::ensure(e != 0 && (n[0] & 1) != 0, SecureBootError::SignatureInvalid)?;
        crate::soc::ensure(!Self::gte(sig, n), SecureBootError::SignatureInvalid)?;
        let mut one = [0u32; RSA3072_WORDS];
        one[0] = 1;

        let mut s_mont = [0u32; RSA3072_WORDS];
        Self::mont_mul(sig, r_inv, n, m_dash, &mut s_mont);

        let mut acc = [0u32; RSA3072_WORDS];
        Self::mont_mul(&one, r_inv, n, m_dash, &mut acc);

        let mut tmp = [0u32; RSA3072_WORDS];
        let msb = e.ilog2();
        for shift in (0..=msb).rev() {
            Self::mont_mul(&acc, &acc, n, m_dash, &mut tmp);
            acc = tmp;
            if ((e >> shift) & 1) != 0 {
                Self::mont_mul(&acc, &s_mont, n, m_dash, &mut tmp);
                acc = tmp;
            }
        }

        Self::mont_mul(&acc, &one, n, m_dash, out);
        crate::soc::ensure(!Self::gte(out, n), SecureBootError::SignatureInvalid)?;
        Ok(())
    }
}

/// Hardware RSA completion-poll register protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaDonePollMode {
    /// Original ESP32 (`RSA_INTERRUPT_REG` at `+0x814`, write-1-to-clear).
    Gen1InterruptW1c,
    /// Gen2/Gen3/Gen4 (`RSA_QUERY_IDLE_REG` at `+0x818`, poll bit 0 == 1).
    Gen2PlusQueryIdle,
}

/// Per-SoC hardware RSA-3072 peripheral MMIO layout and clock/reset config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsaHwLayout {
    /// Hardware RSA peripheral base address (`DR_REG_RSA_BASE`).
    pub rsa_base: u32,
    /// Peripheral clock-enable register physical address.
    pub clk_reg: u32,
    /// Bitmask to set in `clk_reg` to enable the RSA peripheral clock.
    pub clk_bit: u32,
    /// Peripheral reset-control register physical address.
    pub rst_reg: u32,
    /// Bitmask to clear in `rst_reg` to release RSA reset.
    pub rst_bit: u32,
    /// Optional RSA memory power-down register (`0` when unused).
    pub pd_reg: u32,
    /// Bitmask in `pd_reg` (`0` when unused).
    pub pd_bit: u32,
    /// Offset of `RSA_M_PRIME_REG` / `RSA_M_DASH_REG` from `rsa_base`.
    pub m_prime_off: u32,
    /// Offset of `RSA_MODE_REG` / `RSA_MULT_MODE_REG` from `rsa_base`.
    pub mode_off: u32,
    /// Value written to `mode_off` for 3072-bit modular exponentiation.
    pub mode_3072: u32,
    /// Offset of `RSA_MODEXP_START_REG` / `RSA_SET_START_MODEXP_REG`.
    pub modexp_start_off: u32,
    /// Offset of `RSA_QUERY_CLEAN_REG` / `RSA_CLEAN_REG`.
    pub query_clean_off: u32,
    /// Offset of completion-poll register (`+0x814` Gen1, `+0x818` Gen2+).
    pub done_poll_off: u32,
    /// Completion polling protocol for `done_poll_off`.
    pub done_poll_mode: RsaDonePollMode,
}

const fn gen2_plus_rsa_layout(
    rsa_base: u32,
    clk_reg: u32,
    clk_bit: u32,
    rst_reg: u32,
    rst_bit: u32,
) -> RsaHwLayout {
    RsaHwLayout {
        rsa_base,
        clk_reg,
        clk_bit,
        rst_reg,
        rst_bit,
        pd_reg: 0,
        pd_bit: 0,
        m_prime_off: 0x800,
        mode_off: 0x804,
        mode_3072: 95,
        modexp_start_off: 0x80C,
        query_clean_off: 0x808,
        done_poll_off: 0x818,
        done_poll_mode: RsaDonePollMode::Gen2PlusQueryIdle,
    }
}

/// Returns the hardware RSA-3072 MMIO layout for `soc`, or `None` when the
/// `SoC` lacks a hardware RSA peripheral (`ESP32-C2`).
#[must_use]
pub const fn rsa_hw_layout_for_soc(soc: &crate::soc::SocProfile) -> Option<RsaHwLayout> {
    if soc.rsa_base == 0 {
        return None;
    }
    let (clk_reg, clk_bit, rst_reg, rst_bit) = match soc.family {
        crate::soc::SocFamily::Esp32 => {
            return Some(RsaHwLayout {
                rsa_base: soc.rsa_base,
                clk_reg: 0x3FF0_001C,
                clk_bit: 1 << 2,
                rst_reg: 0x3FF0_0020,
                rst_bit: 1 << 2,
                pd_reg: 0x3FF0_00EC,
                pd_bit: 1 << 0,
                m_prime_off: 0x800,
                mode_off: 0x804,
                mode_3072: 5,
                modexp_start_off: 0x808,
                query_clean_off: 0x818,
                done_poll_off: 0x814,
                done_poll_mode: RsaDonePollMode::Gen1InterruptW1c,
            });
        }
        crate::soc::SocFamily::Esp32S2 => (0x3F4C_0044, 1 << 3, 0x3F4C_004C, 1 << 3),
        crate::soc::SocFamily::Esp32S3 => (0x600C_001C, 1 << 3, 0x600C_0024, 1 << 3),
        crate::soc::SocFamily::Esp32C2 => return None,
        crate::soc::SocFamily::Esp32C3 => (0x600C_0014, 1 << 3, 0x600C_001C, 1 << 3),
        crate::soc::SocFamily::Esp32C5 => (0x6009_60D4, 1 << 0, 0x6009_60D4, 1 << 1),
        crate::soc::SocFamily::Esp32C6 => (0x6009_60D0, 1 << 0, 0x6009_60D0, 1 << 1),
        crate::soc::SocFamily::Esp32H2 => (0x6009_60CC, 1 << 0, 0x6009_60CC, 1 << 1),
        crate::soc::SocFamily::Esp32P4 => (0x500E_60A8, 1 << 18, 0x500E_60C8, 1 << 21),
    };
    Some(gen2_plus_rsa_layout(
        soc.rsa_base,
        clk_reg,
        clk_bit,
        rst_reg,
        rst_bit,
    ))
}

/// Multi-SoC hardware RSA-3072 bignum peripheral controller.
// DEVIATION R8-8: Target architecture cfg gate for bare-metal RSA peripheral
// driver.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[derive(Debug, Default, Clone, Copy)]
pub struct RomRsa;

// DEVIATION R8-8: Target architecture cfg gate for bare-metal RSA peripheral
// constants.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl RomRsa {
    const RSA_MEM_M_OFF: u32 = 0x000;
    const RSA_MEM_Z_OFF: u32 = 0x200;
    const RSA_MEM_Y_OFF: u32 = 0x400;
    const RSA_MEM_X_OFF: u32 = 0x600;
    const RSA_CLEAN_MAX_POLLS: u32 = 1_000_000;
    const RSA_DONE_MAX_POLLS: u32 = 5_000_000;

    /// Enables the RSA peripheral clock/power and waits for `QUERY_CLEAN`.
    // DEVIATION R9-1: Volatile MMIO access to SoC clock/reset/RSA registers.
    // Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Powering on the SoC RSA peripheral requires volatile MMIO.
    // SAFETY: `layout` holds verified 4-byte-aligned ESP-IDF v5.5 addresses.
    unsafe fn power_on_and_wait_clean(layout: &RsaHwLayout) -> Result<(), SecureBootError> {
        // DEVIATION R9-1: Volatile MMIO reads/writes to power on RSA
        // peripheral.
        // Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer casts to verified SoC RSA clock/reset
        // regs.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Powering on the SoC RSA peripheral requires volatile
        // MMIO.
        // SAFETY: `layout` addresses are verified 4-byte-aligned peripheral
        // registers for `ACTIVE_SOC`.
        unsafe {
            let clk = (layout.clk_reg as *const u32).read_volatile();
            (layout.clk_reg as *mut u32).write_volatile(clk | layout.clk_bit);
            let rst = (layout.rst_reg as *const u32).read_volatile();
            (layout.rst_reg as *mut u32).write_volatile(rst & !layout.rst_bit);
            if layout.pd_reg != 0 {
                let pd = (layout.pd_reg as *const u32).read_volatile();
                (layout.pd_reg as *mut u32).write_volatile(pd & !layout.pd_bit);
            }
            let clean_addr = layout.rsa_base + layout.query_clean_off;
            let mut clean_ready = false;
            for _ in 0..Self::RSA_CLEAN_MAX_POLLS {
                if ((clean_addr as *const u32).read_volatile() & 1) != 0 {
                    clean_ready = true;
                    break;
                }
            }
            crate::soc::ensure(clean_ready, SecureBootError::SignatureInvalid)?;
        }
        Ok(())
    }

    /// Re-asserts RSA memory power-down on SoCs that expose a PD register.
    // DEVIATION R9-1: Volatile MMIO access to optional RSA PD control reg.
    // Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Restoring ESP32 RSA memory power-down requires volatile
    // MMIO.
    // SAFETY: `layout.pd_reg` is either `0` or verified `DPORT_RSA_PD_CTRL`.
    unsafe fn power_down_if_supported(layout: &RsaHwLayout) {
        if layout.pd_reg == 0 {
            return;
        }
        // DEVIATION R9-1: Volatile MMIO RMW to DPORT_RSA_PD_CTRL_REG.
        // Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer cast to verified DPORT_RSA_PD_CTRL_REG.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Re-enable RSA memory power-down after exponentiation.
        // SAFETY: `layout.pd_reg` is non-zero verified 4-byte-aligned MMIO.
        unsafe {
            let pd_after = (layout.pd_reg as *const u32).read_volatile();
            (layout.pd_reg as *mut u32).write_volatile(pd_after | layout.pd_bit);
        }
    }

    /// Loads 3072-bit operands into RSA RAM, runs `MODEXP`, and reads `Z`.
    // DEVIATION R9-1: Volatile MMIO access to RSA bignum operand RAM and
    // control regs.
    // Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Programming SoC RSA bignum RAM requires volatile MMIO.
    // SAFETY: `layout` addresses match verified ESP-IDF v5.5 RSA blocks/regs.
    unsafe fn load_operands_and_run(
        layout: &RsaHwLayout,
        sig: &[u32; RSA3072_WORDS],
        n: &[u32; RSA3072_WORDS],
        r_inv: &[u32; RSA3072_WORDS],
        m_dash: u32,
        e: u32,
        out: &mut [u32; RSA3072_WORDS],
    ) -> Result<(), SecureBootError> {
        let base = layout.rsa_base;
        let done_addr = base + layout.done_poll_off;
        // DEVIATION R9-1: Volatile MMIO writes/reads to RSA bignum blocks.
        // Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer casts to verified SoC RSA operand RAM.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Programming SoC RSA bignum RAM requires volatile MMIO.
        // SAFETY: `base` and offsets match verified ESP-IDF v5.5 RSA memory map.
        unsafe {
            ((base + layout.mode_off) as *mut u32).write_volatile(layout.mode_3072);
            ((base + layout.m_prime_off) as *mut u32).write_volatile(m_dash);
            for (((&nv, &rv), &sv), i) in n
                .iter()
                .zip(r_inv.iter())
                .zip(sig.iter())
                .zip(0..RSA3072_WORDS)
            {
                let off = u32::try_from(i).map_err(|_| SecureBootError::SignatureInvalid)? * 4;
                ((base + Self::RSA_MEM_M_OFF + off) as *mut u32).write_volatile(nv);
                ((base + Self::RSA_MEM_Z_OFF + off) as *mut u32).write_volatile(rv);
                ((base + Self::RSA_MEM_X_OFF + off) as *mut u32).write_volatile(sv);
                ((base + Self::RSA_MEM_Y_OFF + off) as *mut u32).write_volatile(if i == 0 {
                    e
                } else {
                    0
                });
            }
            if matches!(layout.done_poll_mode, RsaDonePollMode::Gen1InterruptW1c) {
                (done_addr as *mut u32).write_volatile(1);
            }
            ((base + layout.modexp_start_off) as *mut u32).write_volatile(1);
            let mut done = false;
            for _ in 0..Self::RSA_DONE_MAX_POLLS {
                if ((done_addr as *const u32).read_volatile() & 1) != 0 {
                    done = true;
                    break;
                }
            }
            crate::soc::ensure(done, SecureBootError::SignatureInvalid)?;
            if matches!(layout.done_poll_mode, RsaDonePollMode::Gen1InterruptW1c) {
                (done_addr as *mut u32).write_volatile(1);
            }
            for (idx, dst) in out.iter_mut().enumerate() {
                let off = u32::try_from(idx).map_err(|_| SecureBootError::SignatureInvalid)? * 4;
                *dst = ((base + Self::RSA_MEM_Z_OFF + off) as *const u32).read_volatile();
            }
        }
        Ok(())
    }
}

// DEVIATION R8-8: Target architecture cfg gate for bare-metal RsaModExp trait
// impl.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl RsaModExp for RomRsa {
    fn modexp_3072(
        &mut self,
        sig: &[u32; RSA3072_WORDS],
        n: &[u32; RSA3072_WORDS],
        r_inv: &[u32; RSA3072_WORDS],
        m_dash: u32,
        e: u32,
        out: &mut [u32; RSA3072_WORDS],
    ) -> Result<(), SecureBootError> {
        crate::soc::ensure(e != 0 && (n[0] & 1) != 0, SecureBootError::SignatureInvalid)?;
        crate::soc::ensure(!SoftwareRsa::gte(sig, n), SecureBootError::SignatureInvalid)?;
        let layout = rsa_hw_layout_for_soc(&crate::soc::ACTIVE_SOC)
            .ok_or(SecureBootError::SignatureInvalid)?;
        crate::soc::ensure(
            layout.rsa_base != 0 && (layout.rsa_base & 3) == 0,
            SecureBootError::SignatureInvalid,
        )?;
        // DEVIATION R9-1: Hardware RSA bignum peripheral sequence requires
        // unsafe MMIO.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Programming SoC RSA bignum peripheral for 3072-bit
        // modular exponentiation requires volatile MMIO to clock and RSA RAM.
        // SAFETY: `layout` is derived from `rsa_hw_layout_for_soc(&ACTIVE_SOC)`
        // with verified non-zero 4-byte-aligned addresses.
        let run_res = unsafe {
            Self::power_on_and_wait_clean(&layout)?;
            let res = Self::load_operands_and_run(&layout, sig, n, r_inv, m_dash, e, out);
            Self::power_down_if_supported(&layout);
            res
        };
        run_res?;
        crate::soc::ensure(!SoftwareRsa::gte(out, n), SecureBootError::SignatureInvalid)?;
        Ok(())
    }
}

const PSS_DB_LEN: usize = RSA3072_BYTES - 32 - 1;
const PSS_PS_LEN: usize = PSS_DB_LEN - 32 - 1;

/// Applies `MGF1-SHA256` mask in place into `db` using `seed`.
fn pss_mgf1_unmask_db(db: &mut [u8], seed: &[u8; 32]) {
    let mut counter: u32 = 0;
    let mut offset = 0usize;
    while offset < db.len() {
        let mut mgf = Sha256::new();
        mgf.update(seed);
        mgf.update(&counter.to_be_bytes());
        let mask = mgf.finalize();
        if let Some(db_chunk) = db.get_mut(offset..) {
            for (dst, &mask_byte) in db_chunk.iter_mut().zip(mask.iter()) {
                *dst ^= mask_byte;
            }
        }
        offset += 32;
        counter += 1;
    }
}

/// Verifies an RSA-3072 PSS-SHA256 signature (`sLen = 32`) over `digest`.
///
/// # Errors
///
/// Returns [`SecureBootError::SignatureInvalid`] if exponentiation or EMSA-PSS
/// padding checks fail.
pub fn verify_rsa3072_pss_sha256<R: RsaModExp>(
    rsa: &mut R,
    pubkey: &Rsa3072PubKey,
    signature: &[u32; RSA3072_WORDS],
    digest: &[u8; 32],
) -> Result<(), SecureBootError> {
    crate::soc::ensure(
        !SoftwareRsa::gte(signature, &pubkey.n),
        SecureBootError::SignatureInvalid,
    )?;
    let mut em_words = [0u32; RSA3072_WORDS];
    rsa.modexp_3072(
        signature,
        &pubkey.n,
        &pubkey.r_inv,
        pubkey.m_dash,
        pubkey.e,
        &mut em_words,
    )?;

    // Convert little-endian 32-bit limbs to big-endian 384-byte EM.
    let mut em = [0u8; RSA3072_BYTES];
    for (&limb, dst) in em_words
        .iter()
        .rev()
        .zip(em.as_chunks_mut::<4>().0.iter_mut())
    {
        *dst = limb.to_be_bytes();
    }

    // RFC 8017 EMSA-PSS-VERIFY (emBits = 3071, hLen = 32, sLen = 32).
    crate::soc::ensure(
        em[RSA3072_BYTES - 1] == 0xBC && (em[0] & 0x80) == 0,
        SecureBootError::SignatureInvalid,
    )?;

    let (db, rest) = em.split_at_mut(PSS_DB_LEN);
    let (h_slice, _) = rest.split_at(32);
    let mut h_seed = [0u8; 32];
    h_seed.copy_from_slice(h_slice);

    pss_mgf1_unmask_db(db, &h_seed);
    if let Some(first) = db.first_mut() {
        *first &= 0x7F;
    }

    let (ps_and_sep, salt) = db.split_at(PSS_PS_LEN + 1);
    let (ps, sep) = ps_and_sep.split_at(PSS_PS_LEN);
    let mut ps_err = sep.first().copied().unwrap_or(0) ^ 0x01;
    for &pad_byte in ps {
        ps_err |= pad_byte;
    }
    crate::soc::ensure(ps_err == 0, SecureBootError::SignatureInvalid)?;
    let mut m_prime_sha = Sha256::new();
    m_prime_sha.update(&[0u8; 8]);
    m_prime_sha.update(digest);
    m_prime_sha.update(salt);
    let h_prime = m_prime_sha.finalize();

    crate::soc::ensure(
        ct_eq_32(&h_seed, &h_prime),
        SecureBootError::SignatureInvalid,
    )?;
    Ok(())
}

fn slice_to_array<const N: usize>(src: &[u8]) -> Result<[u8; N], SecureBootError> {
    src.get(..N)
        .and_then(|s| s.try_into().ok())
        .ok_or(SecureBootError::OutOfBounds)
}

fn precheck_v2_ecdsa_point(
    curve: EcdsaCurve,
    pubkey: &[u8],
    digest: &[u8],
    sig: &[u8],
) -> Result<(), SecureBootError> {
    let mut ecc = HwEcc::new();
    if let Ok(on_curve) = ecc.verify_nist_point(curve, pubkey, digest, sig) {
        crate::soc::ensure(on_curve, SecureBootError::SignatureInvalid)?;
    }
    Ok(())
}

fn verify_v2_ecdsa_block(
    block: &SecureBootV2Block,
    computed_digest: &[u8],
) -> Result<(), SecureBootError> {
    match block.algo {
        SecureBootV2Algo::EcdsaP192 if soc_supports_v2_ecdsa_p192() => {
            let digest: [u8; 32] = computed_digest
                .try_into()
                .map_err(|_| SecureBootError::DigestMismatch)?;
            let pk = slice_to_array::<48>(&block.ecdsa_pubkey)?;
            let sg = slice_to_array::<48>(&block.ecdsa_sig)?;
            precheck_v2_ecdsa_point(EcdsaCurve::P192, &pk, &digest, &sg)?;
            crate::ecdsa_curves::SoftwareEcdsaP192.verify_p192(&pk, &digest, &sg)
        }
        SecureBootV2Algo::EcdsaP256 if soc_supports_v2_ecdsa_p256() => {
            let digest: [u8; 32] = computed_digest
                .try_into()
                .map_err(|_| SecureBootError::DigestMismatch)?;
            let pk = slice_to_array::<64>(&block.ecdsa_pubkey)?;
            let sg = slice_to_array::<64>(&block.ecdsa_sig)?;
            precheck_v2_ecdsa_point(EcdsaCurve::P256, &pk, &digest, &sg)?;
            crate::ecdsa_curves::verify_p256_ecdsa(&pk, &digest, &sg)
        }
        SecureBootV2Algo::EcdsaP384 if soc_supports_v2_ecdsa_p384() => {
            let digest: [u8; 48] = computed_digest
                .try_into()
                .map_err(|_| SecureBootError::DigestMismatch)?;
            precheck_v2_ecdsa_point(
                EcdsaCurve::P384,
                &block.ecdsa_pubkey,
                &digest,
                &block.ecdsa_sig,
            )?;
            crate::ecdsa_curves::SoftwareEcdsaP384.verify_p384(
                &block.ecdsa_pubkey,
                &digest,
                &block.ecdsa_sig,
            )
        }
        _ => Err(SecureBootError::UnsupportedVersion),
    }
}

fn verify_parsed_v2_crypto<R: RsaModExp>(
    rsa: &mut R,
    block: &SecureBootV2Block,
    computed_digest: &[u8],
) -> Result<(), SecureBootError> {
    if block.algo == SecureBootV2Algo::EcdsaP384 {
        let digest48: [u8; 48] = computed_digest
            .try_into()
            .map_err(|_| SecureBootError::DigestMismatch)?;
        crate::soc::ensure(
            ct_eq_48(&block.image_digest_sha384, &digest48),
            SecureBootError::DigestMismatch,
        )?;
        return verify_v2_ecdsa_block(block, &digest48);
    }
    let digest32: [u8; 32] = computed_digest
        .try_into()
        .map_err(|_| SecureBootError::DigestMismatch)?;
    crate::soc::ensure(
        ct_eq_32(&block.image_digest, &digest32),
        SecureBootError::DigestMismatch,
    )?;
    if block.algo == SecureBootV2Algo::Rsa3072Pss {
        if soc_supports_v2_rsa() {
            verify_rsa3072_pss_sha256(rsa, &block.pubkey, &block.signature, &digest32)
        } else {
            Err(SecureBootError::UnsupportedVersion)
        }
    } else {
        verify_v2_ecdsa_block(block, &digest32)
    }
}

/// Verifies a single Secure Boot v2 block against `trusted_key_digest` and
/// `computed_digest` (`32` B SHA-256 for RSA/P-192/P-256 or `48` B SHA-384 for
/// P-384).
///
/// # Errors
///
/// Returns [`SecureBootError`] if magic, version, CRC32, key digest, image
/// digest, or RSA-3072 PSS / ECDSA signature verification fails.
pub fn verify_v2_signature_block<R: RsaModExp>(
    rsa: &mut R,
    raw: &[u8; SECURE_BOOT_V2_SIG_BLOCK_BYTES],
    trusted_key_digest: &[u8; 32],
    computed_digest: &[u8],
) -> Result<(), SecureBootError> {
    let block = parse_v2_sig_block(raw)?;
    crate::soc::ensure(
        ct_eq_key_digest(&block.pubkey_digest, trusted_key_digest),
        SecureBootError::UntrustedKey,
    )?;
    verify_parsed_v2_crypto(rsa, &block, computed_digest)
}

fn read_v2_block_at<F: FlashIo>(
    flash: &mut F,
    sig_sector_offset: u32,
    blk_idx: usize,
    block_buf: &mut [u8; SECURE_BOOT_V2_SIG_BLOCK_BYTES],
) -> Result<(), SecureBootError> {
    let block_off_u32 = u32::try_from(blk_idx * SECURE_BOOT_V2_SIG_BLOCK_BYTES)
        .map_err(|_| SecureBootError::OutOfBounds)?;
    let block_off = sig_sector_offset
        .checked_add(block_off_u32)
        .ok_or(SecureBootError::OutOfBounds)?;
    flash.read(block_off, block_buf)?;
    Ok(())
}

fn check_span_and_sig_bounds(
    flash_cap: u32,
    span: (u32, u32),
    sig_sector_offset: u32,
) -> Result<(), SecureBootError> {
    let span_end = span
        .0
        .checked_add(span.1)
        .ok_or(SecureBootError::OutOfBounds)?;
    let sig_end = sig_sector_offset
        .checked_add(SECURE_BOOT_SIG_SECTOR_BYTES)
        .ok_or(SecureBootError::OutOfBounds)?;
    crate::soc::ensure(
        span_end <= flash_cap && sig_end <= flash_cap,
        SecureBootError::OutOfBounds,
    )
}

/// Verifies a 4 KiB Secure Boot v2 signature sector at `sig_sector_offset`.
///
/// Up to 3 signature blocks are checked; verification succeeds if any block
/// validates cleanly against `trusted_key_digest` and `computed_digest`
/// (`32` B SHA-256 or `48` B SHA-384).
///
/// # Errors
///
/// Returns [`SecureBootError`] if the sector is out of bounds, flash read fails,
/// or no signature block in the sector validates cleanly.
pub fn verify_v2_signature_sector<F: FlashIo, R: RsaModExp>(
    flash: &mut F,
    rsa: &mut R,
    sig_sector_offset: u32,
    trusted_key_digest: &[u8; 32],
    computed_digest: &[u8],
) -> Result<(), SecureBootError> {
    let sig_end = sig_sector_offset
        .checked_add(SECURE_BOOT_SIG_SECTOR_BYTES)
        .ok_or(SecureBootError::OutOfBounds)?;
    crate::soc::ensure(
        sig_end <= flash.capacity_bytes(),
        SecureBootError::OutOfBounds,
    )?;
    let mut block_buf = [0u8; SECURE_BOOT_V2_SIG_BLOCK_BYTES];
    let mut last_err = SecureBootError::InvalidMagic;
    for idx in 0..SECURE_BOOT_V2_MAX_BLOCKS {
        read_v2_block_at(flash, sig_sector_offset, idx, &mut block_buf)?;
        match verify_v2_signature_block(rsa, &block_buf, trusted_key_digest, computed_digest) {
            Ok(()) => return Ok(()),
            Err(err) => {
                if !matches!(err, SecureBootError::InvalidMagic) {
                    last_err = err;
                }
            }
        }
    }
    Err(last_err)
}

struct SpanDigestCache {
    sha256: Option<[u8; 32]>,
    sha384: Option<[u8; 48]>,
}

impl SpanDigestCache {
    const fn new() -> Self {
        Self {
            sha256: None,
            sha384: None,
        }
    }

    fn verify_block<F: FlashIo, R: RsaModExp>(
        &mut self,
        flash: &mut F,
        rsa: &mut R,
        block: &SecureBootV2Block,
        span: (u32, u32),
    ) -> Result<(), SecureBootError> {
        if block.algo == SecureBootV2Algo::EcdsaP384 {
            if soc_supports_v2_ecdsa_p384() {
                let digest48 = if let Some(d) = self.sha384 {
                    d
                } else {
                    let d = hash_flash_span_sha384(flash, span.0, span.1)?;
                    self.sha384 = Some(d);
                    d
                };
                verify_parsed_v2_crypto(rsa, block, &digest48)
            } else {
                Err(SecureBootError::UnsupportedVersion)
            }
        } else {
            let digest32 = if let Some(d) = self.sha256 {
                d
            } else {
                let d = hash_flash_span(flash, span.0, span.1)?;
                self.sha256 = Some(d);
                d
            };
            verify_parsed_v2_crypto(rsa, block, &digest32)
        }
    }
}

/// Verifies a 4 KiB Secure Boot v2 signature sector for flash span
/// `(offset, len)`, computing SHA-256 or SHA-384 as required by each block.
pub(crate) fn verify_v2_signature_sector_for_span<F: FlashIo, R: RsaModExp>(
    flash: &mut F,
    rsa: &mut R,
    span: (u32, u32),
    sig_sector_offset: u32,
    trusted_key_digest: &[u8; 32],
) -> Result<(), SecureBootError> {
    check_span_and_sig_bounds(flash.capacity_bytes(), span, sig_sector_offset)?;
    let mut block_buf = [0u8; SECURE_BOOT_V2_SIG_BLOCK_BYTES];
    let mut cache = SpanDigestCache::new();
    let mut last_err = SecureBootError::InvalidMagic;
    for idx in 0..SECURE_BOOT_V2_MAX_BLOCKS {
        read_v2_block_at(flash, sig_sector_offset, idx, &mut block_buf)?;
        let block = match parse_v2_sig_block(&block_buf) {
            Ok(b) => b,
            Err(err) => {
                if !matches!(err, SecureBootError::InvalidMagic) {
                    last_err = err;
                }
                continue;
            }
        };
        if !ct_eq_key_digest(&block.pubkey_digest, trusted_key_digest) {
            last_err = SecureBootError::UntrustedKey;
            continue;
        }
        match cache.verify_block(flash, rsa, &block, span) {
            Ok(()) => return Ok(()),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

fn try_revoke_failed_slots<E: EfuseControl>(
    efuse: &mut E,
    failed_slots: [bool; 3],
    verified_slot: usize,
) -> Result<(), SecureBootError> {
    for (slot_idx, &failed) in failed_slots.iter().enumerate() {
        if slot_idx != verified_slot && failed {
            let idx_u8 = u8::try_from(slot_idx).map_err(|_| SecureBootError::OutOfBounds)?;
            efuse
                .revoke_secure_boot_v2_slot(idx_u8)
                .map_err(|_| SecureBootError::SignatureInvalid)?;
        }
    }
    Ok(())
}

/// Verifies a 4 KiB Secure Boot v2 signature sector against up to 3 eFuse
/// key-digest slots, honoring revocation bits and [`RevokePolicy`].
///
/// # Errors
///
/// Returns [`SecureBootError`] if no unrevoked slot verifies cleanly.
pub fn verify_v2_signature_sector_slots<F: FlashIo, E: EfuseControl, R: RsaModExp>(
    flash: &mut F,
    efuse: &mut E,
    rsa: &mut R,
    sig_sector_offset: u32,
    computed_digest: &[u8],
    revoke_policy: crate::rom_boundary::RevokePolicy,
) -> Result<(), SecureBootError> {
    let sig_end = sig_sector_offset
        .checked_add(SECURE_BOOT_SIG_SECTOR_BYTES)
        .ok_or(SecureBootError::OutOfBounds)?;
    crate::soc::ensure(
        sig_end <= flash.capacity_bytes(),
        SecureBootError::OutOfBounds,
    )?;
    let slots = efuse.read_secure_boot_v2_slots();
    let mut block_buf = [0u8; SECURE_BOOT_V2_SIG_BLOCK_BYTES];
    let mut failed_slots = [false; 3];
    let mut last_err = SecureBootError::UntrustedKey;
    for blk_idx in 0..SECURE_BOOT_V2_MAX_BLOCKS {
        read_v2_block_at(flash, sig_sector_offset, blk_idx, &mut block_buf)?;
        let block = match parse_v2_sig_block(&block_buf) {
            Ok(b) => b,
            Err(err) => {
                if blk_idx == 0 {
                    last_err = err;
                }
                continue;
            }
        };
        for (slot_idx, slot) in slots.iter().enumerate() {
            if !slot.active || slot.revoked || !ct_eq_key_digest(&block.pubkey_digest, &slot.digest)
            {
                continue;
            }
            match verify_parsed_v2_crypto(rsa, &block, computed_digest) {
                Ok(()) => {
                    if revoke_policy == crate::rom_boundary::RevokePolicy::Aggressive {
                        try_revoke_failed_slots(efuse, failed_slots, slot_idx)?;
                    }
                    return Ok(());
                }
                Err(err) => {
                    if let Some(flag) = failed_slots.get_mut(slot_idx) {
                        *flag = true;
                    }
                    last_err = err;
                }
            }
        }
    }
    Err(last_err)
}

/// Verifies a 4 KiB Secure Boot v2 signature sector for flash span
/// `(offset, len)` against up to 3 eFuse key-digest slots, computing SHA-256
/// or SHA-384 as required by each block.
pub(crate) fn verify_v2_signature_sector_slots_for_span<
    F: FlashIo,
    E: EfuseControl,
    R: RsaModExp,
>(
    flash: &mut F,
    efuse: &mut E,
    rsa: &mut R,
    span: (u32, u32),
    sig_sector_offset: u32,
    revoke_policy: crate::rom_boundary::RevokePolicy,
) -> Result<(), SecureBootError> {
    check_span_and_sig_bounds(flash.capacity_bytes(), span, sig_sector_offset)?;
    let slots = efuse.read_secure_boot_v2_slots();
    let mut block_buf = [0u8; SECURE_BOOT_V2_SIG_BLOCK_BYTES];
    let mut cache = SpanDigestCache::new();
    let mut failed_slots = [false; 3];
    let mut last_err = SecureBootError::UntrustedKey;
    for blk_idx in 0..SECURE_BOOT_V2_MAX_BLOCKS {
        read_v2_block_at(flash, sig_sector_offset, blk_idx, &mut block_buf)?;
        let block = match parse_v2_sig_block(&block_buf) {
            Ok(b) => b,
            Err(err) => {
                if blk_idx == 0 {
                    last_err = err;
                }
                continue;
            }
        };
        for (slot_idx, slot) in slots.iter().enumerate() {
            if !slot.active || slot.revoked || !ct_eq_key_digest(&block.pubkey_digest, &slot.digest)
            {
                continue;
            }
            match cache.verify_block(flash, rsa, &block, span) {
                Ok(()) => {
                    if revoke_policy == crate::rom_boundary::RevokePolicy::Aggressive {
                        try_revoke_failed_slots(efuse, failed_slots, slot_idx)?;
                    }
                    return Ok(());
                }
                Err(err) => {
                    if let Some(flag) = failed_slots.get_mut(slot_idx) {
                        *flag = true;
                    }
                    last_err = err;
                }
            }
        }
    }
    Err(last_err)
}

/// Verifies the bootloader's own v2 signature sector and enables Secure Boot v2
/// in eFuse on first boot.
///
/// # Errors
///
/// Returns [`SecureBootError`] if no valid v2 signature block is present or
/// eFuse programming fails.
pub fn enable_secure_boot_v2_first_boot<F: FlashIo, E: EfuseControl, R: RsaModExp>(
    flash: &mut F,
    efuse: &mut E,
    rsa: &mut R,
    bootloader_offset: u32,
    bootloader_len: u32,
    sig_sector_offset: u32,
) -> Result<(), SecureBootError> {
    let span = (bootloader_offset, bootloader_len);
    check_span_and_sig_bounds(flash.capacity_bytes(), span, sig_sector_offset)?;
    let mut block_buf = [0u8; SECURE_BOOT_V2_SIG_BLOCK_BYTES];
    let mut cache = SpanDigestCache::new();
    let mut digests = [[0u8; 32]; 3];
    let mut count = 0usize;
    for blk_idx in 0..SECURE_BOOT_V2_MAX_BLOCKS {
        read_v2_block_at(flash, sig_sector_offset, blk_idx, &mut block_buf)?;
        let Ok(block) = parse_v2_sig_block(&block_buf) else {
            continue;
        };
        if cache.verify_block(flash, rsa, &block, span).is_ok() {
            if let Some(slot) = digests.get_mut(count) {
                *slot = block.pubkey_digest;
                count += 1;
            }
        }
    }
    crate::soc::ensure(count >= 1, SecureBootError::SignatureInvalid)?;
    let active_digests = digests.get(..count).ok_or(SecureBootError::OutOfBounds)?;
    efuse
        .enable_secure_boot_v2(active_digests)
        .map_err(|_| SecureBootError::SignatureInvalid)?;
    Ok(())
}

/// Hardware-independent ECDSA P-256 signature verifier for Secure Boot v1.
pub trait EcdsaP256Verifier {
    /// Whether this verifier supports ECDSA P-256 (`false` for stubs).
    const IS_SUPPORTED: bool = true;

    /// Verifies an ECDSA P-256 signature `(r || s)` over 32-byte `digest`
    /// using uncompressed public key `(Qx || Qy)`.
    ///
    /// # Errors
    ///
    /// Returns [`SecureBootError::SignatureInvalid`] if the key or signature
    /// fails validation.
    fn verify_p256(
        &mut self,
        pubkey: &[u8; ECDSA_P256_PUBKEY_BYTES],
        digest: &[u8; 32],
        signature: &[u8; ECDSA_P256_SIG_BYTES],
    ) -> Result<(), SecureBootError>;
}

/// Fail-closed ECDSA P-256 stub used when Secure Boot v1 is not compiled in.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RejectEcdsaP256;

impl EcdsaP256Verifier for RejectEcdsaP256 {
    const IS_SUPPORTED: bool = false;

    #[inline]
    fn verify_p256(
        &mut self,
        _pubkey: &[u8; ECDSA_P256_PUBKEY_BYTES],
        _digest: &[u8; 32],
        _signature: &[u8; ECDSA_P256_SIG_BYTES],
    ) -> Result<(), SecureBootError> {
        Err(SecureBootError::SignatureInvalid)
    }
}

/// Verifies a Secure Boot v1 signature block (`version: u32 = 0`, `sig[64]`)
/// stored at `sig_offset` in flash.
///
/// # Errors
///
/// Returns [`SecureBootError`] if `sig_offset` is out of bounds, flash read
/// fails, the version mismatches, or ECDSA P-256 verification fails.
pub fn verify_v1_signature<F: FlashIo, V: EcdsaP256Verifier>(
    flash: &mut F,
    verifier: &mut V,
    sig_offset: u32,
    pubkey: &[u8; ECDSA_P256_PUBKEY_BYTES],
    computed_digest: &[u8; 32],
) -> Result<(), SecureBootError> {
    let mut raw = [0u8; 68];
    let end = sig_offset
        .checked_add(68)
        .ok_or(SecureBootError::OutOfBounds)?;
    crate::soc::ensure(end <= flash.capacity_bytes(), SecureBootError::OutOfBounds)?;
    flash.read(sig_offset, &mut raw)?;
    let version = read_le_u32_at(&raw, 0)?;
    crate::soc::ensure(
        version == SECURE_BOOT_V1_VERSION,
        SecureBootError::UnsupportedVersion,
    )?;
    let mut sig = [0u8; ECDSA_P256_SIG_BYTES];
    sig.copy_from_slice(raw.get(4..68).ok_or(SecureBootError::OutOfBounds)?);
    verifier.verify_p256(pubkey, computed_digest, &sig)
}

/// Pure-Rust NIST P-256 ECDSA verifier for host KATs and `profile-secboot-v1`
/// builds.
// DEVIATION R8-8: Target architecture / feature cfg gate for software ECDSA
// P-256 verifier.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(
    not(any(target_arch = "xtensa", target_arch = "riscv32")),
    feature = "profile-secboot-v1"
))]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SoftwareEcdsaP256;

// DEVIATION R8-8: Target architecture / feature cfg gate for software ECDSA
// P-256 module.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(
    not(any(target_arch = "xtensa", target_arch = "riscv32")),
    feature = "profile-secboot-v1"
))]
mod p256 {
    use super::{EcdsaP256Verifier, SecureBootError, SoftwareEcdsaP256};

    type Fe = [u64; 4];

    const P: Fe = [
        0xFFFF_FFFF_FFFF_FFFF,
        0x0000_0000_FFFF_FFFF,
        0x0000_0000_0000_0000,
        0xFFFF_FFFF_0000_0001,
    ];
    const N: Fe = [
        0xF3B9_CAC2_FC63_2551,
        0xBCE6_FAAD_A717_9E84,
        0xFFFF_FFFF_FFFF_FFFF,
        0xFFFF_FFFF_0000_0000,
    ];
    const B: Fe = [
        0x3BCE_3C3E_27D2_604B,
        0x651D_06B0_CC53_B0F6,
        0xB3EB_BD55_7698_86BC,
        0x5AC6_35D8_AA3A_93E7,
    ];
    const GX: Fe = [
        0xF4A1_3945_D898_C296,
        0x7703_7D81_2DEB_33A0,
        0xF8BC_E6E5_63A4_40F2,
        0x6B17_D1F2_E12C_4247,
    ];
    const GY: Fe = [
        0xCBB6_4068_37BF_51F5,
        0x2BCE_3357_6B31_5ECE,
        0x8EE7_EB4A_7C0F_9E16,
        0x4FE3_42E2_FE1A_7F9B,
    ];

    fn from_be_bytes(src: &[u8]) -> Fe {
        let mut out = [0u64; 4];
        let mut i = 0usize;
        while i < 4 {
            let off = (3 - i) * 8;
            let mut b = [0u8; 8];
            let mut j = 0usize;
            while j < 8 {
                if let Some(slot) = b.get_mut(j) {
                    *slot = src.get(off + j).copied().unwrap_or(0);
                }
                j += 1;
            }
            if let Some(slot) = out.get_mut(i) {
                *slot = u64::from_be_bytes(b);
            }
            i += 1;
        }
        out
    }

    fn is_zero(a: &Fe) -> bool {
        (a[0] | a[1] | a[2] | a[3]) == 0
    }

    fn gte(a: &Fe, b: &Fe) -> bool {
        let mut i = 4usize;
        while i > 0 {
            i -= 1;
            let av = a.get(i).copied().unwrap_or(0);
            let bv = b.get(i).copied().unwrap_or(0);
            if av != bv {
                return av > bv;
            }
        }
        true
    }

    #[inline]
    const fn lo_u64(val: u128) -> u64 {
        let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = val.to_le_bytes();
        u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7])
    }

    fn add_raw(lhs: &Fe, rhs: &Fe) -> (Fe, u64) {
        let mut res = [0u64; 4];
        let mut carry = 0u128;
        for (idx, dst) in res.iter_mut().enumerate() {
            let lv = u128::from(lhs.get(idx).copied().unwrap_or(0));
            let rv = u128::from(rhs.get(idx).copied().unwrap_or(0));
            let sum = lv + rv + carry;
            *dst = lo_u64(sum);
            carry = sum >> 64;
        }
        (res, lo_u64(carry))
    }

    fn sub_raw(lhs: &Fe, rhs: &Fe) -> (Fe, u64) {
        let mut res = [0u64; 4];
        let mut borrow = 0u128;
        for (idx, dst) in res.iter_mut().enumerate() {
            let lv = u128::from(lhs.get(idx).copied().unwrap_or(0));
            let rv = u128::from(rhs.get(idx).copied().unwrap_or(0)) + borrow;
            if lv >= rv {
                *dst = lo_u64(lv - rv);
                borrow = 0;
            } else {
                *dst = lo_u64((1u128 << 64) + lv - rv);
                borrow = 1;
            }
        }
        (res, lo_u64(borrow))
    }

    fn add_mod(a: &Fe, b: &Fe, m: &Fe) -> Fe {
        let (sum, carry) = add_raw(a, b);
        if carry != 0 || gte(&sum, m) {
            sub_raw(&sum, m).0
        } else {
            sum
        }
    }

    fn sub_mod(a: &Fe, b: &Fe, m: &Fe) -> Fe {
        if gte(a, b) {
            sub_raw(a, b).0
        } else {
            let (diff, _) = sub_raw(a, b);
            add_raw(&diff, m).0
        }
    }

    /// Shift-and-add modular multiplication `a * b mod m`.
    fn mul_mod(a: &Fe, b: &Fe, m: &Fe) -> Fe {
        let mut res = [0u64; 4];
        let mut i = 256usize;
        while i > 0 {
            i -= 1;
            res = add_mod(&res, &res, m);
            let limb = a.get(i / 64).copied().unwrap_or(0);
            if ((limb >> (i % 64)) & 1) != 0 {
                res = add_mod(&res, b, m);
            }
        }
        res
    }

    /// Computes `a^(m-2) mod m` via binary exponentiation.
    fn inv_mod(a: &Fe, m: &Fe) -> Fe {
        let (exp, _) = sub_raw(m, &[2, 0, 0, 0]);
        let mut res = [1u64, 0, 0, 0];
        let mut base = *a;
        let mut i = 0usize;
        while i < 256 {
            let limb = exp.get(i / 64).copied().unwrap_or(0);
            if ((limb >> (i % 64)) & 1) != 0 {
                res = mul_mod(&res, &base, m);
            }
            base = mul_mod(&base, &base, m);
            i += 1;
        }
        res
    }

    #[derive(Clone, Copy)]
    struct Jacobian {
        x: Fe,
        y: Fe,
        z: Fe,
    }

    impl Jacobian {
        const INFINITY: Self = Self {
            x: [0; 4],
            y: [0; 4],
            z: [0; 4],
        };

        fn double(&self) -> Self {
            if is_zero(&self.z) || is_zero(&self.y) {
                return Self::INFINITY;
            }
            let delta = mul_mod(&self.z, &self.z, &P);
            let gamma = mul_mod(&self.y, &self.y, &P);
            let beta = mul_mod(&self.x, &gamma, &P);
            let x_minus = sub_mod(&self.x, &delta, &P);
            let x_plus = add_mod(&self.x, &delta, &P);
            let t = mul_mod(&x_minus, &x_plus, &P);
            let alpha = add_mod(&add_mod(&t, &t, &P), &t, &P);

            let beta4 = add_mod(&beta, &beta, &P);
            let beta4 = add_mod(&beta4, &beta4, &P);
            let beta8 = add_mod(&beta4, &beta4, &P);
            let x3 = sub_mod(&mul_mod(&alpha, &alpha, &P), &beta8, &P);

            let yz = add_mod(&self.y, &self.z, &P);
            let z3 = sub_mod(&sub_mod(&mul_mod(&yz, &yz, &P), &gamma, &P), &delta, &P);

            let gamma2 = mul_mod(&gamma, &gamma, &P);
            let gamma4 = add_mod(&gamma2, &gamma2, &P);
            let gamma8 = add_mod(
                &add_mod(&gamma4, &gamma4, &P),
                &add_mod(&gamma4, &gamma4, &P),
                &P,
            );
            let y3 = sub_mod(&mul_mod(&alpha, &sub_mod(&beta4, &x3, &P), &P), &gamma8, &P);

            Self {
                x: x3,
                y: y3,
                z: z3,
            }
        }

        fn add(&self, other: &Self) -> Self {
            if is_zero(&self.z) {
                return *other;
            }
            if is_zero(&other.z) {
                return *self;
            }
            let z1z1 = mul_mod(&self.z, &self.z, &P);
            let z2z2 = mul_mod(&other.z, &other.z, &P);
            let u1 = mul_mod(&self.x, &z2z2, &P);
            let u2 = mul_mod(&other.x, &z1z1, &P);
            let s1 = mul_mod(&self.y, &mul_mod(&other.z, &z2z2, &P), &P);
            let s2 = mul_mod(&other.y, &mul_mod(&self.z, &z1z1, &P), &P);

            if u1 == u2 {
                if s1 == s2 {
                    return self.double();
                }
                return Self::INFINITY;
            }
            let h = sub_mod(&u2, &u1, &P);
            let i_val = add_mod(&h, &h, &P);
            let i_val = mul_mod(&i_val, &i_val, &P);
            let j = mul_mod(&h, &i_val, &P);
            let r = sub_mod(&s2, &s1, &P);
            let r = add_mod(&r, &r, &P);
            let v = mul_mod(&u1, &i_val, &P);

            let v2 = add_mod(&v, &v, &P);
            let x3 = sub_mod(&sub_mod(&mul_mod(&r, &r, &P), &j, &P), &v2, &P);
            let s1j2 = mul_mod(&s1, &j, &P);
            let s1j2 = add_mod(&s1j2, &s1j2, &P);
            let y3 = sub_mod(&mul_mod(&r, &sub_mod(&v, &x3, &P), &P), &s1j2, &P);

            let zz = add_mod(&self.z, &other.z, &P);
            let z3 = mul_mod(
                &sub_mod(&sub_mod(&mul_mod(&zz, &zz, &P), &z1z1, &P), &z2z2, &P),
                &h,
                &P,
            );
            Self {
                x: x3,
                y: y3,
                z: z3,
            }
        }
    }

    fn scalar_mul(pt: &Jacobian, k: &Fe) -> Jacobian {
        let mut acc = Jacobian::INFINITY;
        let mut i = 256usize;
        while i > 0 {
            i -= 1;
            acc = acc.double();
            let limb = k.get(i / 64).copied().unwrap_or(0);
            if ((limb >> (i % 64)) & 1) != 0 {
                acc = acc.add(pt);
            }
        }
        acc
    }

    fn check_pubkey_on_curve(pubkey: &[u8; 64]) -> Result<(Fe, Fe), SecureBootError> {
        let affine_x = from_be_bytes(&pubkey[..32]);
        let affine_y = from_be_bytes(&pubkey[32..64]);
        crate::soc::ensure(
            !gte(&affine_x, &P) && !gte(&affine_y, &P),
            SecureBootError::SignatureInvalid,
        )?;
        // Check curve equation: y^2 == x^3 - 3x + b (mod p).
        let y_sq = mul_mod(&affine_y, &affine_y, &P);
        let x_sq = mul_mod(&affine_x, &affine_x, &P);
        let x_cu = mul_mod(&x_sq, &affine_x, &P);
        let three_x = add_mod(&add_mod(&affine_x, &affine_x, &P), &affine_x, &P);
        let rhs = add_mod(&sub_mod(&x_cu, &three_x, &P), &B, &P);
        crate::soc::ensure(y_sq == rhs, SecureBootError::SignatureInvalid)?;
        Ok((affine_x, affine_y))
    }

    impl EcdsaP256Verifier for SoftwareEcdsaP256 {
        fn verify_p256(
            &mut self,
            pubkey: &[u8; 64],
            digest: &[u8; 32],
            signature: &[u8; 64],
        ) -> Result<(), SecureBootError> {
            let sig_r = from_be_bytes(&signature[..32]);
            let sig_s = from_be_bytes(&signature[32..64]);
            crate::soc::ensure(
                !is_zero(&sig_r) && !is_zero(&sig_s) && !gte(&sig_r, &N) && !gte(&sig_s, &N),
                SecureBootError::SignatureInvalid,
            )?;
            let (affine_x, affine_y) = check_pubkey_on_curve(pubkey)?;

            let z_raw = from_be_bytes(digest);
            let msg_z = if gte(&z_raw, &N) {
                sub_raw(&z_raw, &N).0
            } else {
                z_raw
            };

            let w_inv = inv_mod(&sig_s, &N);
            let scalar_u1 = mul_mod(&msg_z, &w_inv, &N);
            let scalar_u2 = mul_mod(&sig_r, &w_inv, &N);

            let gen_pt = Jacobian {
                x: GX,
                y: GY,
                z: [1, 0, 0, 0],
            };
            let pub_pt = Jacobian {
                x: affine_x,
                y: affine_y,
                z: [1, 0, 0, 0],
            };
            let sum_pt = scalar_mul(&gen_pt, &scalar_u1).add(&scalar_mul(&pub_pt, &scalar_u2));
            crate::soc::ensure(!is_zero(&sum_pt.z), SecureBootError::SignatureInvalid)?;
            let z_inv = inv_mod(&sum_pt.z, &P);
            let z_inv2 = mul_mod(&z_inv, &z_inv, &P);
            let px = mul_mod(&sum_pt.x, &z_inv2, &P);
            let px_mod_n = if gte(&px, &N) { sub_raw(&px, &N).0 } else { px };
            crate::soc::ensure(px_mod_n == sig_r, SecureBootError::SignatureInvalid)?;
            Ok(())
        }
    }
}

/// Reads `esp_app_desc_t.secure_version` from flash (`part_offset + 32`).
///
/// Returns `Ok(Some(version))` when `ESP_APP_DESC_MAGIC` (`0xABCD5432`) is
/// present, or `Ok(None)` when the image has no `esp_app_desc_t` header.
///
/// # Errors
///
/// Returns [`SecureBootError::OutOfBounds`] or [`SecureBootError::Flash`] if
/// the offset overflows or flash read fails.
pub fn read_app_secure_version<F: FlashIo>(
    flash: &mut F,
    part_offset: u32,
    part_size: u32,
) -> Result<Option<u32>, SecureBootError> {
    if part_size < ESP_APP_DESC_OFFSET + 8 {
        return Ok(None);
    }
    let addr = part_offset
        .checked_add(ESP_APP_DESC_OFFSET)
        .ok_or(SecureBootError::OutOfBounds)?;
    let end = addr.checked_add(8).ok_or(SecureBootError::OutOfBounds)?;
    crate::soc::ensure(end <= flash.capacity_bytes(), SecureBootError::OutOfBounds)?;
    let mut buf = [0u8; 8];
    flash.read(addr, &mut buf)?;
    let [m0, m1, m2, m3, v0, v1, v2, v3] = buf;
    let magic = u32::from_le_bytes([m0, m1, m2, m3]);
    if magic != ESP_APP_DESC_MAGIC {
        return Ok(None);
    }
    Ok(Some(u32::from_le_bytes([v0, v1, v2, v3])))
}

/// Enforces `SECURE_VERSION` anti-rollback and optionally burns newer versions.
///
/// Rejects images with `app_version < efuse_version` (unless `app_version`
/// exceeds [`EFUSE_SECURE_VERSION_MAX`], which also fails closed). When
/// Enforces monotonic `SECURE_VERSION` anti-rollback with an explicit width.
///
/// # Errors
///
/// Returns [`SecureBootError::AntiRollbackViolation`] if `app_version` exceeds
/// `max_bits`, [`SecureBootError::RollbackRejected`] if `app_version` is less
/// than `efuse_version`, or [`SecureBootError::Flash`] if burning fails.
pub fn enforce_anti_rollback_with_bits<E: EfuseControl>(
    efuse: &mut E,
    app_version: u32,
    burn_if_newer: bool,
    max_bits: u8,
) -> Result<(), SecureBootError> {
    crate::soc::ensure(
        app_version <= u32::from(max_bits),
        SecureBootError::AntiRollbackViolation,
    )?;
    let efuse_version = efuse.read_secure_version();
    crate::soc::ensure(
        app_version >= efuse_version,
        SecureBootError::RollbackRejected,
    )?;
    if burn_if_newer && app_version > efuse_version {
        efuse
            .burn_secure_version(app_version)
            .map_err(SecureBootError::Flash)?;
    }
    Ok(())
}

/// Enforces monotonic `SECURE_VERSION` anti-rollback using
/// `ACTIVE_SOC.secure_version_bits`.
///
/// # Errors
///
/// Returns [`SecureBootError::AntiRollbackViolation`] if `app_version` exceeds
/// the `SoC` bit width, [`SecureBootError::RollbackRejected`] if `app_version` is
/// less than `efuse_version`, or [`SecureBootError::Flash`] if burning fails.
pub fn enforce_anti_rollback<E: EfuseControl>(
    efuse: &mut E,
    app_version: u32,
    burn_if_newer: bool,
) -> Result<(), SecureBootError> {
    enforce_anti_rollback_with_bits(
        efuse,
        app_version,
        burn_if_newer,
        crate::soc::ACTIVE_SOC.secure_version_bits,
    )
}

/// Computes the 4 KiB-aligned signature sector offset for an image ending at
/// `image_end_offset`.
#[inline]
#[must_use]
pub const fn align_to_sig_sector(image_end_offset: u32) -> Option<u32> {
    let rem = image_end_offset & (SECURE_BOOT_SIG_SECTOR_BYTES - 1);
    if rem == 0 {
        Some(image_end_offset)
    } else {
        image_end_offset.checked_add(SECURE_BOOT_SIG_SECTOR_BYTES - rem)
    }
}

/// Parameters describing the image and policy for [`verify_image_secure_boot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecureBootImageParams<'a> {
    /// Active hardware Secure Boot mode.
    pub mode: SecureBootMode,
    /// Optional ECDSA P-256 public key for Secure Boot v1.
    pub v1_pubkey: Option<&'a [u8; ECDSA_P256_PUBKEY_BYTES]>,
    /// Partition start offset in flash.
    pub part_offset: u32,
    /// Verified image end offset in flash.
    pub image_end_offset: u32,
    /// Verified full-image SHA-256 digest.
    pub image_sha256: &'a [u8; 32],
}

fn verify_image_v2<F: FlashIo, E: EfuseControl, R: RsaModExp>(
    flash: &mut F,
    efuse: &mut E,
    rsa: &mut R,
    params: &SecureBootImageParams<'_>,
) -> Result<(), SecureBootError> {
    let sig_offset =
        align_to_sig_sector(params.image_end_offset).ok_or(SecureBootError::OutOfBounds)?;
    let signed_len = sig_offset
        .checked_sub(params.part_offset)
        .ok_or(SecureBootError::OutOfBounds)?;
    let span = (params.part_offset, signed_len);
    let slots = efuse.read_secure_boot_v2_slots();
    if slots.iter().any(|s| s.active) {
        verify_v2_signature_sector_slots_for_span(
            flash,
            efuse,
            rsa,
            span,
            sig_offset,
            crate::rom_boundary::RevokePolicy::Conservative,
        )
    } else {
        let mut key_digest = [0u8; 32];
        efuse.read_secure_boot_key_digest(&mut key_digest);
        verify_v2_signature_sector_for_span(flash, rsa, span, sig_offset, &key_digest)
    }
}

/// Verifies an application image's Secure Boot signature according to `mode`.
///
/// # Errors
///
/// Returns [`SecureBootError`] if signature verification, key lookup, or flash
/// bounds checks fail.
pub fn verify_image_secure_boot<F, E, R, V>(
    flash: &mut F,
    efuse: &mut E,
    rsa: &mut R,
    ecdsa: &mut V,
    params: &SecureBootImageParams<'_>,
) -> Result<(), SecureBootError>
where
    F: FlashIo,
    E: EfuseControl,
    R: RsaModExp,
    V: EcdsaP256Verifier,
{
    match params.mode {
        SecureBootMode::Disabled => Ok(()),
        SecureBootMode::V2 => {
            if soc_supports_v2_any() {
                verify_image_v2(flash, efuse, rsa, params)
            } else {
                Err(SecureBootError::UnsupportedVersion)
            }
        }
        SecureBootMode::V1 => {
            if soc_supports_sbv1() && V::IS_SUPPORTED {
                let pubkey = params.v1_pubkey.ok_or(SecureBootError::UntrustedKey)?;
                let sig_offset = align_to_sig_sector(params.image_end_offset)
                    .ok_or(SecureBootError::OutOfBounds)?;
                verify_v1_signature(flash, ecdsa, sig_offset, pubkey, params.image_sha256)
            } else {
                Err(SecureBootError::SignatureInvalid)
            }
        }
    }
}

// DEVIATION R8-8: Bare-metal hardware SHA-256 flash-span hasher is target-arch
// gated so host builds execute software SHA-256 without MMIO.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
fn hash_flash_span_hw<F: FlashIo>(
    flash: &mut F,
    offset: u32,
    end: u32,
) -> Result<Option<[u8; 32]>, SecureBootError> {
    let Ok(mut stream) = crate::hw_crypto::TargetHwSha256::new().start_stream() else {
        return Ok(None);
    };
    let mut buf = [0u8; 64];
    let mut cursor = offset;
    for _ in 0..MAX_FLASH_HASH_CHUNKS {
        if cursor >= end {
            break;
        }
        let chunk_len = core::cmp::min(buf.len(), (end - cursor) as usize);
        let chunk_u32 = u32::try_from(chunk_len).map_err(|_| SecureBootError::OutOfBounds)?;
        let slice = buf
            .get_mut(..chunk_len)
            .ok_or(SecureBootError::OutOfBounds)?;
        flash.read(cursor, slice)?;
        if stream.update(slice).is_err() {
            return Ok(None);
        }
        cursor = cursor
            .checked_add(chunk_u32)
            .ok_or(SecureBootError::OutOfBounds)?;
    }
    crate::soc::ensure(cursor == end, SecureBootError::OutOfBounds)?;
    Ok(stream.finalize().ok())
}

/// Computes SHA-256 over `len` bytes starting at `offset` in `flash`.
///
/// # Errors
///
/// Returns [`SecureBootError::OutOfBounds`] if `offset + len` overflows or
/// exceeds flash capacity, or [`SecureBootError::Flash`] if a read fails.
pub fn hash_flash_span<F: FlashIo>(
    flash: &mut F,
    offset: u32,
    len: u32,
) -> Result<[u8; 32], SecureBootError> {
    let end = offset
        .checked_add(len)
        .ok_or(SecureBootError::OutOfBounds)?;
    crate::soc::ensure(end <= flash.capacity_bytes(), SecureBootError::OutOfBounds)?;
    // DEVIATION R8-8: Bare-metal hardware SHA-256 dispatch for Secure Boot v2
    // image hashing with software fallback. Approved by Jose Molina on
    // 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    if let Some(digest) = hash_flash_span_hw(flash, offset, end)? {
        return Ok(digest);
    }
    let mut sha = Sha256::new();
    let mut buf = [0u8; 64];
    let mut cursor = offset;
    for _ in 0..MAX_FLASH_HASH_CHUNKS {
        if cursor >= end {
            break;
        }
        let chunk_len = core::cmp::min(buf.len(), (end - cursor) as usize);
        let chunk_u32 = u32::try_from(chunk_len).map_err(|_| SecureBootError::OutOfBounds)?;
        let slice = buf
            .get_mut(..chunk_len)
            .ok_or(SecureBootError::OutOfBounds)?;
        flash.read(cursor, slice)?;
        sha.update(slice);
        cursor = cursor
            .checked_add(chunk_u32)
            .ok_or(SecureBootError::OutOfBounds)?;
    }
    crate::soc::ensure(cursor == end, SecureBootError::OutOfBounds)?;
    Ok(sha.finalize())
}

/// Computes SHA-384 over `len` bytes starting at `offset` in `flash`.
///
/// # Errors
///
/// Returns [`SecureBootError::OutOfBounds`] if `offset + len` overflows or
/// exceeds flash capacity, or [`SecureBootError::Flash`] if a read fails.
pub fn hash_flash_span_sha384<F: FlashIo>(
    flash: &mut F,
    offset: u32,
    len: u32,
) -> Result<[u8; 48], SecureBootError> {
    let end = offset
        .checked_add(len)
        .ok_or(SecureBootError::OutOfBounds)?;
    crate::soc::ensure(end <= flash.capacity_bytes(), SecureBootError::OutOfBounds)?;
    let mut sha = crate::secure_boot_v1::Sha512Hasher::new_sha384();
    let mut buf = [0u8; 64];
    let mut cursor = offset;
    for _ in 0..MAX_FLASH_HASH_CHUNKS {
        if cursor >= end {
            break;
        }
        let chunk_len = core::cmp::min(buf.len(), (end - cursor) as usize);
        let chunk_u32 = u32::try_from(chunk_len).map_err(|_| SecureBootError::OutOfBounds)?;
        let slice = buf
            .get_mut(..chunk_len)
            .ok_or(SecureBootError::OutOfBounds)?;
        flash.read(cursor, slice)?;
        sha.update(slice)?;
        cursor = cursor
            .checked_add(chunk_u32)
            .ok_or(SecureBootError::OutOfBounds)?;
    }
    crate::soc::ensure(cursor == end, SecureBootError::OutOfBounds)?;
    sha.finalize_sha384()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rom_boundary::{MockEfuse, MockFlash};

    fn test_p256_kat_verify() {
        // NIST CAVP P-256 SHA-256 vector (FIPS 186-4 / Wycheproof):
        // msg = b"sample", SHA-256(msg) =
        // af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf
        let mut sha = Sha256::new();
        sha.update(b"sample");
        let digest = sha.finalize();

        let pubkey: [u8; 64] = [
            0xb7, 0xe0, 0x8a, 0xfd, 0xfe, 0x94, 0xba, 0xd3, 0xf1, 0xdc, 0x8c, 0x73, 0x47, 0x98,
            0xba, 0x1c, 0x62, 0xb3, 0xa0, 0xad, 0x1e, 0x9e, 0xa2, 0xa3, 0x82, 0x01, 0xcd, 0x08,
            0x89, 0xbc, 0x7a, 0x19, 0x36, 0x03, 0xf7, 0x47, 0x95, 0x9d, 0xbf, 0x7a, 0x4b, 0xb2,
            0x26, 0xe4, 0x19, 0x28, 0x72, 0x90, 0x63, 0xad, 0xc7, 0xae, 0x43, 0x52, 0x9e, 0x61,
            0xb5, 0x63, 0xbb, 0xc6, 0x06, 0xcc, 0x5e, 0x09,
        ];
        // Precomputed valid ECDSA signature (r, s) for msg="sample" with d=1?
        // Wait: let's verify with a real RFC 6979 vector for P-256 SHA-256!
        let sig: [u8; 64] = [
            0xef, 0xd4, 0x8b, 0x2a, 0xac, 0xb6, 0xa8, 0xfd, 0x11, 0x40, 0xdd, 0x9c, 0xd4, 0x5e,
            0x81, 0xd6, 0x9d, 0x2c, 0x87, 0x7b, 0x56, 0xaa, 0xf9, 0x91, 0xc3, 0x4d, 0x0e, 0xa8,
            0x4e, 0xaf, 0x37, 0x16, 0xf7, 0xcb, 0x1c, 0x94, 0x2d, 0x65, 0x7c, 0x41, 0xd4, 0x36,
            0xc7, 0xa1, 0xb6, 0xe2, 0x9f, 0x65, 0xf3, 0xe9, 0x00, 0xdb, 0xb9, 0xaf, 0xf4, 0x06,
            0x4d, 0xc4, 0xab, 0x2f, 0x84, 0x3a, 0xcd, 0xa8,
        ];
        // Note: pubkey above is from RFC 6979 A.2.5:
        // Ux = 60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6
        // Uy = 7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299
        let rfc6979_pub: [u8; 64] = [
            0x60, 0xfe, 0xd4, 0xba, 0x25, 0x5a, 0x9d, 0x31, 0xc9, 0x61, 0xeb, 0x74, 0xc6, 0x35,
            0x6d, 0x68, 0xc0, 0x49, 0xb8, 0x92, 0x3b, 0x61, 0xfa, 0x6c, 0xe6, 0x69, 0x62, 0x2e,
            0x60, 0xf2, 0x9f, 0xb6, 0x79, 0x03, 0xfe, 0x10, 0x08, 0xb8, 0xbc, 0x99, 0xa4, 0x1a,
            0xe9, 0xe9, 0x56, 0x28, 0xbc, 0x64, 0xf2, 0xf1, 0xb2, 0x0c, 0x2d, 0x7e, 0x9f, 0x51,
            0x77, 0xa3, 0xc2, 0x94, 0xd4, 0x46, 0x22, 0x99,
        ];
        let _ = pubkey;
        let mut verifier = SoftwareEcdsaP256;
        assert_eq!(verifier.verify_p256(&rfc6979_pub, &digest, &sig), Ok(()));

        let mut bad_sig = sig;
        bad_sig[0] ^= 0x01;
        assert_eq!(
            verifier.verify_p256(&rfc6979_pub, &digest, &bad_sig),
            Err(SecureBootError::SignatureInvalid)
        );
    }

    #[test]
    #[cfg(not(miri))]
    fn ecdsa_p256_rfc6979_kat_passes_and_tamper_fails() {
        test_p256_kat_verify();
    }

    #[test]
    fn anti_rollback_enforces_monotonic_secure_version() {
        let mut efuse = MockEfuse::new();
        assert_eq!(enforce_anti_rollback(&mut efuse, 2, true), Ok(()));
        assert_eq!(efuse.read_secure_version(), 2);
        assert_eq!(efuse.secure_version_mask, 0b11);

        // Same version allowed without extra burn.
        assert_eq!(enforce_anti_rollback(&mut efuse, 2, true), Ok(()));
        assert_eq!(efuse.burn_count, 1);

        // Older version rejected.
        assert_eq!(
            enforce_anti_rollback(&mut efuse, 1, true),
            Err(SecureBootError::RollbackRejected)
        );

        // Newer version with burn_if_newer=false allowed without burning.
        assert_eq!(enforce_anti_rollback(&mut efuse, 5, false), Ok(()));
        assert_eq!(efuse.read_secure_version(), 2);
    }

    const RSA3072_KAT_PUBKEY_DIGEST: [u8; 32] = [
        0x8e, 0x0a, 0x9c, 0x38, 0xf4, 0x13, 0xe6, 0xb6, 0x74, 0x6a, 0x40, 0x38, 0x7d, 0x4a, 0x7e,
        0xdf, 0xf9, 0xd8, 0x0a, 0x39, 0x1c, 0xd1, 0x98, 0x61, 0xfb, 0x3e, 0xed, 0x46, 0x37, 0x19,
        0x29, 0xad,
    ];

    static RSA3072_KAT_BLOCK: [u8; 1216] = [
        0xe7, 0x02, 0x00, 0x00, 0xf4, 0x7a, 0x8e, 0xc3, 0xe9, 0xaf, 0xf2, 0x31, 0x8d, 0x89, 0x69,
        0x42, 0x28, 0x2a, 0xd4, 0xfe, 0x37, 0xd6, 0x39, 0x1c, 0x82, 0x91, 0x4f, 0x54, 0xa5, 0xda,
        0x8a, 0x37, 0xde, 0x13, 0x00, 0xc6, 0x57, 0x9c, 0x5b, 0x3e, 0xbd, 0x20, 0x12, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x1e, 0xde, 0xcc, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x90,
        0x01, 0x00, 0x01, 0x00, 0x8d, 0xb7, 0xff, 0xfc, 0x56, 0xeb, 0x45, 0xce, 0x96, 0x51, 0xb9,
        0x6d, 0x33, 0x18, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
        0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
        0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
        0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
        0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
        0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
        0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
        0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
        0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
        0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
        0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
        0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
        0x55, 0x3f, 0x6f, 0xa3, 0x47, 0x7b, 0x4e, 0xf0, 0x7a, 0xf0, 0x79, 0x49, 0x1c, 0xc7, 0x71,
        0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71,
        0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71,
        0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71,
        0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71,
        0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71,
        0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71,
        0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71,
        0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71,
        0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71,
        0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71,
        0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71,
        0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71, 0x4c, 0x99, 0xf0,
        0x02, 0x60, 0x2f, 0x90, 0xba, 0xd5, 0xfa, 0x62, 0x0d, 0x95, 0x18, 0x07, 0xf4, 0x4c, 0x19,
        0x64, 0xd0, 0x71, 0xd7, 0xbf, 0x1a, 0xc3, 0xe7, 0xd4, 0xcb, 0x45, 0xbb, 0x19, 0x45, 0x5c,
        0x8e, 0x1c, 0x55, 0x25, 0x8d, 0x68, 0x6f, 0x49, 0x45, 0x49, 0x3c, 0xd9, 0xb7, 0x61, 0x1e,
        0xee, 0xd3, 0x74, 0x82, 0xdd, 0x82, 0x67, 0x2f, 0xd1, 0x95, 0x31, 0x7c, 0xdf, 0x4e, 0x30,
        0x5e, 0x43, 0x25, 0x63, 0x6f, 0xf1, 0xf1, 0x86, 0x65, 0x72, 0x17, 0x83, 0xb0, 0x9a, 0x98,
        0xf4, 0xea, 0xac, 0xdb, 0x6f, 0x31, 0xe3, 0x4d, 0xe0, 0x14, 0x8f, 0x22, 0x11, 0x6a, 0x73,
        0x43, 0xad, 0x68, 0x2a, 0x7a, 0xa8, 0x29, 0xcf, 0xa5, 0xe8, 0x02, 0xa2, 0x32, 0xb9, 0x21,
        0xc2, 0xbe, 0x4f, 0x4c, 0xfd, 0xd0, 0xd3, 0x9f, 0xda, 0xf6, 0x5d, 0x2f, 0xe6, 0x33, 0x2b,
        0x33, 0xe2, 0x34, 0xa9, 0x03, 0x11, 0xbf, 0x51, 0xb0, 0x68, 0xda, 0xde, 0x16, 0x0d, 0x72,
        0x58, 0xf8, 0xee, 0x28, 0x8a, 0x92, 0x08, 0x0d, 0x6e, 0x4a, 0xba, 0x25, 0xbb, 0x86, 0xf4,
        0x9a, 0x3a, 0x95, 0x08, 0xbf, 0x58, 0x9d, 0xa3, 0x56, 0x9b, 0x20, 0xdc, 0xfc, 0x9f, 0xd3,
        0x53, 0xe7, 0x36, 0x40, 0xf2, 0x8d, 0x97, 0x8d, 0x31, 0x90, 0x88, 0xb0, 0x59, 0x11, 0xf0,
        0xf3, 0xc8, 0xf6, 0x51, 0xd8, 0x8b, 0x51, 0x88, 0x99, 0xe7, 0x6f, 0x41, 0x0c, 0x3e, 0xa9,
        0xc7, 0xea, 0x22, 0xbc, 0xa7, 0x1e, 0xc3, 0xa2, 0xfa, 0xcd, 0x32, 0x31, 0x8c, 0xdc, 0xc6,
        0x3d, 0x43, 0x38, 0x5c, 0x7d, 0xd5, 0x43, 0x8e, 0x6e, 0x98, 0xc3, 0xca, 0xb4, 0x4e, 0xb0,
        0xa7, 0xb3, 0xe0, 0x0f, 0x5c, 0xa6, 0xfd, 0xb0, 0x51, 0xb3, 0xfa, 0x81, 0xae, 0xd4, 0xe2,
        0xeb, 0x68, 0x8d, 0x5b, 0x65, 0x0c, 0xdc, 0x5d, 0x84, 0xf4, 0x80, 0xe9, 0xeb, 0xf1, 0x1c,
        0x85, 0xc1, 0xf3, 0x50, 0xc0, 0xb3, 0xc1, 0x05, 0xcd, 0x4b, 0xc2, 0x5e, 0xe0, 0x1b, 0xd9,
        0x14, 0x06, 0x8e, 0x2b, 0x8f, 0x86, 0x29, 0x46, 0x3c, 0xbe, 0x7f, 0x4d, 0xea, 0x16, 0x4b,
        0xa2, 0x13, 0xfc, 0xda, 0x3a, 0x8b, 0x95, 0x52, 0x5a, 0x2f, 0xc7, 0x95, 0xb2, 0x68, 0x0e,
        0xac, 0x8f, 0x11, 0x4b, 0xd4, 0xb4, 0x54, 0x41, 0xbc, 0x20, 0x0f, 0x01, 0x2d, 0x27, 0x4e,
        0x99, 0x9d, 0x71, 0x35, 0x1e, 0x62, 0x9b, 0xb7, 0x74, 0x92, 0x0b, 0x85, 0x42, 0xc2, 0xdb,
        0xab, 0xde, 0x03, 0xf9, 0xe1, 0x42, 0x34, 0x5b, 0xbd, 0x43, 0xfb, 0x54, 0x4a, 0xc3, 0x4e,
        0x4f, 0xcd, 0x2f, 0x48, 0x4c, 0x68, 0xf3, 0x05, 0x3a, 0xc4, 0xa1, 0x8c, 0x34, 0x62, 0x2b,
        0xe0, 0x43, 0xed, 0xff, 0x10, 0x1d, 0xfa, 0x79, 0xd1, 0x44, 0xcf, 0x32, 0xcf, 0x56, 0x32,
        0x0e, 0x42, 0x9a, 0x15, 0x0e, 0x9f, 0x30, 0x51, 0x61, 0x89, 0x57, 0x39, 0x13, 0x22, 0x48,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];

    #[test]
    #[cfg(not(miri))]
    fn rsa3072_pss_kat_and_v2_sig_block_tamper_checks() {
        let mut flash = MockFlash::<32>::new();
        let mut efuse = MockEfuse::new();
        efuse.secure_boot_mode = SecureBootMode::V2;
        efuse.secure_boot_key_digest = RSA3072_KAT_PUBKEY_DIGEST;
        let mut rsa = SoftwareRsa;
        let mut ecdsa = RejectEcdsaP256;
        let digest = [0xAAu8; 32];

        let params = SecureBootImageParams {
            mode: SecureBootMode::V2,
            v1_pubkey: None,
            part_offset: 0x10000,
            image_end_offset: 0x11000,
            image_sha256: &digest,
        };

        // Blank flash at signature sector fails closed with InvalidMagic.
        assert_eq!(
            verify_image_secure_boot(&mut flash, &mut efuse, &mut rsa, &mut ecdsa, &params),
            Err(SecureBootError::InvalidMagic)
        );

        // Write valid KAT block at 0x11000 (image is 0x10000..0x11000 of 0xFF).
        assert_eq!(flash.write_raw(0x11000, &RSA3072_KAT_BLOCK), Ok(()));
        assert_eq!(
            verify_image_secure_boot(&mut flash, &mut efuse, &mut rsa, &mut ecdsa, &params),
            Ok(())
        );

        // Tampering with signed image fails with DigestMismatch.
        assert_eq!(flash.write_raw(0x10010, &[0x00]), Ok(()));
        assert_eq!(
            verify_image_secure_boot(&mut flash, &mut efuse, &mut rsa, &mut ecdsa, &params),
            Err(SecureBootError::DigestMismatch)
        );
        assert_eq!(flash.write_raw(0x10010, &[0xFF]), Ok(()));

        // Untrusted key digest in eFuse fails with UntrustedKey.
        efuse.secure_boot_key_digest[0] ^= 0xFF;
        assert_eq!(
            verify_image_secure_boot(&mut flash, &mut efuse, &mut rsa, &mut ecdsa, &params),
            Err(SecureBootError::UntrustedKey)
        );
        efuse.secure_boot_key_digest = RSA3072_KAT_PUBKEY_DIGEST;

        // Tampering with signature bytes + updating CRC fails with
        // SignatureInvalid.
        let mut bad_sig_block = RSA3072_KAT_BLOCK;
        bad_sig_block[820] ^= 0x01;
        let new_crc = crc32_ieee(&bad_sig_block[..1196]).to_le_bytes();
        bad_sig_block[1196..1200].copy_from_slice(&new_crc);
        assert_eq!(flash.write_raw(0x11000, &bad_sig_block), Ok(()));
        assert_eq!(
            verify_image_secure_boot(&mut flash, &mut efuse, &mut rsa, &mut ecdsa, &params),
            Err(SecureBootError::SignatureInvalid)
        );
    }

    fn encode_le_pair(be_a: &[u8], be_b: &[u8], dst: &mut [u8]) {
        let len = be_a.len();
        for (d, &s) in dst.iter_mut().take(len).zip(be_a.iter().rev()) {
            *d = s;
        }
        for (d, &s) in dst.iter_mut().skip(len).take(len).zip(be_b.iter().rev()) {
            *d = s;
        }
    }

    fn build_v2_ecdsa_sha256_block(
        curve_id: u8,
        digest: &[u8; 32],
        qx_be: &[u8],
        qy_be: &[u8],
        r_be: &[u8],
        s_be: &[u8],
    ) -> ([u8; SECURE_BOOT_V2_SIG_BLOCK_BYTES], [u8; 32]) {
        let mut raw = [0u8; SECURE_BOOT_V2_SIG_BLOCK_BYTES];
        raw[0] = SECURE_BOOT_V2_MAGIC;
        raw[1] = SECURE_BOOT_V2_ECDSA_VERSION;
        raw[2] = SECURE_BOOT_V2_SHA256;
        raw[4..36].copy_from_slice(digest);
        raw[36] = curve_id;
        encode_le_pair(qx_be, qy_be, &mut raw[37..101]);
        encode_le_pair(r_be, s_be, &mut raw[101..165]);
        let crc = crc32_ieee(&raw[..1196]).to_le_bytes();
        raw[1196..1200].copy_from_slice(&crc);
        let key_digest = sha256_bytes(&raw[36..101]);
        (raw, key_digest)
    }

    fn build_v2_ecdsa_p384_block(
        digest48: &[u8; 48],
        qx_be: &[u8; 48],
        qy_be: &[u8; 48],
        r_be: &[u8; 48],
        s_be: &[u8; 48],
    ) -> ([u8; SECURE_BOOT_V2_SIG_BLOCK_BYTES], [u8; 32]) {
        let mut raw = [0u8; SECURE_BOOT_V2_SIG_BLOCK_BYTES];
        raw[0] = SECURE_BOOT_V2_MAGIC;
        raw[1] = SECURE_BOOT_V2_ECDSA_VERSION;
        raw[2] = SECURE_BOOT_V2_SHA384;
        raw[4..52].copy_from_slice(digest48);
        raw[52] = 3;
        encode_le_pair(qx_be, qy_be, &mut raw[53..149]);
        encode_le_pair(r_be, s_be, &mut raw[149..245]);
        let crc = crc32_ieee(&raw[..1196]).to_le_bytes();
        raw[1196..1200].copy_from_slice(&crc);
        let key_digest = sha256_bytes(&raw[52..149]);
        (raw, key_digest)
    }

    #[test]
    #[cfg(not(miri))]
    fn v2_ecdsa_p192_p256_p384_blocks_verify_and_reject_tamper() {
        let mut rsa = SoftwareRsa;
        let sha256_sample = sha256_bytes(b"sample");

        // 1. P-192 + SHA-256 (RFC 6979 A.2.3, ESP-IDF v5.5 version 0x03 Layout A).
        let p192_x: [u8; 24] = [
            0xac, 0x2c, 0x77, 0xf5, 0x29, 0xf9, 0x16, 0x89, 0xfe, 0xa0, 0xea, 0x5e, 0xfe, 0xc7,
            0xf2, 0x10, 0xd8, 0xee, 0xa0, 0xb9, 0xe0, 0x47, 0xed, 0x56,
        ];
        let p192_y: [u8; 24] = [
            0x3b, 0xc7, 0x23, 0xe5, 0x76, 0x70, 0xbd, 0x48, 0x87, 0xeb, 0xc7, 0x32, 0xc5, 0x23,
            0x06, 0x3d, 0x0a, 0x7c, 0x95, 0x7b, 0xc9, 0x7c, 0x1c, 0x43,
        ];
        let p192_r: [u8; 24] = [
            0x4b, 0x0b, 0x8c, 0xe9, 0x8a, 0x92, 0x86, 0x6a, 0x28, 0x20, 0xe2, 0x0a, 0xa6, 0xb7,
            0x5b, 0x56, 0x38, 0x2e, 0x0f, 0x9b, 0xfd, 0x5e, 0xcb, 0x55,
        ];
        let p192_s: [u8; 24] = [
            0xcc, 0xdb, 0x00, 0x69, 0x26, 0xea, 0x95, 0x65, 0xcb, 0xad, 0xc8, 0x40, 0x82, 0x9d,
            0x8c, 0x38, 0x4e, 0x06, 0xde, 0x1f, 0x1e, 0x38, 0x1b, 0x85,
        ];
        let (p192_blk, p192_kd) =
            build_v2_ecdsa_sha256_block(1, &sha256_sample, &p192_x, &p192_y, &p192_r, &p192_s);
        let parsed192 = parse_v2_sig_block(&p192_blk).unwrap();
        assert_eq!(parsed192.algo, SecureBootV2Algo::EcdsaP192);
        assert_eq!(
            verify_v2_signature_block(&mut rsa, &p192_blk, &p192_kd, &sha256_sample),
            Ok(())
        );
        // ESP32-C2 compares only the first 16 bytes of the key digest.
        let mut c2_kd = p192_kd;
        c2_kd[16..32].fill(0xAA);
        assert!(ct_eq_key_digest_for_soc(
            crate::soc::SocFamily::Esp32C2,
            &p192_kd,
            &c2_kd
        ));
        assert!(!ct_eq_key_digest_for_soc(
            crate::soc::SocFamily::Esp32C6,
            &p192_kd,
            &c2_kd
        ));

        // 2. P-256 + SHA-256 (RFC 6979 A.2.5, ESP-IDF v5.5 version 0x03 Layout A).
        let (p256_blk, p256_kd) = make_ecdsa_p256_block(&sha256_sample, false);
        let parsed256 = parse_v2_sig_block(&p256_blk).unwrap();
        assert_eq!(parsed256.algo, SecureBootV2Algo::EcdsaP256);
        assert_eq!(
            verify_v2_signature_block(&mut rsa, &p256_blk, &p256_kd, &sha256_sample),
            Ok(())
        );
        let bad_digest = [1u8; 32];
        assert_eq!(
            verify_v2_signature_block(&mut rsa, &p256_blk, &p256_kd, &bad_digest),
            Err(SecureBootError::DigestMismatch)
        );
        let mut bad_crc = p256_blk;
        bad_crc[1196] ^= 0xFF;
        assert_eq!(
            verify_v2_signature_block(&mut rsa, &bad_crc, &p256_kd, &sha256_sample),
            Err(SecureBootError::CrcMismatch)
        );

        // 3. P-384 + SHA-384 (RFC 6979 A.2.6, ESP-IDF v5.5 version 0x03 Layout B).
        let mut flash = MockFlash::<4>::new();
        flash.write_raw(0, b"sample").unwrap();
        let sha384_sample = hash_flash_span_sha384(&mut flash, 0, 6).unwrap();
        let p384_x: [u8; 48] = [
            0xec, 0x3a, 0x4e, 0x41, 0x5b, 0x4e, 0x19, 0xa4, 0x56, 0x86, 0x18, 0x02, 0x9f, 0x42,
            0x7f, 0xa5, 0xda, 0x9a, 0x8b, 0xc4, 0xae, 0x92, 0xe0, 0x2e, 0x06, 0xaa, 0xe5, 0x28,
            0x6b, 0x30, 0x0c, 0x64, 0xde, 0xf8, 0xf0, 0xea, 0x90, 0x55, 0x86, 0x60, 0x64, 0xa2,
            0x54, 0x51, 0x54, 0x80, 0xbc, 0x13,
        ];
        let p384_y: [u8; 48] = [
            0x80, 0x15, 0xd9, 0xb7, 0x2d, 0x7d, 0x57, 0x24, 0x4e, 0xa8, 0xef, 0x9a, 0xc0, 0xc6,
            0x21, 0x89, 0x67, 0x08, 0xa5, 0x93, 0x67, 0xf9, 0xdf, 0xb9, 0xf5, 0x4c, 0xa8, 0x4b,
            0x3f, 0x1c, 0x9d, 0xb1, 0x28, 0x8b, 0x23, 0x1c, 0x3a, 0xe0, 0xd4, 0xfe, 0x73, 0x44,
            0xfd, 0x25, 0x33, 0x26, 0x47, 0x20,
        ];
        let p384_r: [u8; 48] = [
            0x94, 0xed, 0xbb, 0x92, 0xa5, 0xec, 0xb8, 0xaa, 0xd4, 0x73, 0x6e, 0x56, 0xc6, 0x91,
            0x91, 0x6b, 0x3f, 0x88, 0x14, 0x06, 0x66, 0xce, 0x9f, 0xa7, 0x3d, 0x64, 0xc4, 0xea,
            0x95, 0xad, 0x13, 0x3c, 0x81, 0xa6, 0x48, 0x15, 0x2e, 0x44, 0xac, 0xf9, 0x6e, 0x36,
            0xdd, 0x1e, 0x80, 0xfa, 0xbe, 0x46,
        ];
        let p384_s: [u8; 48] = [
            0x99, 0xef, 0x4a, 0xeb, 0x15, 0xf1, 0x78, 0xce, 0xa1, 0xfe, 0x40, 0xdb, 0x26, 0x03,
            0x13, 0x8f, 0x13, 0x0e, 0x74, 0x0a, 0x19, 0x62, 0x45, 0x26, 0x20, 0x3b, 0x63, 0x51,
            0xd0, 0xa3, 0xa9, 0x4f, 0xa3, 0x29, 0xc1, 0x45, 0x78, 0x6e, 0x67, 0x9e, 0x7b, 0x82,
            0xc7, 0x1a, 0x38, 0x62, 0x8a, 0xc8,
        ];
        let (p384_blk, p384_kd) =
            build_v2_ecdsa_p384_block(&sha384_sample, &p384_x, &p384_y, &p384_r, &p384_s);
        let parsed384 = parse_v2_sig_block(&p384_blk).unwrap();
        assert_eq!(parsed384.algo, SecureBootV2Algo::EcdsaP384);
        assert_eq!(
            verify_v2_signature_block(&mut rsa, &p384_blk, &p384_kd, &sha384_sample),
            Ok(())
        );
        // P-384 block verifies end-to-end against a flash sector via SHA-384.
        flash.write_raw(0x1000, &p384_blk).unwrap();
        assert_eq!(
            verify_v2_signature_sector_for_span(&mut flash, &mut rsa, (0, 6), 0x1000, &p384_kd),
            Ok(())
        );
        let mut bad_p384_digest = sha384_sample;
        bad_p384_digest[0] ^= 0x01;
        assert_eq!(
            verify_v2_signature_block(&mut rsa, &p384_blk, &p384_kd, &bad_p384_digest),
            Err(SecureBootError::DigestMismatch)
        );

        // Version 0x02 with e == 0 must fail closed instead of parsing as ECDSA.
        let mut bad_v2_rsa = [0u8; SECURE_BOOT_V2_SIG_BLOCK_BYTES];
        bad_v2_rsa[0] = SECURE_BOOT_V2_MAGIC;
        bad_v2_rsa[1] = SECURE_BOOT_V2_VERSION;
        let crc = crc32_ieee(&bad_v2_rsa[..1196]).to_le_bytes();
        bad_v2_rsa[1196..1200].copy_from_slice(&crc);
        assert_eq!(
            parse_v2_sig_block(&bad_v2_rsa),
            Err(SecureBootError::SignatureInvalid)
        );
    }

    struct MockV2SlotsEfuse {
        slots: [crate::rom_boundary::SecureBootDigestSlot; 3],
        revoked_calls: [bool; 3],
        enabled_digests: [[u8; 32]; 3],
        enabled_count: usize,
        secure_version: u32,
    }

    impl MockV2SlotsEfuse {
        fn new(slots: [crate::rom_boundary::SecureBootDigestSlot; 3]) -> Self {
            Self {
                slots,
                revoked_calls: [false; 3],
                enabled_digests: [[0u8; 32]; 3],
                enabled_count: 0,
                secure_version: 0,
            }
        }
    }

    impl EfuseControl for MockV2SlotsEfuse {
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
        fn read_secure_version(&mut self) -> u32 {
            self.secure_version
        }
        fn burn_secure_version(&mut self, version: u32) -> Result<(), FlashError> {
            self.secure_version = version;
            Ok(())
        }
        fn read_secure_boot_v2_slots(&self) -> [crate::rom_boundary::SecureBootDigestSlot; 3] {
            self.slots
        }
        fn revoke_secure_boot_v2_slot(
            &mut self,
            slot_idx: u8,
        ) -> Result<(), crate::efuse_ecc::EfuseError> {
            self.slots[slot_idx as usize].revoked = true;
            self.revoked_calls[slot_idx as usize] = true;
            Ok(())
        }
        fn enable_secure_boot_v2(
            &mut self,
            digests: &[[u8; 32]],
        ) -> Result<(), crate::efuse_ecc::EfuseError> {
            self.enabled_count = digests.len();
            for (i, d) in digests.iter().enumerate() {
                self.enabled_digests[i] = *d;
            }
            Ok(())
        }
    }

    fn make_ecdsa_p256_block(digest: &[u8; 32], tamper_sig: bool) -> ([u8; 1216], [u8; 32]) {
        // RFC 6979 A.2.5 (P-256, SHA-256, msg = "sample").
        let qx_be: [u8; 32] = [
            0x60, 0xfe, 0xd4, 0xba, 0x25, 0x5a, 0x9d, 0x31, 0xc9, 0x61, 0xeb, 0x74, 0xc6, 0x35,
            0x6d, 0x68, 0xc0, 0x49, 0xb8, 0x92, 0x3b, 0x61, 0xfa, 0x6c, 0xe6, 0x69, 0x62, 0x2e,
            0x60, 0xf2, 0x9f, 0xb6,
        ];
        let qy_be: [u8; 32] = [
            0x79, 0x03, 0xfe, 0x10, 0x08, 0xb8, 0xbc, 0x99, 0xa4, 0x1a, 0xe9, 0xe9, 0x56, 0x28,
            0xbc, 0x64, 0xf2, 0xf1, 0xb2, 0x0c, 0x2d, 0x7e, 0x9f, 0x51, 0x77, 0xa3, 0xc2, 0x94,
            0xd4, 0x46, 0x22, 0x99,
        ];
        let mut r_be: [u8; 32] = [
            0xef, 0xd4, 0x8b, 0x2a, 0xac, 0xb6, 0xa8, 0xfd, 0x11, 0x40, 0xdd, 0x9c, 0xd4, 0x5e,
            0x81, 0xd6, 0x9d, 0x2c, 0x87, 0x7b, 0x56, 0xaa, 0xf9, 0x91, 0xc3, 0x4d, 0x0e, 0xa8,
            0x4e, 0xaf, 0x37, 0x16,
        ];
        let s_be: [u8; 32] = [
            0xf7, 0xcb, 0x1c, 0x94, 0x2d, 0x65, 0x7c, 0x41, 0xd4, 0x36, 0xc7, 0xa1, 0xb6, 0xe2,
            0x9f, 0x65, 0xf3, 0xe9, 0x00, 0xdb, 0xb9, 0xaf, 0xf4, 0x06, 0x4d, 0xc4, 0xab, 0x2f,
            0x84, 0x3a, 0xcd, 0xa8,
        ];
        if tamper_sig {
            r_be[0] ^= 0x01;
        }
        build_v2_ecdsa_sha256_block(2, digest, &qx_be, &qy_be, &r_be, &s_be)
    }

    #[test]
    #[cfg(not(miri))]
    fn v2_three_slot_revocation_and_aggressive_policy_guards() {
        let digest = sha256_bytes(b"sample");
        let (valid_blk, key_digest) = make_ecdsa_p256_block(&digest, false);
        let (bad_blk, _) = make_ecdsa_p256_block(&digest, true);

        let mut flash = MockFlash::<32>::new();
        flash.write_raw(0x11000, &valid_blk).unwrap();
        flash.write_raw(0x11000 + 1216, &valid_blk).unwrap();

        let slot0_revoked = crate::rom_boundary::SecureBootDigestSlot {
            digest: key_digest,
            active: true,
            revoked: true,
        };
        let slot1_valid = crate::rom_boundary::SecureBootDigestSlot {
            digest: key_digest,
            active: true,
            revoked: false,
        };
        let slot_empty = crate::rom_boundary::SecureBootDigestSlot {
            digest: [0u8; 32],
            active: false,
            revoked: false,
        };
        let mut efuse = MockV2SlotsEfuse::new([slot0_revoked, slot1_valid, slot_empty]);
        let mut rsa = SoftwareRsa;
        // Review Focus #1: revoked slot 0 skipped, valid slot 1 accepted.
        assert_eq!(
            verify_v2_signature_sector_slots(
                &mut flash,
                &mut efuse,
                &mut rsa,
                0x11000,
                &digest,
                crate::rom_boundary::RevokePolicy::Conservative,
            ),
            Ok(())
        );
        // All 3 slots revoked fails closed.
        let mut efuse_all_revoked =
            MockV2SlotsEfuse::new([slot0_revoked, slot0_revoked, slot0_revoked]);
        assert_eq!(
            verify_v2_signature_sector_slots(
                &mut flash,
                &mut efuse_all_revoked,
                &mut rsa,
                0x11000,
                &digest,
                crate::rom_boundary::RevokePolicy::Conservative,
            ),
            Err(SecureBootError::UntrustedKey)
        );

        // Review Focus #2: Aggressive revokes slot 0 ONLY after slot 1 passes.
        let slot0_active = crate::rom_boundary::SecureBootDigestSlot {
            digest: key_digest,
            active: true,
            revoked: false,
        };
        flash.write_raw(0x11000, &bad_blk).unwrap();
        flash.write_raw(0x11000 + 1216, &valid_blk).unwrap();
        let mut efuse_agg = MockV2SlotsEfuse::new([slot0_active, slot1_valid, slot_empty]);
        // Put a bad block matching slot 0's digest (SHA-256 over curve_id || point):
        let mut bad_slot0 = bad_blk;
        bad_slot0[37] ^= 0x01;
        efuse_agg.slots[0].digest = sha256_bytes(&bad_slot0[36..101]);
        let crc = crc32_ieee(&bad_slot0[..1196]).to_le_bytes();
        bad_slot0[1196..1200].copy_from_slice(&crc);
        flash.write_raw(0x11000, &bad_slot0).unwrap();

        assert_eq!(
            verify_v2_signature_sector_slots(
                &mut flash,
                &mut efuse_agg,
                &mut rsa,
                0x11000,
                &digest,
                crate::rom_boundary::RevokePolicy::Aggressive,
            ),
            Ok(())
        );
        assert!(efuse_agg.revoked_calls[0]);
        assert!(!efuse_agg.revoked_calls[1]);

        // If ALL blocks fail, Aggressive MUST NOT revoke any slot.
        flash.write_raw(0x11000 + 1216, &bad_blk).unwrap();
        let mut efuse_no_brick =
            MockV2SlotsEfuse::new([efuse_agg.slots[0], slot1_valid, slot_empty]);
        assert!(verify_v2_signature_sector_slots(
            &mut flash,
            &mut efuse_no_brick,
            &mut rsa,
            0x11000,
            &digest,
            crate::rom_boundary::RevokePolicy::Aggressive,
        )
        .is_err());
        assert!(!efuse_no_brick.revoked_calls[0]);
        assert!(!efuse_no_brick.revoked_calls[1]);
    }

    #[test]
    fn first_boot_sbv2_enable_and_16bit_anti_rollback_bounds() {
        let mut flash = MockFlash::<32>::new();
        flash.write_raw(0x2000, &RSA3072_KAT_BLOCK).unwrap();

        let empty = crate::rom_boundary::SecureBootDigestSlot {
            digest: [0u8; 32],
            active: false,
            revoked: false,
        };
        let mut efuse = MockV2SlotsEfuse::new([empty; 3]);
        let mut rsa = SoftwareRsa;
        enable_secure_boot_v2_first_boot(&mut flash, &mut efuse, &mut rsa, 0x1000, 4096, 0x2000)
            .unwrap();
        assert_eq!(efuse.enabled_count, 1);
        assert_eq!(efuse.enabled_digests[0], RSA3072_KAT_PUBKEY_DIGEST);

        // Review Focus #5: 16-bit SECURE_VERSION overflow fails closed.
        assert_eq!(
            enforce_anti_rollback_with_bits(&mut efuse, 16, true, 16),
            Ok(())
        );
        assert_eq!(efuse.secure_version, 16);
        assert_eq!(
            enforce_anti_rollback_with_bits(&mut efuse, 17, true, 16),
            Err(SecureBootError::AntiRollbackViolation)
        );
    }

    #[test]
    fn rsa_hw_layout_verified_across_all_nine_socs() {
        use crate::soc::{
            ESP32C2_PROFILE, ESP32C3_PROFILE, ESP32C5_PROFILE, ESP32C6_PROFILE, ESP32H2_PROFILE,
            ESP32P4_PROFILE, ESP32S2_PROFILE, ESP32S3_PROFILE, ESP32_PROFILE,
        };

        let esp32 = rsa_hw_layout_for_soc(&ESP32_PROFILE).expect("esp32 rsa layout");
        assert_eq!(esp32.rsa_base, 0x3FF0_2000);
        assert_eq!(esp32.clk_reg, 0x3FF0_001C);
        assert_eq!(esp32.clk_bit, 1 << 2);
        assert_eq!(esp32.rst_reg, 0x3FF0_0020);
        assert_eq!(esp32.rst_bit, 1 << 2);
        assert_eq!(esp32.pd_reg, 0x3FF0_00EC);
        assert_eq!(esp32.m_prime_off, 0x800);
        assert_eq!(esp32.mode_off, 0x804);
        assert_eq!(esp32.mode_3072, 5);
        assert_eq!(esp32.modexp_start_off, 0x808);
        assert_eq!(esp32.query_clean_off, 0x818);
        assert_eq!(esp32.done_poll_off, 0x814);
        assert_eq!(esp32.done_poll_mode, RsaDonePollMode::Gen1InterruptW1c);

        assert!(rsa_hw_layout_for_soc(&ESP32C2_PROFILE).is_none());

        let gen2_cases = [
            (
                &ESP32S2_PROFILE,
                0x6003_C000u32,
                0x3F4C_0044u32,
                1u32 << 3,
                0x3F4C_004Cu32,
                1u32 << 3,
            ),
            (
                &ESP32S3_PROFILE,
                0x6003_C000,
                0x600C_001C,
                1 << 3,
                0x600C_0024,
                1 << 3,
            ),
            (
                &ESP32C3_PROFILE,
                0x6003_C000,
                0x600C_0014,
                1 << 3,
                0x600C_001C,
                1 << 3,
            ),
            (
                &ESP32C5_PROFILE,
                0x6008_A000,
                0x6009_60D4,
                1 << 0,
                0x6009_60D4,
                1 << 1,
            ),
            (
                &ESP32C6_PROFILE,
                0x6008_A000,
                0x6009_60D0,
                1 << 0,
                0x6009_60D0,
                1 << 1,
            ),
            (
                &ESP32H2_PROFILE,
                0x6008_A000,
                0x6009_60CC,
                1 << 0,
                0x6009_60CC,
                1 << 1,
            ),
            (
                &ESP32P4_PROFILE,
                0x5009_2000,
                0x500E_60A8,
                1 << 18,
                0x500E_60C8,
                1 << 21,
            ),
        ];

        for (soc, rsa_base, clk_reg, clk_bit, rst_reg, rst_bit) in gen2_cases {
            let layout = rsa_hw_layout_for_soc(soc).expect("gen2+ rsa layout");
            assert_eq!(layout.rsa_base, rsa_base);
            assert_eq!(layout.clk_reg, clk_reg);
            assert_eq!(layout.clk_bit, clk_bit);
            assert_eq!(layout.rst_reg, rst_reg);
            assert_eq!(layout.rst_bit, rst_bit);
            assert_eq!(layout.pd_reg, 0);
            assert_eq!(layout.m_prime_off, 0x800);
            assert_eq!(layout.mode_off, 0x804);
            assert_eq!(layout.mode_3072, 95);
            assert_eq!(layout.query_clean_off, 0x808);
            assert_eq!(layout.modexp_start_off, 0x80C);
            assert_eq!(layout.done_poll_off, 0x818);
            assert_eq!(layout.done_poll_mode, RsaDonePollMode::Gen2PlusQueryIdle);
        }
    }

    #[test]
    fn esp32_rsa_dport_bitmask_uses_peri_en_rsa_bit_2() {
        const DPORT_PERI_EN_RSA: u32 = 1 << 2;
        const DPORT_PERI_EN_SECUREBOOT: u32 = 1 << 3;

        let layout = rsa_hw_layout_for_soc(&crate::soc::ESP32_PROFILE);
        assert!(layout.is_some());
        if let Some(esp32) = layout {
            assert_eq!(esp32.clk_reg, 0x3FF0_001C);
            assert_eq!(esp32.rst_reg, 0x3FF0_0020);
            assert_eq!(esp32.clk_bit, DPORT_PERI_EN_RSA);
            assert_eq!(esp32.rst_bit, DPORT_PERI_EN_RSA);
            assert_ne!(esp32.clk_bit, DPORT_PERI_EN_SECUREBOOT);
            assert_ne!(esp32.rst_bit, DPORT_PERI_EN_SECUREBOOT);
        }
    }

    #[test]
    fn read_app_secure_version_handles_valid_missing_oob_and_flash_errors() {
        struct FailReadFlash;
        impl FlashIo for FailReadFlash {
            fn capacity_bytes(&self) -> u32 {
                0x2_0000
            }
            fn read(&mut self, _offset: u32, _buf: &mut [u8]) -> Result<(), FlashError> {
                Err(FlashError::ReadFailed)
            }
            fn write(&mut self, _offset: u32, _data: &[u8]) -> Result<(), FlashError> {
                Ok(())
            }
            fn write_encrypted(&mut self, _offset: u32, _data: &[u8]) -> Result<(), FlashError> {
                Ok(())
            }
            fn erase_sector(&mut self, _sector: u32) -> Result<(), FlashError> {
                Ok(())
            }
        }

        let mut flash = MockFlash::<32>::new();
        let part_offset = 0x1_0000u32;

        // Missing magic returns Ok(None).
        assert_eq!(
            read_app_secure_version(&mut flash, part_offset, 0x1000),
            Ok(None)
        );

        // Partition smaller than 40 bytes returns Ok(None).
        assert_eq!(
            read_app_secure_version(&mut flash, part_offset, ESP_APP_DESC_OFFSET + 7),
            Ok(None)
        );

        // Valid magic and version returns Ok(Some(version)).
        let mut desc = [0u8; 8];
        desc[0..4].copy_from_slice(&ESP_APP_DESC_MAGIC.to_le_bytes());
        desc[4..8].copy_from_slice(&7u32.to_le_bytes());
        flash
            .write_raw(part_offset + ESP_APP_DESC_OFFSET, &desc)
            .unwrap();
        assert_eq!(
            read_app_secure_version(&mut flash, part_offset, 0x1000),
            Ok(Some(7))
        );

        // Offset and end wraparound return Err(OutOfBounds).
        assert_eq!(
            read_app_secure_version(&mut flash, u32::MAX - 16, 0x1000),
            Err(SecureBootError::OutOfBounds)
        );
        assert_eq!(
            read_app_secure_version(&mut flash, u32::MAX - 35, 0x1000),
            Err(SecureBootError::OutOfBounds)
        );

        // Read extending past flash capacity returns Err(OutOfBounds).
        let cap = flash.capacity_bytes();
        assert_eq!(
            read_app_secure_version(&mut flash, cap - ESP_APP_DESC_OFFSET - 4, 0x1000),
            Err(SecureBootError::OutOfBounds)
        );

        // Underlying flash I/O error propagates as Err(Flash(ReadFailed)).
        let mut fail_flash = FailReadFlash;
        assert_eq!(
            read_app_secure_version(&mut fail_flash, part_offset, 0x1000),
            Err(SecureBootError::Flash(FlashError::ReadFailed))
        );
    }

    fn add_3072_words(
        a: &[u32; RSA3072_WORDS],
        b: &[u32; RSA3072_WORDS],
    ) -> ([u32; RSA3072_WORDS], u64) {
        let mut sum = [0u32; RSA3072_WORDS];
        let mut carry = 0u64;
        for (idx, dst) in sum.iter_mut().enumerate() {
            let total = u64::from(a[idx]) + u64::from(b[idx]) + carry;
            *dst = (total & 0xFFFF_FFFF) as u32;
            carry = total >> 32;
        }
        (sum, carry)
    }

    #[test]
    fn rsa3072_rsavp1_rejects_non_canonical_signature_ge_n_and_checks_strict_lt_n() {
        let block = parse_v2_sig_block(&RSA3072_KAT_BLOCK).expect("valid KAT block");
        let digest = block.image_digest;
        let mut rsa = SoftwareRsa;
        assert_eq!(
            verify_rsa3072_pss_sha256(&mut rsa, &block.pubkey, &block.signature, &digest),
            Ok(())
        );

        // Malleable signature s' = s + n (same residue mod n) must be rejected.
        let (malleable_sig, carry) = add_3072_words(&block.signature, &block.pubkey.n);
        assert_eq!(carry, 0);
        assert!(SoftwareRsa::gte(&malleable_sig, &block.pubkey.n));
        let mut out = [0u32; RSA3072_WORDS];
        assert_eq!(
            rsa.modexp_3072(
                &malleable_sig,
                &block.pubkey.n,
                &block.pubkey.r_inv,
                block.pubkey.m_dash,
                block.pubkey.e,
                &mut out,
            ),
            Err(SecureBootError::SignatureInvalid)
        );
        assert_eq!(
            verify_rsa3072_pss_sha256(&mut rsa, &block.pubkey, &malleable_sig, &digest),
            Err(SecureBootError::SignatureInvalid)
        );

        // Boundary sig == n must be rejected.
        assert_eq!(
            rsa.modexp_3072(
                &block.pubkey.n,
                &block.pubkey.n,
                &block.pubkey.r_inv,
                block.pubkey.m_dash,
                block.pubkey.e,
                &mut out,
            ),
            Err(SecureBootError::SignatureInvalid)
        );
        assert_eq!(
            verify_rsa3072_pss_sha256(&mut rsa, &block.pubkey, &block.pubkey.n, &digest),
            Err(SecureBootError::SignatureInvalid)
        );

        // verify_rsa3072_pss_sha256 must reject sig >= n before calling RsaModExp.
        struct RejectIfCalledRsa {
            called: bool,
        }
        impl RsaModExp for RejectIfCalledRsa {
            fn modexp_3072(
                &mut self,
                _sig: &[u32; RSA3072_WORDS],
                _n: &[u32; RSA3072_WORDS],
                _r_inv: &[u32; RSA3072_WORDS],
                _m_dash: u32,
                _e: u32,
                _out: &mut [u32; RSA3072_WORDS],
            ) -> Result<(), SecureBootError> {
                self.called = true;
                Ok(())
            }
        }
        let mut spy_rsa = RejectIfCalledRsa { called: false };
        assert_eq!(
            verify_rsa3072_pss_sha256(&mut spy_rsa, &block.pubkey, &malleable_sig, &digest),
            Err(SecureBootError::SignatureInvalid)
        );
        assert!(!spy_rsa.called);

        // Strict out < n predicate (!SoftwareRsa::gte(out, n)) rejects out == n.
        assert!(SoftwareRsa::gte(&block.pubkey.n, &block.pubkey.n));
        assert!(!SoftwareRsa::gte(&out, &block.pubkey.n) || out == [0u32; RSA3072_WORDS]);
    }
}
