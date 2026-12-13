//! Secure Boot v1/v2 signature verification and anti-rollback enforcement.
//!
//! Provides `#![no_std]` zero-heap verification for:
//! - Secure Boot v2 (RSA-3072 PSS with SHA-256 and eFuse BLK2 key digest)
//! - Secure Boot v1 (ECDSA P-256 via [`EcdsaP256Verifier`])
//! - Monotonic `SECURE_VERSION` anti-rollback via eFuse BLK3

// DEVIATION R5-1: 28672-byte flash limit prevents >= 2.0 ensure/fn.
// Approved by Jose Molina on 2026-12-12.

use crate::image_verify::Sha256;
use crate::otadata::crc32_le;
use crate::rom_boundary::{
    EfuseControl, FlashError, FlashIo, SecureBootMode, EFUSE_SECURE_VERSION_MAX,
};

/// Magic byte for a Secure Boot v2 signature block (`0xE7`).
pub const SECURE_BOOT_V2_MAGIC: u8 = 0xE7;

/// Version byte for Secure Boot v2 (`0x02`).
pub const SECURE_BOOT_V2_VERSION: u8 = 0x02;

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

/// Parsed Secure Boot v2 signature block (`1216` bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecureBootV2Block {
    /// SHA-256 digest of the signed image/partition data.
    pub image_digest: [u8; 32],
    /// Embedded RSA-3072 public key.
    pub pubkey: Rsa3072PubKey,
    /// SHA-256 digest of the raw 776-byte public key structure.
    pub pubkey_digest: [u8; 32],
    /// RSA-3072 signature in little-endian 32-bit limbs.
    pub signature: [u32; RSA3072_WORDS],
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

/// Parses and CRC-validates a raw 1216-byte Secure Boot v2 signature block.
///
/// # Errors
///
/// Returns [`SecureBootError::InvalidMagic`] if byte 0 is not `0xE7`,
/// [`SecureBootError::UnsupportedVersion`] if byte 1 is not `0x02`, or
/// [`SecureBootError::CrcMismatch`] if the block CRC-32 fails.
pub fn parse_v2_sig_block(
    raw: &[u8; SECURE_BOOT_V2_SIG_BLOCK_BYTES],
) -> Result<SecureBootV2Block, SecureBootError> {
    if raw[0] != SECURE_BOOT_V2_MAGIC {
        return Err(SecureBootError::InvalidMagic);
    }
    if raw[1] != SECURE_BOOT_V2_VERSION {
        return Err(SecureBootError::UnsupportedVersion);
    }
    let crc_payload = raw.get(..1196).ok_or(SecureBootError::OutOfBounds)?;
    let expected_crc = read_le_u32_at(raw, 1196)?;
    if crc32_ieee(crc_payload) != expected_crc {
        return Err(SecureBootError::CrcMismatch);
    }

    let mut image_digest = [0u8; 32];
    let digest_slice = raw.get(4..36).ok_or(SecureBootError::OutOfBounds)?;
    image_digest.copy_from_slice(digest_slice);

    let pubkey_raw = raw
        .get(36..36 + SECURE_BOOT_V2_PUBKEY_BYTES)
        .ok_or(SecureBootError::OutOfBounds)?;
    let mut sha = Sha256::new();
    sha.update(pubkey_raw);
    let pubkey_digest = sha.finalize();

    let mut n = [0u32; RSA3072_WORDS];
    read_le_u32_words(
        raw.get(36..420).ok_or(SecureBootError::OutOfBounds)?,
        &mut n,
    );
    let e = read_le_u32_at(raw, 420)?;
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
        image_digest,
        pubkey: Rsa3072PubKey {
            n,
            e,
            r_inv,
            m_dash,
        },
        pubkey_digest,
        signature,
    })
}

/// Hardware-independent RSA-3072 modular exponentiation (`sig^e mod n`).
pub trait RsaModExp {
    /// Computes `out = sig^e mod n` using Montgomery parameters `r_inv` and
    /// `m_dash`.
    ///
    /// # Errors
    ///
    /// Returns [`SecureBootError::SignatureInvalid`] if `e == 0`, `n` is even,
    /// or hardware RSA execution times out.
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
        crate::soc::ensure(Self::gte(n, out), SecureBootError::SignatureInvalid)?;
        Ok(())
    }
}

/// ESP32 hardware RSA bignum peripheral controller (`0x3FF0_2000`).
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
    const DPORT_PERI_CLK_EN_REG: u32 = 0x3FF0_001C;
    const DPORT_PERI_RST_EN_REG: u32 = 0x3FF0_0020;
    const DPORT_RSA_PD_CTRL_REG: u32 = 0x3FF0_0490;
    const DPORT_RSA_PD_BIT: u32 = 1 << 0;
    const DPORT_PERI_EN_RSA_BIT: u32 = 1 << 2;

    const RSA_MEM_M_BLOCK_BASE: u32 = 0x3FF0_2000;
    const RSA_MEM_Z_BLOCK_BASE: u32 = 0x3FF0_2200;
    const RSA_MEM_Y_BLOCK_BASE: u32 = 0x3FF0_2400;
    const RSA_MEM_X_BLOCK_BASE: u32 = 0x3FF0_2600;
    const RSA_M_DASH_REG: u32 = 0x3FF0_2800;
    const RSA_MODEXP_MODE_REG: u32 = 0x3FF0_2804;
    const RSA_MODEXP_START_REG: u32 = 0x3FF0_2808;
    const RSA_INTERRUPT_REG: u32 = 0x3FF0_2814;
    const RSA_CLEAN_REG: u32 = 0x3FF0_2818;
    const RSA_MODE_3072_BITS: u32 = 5;

    /// Enables the RSA peripheral clock/power and waits for `RSA_CLEAN_REG`.
    // DEVIATION R9-1: Volatile MMIO access to DPORT/RSA bignum registers.
    // Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: Powering on ESP32 RSA peripheral requires volatile MMIO.
    // SAFETY: Addresses match ESP32 TRM DPORT and RSA (`0x3FF0_2000`) regs.
    unsafe fn power_on_and_wait_clean() -> Result<(), SecureBootError> {
        // DEVIATION R9-1: Volatile MMIO reads/writes to power on RSA
        // peripheral.
        // Approved by Jose Molina on 2026-12-12.
        // JUSTIFICATION: Powering on ESP32 RSA peripheral requires volatile
        // MMIO.
        // SAFETY: Addresses match ESP32 TRM DPORT and RSA (`0x3FF0_2000`) regs.
        unsafe {
            let clk = (Self::DPORT_PERI_CLK_EN_REG as *const u32).read_volatile();
            (Self::DPORT_PERI_CLK_EN_REG as *mut u32)
                .write_volatile(clk | Self::DPORT_PERI_EN_RSA_BIT);
            let rst = (Self::DPORT_PERI_RST_EN_REG as *const u32).read_volatile();
            (Self::DPORT_PERI_RST_EN_REG as *mut u32)
                .write_volatile(rst & !Self::DPORT_PERI_EN_RSA_BIT);
            let pd = (Self::DPORT_RSA_PD_CTRL_REG as *const u32).read_volatile();
            (Self::DPORT_RSA_PD_CTRL_REG as *mut u32).write_volatile(pd & !Self::DPORT_RSA_PD_BIT);

            let mut clean_spins = 0u32;
            while ((Self::RSA_CLEAN_REG as *const u32).read_volatile() & 1) == 0 {
                clean_spins += 1;
                crate::soc::ensure(clean_spins <= 1_000_000, SecureBootError::SignatureInvalid)?;
            }
        }
        Ok(())
    }

    /// Loads 3072-bit operands into RSA RAM, runs `MODEXP`, and reads `Z`.
    // DEVIATION R9-1: Volatile MMIO access to RSA bignum operand RAM and
    // control regs.
    // Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: Programming ESP32 RSA bignum RAM requires volatile MMIO.
    // SAFETY: Addresses match ESP32 TRM RSA (`0x3FF0_2000`) operand RAM/regs.
    unsafe fn load_operands_and_run(
        sig: &[u32; RSA3072_WORDS],
        n: &[u32; RSA3072_WORDS],
        r_inv: &[u32; RSA3072_WORDS],
        m_dash: u32,
        e: u32,
        out: &mut [u32; RSA3072_WORDS],
    ) -> Result<(), SecureBootError> {
        // DEVIATION R9-1: Volatile MMIO writes/reads to RSA bignum blocks.
        // Approved by Jose Molina on 2026-12-12.
        // JUSTIFICATION: Programming ESP32 RSA bignum RAM requires volatile
        // MMIO.
        // SAFETY: Addresses match ESP32 TRM RSA (`0x3FF0_2000`) operand
        // RAM/regs.
        unsafe {
            (Self::RSA_MODEXP_MODE_REG as *mut u32).write_volatile(Self::RSA_MODE_3072_BITS);
            (Self::RSA_M_DASH_REG as *mut u32).write_volatile(m_dash);
            for (((&nv, &rv), &sv), i) in n
                .iter()
                .zip(r_inv.iter())
                .zip(sig.iter())
                .zip(0..RSA3072_WORDS)
            {
                let off = u32::try_from(i).map_err(|_| SecureBootError::SignatureInvalid)? * 4;
                ((Self::RSA_MEM_M_BLOCK_BASE + off) as *mut u32).write_volatile(nv);
                ((Self::RSA_MEM_Z_BLOCK_BASE + off) as *mut u32).write_volatile(rv);
                ((Self::RSA_MEM_X_BLOCK_BASE + off) as *mut u32).write_volatile(sv);
                ((Self::RSA_MEM_Y_BLOCK_BASE + off) as *mut u32).write_volatile(if i == 0 {
                    e
                } else {
                    0
                });
            }
            (Self::RSA_INTERRUPT_REG as *mut u32).write_volatile(1);
            (Self::RSA_MODEXP_START_REG as *mut u32).write_volatile(1);
            let mut done_spins = 0u32;
            while ((Self::RSA_INTERRUPT_REG as *const u32).read_volatile() & 1) == 0 {
                done_spins += 1;
                crate::soc::ensure(done_spins <= 5_000_000, SecureBootError::SignatureInvalid)?;
            }
            (Self::RSA_INTERRUPT_REG as *mut u32).write_volatile(1);
            for (idx, dst) in out.iter_mut().enumerate() {
                let off = u32::try_from(idx).map_err(|_| SecureBootError::SignatureInvalid)? * 4;
                *dst = ((Self::RSA_MEM_Z_BLOCK_BASE + off) as *const u32).read_volatile();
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
        // DEVIATION R9-1: Hardware RSA bignum peripheral sequence requires
        // unsafe MMIO.
        // Approved by Jose Molina on 2026-12-12.
        // JUSTIFICATION: Programming ESP32 RSA bignum peripheral for 3072-bit
        // modular exponentiation requires volatile MMIO to DPORT and RSA RAM.
        // SAFETY: Addresses match ESP32 TRM DPORT and RSA (`0x3FF0_2000`) regs.
        unsafe {
            Self::power_on_and_wait_clean()?;
            Self::load_operands_and_run(sig, n, r_inv, m_dash, e, out)?;
            let pd_after = (Self::DPORT_RSA_PD_CTRL_REG as *const u32).read_volatile();
            (Self::DPORT_RSA_PD_CTRL_REG as *mut u32)
                .write_volatile(pd_after | Self::DPORT_RSA_PD_BIT);
        }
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

/// Verifies a single Secure Boot v2 block against `trusted_key_digest` and
/// `computed_digest` without allocating a full `SecureBootV2Block` copy.
///
/// # Errors
///
/// Returns [`SecureBootError`] if magic, version, CRC32, key digest, image
/// digest, or RSA-3072 PSS signature verification fails.
pub fn verify_v2_signature_block<R: RsaModExp>(
    rsa: &mut R,
    raw: &[u8; SECURE_BOOT_V2_SIG_BLOCK_BYTES],
    trusted_key_digest: &[u8; 32],
    computed_digest: &[u8; 32],
) -> Result<(), SecureBootError> {
    if raw[0] != SECURE_BOOT_V2_MAGIC {
        return Err(SecureBootError::InvalidMagic);
    }
    if raw[1] != SECURE_BOOT_V2_VERSION {
        return Err(SecureBootError::UnsupportedVersion);
    }
    let crc_payload = &raw[..1196];
    let expected_crc = u32::from_le_bytes([raw[1196], raw[1197], raw[1198], raw[1199]]);
    if crc32_ieee(crc_payload) != expected_crc {
        return Err(SecureBootError::CrcMismatch);
    }

    let pubkey_raw = &raw[36..36 + SECURE_BOOT_V2_PUBKEY_BYTES];
    let mut sha = Sha256::new();
    sha.update(pubkey_raw);
    let pubkey_digest = sha.finalize();
    if !ct_eq_32(&pubkey_digest, trusted_key_digest) {
        return Err(SecureBootError::UntrustedKey);
    }

    let mut image_digest = [0u8; 32];
    image_digest.copy_from_slice(&raw[4..36]);
    if !ct_eq_32(&image_digest, computed_digest) {
        return Err(SecureBootError::DigestMismatch);
    }

    let mut pubkey = Rsa3072PubKey {
        n: [0u32; RSA3072_WORDS],
        e: u32::from_le_bytes([raw[420], raw[421], raw[422], raw[423]]),
        r_inv: [0u32; RSA3072_WORDS],
        m_dash: u32::from_le_bytes([raw[808], raw[809], raw[810], raw[811]]),
    };
    read_le_u32_words(&raw[36..420], &mut pubkey.n);
    read_le_u32_words(&raw[424..808], &mut pubkey.r_inv);
    let mut signature = [0u32; RSA3072_WORDS];
    read_le_u32_words(&raw[812..1196], &mut signature);

    verify_rsa3072_pss_sha256(rsa, &pubkey, &signature, computed_digest)
}

/// Verifies a 4 KiB Secure Boot v2 signature sector at `sig_sector_offset`.
///
/// Up to 3 signature blocks are checked; verification succeeds if any block
/// validates cleanly against `trusted_key_digest` and `computed_digest`.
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
    computed_digest: &[u8; 32],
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
        let block_off_u32 = u32::try_from(idx * SECURE_BOOT_V2_SIG_BLOCK_BYTES)
            .map_err(|_| SecureBootError::OutOfBounds)?;
        let block_off = sig_sector_offset
            .checked_add(block_off_u32)
            .ok_or(SecureBootError::OutOfBounds)?;
        flash.read(block_off, &mut block_buf)?;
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

/// Pure-Rust NIST P-256 ECDSA verifier for host KATs and `secboot-v1` builds.
// DEVIATION R8-8: Target architecture / feature cfg gate for software ECDSA
// P-256 verifier.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(
    not(any(target_arch = "xtensa", target_arch = "riscv32")),
    feature = "secboot-v1"
))]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SoftwareEcdsaP256;

// DEVIATION R8-8: Target architecture / feature cfg gate for software ECDSA
// P-256 module.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(
    not(any(target_arch = "xtensa", target_arch = "riscv32")),
    feature = "secboot-v1"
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
    let mut buf = [0u8; 8];
    flash.read(addr, &mut buf)?;
    let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if magic != ESP_APP_DESC_MAGIC {
        return Ok(None);
    }
    let version = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    Ok(Some(version))
}

/// Enforces `SECURE_VERSION` anti-rollback and optionally burns newer versions.
///
/// Rejects images with `app_version < efuse_version` (unless `app_version`
/// exceeds [`EFUSE_SECURE_VERSION_MAX`], which also fails closed). When
/// `burn_if_newer` is `true` and `app_version > efuse_version`, burns the new
/// monotonic bitmask into eFuse BLK3.
///
/// # Errors
///
/// Returns [`SecureBootError::RollbackRejected`] if `app_version` exceeds the
/// maximum or is less than `efuse_version`, or [`SecureBootError::Flash`] if
/// burning fails.
pub fn enforce_anti_rollback<E: EfuseControl>(
    efuse: &mut E,
    app_version: u32,
    burn_if_newer: bool,
) -> Result<(), SecureBootError> {
    crate::soc::ensure(
        app_version <= EFUSE_SECURE_VERSION_MAX,
        SecureBootError::RollbackRejected,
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
            let sig_offset =
                align_to_sig_sector(params.image_end_offset).ok_or(SecureBootError::OutOfBounds)?;
            let mut key_digest = [0u8; 32];
            efuse.read_secure_boot_key_digest(&mut key_digest);
            // Compute SHA-256 over the 4 KiB-aligned signed image region.
            let signed_len = sig_offset
                .checked_sub(params.part_offset)
                .ok_or(SecureBootError::OutOfBounds)?;
            let computed = hash_flash_span(flash, params.part_offset, signed_len)?;
            verify_v2_signature_sector(flash, rsa, sig_offset, &key_digest, &computed)
        }
        SecureBootMode::V1 => {
            if !V::IS_SUPPORTED {
                return Err(SecureBootError::SignatureInvalid);
            }
            let pubkey = params.v1_pubkey.ok_or(SecureBootError::UntrustedKey)?;
            let sig_offset =
                align_to_sig_sector(params.image_end_offset).ok_or(SecureBootError::OutOfBounds)?;
            verify_v1_signature(flash, ecdsa, sig_offset, pubkey, params.image_sha256)
        }
    }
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
    let mut sha = Sha256::new();
    let mut buf = [0u8; 64];
    let mut cursor = offset;
    while cursor < end {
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
    Ok(sha.finalize())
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
}
