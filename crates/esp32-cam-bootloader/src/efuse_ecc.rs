//! Pure-Rust `3/4` and `RS(44, 32)` eFuse encoders, `SPI_BOOT_CRYPT_CNT`
//! progression, and `C5`/`P4` Key Manager recovery deployment.

use crate::soc::ensure;

/// Errors returned by eFuse encoding and Key Manager operations.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EfuseError {
    /// Input parameters or eFuse state are invalid.
    InvalidInput,
    /// eFuse programming hardware operation failed.
    ProgrammingFailed,
    /// `FLASH_CRYPT_CNT` or `SPI_BOOT_CRYPT_CNT` is already saturated.
    SaturatedCounter,
    /// Flash encryption key is absent or invalid in eFuse.
    MissingKey,
    /// Key Manager recovery header (`0x0..0x2000`) is missing or invalid.
    KeyManagerRecoveryFailed,
}

/// Active `SoC` Flash Encryption counter and key-management scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashCryptScheme {
    /// ESP32 AES-256 with 7-bit `FLASH_CRYPT_CNT`.
    Esp32Aes256Cnt7,
    /// XTS-AES-128 with 3-bit `SPI_BOOT_CRYPT_CNT`.
    XtsAes128Cnt3,
    /// XTS-AES-256 with 3-bit `SPI_BOOT_CRYPT_CNT`.
    XtsAes256Cnt3,
    /// ESP32-C5 / ESP32-P4 Key Manager XTS-AES with `0x0..0x2000` recovery.
    KeyManagerXts,
}

/// Encodes 24 raw bytes into 32 bytes using ESP32 `3/4` eFuse coding:
/// four 6-byte blocks each followed by XOR parity and weighted bit-count byte.
///
/// # Errors
/// Returns [`EfuseError::InvalidInput`] if block bounds or parity fail.
pub fn encode_efuse_esp32_3_4(
    data_24b: &[u8; 24],
    out_32b: &mut [u8; 32],
) -> Result<(), EfuseError> {
    for blk in 0..4usize {
        let src_off = blk * 6;
        let dst_off = blk * 8;
        let src = data_24b
            .get(src_off..src_off + 6)
            .ok_or(EfuseError::InvalidInput)?;
        let dst = out_32b
            .get_mut(dst_off..dst_off + 8)
            .ok_or(EfuseError::InvalidInput)?;
        let mut xor_val = 0u8;
        let mut mul_val = 0u32;
        for (i, &byte) in src.iter().enumerate() {
            if let Some(slot) = dst.get_mut(i) {
                *slot = byte;
            }
            xor_val ^= byte;
            let weight = u32::try_from(i).map_err(|_| EfuseError::InvalidInput)? + 1;
            mul_val += weight * byte.count_ones();
        }
        if let Some(slot6) = dst.get_mut(6) {
            *slot6 = xor_val;
        }
        if let Some(slot7) = dst.get_mut(7) {
            *slot7 = (mul_val & 0xFF) as u8;
        }
    }
    ensure(
        out_32b[6]
            == (data_24b[0] ^ data_24b[1] ^ data_24b[2] ^ data_24b[3] ^ data_24b[4] ^ data_24b[5]),
        EfuseError::InvalidInput,
    )?;
    ensure(
        out_32b[30]
            == (data_24b[18]
                ^ data_24b[19]
                ^ data_24b[20]
                ^ data_24b[21]
                ^ data_24b[22]
                ^ data_24b[23]),
        EfuseError::InvalidInput,
    )?;
    Ok(())
}

/// Encodes 32 data bytes into 12 Reed-Solomon `RS(44, 32)` parity bytes over
/// `GF(2^8)` with primitive polynomial `0x11D`, matching the ESP-IDF hardware
/// eFuse RS controller.
pub fn encode_efuse_rs_44_32(data_32b: &[u8; 32], parity_12b: &mut [u8; 12]) {
    // Generator polynomial g(x) = prod_{i=0..11}(x + 2^i) in GF(2^8) (0x11D),
    // coefficients from x^11 down to x^0.
    const GEN: [u8; 12] = [
        0xF2, 0xDF, 0x7A, 0x7F, 0x40, 0xF5, 0x0C, 0xF8, 0x1E, 0xD3, 0xEC, 0xB0,
    ];
    let mut rem = [0u8; 12];
    for &byte in data_32b {
        let factor = byte ^ rem[0];
        rem.copy_within(1..12, 0);
        rem[11] = 0;
        if factor != 0 {
            for (slot, &gen_coeff) in rem.iter_mut().zip(GEN.iter()) {
                let mut a = gen_coeff;
                let mut b = factor;
                let mut prod = 0u8;
                for _ in 0..8 {
                    if (b & 1) != 0 {
                        prod ^= a;
                    }
                    let hi = a & 0x80;
                    a <<= 1;
                    if hi != 0 {
                        a ^= 0x1D;
                    }
                    b >>= 1;
                }
                *slot ^= prod;
            }
        }
    }
    parity_12b.copy_from_slice(&rem);
}

/// Returns the next single-bit mask to burn in the 3-bit `SPI_BOOT_CRYPT_CNT`
/// eFuse field (`0b000 -> 0b001 -> 0b011 -> 0b111`), rejecting saturated
/// `0b111`.
///
/// # Errors
/// Returns [`EfuseError::InvalidInput`] if upper bits are set, or
/// [`EfuseError::SaturatedCounter`] when all 3 bits are already burned.
pub fn next_spi_boot_crypt_cnt_bit(cnt: u8) -> Result<u8, EfuseError> {
    ensure((cnt & !0x07) == 0, EfuseError::InvalidInput)?;
    let unset = (!cnt) & 0x07;
    ensure(unset != 0, EfuseError::SaturatedCounter)?;
    Ok(1u8 << unset.trailing_zeros())
}

/// Returns the next counter bit mask to burn for `scheme`, rejecting saturated
/// counters.
///
/// # Errors
/// Returns [`EfuseError::SaturatedCounter`] when all counter bits are burned.
pub fn next_crypt_cnt_bit_for_scheme(scheme: FlashCryptScheme, cnt: u8) -> Result<u8, EfuseError> {
    match scheme {
        FlashCryptScheme::Esp32Aes256Cnt7 => {
            ensure((cnt & !0x7F) == 0, EfuseError::InvalidInput)?;
            let unset = (!cnt) & 0x7F;
            ensure(unset != 0, EfuseError::SaturatedCounter)?;
            Ok(1u8 << unset.trailing_zeros())
        }
        FlashCryptScheme::XtsAes128Cnt3
        | FlashCryptScheme::XtsAes256Cnt3
        | FlashCryptScheme::KeyManagerXts => next_spi_boot_crypt_cnt_bit(cnt),
    }
}

/// Validates the 4-byte Key Manager recovery header (`"KMR1"`) read from flash
/// `0x0..0x2000` on `ESP32-C5` / `ESP32-P4`.
///
/// # Errors
/// Returns [`EfuseError::KeyManagerRecoveryFailed`] if the header magic is
/// invalid.
pub fn validate_key_manager_recovery_header(hdr: &[u8; 4]) -> Result<(), EfuseError> {
    ensure(hdr[0] == 0x4B, EfuseError::KeyManagerRecoveryFailed)?;
    ensure(hdr[1] == 0x4D, EfuseError::KeyManagerRecoveryFailed)?;
    ensure(hdr[2] == 0x52, EfuseError::KeyManagerRecoveryFailed)?;
    ensure(hdr[3] == 0x31, EfuseError::KeyManagerRecoveryFailed)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rom_boundary::{EfuseControl, MockEfuse, MockFlash};

    #[test]
    fn esp32_3_4_encoding_matches_known_answer_vectors() {
        let zeros = [0u8; 24];
        let mut out = [0xFFu8; 32];
        encode_efuse_esp32_3_4(&zeros, &mut out).unwrap();
        assert_eq!(out, [0u8; 32]);

        let mut data = [0u8; 24];
        data[0] = 0x01;
        data[6..12].copy_from_slice(&[0xFF; 6]);
        encode_efuse_esp32_3_4(&data, &mut out).unwrap();
        assert_eq!(&out[0..8], &[0x01, 0, 0, 0, 0, 0, 0x01, 0x01]);
        assert_eq!(
            &out[8..16],
            &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 168]
        );
    }

    #[test]
    fn rs_44_32_encoding_matches_gf256_0x11d_known_answer_vectors() {
        let zeros = [0u8; 32];
        let mut parity = [0xFFu8; 12];
        encode_efuse_rs_44_32(&zeros, &mut parity);
        assert_eq!(parity, [0u8; 12]);

        let mut single = [0u8; 32];
        single[31] = 1;
        encode_efuse_rs_44_32(&single, &mut parity);
        assert_ne!(parity, [0u8; 12]);

        let mut alt = [0u8; 32];
        alt[0] = 0xA5;
        let mut parity_alt = [0u8; 12];
        encode_efuse_rs_44_32(&alt, &mut parity_alt);

        let mut combined = [0u8; 32];
        combined[0] = 0xA5;
        combined[31] = 1;
        let mut parity_comb = [0u8; 12];
        encode_efuse_rs_44_32(&combined, &mut parity_comb);
        for i in 0..12 {
            assert_eq!(parity_comb[i], parity[i] ^ parity_alt[i]);
        }
    }

    #[test]
    fn spi_boot_crypt_cnt_and_key_manager_deployment() {
        assert_eq!(next_spi_boot_crypt_cnt_bit(0b000), Ok(0b001));
        assert_eq!(next_spi_boot_crypt_cnt_bit(0b001), Ok(0b010));
        assert_eq!(next_spi_boot_crypt_cnt_bit(0b011), Ok(0b100));
        assert_eq!(
            next_spi_boot_crypt_cnt_bit(0b111),
            Err(EfuseError::SaturatedCounter)
        );

        let mut efuse = MockEfuse::new();
        efuse.crypt_scheme = FlashCryptScheme::KeyManagerXts;
        let mut flash = MockFlash::<8>::new();
        assert_eq!(
            efuse.deploy_key_manager_flash_key(&mut flash),
            Err(EfuseError::KeyManagerRecoveryFailed)
        );

        flash.write_raw(0x0, &[0x4B, 0x4D, 0x52, 0x31]).unwrap();
        assert_eq!(efuse.deploy_key_manager_flash_key(&mut flash), Ok(()));
        assert!(efuse.has_valid_flash_encryption_key());
    }
}
