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
        for i in 0..6usize {
            let byte = *src.get(i).ok_or(EfuseError::InvalidInput)?;
            let slot = dst.get_mut(i).ok_or(EfuseError::InvalidInput)?;
            *slot = byte;
            xor_val ^= byte;
            let weight = u32::try_from(i).map_err(|_| EfuseError::InvalidInput)? + 1;
            mul_val += weight * byte.count_ones();
        }
        let slot6 = dst.get_mut(6).ok_or(EfuseError::InvalidInput)?;
        *slot6 = xor_val;
        let slot7 = dst.get_mut(7).ok_or(EfuseError::InvalidInput)?;
        *slot7 = (mul_val & 0xFF) as u8;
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
/// `GF(2^8)` with primitive polynomial `0x11D`, generator `alpha = 2`, and
/// first consecutive root `fcr = 0` (`g(x) = prod_{i=0..11}(x + 2^i)`).
///
/// Matches ESP-IDF `efuse_hal_rs_calculate` / `ets_efuse_rs_calculate` and
/// `espefuse.py` (`reedsolo.RSCodec(12)` over natural little-endian register
/// byte order: `data_32b` maps to `EFUSE_PGM_DATA0..7` and `parity_12b` maps
/// to `EFUSE_PGM_CHECK_VALUE0..2` as little-endian `u32` words).
pub fn encode_efuse_rs_44_32(data_32b: &[u8; 32], parity_12b: &mut [u8; 12]) {
    // Generator polynomial g(x) = prod_{i=0..11}(x + 2^i) in GF(2^8, 0x11D),
    // coefficients from x^11 down to x^0 (monic x^12 term implicit).
    const GEN: [u8; 12] = [
        0x44, 0x77, 0x43, 0x76, 0xDC, 0x1F, 0x07, 0x54, 0x5C, 0x7F, 0xD5, 0x61,
    ];
    let mut rem = [0u8; 12];
    for &byte in data_32b {
        let factor = byte ^ rem[0];
        rem.copy_within(1..12, 0);
        rem[11] = 0;
        if factor != 0 {
            for i in 0..12usize {
                if let (Some(&gen_val), Some(rem_slot)) = (GEN.get(i), rem.get_mut(i)) {
                    let mut a = gen_val;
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
                    *rem_slot ^= prod;
                }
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
pub(crate) fn next_crypt_cnt_bit_for_scheme(
    scheme: FlashCryptScheme,
    cnt: u8,
) -> Result<u8, EfuseError> {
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
pub(crate) fn validate_key_manager_recovery_header(hdr: &[u8; 4]) -> Result<(), EfuseError> {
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

    fn test_gf256_mul(mut a: u8, mut b: u8) -> u8 {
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
        prod
    }

    fn test_gf256_pow2(exp: usize) -> u8 {
        let mut val = 1u8;
        for _ in 0..exp {
            val = test_gf256_mul(val, 2);
        }
        val
    }

    fn test_rs_syndrome(codeword: &[u8; 44], root_exp: usize) -> u8 {
        let root = test_gf256_pow2(root_exp);
        let mut acc = 0u8;
        for &coeff in codeword {
            acc = test_gf256_mul(acc, root) ^ coeff;
        }
        acc
    }

    #[test]
    fn rs_44_32_encoding_matches_gf256_0x11d_known_answer_vectors() {
        let mut iota = [0u8; 32];
        for (idx, slot) in iota.iter_mut().enumerate() {
            *slot = idx as u8;
        }
        let mut single_last = [0u8; 32];
        single_last[31] = 1;
        let mut single_first = [0u8; 32];
        single_first[0] = 1;
        let mut head_tail = [0u8; 32];
        head_tail[0] = 0xA5;
        head_tail[31] = 0x01;

        // Verified against `reedsolo.RSCodec(12)` (`fcr=0, prim=0x11d, gen=2`),
        // matching `espefuse.py` and ESP-IDF `ets_efuse_rs_calculate`.
        let vectors: [([u8; 32], [u8; 12]); 6] = [
            ([0u8; 32], [0u8; 12]),
            (
                single_last,
                [
                    0x44, 0x77, 0x43, 0x76, 0xDC, 0x1F, 0x07, 0x54, 0x5C, 0x7F, 0xD5, 0x61,
                ],
            ),
            (
                single_first,
                [
                    0xE1, 0x0F, 0x62, 0x6E, 0xAF, 0xEC, 0xC5, 0xFB, 0xC6, 0xE0, 0x97, 0x2F,
                ],
            ),
            (
                iota,
                [
                    0xA0, 0x4C, 0x47, 0x0D, 0x3F, 0xFC, 0xB2, 0x03, 0xDA, 0xE9, 0xF4, 0x13,
                ],
            ),
            (
                [0xFFu8; 32],
                [
                    0x13, 0xA3, 0x62, 0x92, 0x59, 0x74, 0x04, 0x25, 0x73, 0x75, 0xE0, 0xAA,
                ],
            ),
            (
                head_tail,
                [
                    0xAE, 0x6A, 0x3F, 0xE5, 0xBC, 0xBF, 0x5A, 0x2A, 0xF3, 0x30, 0x6F, 0x65,
                ],
            ),
        ];

        for (data, expected_parity) in vectors {
            let mut parity = [0xFFu8; 12];
            encode_efuse_rs_44_32(&data, &mut parity);
            assert_eq!(parity, expected_parity);

            let mut codeword = [0u8; 44];
            codeword[..32].copy_from_slice(&data);
            codeword[32..44].copy_from_slice(&parity);
            for root_exp in 0..12 {
                assert_eq!(test_rs_syndrome(&codeword, root_exp), 0);
            }
        }

        // Every single-byte impulse across all 32 data positions must produce
        // zero syndromes across all 12 roots, and flipping any single codeword
        // byte must yield a non-zero syndrome.
        for pos in 0..32 {
            let mut impulse = [0u8; 32];
            impulse[pos] = 1;
            let mut parity = [0u8; 12];
            encode_efuse_rs_44_32(&impulse, &mut parity);
            let mut codeword = [0u8; 44];
            codeword[..32].copy_from_slice(&impulse);
            codeword[32..44].copy_from_slice(&parity);
            for root_exp in 0..12 {
                assert_eq!(test_rs_syndrome(&codeword, root_exp), 0);
            }
            codeword[pos] ^= 0x01;
            let any_nonzero = (0..12).any(|exp| test_rs_syndrome(&codeword, exp) != 0);
            assert!(any_nonzero);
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
