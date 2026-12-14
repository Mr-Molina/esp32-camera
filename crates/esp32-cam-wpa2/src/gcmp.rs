//! IEEE 802.11-2020 GCMP-128 and GCMP-256 (AES-GCM) MPDU encryption and decryption.

use crate::crypto::ccm::ccmp_build_aad;
use crate::crypto::hash::{ct_eq, zeroize_bytes};
use crate::crypto::{gf128_mul, Aes128Key, Aes256Key};

/// Length of the GCMP 8-byte header.
pub const GCMP_HDR_LEN: usize = 8;
/// Length of the GCMP 16-byte authentication tag (MIC).
pub const GCMP_MIC_LEN: usize = 16;
/// Maximum valid 48-bit GCMP Packet Number (`2^48 - 1`).
const MAX_GCMP_PN: u64 = 0x0000_FFFF_FFFF_FFFF;

/// Errors returned by GCMP-128 / GCMP-256 operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GcmpError {
    /// Key length is not `16` (GCMP-128) or `32` (GCMP-256).
    InvalidKeyLen,
    /// Key ID exceeds valid 2-bit range (`0..=3`).
    InvalidKeyId,
    /// Packet Number is zero or exceeds 48 bits.
    InvalidPacketNumber,
    /// Malformed 802.11 MAC or GCMP header.
    InvalidHeader,
    /// Provided output buffer is too small.
    BufferTooSmall,
    /// Authentication tag (MIC) verification failed.
    AuthFailed,
}

enum GcmKey {
    Aes128(Aes128Key),
    Aes256(Aes256Key),
}

impl GcmKey {
    fn new(key: &[u8]) -> Result<Self, GcmpError> {
        if key.len() == 16 {
            let mut k = [0u8; 16];
            k.copy_from_slice(key);
            let aes = Aes128Key::new(&k);
            zeroize_bytes(&mut k);
            Ok(Self::Aes128(aes))
        } else if key.len() == 32 {
            let mut k = [0u8; 32];
            k.copy_from_slice(key);
            let aes = Aes256Key::new(&k);
            zeroize_bytes(&mut k);
            Ok(Self::Aes256(aes))
        } else {
            Err(GcmpError::InvalidKeyLen)
        }
    }

    fn encrypt_block(&self, block: &[u8; 16], out: &mut [u8; 16]) {
        match self {
            Self::Aes128(k) => k.encrypt_block(block, out),
            Self::Aes256(k) => k.encrypt_block(block, out),
        }
    }
}

/// Encrypts an 802.11 MPDU using GCMP-128 (`key.len() == 16`) or GCMP-256 (`key.len() == 32`).
///
/// Writes `hdr (with Protected=1) || GCMP_HDR(8) || ciphertext || MIC(16)` to `out_mpdu`
/// and returns the total MPDU length.
///
/// # Errors
///
/// Returns [`GcmpError`] on invalid key length, key ID, packet number, header,
/// or insufficient `out_mpdu` capacity.
pub fn gcmp_encrypt_mpdu(
    key: &[u8],
    key_id: u8,
    pn: u64,
    hdr: &[u8],
    plain: &[u8],
    out_mpdu: &mut [u8],
) -> Result<usize, GcmpError> {
    if key_id > 3 {
        return Err(GcmpError::InvalidKeyId);
    }
    if pn == 0 || pn > MAX_GCMP_PN {
        return Err(GcmpError::InvalidPacketNumber);
    }
    let gcm = GcmKey::new(key)?;
    let mut aad = [0u8; 30];
    let aad_len = ccmp_build_aad(hdr, &mut aad).map_err(|_| GcmpError::InvalidHeader)?;
    let hdr_len = hdr_len_from_fc(hdr)?;
    let total_len = hdr_len
        .checked_add(GCMP_HDR_LEN)
        .and_then(|n| n.checked_add(plain.len()))
        .and_then(|n| n.checked_add(GCMP_MIC_LEN))
        .ok_or(GcmpError::BufferTooSmall)?;
    if out_mpdu.len() < total_len {
        return Err(GcmpError::BufferTooSmall);
    }

    out_mpdu[..hdr_len].copy_from_slice(&hdr[..hdr_len]);
    out_mpdu[1] |= 0x40; // Set Protected bit.

    let gcmp_hdr = build_gcmp_hdr(pn, key_id);
    out_mpdu[hdr_len..hdr_len + GCMP_HDR_LEN].copy_from_slice(&gcmp_hdr);

    let mut ta = [0u8; 6];
    ta.copy_from_slice(&hdr[10..16]);
    let nonce = build_gcmp_nonce(&ta, pn);
    zeroize_bytes(&mut ta);

    let ct_start = hdr_len + GCMP_HDR_LEN;
    let ct_end = ct_start + plain.len();
    let mut tag = [0u8; 16];
    gcm_ae(
        &gcm,
        &nonce,
        &aad[..aad_len],
        plain,
        &mut out_mpdu[ct_start..ct_end],
        &mut tag,
    );
    out_mpdu[ct_end..ct_end + GCMP_MIC_LEN].copy_from_slice(&tag);
    Ok(total_len)
}

/// Decrypts and authenticates a GCMP-128 or GCMP-256 MPDU.
///
/// Returns `(plaintext_len, pn, key_id)` on success.
///
/// # Errors
///
/// Returns [`GcmpError`] on invalid key length, malformed header, missing Protected
/// bit, insufficient `out_plain` capacity, or MIC mismatch.
pub fn gcmp_decrypt_mpdu(
    key: &[u8],
    mpdu: &[u8],
    out_plain: &mut [u8],
) -> Result<(usize, u64, u8), GcmpError> {
    let gcm = GcmKey::new(key)?;
    let hdr_len = hdr_len_from_fc(mpdu)?;
    if (mpdu[1] & 0x40) == 0 {
        return Err(GcmpError::InvalidHeader);
    }
    if mpdu.len() < hdr_len + GCMP_HDR_LEN + GCMP_MIC_LEN {
        return Err(GcmpError::InvalidHeader);
    }
    let gcmp_hdr = &mpdu[hdr_len..hdr_len + GCMP_HDR_LEN];
    if (gcmp_hdr[3] & 0x20) == 0 {
        return Err(GcmpError::InvalidHeader);
    }
    let key_id = (gcmp_hdr[3] >> 6) & 0x03;
    let pn = parse_gcmp_pn(gcmp_hdr);
    if pn == 0 {
        return Err(GcmpError::InvalidPacketNumber);
    }

    let mut aad = [0u8; 30];
    let aad_len =
        ccmp_build_aad(&mpdu[..hdr_len], &mut aad).map_err(|_| GcmpError::InvalidHeader)?;

    let mut ta = [0u8; 6];
    ta.copy_from_slice(&mpdu[10..16]);
    let nonce = build_gcmp_nonce(&ta, pn);
    zeroize_bytes(&mut ta);

    let ct_start = hdr_len + GCMP_HDR_LEN;
    let ct_end = mpdu.len() - GCMP_MIC_LEN;
    let ct = &mpdu[ct_start..ct_end];
    let rx_tag = &mpdu[ct_end..];
    if out_plain.len() < ct.len() {
        return Err(GcmpError::BufferTooSmall);
    }

    gcm_ad(
        &gcm,
        &nonce,
        &aad[..aad_len],
        ct,
        rx_tag,
        &mut out_plain[..ct.len()],
    )?;
    Ok((ct.len(), pn, key_id))
}

fn hdr_len_from_fc(hdr: &[u8]) -> Result<usize, GcmpError> {
    if hdr.len() < 24 {
        return Err(GcmpError::InvalidHeader);
    }
    let fc = u16::from_le_bytes([hdr[0], hdr[1]]);
    let frame_type = (fc >> 2) & 0x03;
    let subtype = (fc >> 4) & 0x0F;
    let to_ds = (fc & 0x0100) != 0;
    let from_ds = (fc & 0x0200) != 0;
    let order = (fc & 0x8000) != 0;
    let mut len = 24usize;
    if frame_type == 2 && to_ds && from_ds {
        len += 6;
    }
    if frame_type == 2 && (subtype & 0x08) != 0 {
        len += 2;
        if order {
            len += 4;
        }
    } else if frame_type == 0 && order {
        len += 4;
    }
    if hdr.len() < len {
        return Err(GcmpError::InvalidHeader);
    }
    Ok(len)
}

#[inline]
const fn build_gcmp_hdr(pn: u64, key_id: u8) -> [u8; 8] {
    [
        (pn & 0xFF) as u8,
        ((pn >> 8) & 0xFF) as u8,
        0x00,
        (key_id << 6) | 0x20,
        ((pn >> 16) & 0xFF) as u8,
        ((pn >> 24) & 0xFF) as u8,
        ((pn >> 32) & 0xFF) as u8,
        ((pn >> 40) & 0xFF) as u8,
    ]
}

#[inline]
const fn parse_gcmp_pn(hdr: &[u8]) -> u64 {
    (hdr[0] as u64)
        | ((hdr[1] as u64) << 8)
        | ((hdr[4] as u64) << 16)
        | ((hdr[5] as u64) << 24)
        | ((hdr[6] as u64) << 32)
        | ((hdr[7] as u64) << 40)
}

#[inline]
const fn build_gcmp_nonce(ta: &[u8; 6], pn: u64) -> [u8; 12] {
    [
        ta[0],
        ta[1],
        ta[2],
        ta[3],
        ta[4],
        ta[5],
        ((pn >> 40) & 0xFF) as u8,
        ((pn >> 32) & 0xFF) as u8,
        ((pn >> 24) & 0xFF) as u8,
        ((pn >> 16) & 0xFF) as u8,
        ((pn >> 8) & 0xFF) as u8,
        (pn & 0xFF) as u8,
    ]
}

fn gcm_ae(
    gcm: &GcmKey,
    iv: &[u8; 12],
    aad: &[u8],
    plain: &[u8],
    ct_out: &mut [u8],
    tag_out: &mut [u8; 16],
) {
    let mut h = [0u8; 16];
    gcm.encrypt_block(&[0u8; 16], &mut h);

    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(iv);
    j0[12..16].copy_from_slice(&1u32.to_be_bytes());

    let mut icb = j0;
    inc32(&mut icb);
    gcm_gctr(gcm, &icb, plain, ct_out);

    *tag_out = gcm_tag(gcm, &h, &j0, aad, ct_out);
    zeroize_bytes(&mut h);
    zeroize_bytes(&mut j0);
    zeroize_bytes(&mut icb);
}

fn gcm_ad(
    gcm: &GcmKey,
    iv: &[u8; 12],
    aad: &[u8],
    ct: &[u8],
    rx_tag: &[u8],
    plain_out: &mut [u8],
) -> Result<(), GcmpError> {
    let mut h = [0u8; 16];
    gcm.encrypt_block(&[0u8; 16], &mut h);

    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(iv);
    j0[12..16].copy_from_slice(&1u32.to_be_bytes());

    let mut expected_tag = gcm_tag(gcm, &h, &j0, aad, ct);
    let tag_ok = ct_eq(&expected_tag, rx_tag);
    zeroize_bytes(&mut expected_tag);
    if !tag_ok {
        zeroize_bytes(&mut h);
        zeroize_bytes(&mut j0);
        return Err(GcmpError::AuthFailed);
    }

    let mut icb = j0;
    inc32(&mut icb);
    gcm_gctr(gcm, &icb, ct, plain_out);

    zeroize_bytes(&mut h);
    zeroize_bytes(&mut j0);
    zeroize_bytes(&mut icb);
    Ok(())
}

fn gcm_gctr(gcm: &GcmKey, icb: &[u8; 16], input: &[u8], output: &mut [u8]) {
    let mut cb = *icb;
    let mut keystream = [0u8; 16];
    let mut pos = 0;
    while pos < input.len() {
        gcm.encrypt_block(&cb, &mut keystream);
        let take = (input.len() - pos).min(16);
        for i in 0..take {
            output[pos + i] = input[pos + i] ^ keystream[i];
        }
        inc32(&mut cb);
        pos += take;
    }
    zeroize_bytes(&mut cb);
    zeroize_bytes(&mut keystream);
}

fn gcm_tag(gcm: &GcmKey, h: &[u8; 16], j0: &[u8; 16], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut y = [0u8; 16];
    ghash_update(&mut y, h, aad);
    ghash_update(&mut y, h, ct);

    let mut len_blk = [0u8; 16];
    let aad_bits = (aad.len() as u64) * 8;
    let ct_bits = (ct.len() as u64) * 8;
    len_blk[..8].copy_from_slice(&aad_bits.to_be_bytes());
    len_blk[8..16].copy_from_slice(&ct_bits.to_be_bytes());
    for i in 0..16 {
        len_blk[i] ^= y[i];
    }
    y = gf128_mul(&len_blk, h);

    let mut ej0 = [0u8; 16];
    gcm.encrypt_block(j0, &mut ej0);
    for i in 0..16 {
        y[i] ^= ej0[i];
    }
    zeroize_bytes(&mut ej0);
    y
}

fn ghash_update(y: &mut [u8; 16], h: &[u8; 16], data: &[u8]) {
    let mut pos = 0;
    let mut chunk = [0u8; 16];
    while pos < data.len() {
        let take = (data.len() - pos).min(16);
        chunk.fill(0);
        chunk[..take].copy_from_slice(&data[pos..pos + take]);
        for i in 0..16 {
            chunk[i] ^= y[i];
        }
        *y = gf128_mul(&chunk, h);
        pos += take;
    }
}

#[inline]
fn inc32(cb: &mut [u8; 16]) {
    let ctr = u32::from_be_bytes([cb[12], cb[13], cb[14], cb[15]]).wrapping_add(1);
    cb[12..16].copy_from_slice(&ctr.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nist_sp800_38d_gcm_128_and_256_vectors() {
        // NIST SP 800-38D Test Case 3 (AES-128-GCM)
        let key128 = [
            0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c, 0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30,
            0x83, 0x08,
        ];
        let iv = [
            0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88,
        ];
        let pt = [
            0xd9, 0x31, 0x32, 0x25, 0xf8, 0x84, 0x06, 0xe5, 0xa5, 0x59, 0x09, 0xc5, 0xaf, 0xf5,
            0x26, 0x9a, 0x86, 0xa7, 0xa9, 0x53, 0x15, 0x34, 0xf7, 0xda, 0x2e, 0x4c, 0x30, 0x3d,
            0x8a, 0x31, 0x8a, 0x72, 0x1c, 0x3c, 0x0c, 0x95, 0x95, 0x68, 0x09, 0x53, 0x2f, 0xcf,
            0x0e, 0x24, 0x49, 0xa6, 0xb5, 0x25, 0xb1, 0x6a, 0xed, 0xf5, 0xaa, 0x0d, 0xe6, 0x57,
            0xba, 0x63, 0x7b, 0x39, 0x1a, 0xaf, 0xd2, 0x55,
        ];
        let expected_ct = [
            0x42, 0x83, 0x1e, 0xc2, 0x21, 0x77, 0x74, 0x24, 0x4b, 0x72, 0x21, 0xb7, 0x84, 0xd0,
            0xd4, 0x9c, 0xe3, 0xaa, 0x21, 0x2f, 0x2c, 0x02, 0xa4, 0xe0, 0x35, 0xc1, 0x7e, 0x23,
            0x29, 0xac, 0xa1, 0x2e, 0x21, 0xd5, 0x14, 0xb2, 0x54, 0x66, 0x93, 0x1c, 0x7d, 0x8f,
            0x6a, 0x5a, 0xac, 0x84, 0xaa, 0x05, 0x1b, 0xa3, 0x0b, 0x39, 0x6a, 0x0a, 0xac, 0x97,
            0x3d, 0x58, 0xe0, 0x91, 0x47, 0x3f, 0x59, 0x85,
        ];
        let expected_tag = [
            0x4d, 0x5c, 0x2a, 0xf3, 0x27, 0xcd, 0x64, 0xa6, 0x2c, 0xf3, 0x5a, 0xbd, 0x2b, 0xa6,
            0xfa, 0xb4,
        ];
        let gcm128 = GcmKey::new(&key128).expect("key128");
        let mut ct = [0u8; 64];
        let mut tag = [0u8; 16];
        gcm_ae(&gcm128, &iv, &[], &pt, &mut ct, &mut tag);
        assert_eq!(ct, expected_ct);
        assert_eq!(tag, expected_tag);

        // NIST SP 800-38D Test Case 15 (AES-256-GCM)
        let key256 = [
            0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c, 0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30,
            0x83, 0x08, 0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c, 0x6d, 0x6a, 0x8f, 0x94,
            0x67, 0x30, 0x83, 0x08,
        ];
        let expected_ct256 = [
            0x52, 0x2d, 0xc1, 0xf0, 0x99, 0x56, 0x7d, 0x07, 0xf4, 0x7f, 0x37, 0xa3, 0x2a, 0x84,
            0x42, 0x7d, 0x64, 0x3a, 0x8c, 0xdc, 0xbf, 0xe5, 0xc0, 0xc9, 0x75, 0x98, 0xa2, 0xbd,
            0x25, 0x55, 0xd1, 0xaa, 0x8c, 0xb0, 0x8e, 0x48, 0x59, 0x0d, 0xbb, 0x3d, 0xa7, 0xb0,
            0x8b, 0x10, 0x56, 0x82, 0x88, 0x38, 0xc5, 0xf6, 0x1e, 0x63, 0x93, 0xba, 0x7a, 0x0a,
            0xbc, 0xc9, 0xf6, 0x62, 0x89, 0x80, 0x15, 0xad,
        ];
        let expected_tag256 = [
            0xb0, 0x94, 0xda, 0xc5, 0xd9, 0x34, 0x71, 0xbd, 0xec, 0x1a, 0x50, 0x22, 0x70, 0xe3,
            0xcc, 0x6c,
        ];
        let gcm256 = GcmKey::new(&key256).expect("key256");
        gcm_ae(&gcm256, &iv, &[], &pt, &mut ct, &mut tag);
        assert_eq!(ct, expected_ct256);
        assert_eq!(tag, expected_tag256);
    }

    #[test]
    fn test_gcmp_128_and_256_mpdu_roundtrip() {
        let mut hdr = [0u8; 24];
        hdr[0] = 0xC0; // Deauth (Mgmt)
        hdr[4..10].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        hdr[10..16].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        hdr[16..22].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        let plain = [0x03, 0x00];

        for key_len in [16usize, 32usize] {
            let key = [0x5Au8; 32];
            let mut mpdu = [0u8; 64];
            let len =
                gcmp_encrypt_mpdu(&key[..key_len], 0, 7, &hdr, &plain, &mut mpdu).expect("encrypt");
            assert_eq!(len, 24 + 8 + 2 + 16);
            assert_ne!(mpdu[1] & 0x40, 0);

            let mut dec = [0u8; 16];
            let (dlen, pn, kid) =
                gcmp_decrypt_mpdu(&key[..key_len], &mpdu[..len], &mut dec).expect("decrypt");
            assert_eq!(dlen, 2);
            assert_eq!(pn, 7);
            assert_eq!(kid, 0);
            assert_eq!(&dec[..dlen], &plain);

            // Tamper test
            mpdu[len - 1] ^= 0x01;
            assert_eq!(
                gcmp_decrypt_mpdu(&key[..key_len], &mpdu[..len], &mut dec),
                Err(GcmpError::AuthFailed)
            );
        }
    }
}
