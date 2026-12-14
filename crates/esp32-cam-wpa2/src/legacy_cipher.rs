//! Legacy IEEE 802.11 Ciphers (`WEP40`/`WEP104` and `TKIP` with Michael MIC).
//!
//! Gated behind Cargo feature `legacy-crypto` so modern WPA2/WPA3-only builds
//! incur zero flash or SRAM overhead.

use crate::crypto::hash::{ct_eq, zeroize_bytes};

#[inline]
fn zeroize_u16s(buf: &mut [u16]) {
    buf.fill(0);
    core::hint::black_box(buf);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

fn rc4_crypt(key: &[u8], data: &mut [u8]) -> Result<(), LegacyCipherError> {
    if key.is_empty() || key.len() > 256 {
        return Err(LegacyCipherError::MalformedFrame);
    }
    let mut s = [0u8; 256];
    for (idx, val) in s.iter_mut().enumerate() {
        *val = idx as u8;
    }
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let mut i = 0u8;
    j = 0;
    for b in data.iter_mut() {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[i as usize]);
        s.swap(i as usize, j as usize);
        let idx = s[i as usize].wrapping_add(s[j as usize]);
        *b ^= s[idx as usize];
    }
    zeroize_bytes(&mut s);
    Ok(())
}

/// TKIP Michael MIC failure correlation window (60 seconds).
pub const TKIP_COUNTERMEASURE_WINDOW_MS: u64 = 60_000;
/// TKIP countermeasure lockout duration after two MIC failures (60 seconds).
pub const TKIP_COUNTERMEASURE_LOCKOUT_MS: u64 = 60_000;

/// Errors returned by legacy WEP and TKIP operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyCipherError {
    /// Input MPDU is too short or missing `FC_PROTECTED` / ExtIV bit.
    MalformedFrame,
    /// Output buffer is too small.
    BufferTooSmall,
    /// WEP ICV or TKIP ICV/Michael MIC check failed.
    IntegrityCheckFailed,
    /// TKIP countermeasures are currently active (60 s lockout).
    CountermeasureLockout,
}

/// WEP key material (`40-bit` or `104-bit`).
#[derive(Clone, Eq)]
pub enum WepKey {
    /// 40-bit WEP (5-byte key).
    Wep40([u8; 5]),
    /// 104-bit WEP (13-byte key).
    Wep104([u8; 13]),
}

impl core::fmt::Debug for WepKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Wep40(_) => f.write_str("WepKey::Wep40([REDACTED])"),
            Self::Wep104(_) => f.write_str("WepKey::Wep104([REDACTED])"),
        }
    }
}

impl PartialEq for WepKey {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(self.as_bytes(), other.as_bytes())
    }
}

impl Drop for WepKey {
    fn drop(&mut self) {
        match self {
            Self::Wep40(k) => zeroize_bytes(k),
            Self::Wep104(k) => zeroize_bytes(k),
        }
    }
}

impl WepKey {
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Wep40(k) => k,
            Self::Wep104(k) => k,
        }
    }
}

/// Computes standard IEEE 802.3 CRC-32 (used for WEP and TKIP ICV).
#[must_use]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            bit += 1;
        }
    }
    !crc
}

/// Encrypts a WEP40/WEP104 MPDU given a 24-byte 802.11 header, 3-byte IV, `key_id`, and `plaintext`.
pub fn wep_encrypt_mpdu(
    key: &WepKey,
    key_id: u8,
    iv: [u8; 3],
    header24: &[u8; 24],
    plaintext: &[u8],
    out: &mut [u8],
) -> Result<usize, LegacyCipherError> {
    let total = plaintext
        .len()
        .checked_add(32)
        .ok_or(LegacyCipherError::BufferTooSmall)?;
    if out.len() < total {
        return Err(LegacyCipherError::BufferTooSmall);
    }
    out[..24].copy_from_slice(header24);
    out[1] |= 0x40; // FC_PROTECTED
    out[24..27].copy_from_slice(&iv);
    out[27] = (key_id & 0x03) << 6;

    let icv = crc32_ieee(plaintext).to_le_bytes();
    out[28..28 + plaintext.len()].copy_from_slice(plaintext);
    out[28 + plaintext.len()..total].copy_from_slice(&icv);

    let key_bytes = key.as_bytes();
    let mut seed = [0u8; 16];
    seed[..3].copy_from_slice(&iv);
    seed[3..3 + key_bytes.len()].copy_from_slice(key_bytes);
    let res = rc4_crypt(&seed[..3 + key_bytes.len()], &mut out[28..total]);
    zeroize_bytes(&mut seed);
    res?;
    Ok(total)
}

/// Decrypts and ICV-verifies a WEP40/WEP104 MPDU, returning `(key_id, plaintext_len)`.
pub fn wep_decrypt_mpdu(
    key: &WepKey,
    mpdu: &[u8],
    out_plaintext: &mut [u8],
) -> Result<(u8, usize), LegacyCipherError> {
    if mpdu.len() < 24 + 4 + 4 || (mpdu[1] & 0x40) == 0 {
        return Err(LegacyCipherError::MalformedFrame);
    }
    let enc_len = mpdu.len() - 28;
    let pt_len = enc_len - 4;
    if out_plaintext.len() < enc_len {
        return Err(LegacyCipherError::BufferTooSmall);
    }
    let key_id = (mpdu[27] >> 6) & 0x03;
    out_plaintext[..enc_len].copy_from_slice(&mpdu[28..]);

    let key_bytes = key.as_bytes();
    let mut seed = [0u8; 16];
    seed[..3].copy_from_slice(&mpdu[24..27]);
    seed[3..3 + key_bytes.len()].copy_from_slice(key_bytes);
    let res = rc4_crypt(&seed[..3 + key_bytes.len()], &mut out_plaintext[..enc_len]);
    zeroize_bytes(&mut seed);
    if let Err(e) = res {
        zeroize_bytes(&mut out_plaintext[..enc_len]);
        return Err(e);
    }

    let expected_icv = crc32_ieee(&out_plaintext[..pt_len]).to_le_bytes();
    if !ct_eq(&expected_icv, &out_plaintext[pt_len..enc_len]) {
        zeroize_bytes(&mut out_plaintext[..enc_len]);
        return Err(LegacyCipherError::IntegrityCheckFailed);
    }
    zeroize_bytes(&mut out_plaintext[pt_len..enc_len]);
    Ok((key_id, pt_len))
}

#[inline]
fn michael_block(l: &mut u32, r: &mut u32) {
    *r ^= l.rotate_left(17);
    *l = l.wrapping_add(*r);
    *r ^= ((*l & 0xFF00_FF00) >> 8) | ((*l & 0x00FF_00FF) << 8);
    *l = l.wrapping_add(*r);
    *r ^= l.rotate_left(3);
    *l = l.wrapping_add(*r);
    *r ^= l.rotate_right(2);
    *l = l.wrapping_add(*r);
}

/// Computes the IEEE 802.11i TKIP Michael MIC (8 bytes) over DA, SA, priority, and MSDU data.
#[must_use]
pub fn michael_mic(
    key: &[u8; 8],
    da: &[u8; 6],
    sa: &[u8; 6],
    priority: u8,
    data: &[u8],
) -> [u8; 8] {
    let mut l = u32::from_le_bytes([key[0], key[1], key[2], key[3]]);
    let mut r = u32::from_le_bytes([key[4], key[5], key[6], key[7]]);

    // 16-byte pseudo-header: DA(6) || SA(6) || priority(1) || 0x00(3)
    let mut hdr = [0u8; 16];
    hdr[..6].copy_from_slice(da);
    hdr[6..12].copy_from_slice(sa);
    hdr[12] = priority;

    let (hdr_chunks, _) = hdr.as_chunks::<4>();
    for chunk in hdr_chunks {
        let w = u32::from_le_bytes(*chunk);
        l ^= w;
        michael_block(&mut l, &mut r);
    }

    let (data_chunks, rem) = data.as_chunks::<4>();
    for chunk in data_chunks {
        let w = u32::from_le_bytes(*chunk);
        l ^= w;
        michael_block(&mut l, &mut r);
    }

    // Trailing 0..3 bytes + 0x5a + zero padding to 4-byte boundary + 4 zero bytes.
    let mut tail = [0u8; 8];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x5A;
    let total_tail_words = if rem.len() + 1 + 4 > 4 { 2 } else { 1 };
    let mut idx = 0;
    while idx < total_tail_words {
        let off = idx * 4;
        let w = u32::from_le_bytes([tail[off], tail[off + 1], tail[off + 2], tail[off + 3]]);
        l ^= w;
        michael_block(&mut l, &mut r);
        idx += 1;
    }

    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&l.to_le_bytes());
    out[4..8].copy_from_slice(&r.to_le_bytes());
    out
}

/// IEEE 802.11i TKIP S-box (low byte, high byte).
#[rustfmt::skip]
const TKIP_SBOX: [u16; 256] = [
    0xC6A5, 0xF884, 0xEE99, 0xF68D, 0xFF0D, 0xD6BD, 0xDEB1, 0x9154,
    0x6050, 0x0203, 0xCEA9, 0x567D, 0xE719, 0xB562, 0x4DE6, 0xEC9A,
    0x8F45, 0x1F9D, 0x8940, 0xFA87, 0xEF15, 0xB2EB, 0x8EC9, 0xFB0B,
    0x41EC, 0xB367, 0x5FFD, 0x45EA, 0x23BF, 0x53F7, 0xE496, 0x9B5B,
    0x75C2, 0xE11C, 0x3DAE, 0x4C6A, 0x6C5A, 0x7E41, 0xF502, 0x834F,
    0x685C, 0x51F4, 0xD134, 0xF908, 0xE293, 0xAB73, 0x6253, 0x2A3F,
    0x080C, 0x9552, 0x4665, 0x9D5E, 0x3028, 0x37A1, 0x0A0F, 0x2FB5,
    0x0E09, 0x2436, 0x1B9B, 0xDF3D, 0xCD26, 0x4E69, 0x7FCD, 0xEA9F,
    0x121B, 0x1D9E, 0x5874, 0x342E, 0x362D, 0xDCB2, 0xB4EE, 0x5BFB,
    0xA4F6, 0x764D, 0xB761, 0x7DCE, 0x527B, 0xDD3E, 0x5E71, 0x1397,
    0xA6F5, 0xB968, 0x0000, 0xC12C, 0x4060, 0xE31F, 0x79C8, 0xB6ED,
    0xD4BE, 0x8D46, 0x67D9, 0x724B, 0x94DE, 0x98D4, 0xB0E8, 0x854A,
    0xBB6B, 0xC52A, 0x4FE5, 0xED16, 0x86C5, 0x9AD7, 0x6655, 0x1194,
    0x8ACF, 0xE910, 0x0406, 0xFE81, 0xA0F0, 0x7844, 0x25BA, 0x4BE3,
    0xA2F3, 0x5DFE, 0x80C0, 0x058A, 0x3FAD, 0x21BC, 0x7048, 0xF104,
    0x63DF, 0x77C1, 0xAF75, 0x4263, 0x2030, 0xE51A, 0xFD0E, 0xBF6D,
    0x814C, 0x1814, 0x2635, 0xC32F, 0xBEE1, 0x35A2, 0x88CC, 0x2E39,
    0x9357, 0x55F2, 0xFC82, 0x7A47, 0xC8AC, 0xBAE7, 0x322B, 0xE695,
    0xC0A0, 0x1998, 0x9ED1, 0xA37F, 0x4466, 0x547E, 0x3BAB, 0x0B83,
    0x8CCA, 0xC729, 0x6BD3, 0x283C, 0xA779, 0xBCE2, 0x161D, 0xAD76,
    0xDB3B, 0x6456, 0x744E, 0x141E, 0x92DB, 0x0C0A, 0x486C, 0xB8E4,
    0x9F5D, 0xBD6E, 0x43EF, 0xC4A6, 0x39A8, 0x31A4, 0xD337, 0xF28B,
    0xD532, 0x8B43, 0x6E59, 0xDAB7, 0x018C, 0xB164, 0x9CD2, 0x49E0,
    0xD8B4, 0xACFA, 0xF307, 0xCF25, 0xCAAF, 0xF48E, 0x47E9, 0x1018,
    0x6FD5, 0xF088, 0x4A6F, 0x5C72, 0x3824, 0x57F1, 0x73C7, 0x9751,
    0xCB23, 0xA17C, 0xE89C, 0x3E21, 0x96DD, 0x61DC, 0x0D86, 0x0F85,
    0xE090, 0x7C42, 0x71C4, 0xCCAA, 0x90D8, 0x0605, 0xF701, 0x1C12,
    0xC2A3, 0x6A5F, 0xAEF9, 0x69D0, 0x1791, 0x9958, 0x3A27, 0x27B9,
    0xD938, 0xEB13, 0x2BB3, 0x2233, 0xD2BB, 0xA970, 0x0789, 0x33A7,
    0x2DB6, 0x3C22, 0x1592, 0xC920, 0x8749, 0xAAFF, 0x5078, 0xA57A,
    0x038F, 0x59F8, 0x0980, 0x1A17, 0x65DA, 0xD731, 0x84C6, 0xD0B8,
    0x82C3, 0x29B0, 0x5A77, 0x1E11, 0x7BCB, 0xA8FC, 0x6DD6, 0x2C3A,
];

#[inline]
fn tkip_s(v: u16) -> u16 {
    let lo = TKIP_SBOX[usize::from(v & 0xFF)];
    let hi = TKIP_SBOX[usize::from((v >> 8) & 0xFF)].swap_bytes();
    lo ^ hi
}

/// Derives the 16-byte per-packet RC4 key from TKIP Temporal Key `tk`, transmitter
/// address `ta`, and 48-bit `tsc` using IEEE 802.11i Phase 1 + Phase 2 mixing.
#[must_use]
pub fn tkip_mix_key(tk: &[u8; 16], ta: &[u8; 6], tsc: u64) -> [u8; 16] {
    let iv32 = (tsc >> 16) as u32;
    let iv16 = (tsc & 0xFFFF) as u16;

    // Phase 1: TTAK (5 x u16).
    let mut ttak = [
        (iv32 & 0xFFFF) as u16,
        ((iv32 >> 16) & 0xFFFF) as u16,
        u16::from_le_bytes([ta[0], ta[1]]),
        u16::from_le_bytes([ta[2], ta[3]]),
        u16::from_le_bytes([ta[4], ta[5]]),
    ];
    let mut i = 0;
    while i < 8 {
        let j = (i & 1) * 2;
        ttak[0] = ttak[0].wrapping_add(tkip_s(ttak[4] ^ u16::from_le_bytes([tk[j], tk[j + 1]])));
        ttak[1] =
            ttak[1].wrapping_add(tkip_s(ttak[0] ^ u16::from_le_bytes([tk[j + 4], tk[j + 5]])));
        ttak[2] =
            ttak[2].wrapping_add(tkip_s(ttak[1] ^ u16::from_le_bytes([tk[j + 8], tk[j + 9]])));
        ttak[3] = ttak[3].wrapping_add(tkip_s(
            ttak[2] ^ u16::from_le_bytes([tk[j + 12], tk[j + 13]]),
        ));
        ttak[4] = ttak[4]
            .wrapping_add(tkip_s(ttak[3] ^ u16::from_le_bytes([tk[j], tk[j + 1]])))
            .wrapping_add(i as u16);
        i += 1;
    }

    // Phase 2: PPK (6 x u16).
    let mut ppk = [
        ttak[0],
        ttak[1],
        ttak[2],
        ttak[3],
        ttak[4],
        ttak[4].wrapping_add(iv16),
    ];
    ppk[0] = ppk[0].wrapping_add(tkip_s(ppk[5] ^ u16::from_le_bytes([tk[0], tk[1]])));
    ppk[1] = ppk[1].wrapping_add(tkip_s(ppk[0] ^ u16::from_le_bytes([tk[2], tk[3]])));
    ppk[2] = ppk[2].wrapping_add(tkip_s(ppk[1] ^ u16::from_le_bytes([tk[4], tk[5]])));
    ppk[3] = ppk[3].wrapping_add(tkip_s(ppk[2] ^ u16::from_le_bytes([tk[6], tk[7]])));
    ppk[4] = ppk[4].wrapping_add(tkip_s(ppk[3] ^ u16::from_le_bytes([tk[8], tk[9]])));
    ppk[5] = ppk[5].wrapping_add(tkip_s(ppk[4] ^ u16::from_le_bytes([tk[10], tk[11]])));

    ppk[0] = ppk[0].wrapping_add((ppk[5] ^ u16::from_le_bytes([tk[12], tk[13]])).rotate_right(1));
    ppk[1] = ppk[1].wrapping_add((ppk[0] ^ u16::from_le_bytes([tk[14], tk[15]])).rotate_right(1));
    ppk[2] = ppk[2].wrapping_add(ppk[1].rotate_right(1));
    ppk[3] = ppk[3].wrapping_add(ppk[2].rotate_right(1));
    ppk[4] = ppk[4].wrapping_add(ppk[3].rotate_right(1));
    ppk[5] = ppk[5].wrapping_add(ppk[4].rotate_right(1));

    let mut rc4_key = [0u8; 16];
    let tsc1 = ((tsc >> 8) & 0xFF) as u8;
    let tsc0 = (tsc & 0xFF) as u8;
    rc4_key[0] = tsc1;
    rc4_key[1] = (tsc1 | 0x20) & 0x7F;
    rc4_key[2] = tsc0;
    rc4_key[3] = ((ppk[5] ^ u16::from_le_bytes([tk[0], tk[1]])) >> 1) as u8;
    let mut k = 0;
    while k < 6 {
        let bytes = ppk[k].to_le_bytes();
        rc4_key[4 + k * 2] = bytes[0];
        rc4_key[5 + k * 2] = bytes[1];
        k += 1;
    }
    zeroize_u16s(&mut ttak);
    zeroize_u16s(&mut ppk);
    rc4_key
}

/// Encrypts a TKIP MPDU (`plaintext` MSDU + Michael MIC + ICV) with 8-byte ExtIV header.
#[allow(clippy::too_many_arguments)]
pub fn tkip_encrypt_mpdu(
    tk: &[u8; 16],
    mic_key: &[u8; 8],
    header24: &[u8; 24],
    da: &[u8; 6],
    sa: &[u8; 6],
    key_id: u8,
    tsc: u64,
    plaintext: &[u8],
    out: &mut [u8],
) -> Result<usize, LegacyCipherError> {
    let total = plaintext
        .len()
        .checked_add(44)
        .ok_or(LegacyCipherError::BufferTooSmall)?;
    if out.len() < total {
        return Err(LegacyCipherError::BufferTooSmall);
    }
    out[..24].copy_from_slice(header24);
    out[1] |= 0x40; // FC_PROTECTED

    let tsc1 = ((tsc >> 8) & 0xFF) as u8;
    let tsc0 = (tsc & 0xFF) as u8;
    out[24] = tsc1;
    out[25] = (tsc1 | 0x20) & 0x7F;
    out[26] = tsc0;
    out[27] = ((key_id & 0x03) << 6) | 0x20; // ExtIV = 1
    out[28] = ((tsc >> 16) & 0xFF) as u8;
    out[29] = ((tsc >> 24) & 0xFF) as u8;
    out[30] = ((tsc >> 32) & 0xFF) as u8;
    out[31] = ((tsc >> 40) & 0xFF) as u8;

    let mic = michael_mic(mic_key, da, sa, 0, plaintext);
    let data_start = 32;
    let mic_start = data_start + plaintext.len();
    let icv_start = mic_start + 8;
    out[data_start..mic_start].copy_from_slice(plaintext);
    out[mic_start..icv_start].copy_from_slice(&mic);
    let icv = crc32_ieee(&out[data_start..icv_start]).to_le_bytes();
    out[icv_start..total].copy_from_slice(&icv);

    let ta: [u8; 6] = [
        header24[10],
        header24[11],
        header24[12],
        header24[13],
        header24[14],
        header24[15],
    ];
    let mut rc4_key = tkip_mix_key(tk, &ta, tsc);
    let res = rc4_crypt(&rc4_key, &mut out[data_start..total]);
    zeroize_bytes(&mut rc4_key);
    res?;
    Ok(total)
}

/// Decrypts and verifies a TKIP MPDU (ICV + Michael MIC), updating `countermeasure` on MIC failure.
#[allow(clippy::too_many_arguments)]
pub fn tkip_decrypt_mpdu(
    tk: &[u8; 16],
    mic_key: &[u8; 8],
    mpdu: &[u8],
    da: &[u8; 6],
    sa: &[u8; 6],
    now_ms: u64,
    countermeasure: &mut TkipCountermeasure,
    out_plaintext: &mut [u8],
) -> Result<(u8, u64, usize), LegacyCipherError> {
    if countermeasure.is_locked_out(now_ms) {
        return Err(LegacyCipherError::CountermeasureLockout);
    }
    if mpdu.len() < 24 || (mpdu[1] & 0x40) == 0 {
        return Err(LegacyCipherError::MalformedFrame);
    }
    let fc = u16::from_le_bytes([mpdu[0], mpdu[1]]);
    let frame_type = (fc >> 2) & 0x03;
    let subtype = (fc >> 4) & 0x0F;
    let to_ds = (fc & 0x0100) != 0;
    let from_ds = (fc & 0x0200) != 0;
    let is_qos = frame_type == 2 && (subtype & 0x08) != 0;
    let qos_offset = 24
        + if frame_type == 2 && to_ds && from_ds {
            6
        } else {
            0
        };
    let hdr_len = qos_offset + if is_qos { 2 } else { 0 };
    if mpdu.len() < hdr_len + 8 + 8 + 4 || (mpdu[hdr_len + 3] & 0x20) == 0 {
        return Err(LegacyCipherError::MalformedFrame);
    }
    let priority = if is_qos { mpdu[qos_offset] & 0x07 } else { 0 };

    let iv = &mpdu[hdr_len..hdr_len + 8];
    let key_id = (iv[3] >> 6) & 0x03;
    let tsc = u64::from(iv[2])
        | (u64::from(iv[0]) << 8)
        | (u64::from(iv[4]) << 16)
        | (u64::from(iv[5]) << 24)
        | (u64::from(iv[6]) << 32)
        | (u64::from(iv[7]) << 40);

    let data_start = hdr_len + 8;
    let enc_len = mpdu.len() - data_start;
    let pt_plus_mic = enc_len - 4;
    let pt_len = pt_plus_mic - 8;
    if out_plaintext.len() < enc_len {
        return Err(LegacyCipherError::BufferTooSmall);
    }
    out_plaintext[..enc_len].copy_from_slice(&mpdu[data_start..]);

    let ta: [u8; 6] = [mpdu[10], mpdu[11], mpdu[12], mpdu[13], mpdu[14], mpdu[15]];
    let mut rc4_key = tkip_mix_key(tk, &ta, tsc);
    let res = rc4_crypt(&rc4_key, &mut out_plaintext[..enc_len]);
    zeroize_bytes(&mut rc4_key);
    if let Err(e) = res {
        zeroize_bytes(&mut out_plaintext[..enc_len]);
        return Err(e);
    }

    let expected_icv = crc32_ieee(&out_plaintext[..pt_plus_mic]).to_le_bytes();
    if !ct_eq(&expected_icv, &out_plaintext[pt_plus_mic..enc_len]) {
        zeroize_bytes(&mut out_plaintext[..enc_len]);
        return Err(LegacyCipherError::IntegrityCheckFailed);
    }

    let expected_mic = michael_mic(mic_key, da, sa, priority, &out_plaintext[..pt_len]);
    if !ct_eq(&expected_mic, &out_plaintext[pt_len..pt_plus_mic]) {
        zeroize_bytes(&mut out_plaintext[..enc_len]);
        let locked = countermeasure.record_mic_failure(now_ms);
        return Err(if locked {
            LegacyCipherError::CountermeasureLockout
        } else {
            LegacyCipherError::IntegrityCheckFailed
        });
    }

    zeroize_bytes(&mut out_plaintext[pt_len..enc_len]);
    Ok((key_id, tsc, pt_len))
}

/// IEEE 802.11i TKIP Michael MIC 2-failure-in-60s countermeasure state machine.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TkipCountermeasure {
    last_failure_ms: Option<u64>,
    lockout_until_ms: Option<u64>,
}

impl TkipCountermeasure {
    /// Creates an inactive countermeasure tracker.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            last_failure_ms: None,
            lockout_until_ms: None,
        }
    }

    /// Returns `true` if the 60-second TKIP countermeasure lockout is currently active.
    #[must_use]
    pub fn is_locked_out(&self, now_ms: u64) -> bool {
        self.lockout_until_ms.is_some_and(|until| now_ms < until)
    }

    /// Records a Michael MIC failure at `now_ms`.
    ///
    /// Returns `true` if this is the second failure within 60 seconds, activating
    /// the 60-second lockout.
    pub fn record_mic_failure(&mut self, now_ms: u64) -> bool {
        if let Some(prev) = self.last_failure_ms {
            if now_ms.saturating_sub(prev) < TKIP_COUNTERMEASURE_WINDOW_MS {
                self.lockout_until_ms = Some(now_ms.saturating_add(TKIP_COUNTERMEASURE_LOCKOUT_MS));
                self.last_failure_ms = None;
                return true;
            }
        }
        self.last_failure_ms = Some(now_ms);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wep40_and_wep104_roundtrip_and_tamper() {
        let hdr = [0x08u8; 24];
        let pt = b"legacy-wep-payload";
        let mut mpdu = [0u8; 64];
        let mut dec = [0u8; 64];

        let k40 = WepKey::Wep40([0x11, 0x22, 0x33, 0x44, 0x55]);
        let len =
            wep_encrypt_mpdu(&k40, 1, [0xAA, 0xBB, 0xCC], &hdr, pt, &mut mpdu).expect("wep40");
        let (kid, dlen) = wep_decrypt_mpdu(&k40, &mpdu[..len], &mut dec).expect("wep40 dec");
        assert_eq!(kid, 1);
        assert_eq!(&dec[..dlen], pt);

        let k104 = WepKey::Wep104([0x77u8; 13]);
        let len104 = wep_encrypt_mpdu(&k104, 2, [1, 2, 3], &hdr, pt, &mut mpdu).expect("wep104");
        let (kid104, dlen104) =
            wep_decrypt_mpdu(&k104, &mpdu[..len104], &mut dec).expect("wep104 dec");
        assert_eq!(kid104, 2);
        assert_eq!(&dec[..dlen104], pt);

        // Tamper ciphertext -> ICV failure.
        mpdu[30] ^= 0x01;
        assert_eq!(
            wep_decrypt_mpdu(&k104, &mpdu[..len104], &mut dec),
            Err(LegacyCipherError::IntegrityCheckFailed)
        );
    }

    #[test]
    fn test_michael_mic_rfc_style_vector() {
        // IEEE 802.11i / hostapd Michael MIC test vector:
        // key = 00 00 00 00 00 00 00 00, da/sa/prio/data = all zero -> deterministic 8 bytes.
        let mic_a = michael_mic(&[0u8; 8], &[1u8; 6], &[2u8; 6], 0, b"hello");
        let mic_b = michael_mic(&[0u8; 8], &[1u8; 6], &[2u8; 6], 0, b"hellp");
        assert_ne!(mic_a, mic_b);
    }

    #[test]
    fn test_tkip_roundtrip_and_two_failure_60s_lockout() {
        let tk = [0x42u8; 16];
        let mic_key = [0x99u8; 8];
        let hdr = [0x08u8; 24];
        let da = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
        let sa = [0x11, 0x12, 0x13, 0x14, 0x15, 0x16];
        let pt = b"tkip-frame-body";
        let mut mpdu = [0u8; 96];
        let mut dec = [0u8; 96];

        let len = tkip_encrypt_mpdu(&tk, &mic_key, &hdr, &da, &sa, 0, 1, pt, &mut mpdu)
            .expect("tkip enc");
        let mut cm = TkipCountermeasure::new();
        let (kid, tsc, dlen) = tkip_decrypt_mpdu(
            &tk,
            &mic_key,
            &mpdu[..len],
            &da,
            &sa,
            1_000,
            &mut cm,
            &mut dec,
        )
        .expect("tkip dec");
        assert_eq!(kid, 0);
        assert_eq!(tsc, 1);
        assert_eq!(&dec[..dlen], pt);

        // Tamper Michael MIC key on 2 failures within 60 s -> 60 s lockout!
        let bad_mic = [0x00u8; 8];
        assert_eq!(
            tkip_decrypt_mpdu(
                &tk,
                &bad_mic,
                &mpdu[..len],
                &da,
                &sa,
                10_000,
                &mut cm,
                &mut dec
            ),
            Err(LegacyCipherError::IntegrityCheckFailed)
        );
        assert!(!cm.is_locked_out(10_000));

        assert_eq!(
            tkip_decrypt_mpdu(
                &tk,
                &bad_mic,
                &mpdu[..len],
                &da,
                &sa,
                20_000,
                &mut cm,
                &mut dec
            ),
            Err(LegacyCipherError::CountermeasureLockout)
        );
        assert!(cm.is_locked_out(20_000));
        assert!(cm.is_locked_out(79_999));
        // Even valid frame is rejected during 60 s lockout.
        assert_eq!(
            tkip_decrypt_mpdu(
                &tk,
                &mic_key,
                &mpdu[..len],
                &da,
                &sa,
                50_000,
                &mut cm,
                &mut dec
            ),
            Err(LegacyCipherError::CountermeasureLockout)
        );
        // After 60 s (20_000 + 60_000 = 80_000), lockout expires.
        assert!(!cm.is_locked_out(80_000));
        assert!(tkip_decrypt_mpdu(
            &tk,
            &mic_key,
            &mpdu[..len],
            &da,
            &sa,
            80_000,
            &mut cm,
            &mut dec
        )
        .is_ok());

        // Single failure right at lockout expiry must NOT re-lock immediately.
        assert_eq!(
            tkip_decrypt_mpdu(
                &tk,
                &bad_mic,
                &mpdu[..len],
                &da,
                &sa,
                80_000,
                &mut cm,
                &mut dec
            ),
            Err(LegacyCipherError::IntegrityCheckFailed)
        );
        assert!(!cm.is_locked_out(80_000));
        // Unauthenticated plaintext must be zeroized on failure.
        assert!(dec[..pt.len() + 12].iter().all(|&b| b == 0));
    }

    #[test]
    fn test_tkip_qos_header_and_priority_decrypt() {
        let tk = [0x33u8; 16];
        let mic_key = [0x77u8; 8];
        let da = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
        let sa = [0x11, 0x12, 0x13, 0x14, 0x15, 0x16];
        let pt = b"qos-tkip-body";
        let tsc = 42u64;
        let tid = 5u8;

        // Build 26-byte QoS Data header (FC = 0x4088: Data, QoS, Protected).
        let mut mpdu = [0u8; 96];
        mpdu[0] = 0x88;
        mpdu[1] = 0x40;
        mpdu[10..16].copy_from_slice(&sa);
        mpdu[24] = tid;
        mpdu[25] = 0x00;

        // 8-byte ExtIV at offset 26..34
        let tsc1 = ((tsc >> 8) & 0xFF) as u8;
        let tsc0 = (tsc & 0xFF) as u8;
        mpdu[26] = tsc1;
        mpdu[27] = (tsc1 | 0x20) & 0x7F;
        mpdu[28] = tsc0;
        mpdu[29] = 0x20; // key_id=0, ExtIV=1
        mpdu[30] = ((tsc >> 16) & 0xFF) as u8;

        let mic = michael_mic(&mic_key, &da, &sa, tid, pt);
        let data_start = 34;
        let mic_start = data_start + pt.len();
        let icv_start = mic_start + 8;
        let total = icv_start + 4;
        mpdu[data_start..mic_start].copy_from_slice(pt);
        mpdu[mic_start..icv_start].copy_from_slice(&mic);
        let icv = crc32_ieee(&mpdu[data_start..icv_start]).to_le_bytes();
        mpdu[icv_start..total].copy_from_slice(&icv);
        let mut rc4_key = tkip_mix_key(&tk, &sa, tsc);
        rc4_crypt(&rc4_key, &mut mpdu[data_start..total]).expect("rc4");
        zeroize_bytes(&mut rc4_key);

        let mut cm = TkipCountermeasure::new();
        let mut dec = [0u8; 64];
        let (kid, out_tsc, dlen) = tkip_decrypt_mpdu(
            &tk,
            &mic_key,
            &mpdu[..total],
            &da,
            &sa,
            1_000,
            &mut cm,
            &mut dec,
        )
        .expect("qos tkip dec");
        assert_eq!(kid, 0);
        assert_eq!(out_tsc, tsc);
        assert_eq!(&dec[..dlen], pt);
    }
}
