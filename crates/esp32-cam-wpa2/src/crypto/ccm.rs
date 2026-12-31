//! AES-CCM (RFC 3610), IEEE 802.11i CCMP, and RC4 implementations.
//!
//! Compliant with RFC 3610 and IEEE 802.11-2016 Clause 12.5.3.

use super::aes::{
    bitslice_16_hi_xor, bitslice_16_lo, bitslice_16_quads, unbitslice_16_hi, unbitslice_16_lo,
    unbitslice_16_lo_clean, unbitslice_rb_quads, Aes128Key, Aes128Key2x,
};
use super::hash::{ct_eq, zeroize_bytes, zeroize_u32s};

/// Maximum valid 48-bit CCMP Packet Number (`2^48 - 1`).
const MAX_CCMP_PN: u64 = 0x0000_FFFF_FFFF_FFFF;

/// Maximum valid AAD length for RFC 3610 2-byte length encoding (`0xFF00 - 1`).
const MAX_CCM_AAD_LEN: usize = 0xFEFF;

/// Maximum 16-byte payload blocks permitted by RFC 3610 L=2 (`<= u16::MAX`).
const MAX_CCM_BLOCKS: usize = (u16::MAX as usize) / 16 + 1;

/// Error type for CCM, CCMP, and RC4 operations.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CcmError {
    /// Invalid authentication tag length (must be even and in `4..=16`).
    InvalidTagLength,
    /// Provided input or output buffer is too small.
    BufferTooSmall,
    /// Plaintext (`> u16::MAX`) or AAD (`>= 0xFF00`) exceeds `L = 2` bounds.
    InvalidInputLength,
    /// CTR block counter overflowed `u16::MAX`.
    CounterOverflow,
    /// Malformed 802.11 MAC or CCMP header.
    InvalidHeader,
    /// Packet Number is zero or exceeds 48 bits.
    InvalidPacketNumber,
    /// Key ID exceeds valid 2-bit range (`0..=3`).
    InvalidKeyId,
    /// Frame type or format is unsupported for CCMP.
    UnsupportedFrame,
    /// Authentication tag (MIC) verification failed.
    AuthFailed,
    /// RC4 key length or skip count is outside permitted bounds.
    InvalidRc4Param,
}

impl core::fmt::Display for CcmError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidTagLength => write!(f, "invalid CCM tag length"),
            Self::BufferTooSmall => write!(f, "buffer too small"),
            Self::InvalidInputLength => write!(f, "CCM payload or AAD length out of bounds"),
            Self::CounterOverflow => write!(f, "CCM CTR counter overflow"),
            Self::InvalidHeader => write!(f, "invalid 802.11 or CCMP header"),
            Self::InvalidPacketNumber => write!(f, "invalid CCMP packet number"),
            Self::InvalidKeyId => write!(f, "invalid CCMP key ID"),
            Self::UnsupportedFrame => write!(f, "unsupported 802.11 frame format"),
            Self::AuthFailed => write!(f, "CCM authentication tag mismatch"),
            Self::InvalidRc4Param => write!(f, "invalid RC4 parameter"),
        }
    }
}

/// Combines pre-bitsliced counter base `a_base` (Row-Byte lane 0: byte 14 =
/// bit 19, byte 15 = bit 27) with big-endian 16-bit counter `ctr` and lane-1
/// `x_hi`.
#[inline(always)]
fn pack_ctr_and_hi(a_base: &[u32; 8], ctr: u16, x_hi: &[u32; 8]) -> [u32; 8] {
    let lo = u32::from(ctr & 0xFF);
    if ctr < 256 {
        [
            a_base[0] | ((lo & 0x01) << 27) | x_hi[0],
            a_base[1] | ((lo & 0x02) << 26) | x_hi[1],
            a_base[2] | ((lo & 0x04) << 25) | x_hi[2],
            a_base[3] | ((lo & 0x08) << 24) | x_hi[3],
            a_base[4] | ((lo & 0x10) << 23) | x_hi[4],
            a_base[5] | ((lo & 0x20) << 22) | x_hi[5],
            a_base[6] | ((lo & 0x40) << 21) | x_hi[6],
            a_base[7] | ((lo & 0x80) << 20) | x_hi[7],
        ]
    } else {
        let hi = u32::from(ctr >> 8);
        [
            a_base[0] | ((hi & 0x01) << 19) | ((lo & 0x01) << 27) | x_hi[0],
            a_base[1] | ((hi & 0x02) << 18) | ((lo & 0x02) << 26) | x_hi[1],
            a_base[2] | ((hi & 0x04) << 17) | ((lo & 0x04) << 25) | x_hi[2],
            a_base[3] | ((hi & 0x08) << 16) | ((lo & 0x08) << 24) | x_hi[3],
            a_base[4] | ((hi & 0x10) << 15) | ((lo & 0x10) << 23) | x_hi[4],
            a_base[5] | ((hi & 0x20) << 14) | ((lo & 0x20) << 22) | x_hi[5],
            a_base[6] | ((hi & 0x40) << 13) | ((lo & 0x40) << 21) | x_hi[6],
            a_base[7] | ((hi & 0x80) << 12) | ((lo & 0x80) << 20) | x_hi[7],
        ]
    }
}

/// Same as [`pack_ctr_and_hi`] while XORing packed Row-Byte quads `p_q`
/// directly into lane-1 `x_hi` in a single pass.
#[inline(always)]
fn pack_ctr_and_xor_hi_quads(
    a_base: &[u32; 8],
    ctr: u16,
    x_hi: &[u32; 8],
    p_q: &[u32; 4],
) -> [u32; 8] {
    let x_next = [
        x_hi[0] ^ ((p_q[0] << 4) & 0xF0F0_F0F0),
        x_hi[1] ^ ((p_q[1] << 4) & 0xF0F0_F0F0),
        x_hi[2] ^ ((p_q[2] << 4) & 0xF0F0_F0F0),
        x_hi[3] ^ ((p_q[3] << 4) & 0xF0F0_F0F0),
        x_hi[4] ^ (p_q[0] & 0xF0F0_F0F0),
        x_hi[5] ^ (p_q[1] & 0xF0F0_F0F0),
        x_hi[6] ^ (p_q[2] & 0xF0F0_F0F0),
        x_hi[7] ^ (p_q[3] & 0xF0F0_F0F0),
    ];
    pack_ctr_and_hi(a_base, ctr, &x_next)
}

#[inline(always)]
fn xor_lo_into_hi(x_hi: &mut [u32; 8], blk: &[u8; 16]) {
    bitslice_16_hi_xor(blk, x_hi);
}

struct CcmWork {
    rk2: Aes128Key2x,
    a_base: [u32; 8],
    s0: [u8; 16],
    x_hi: [u32; 8],
    s_lo: [u32; 8],
    straddle: [u8; 16],
    counter: u16,
}

impl Drop for CcmWork {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.s0);
        zeroize_u32s(&mut self.x_hi);
        zeroize_u32s(&mut self.s_lo);
        zeroize_bytes(&mut self.straddle);
        self.counter = 0;
    }
}

impl CcmWork {
    fn absorb_aad_block(
        rk2: &Aes128Key2x,
        a_base: &[u32; 8],
        x_hi: &mut [u32; 8],
        s_lo: &mut [u32; 8],
        pair_s1: bool,
    ) -> bool {
        if pair_s1 {
            let mut st = pack_ctr_and_hi(a_base, 1, x_hi);
            rk2.encrypt_rounds(&mut st);
            for k in 0..8 {
                s_lo[k] = st[k] & 0x0F0F_0F0F;
                x_hi[k] = st[k] & 0xF0F0_F0F0;
            }
            zeroize_u32s(&mut st);
            true
        } else {
            rk2.encrypt_rounds(x_hi);
            for xh in x_hi.iter_mut() {
                *xh &= 0xF0F0_F0F0;
            }
            false
        }
    }

    fn absorb_aad(
        rk2: &Aes128Key2x,
        a_base: &[u32; 8],
        x_hi: &mut [u32; 8],
        s_lo: &mut [u32; 8],
        aad: &[u8],
        prefetch_s1: bool,
    ) -> bool {
        if aad.is_empty() {
            return false;
        }
        let mut aad_block = [0u8; 16];
        aad_block[0..2].copy_from_slice(&(aad.len() as u16).to_be_bytes());
        let to_copy = 14.min(aad.len());
        aad_block[2..2 + to_copy].copy_from_slice(&aad[..to_copy]);
        xor_lo_into_hi(x_hi, &aad_block);

        let (full, rem) = aad[to_copy..].as_chunks::<16>();
        let mut s1_ready = Self::absorb_aad_block(
            rk2,
            a_base,
            x_hi,
            s_lo,
            prefetch_s1 && full.is_empty() && rem.is_empty(),
        );
        let full_len = full.len();
        for (idx, blk) in full.iter().enumerate() {
            xor_lo_into_hi(x_hi, blk);
            let is_last = idx + 1 == full_len && rem.is_empty();
            if Self::absorb_aad_block(rk2, a_base, x_hi, s_lo, prefetch_s1 && is_last) {
                s1_ready = true;
            }
        }
        if !rem.is_empty() {
            aad_block.fill(0);
            aad_block[..rem.len()].copy_from_slice(rem);
            xor_lo_into_hi(x_hi, &aad_block);
            if Self::absorb_aad_block(rk2, a_base, x_hi, s_lo, prefetch_s1) {
                s1_ready = true;
            }
        }
        s1_ready
    }

    /// Initializes bitplane-resident CCM state, computing `S_0 = E_K(A_0)`
    /// paired with `B_0`, absorbing all AAD blocks in bitplanes, and (when
    /// `prefetch_s1` is true) pairing `S_1 = E_K(A_1)` with the last AAD block.
    #[inline(never)]
    fn new(
        aes: &Aes128Key,
        nonce: &[u8; 13],
        m_len_tag: usize,
        plain_len: usize,
        aad: &[u8],
        prefetch_s1: bool,
    ) -> Self {
        let rk2 = aes.expand_2x();
        let mut a0 = [0u8; 16];
        a0[0] = 1; // L - 1 = 2 - 1 = 1
        a0[1..14].copy_from_slice(nonce);
        let a_base = bitslice_16_lo(&a0);

        let mut b0 = [0u8; 16];
        b0[0] = if !aad.is_empty() { 0x40 } else { 0 };
        b0[0] |= (((m_len_tag - 2) / 2) as u8) << 3;
        b0[0] |= 1;
        b0[1..14].copy_from_slice(nonce);
        b0[14..16].copy_from_slice(&(plain_len as u16).to_be_bytes());
        let b0_lo = bitslice_16_lo(&b0);

        // Pair (A_0, B_0) in a single 2-lane AES-128 pass.
        let mut state = [
            a_base[0] | (b0_lo[0] << 4),
            a_base[1] | (b0_lo[1] << 4),
            a_base[2] | (b0_lo[2] << 4),
            a_base[3] | (b0_lo[3] << 4),
            a_base[4] | (b0_lo[4] << 4),
            a_base[5] | (b0_lo[5] << 4),
            a_base[6] | (b0_lo[6] << 4),
            a_base[7] | (b0_lo[7] << 4),
        ];
        rk2.encrypt_rounds(&mut state);
        let mut s0 = [0u8; 16];
        unbitslice_16_lo(&state, &mut s0);
        let mut x_hi = [0u32; 8];
        for (xh, &st) in x_hi.iter_mut().zip(state.iter()) {
            *xh = st & 0xF0F0_F0F0;
        }
        zeroize_u32s(&mut state);

        let mut s_lo = [0u32; 8];
        let s1_ready = Self::absorb_aad(&rk2, &a_base, &mut x_hi, &mut s_lo, aad, prefetch_s1);
        if prefetch_s1 && !s1_ready {
            let mut st = pack_ctr_and_hi(&a_base, 1, &[0u32; 8]);
            rk2.encrypt_rounds(&mut st);
            for (sl, &s) in s_lo.iter_mut().zip(st.iter()) {
                *sl = s & 0x0F0F_0F0F;
            }
            zeroize_u32s(&mut st);
        }

        Self {
            rk2,
            a_base,
            s0,
            x_hi,
            s_lo,
            straddle: [0u8; 16],
            counter: u16::from(prefetch_s1),
        }
    }

    #[inline(always)]
    fn encrypt_full_block_inline(
        &mut self,
        p_blk: &[u8; 16],
        c_blk: &mut [u8; 16],
        p_q: &mut [u32; 4],
        st: &mut [u32; 8],
    ) {
        self.counter = self.counter.wrapping_add(1);
        *p_q = bitslice_16_quads(p_blk);
        *st = pack_ctr_and_xor_hi_quads(&self.a_base, self.counter, &self.x_hi, p_q);
        self.rk2.encrypt_rounds(st);
        for (xh, &s) in self.x_hi.iter_mut().zip(st.iter()) {
            *xh = s & 0xF0F0_F0F0;
        }
        let c0 = p_q[0] ^ ((st[0] & 0x0F0F_0F0F) | ((st[4] & 0x0F0F_0F0F) << 4));
        let c1 = p_q[1] ^ ((st[1] & 0x0F0F_0F0F) | ((st[5] & 0x0F0F_0F0F) << 4));
        let c2 = p_q[2] ^ ((st[2] & 0x0F0F_0F0F) | ((st[6] & 0x0F0F_0F0F) << 4));
        let c3 = p_q[3] ^ ((st[3] & 0x0F0F_0F0F) | ((st[7] & 0x0F0F_0F0F) << 4));
        unbitslice_rb_quads(c0, c1, c2, c3, c_blk);
    }

    #[inline(never)]
    fn encrypt_partial_block(&mut self, p_rem: &[u8], c_rem: &mut [u8]) {
        let n = p_rem.len();
        self.straddle[..n].copy_from_slice(p_rem);
        self.straddle[n..].fill(0);
        let mut p_q = bitslice_16_quads(&self.straddle);
        self.counter = self.counter.wrapping_add(1);
        let mut st = pack_ctr_and_xor_hi_quads(&self.a_base, self.counter, &self.x_hi, &p_q);
        self.rk2.encrypt_rounds(&mut st);
        for (xh, &s) in self.x_hi.iter_mut().zip(st.iter()) {
            *xh = s & 0xF0F0_F0F0;
        }
        let mut out_blk = [0u8; 16];
        unbitslice_rb_quads(
            p_q[0] ^ ((st[0] & 0x0F0F_0F0F) | ((st[4] & 0x0F0F_0F0F) << 4)),
            p_q[1] ^ ((st[1] & 0x0F0F_0F0F) | ((st[5] & 0x0F0F_0F0F) << 4)),
            p_q[2] ^ ((st[2] & 0x0F0F_0F0F) | ((st[6] & 0x0F0F_0F0F) << 4)),
            p_q[3] ^ ((st[3] & 0x0F0F_0F0F) | ((st[7] & 0x0F0F_0F0F) << 4)),
            &mut out_blk,
        );
        c_rem.copy_from_slice(&out_blk[..n]);
        zeroize_bytes(&mut out_blk);
        zeroize_u32s(&mut p_q);
        zeroize_u32s(&mut st);
    }

    fn finish_tag(&self, tag_out: &mut [u8]) {
        let mut x_bytes = [0u8; 16];
        unbitslice_16_hi(&self.x_hi, &mut x_bytes);
        for (dst, (&xb, &sb)) in tag_out.iter_mut().zip(x_bytes.iter().zip(self.s0.iter())) {
            *dst = xb ^ sb;
        }
        zeroize_bytes(&mut x_bytes);
    }
}

#[inline(never)]
fn ccm_ae_full_blocks(w: &mut CcmWork, src: &[[u8; 16]], dst: &mut [[u8; 16]]) {
    let mut p_q = [0u32; 4];
    let mut st = [0u32; 8];
    for (p_blk, c_blk) in src.iter().zip(dst.iter_mut()).take(MAX_CCM_BLOCKS) {
        w.encrypt_full_block_inline(p_blk, c_blk, &mut p_q, &mut st);
    }
    zeroize_u32s(&mut p_q);
    zeroize_u32s(&mut st);
}

fn ccm_ae_stream(w: &mut CcmWork, plain_parts: [&[u8]; 2], crypt_out: &mut [u8]) {
    let mut out_off = 0usize;
    let (p0_full, rem0) = plain_parts[0].as_chunks::<16>();
    let p0_bytes = p0_full.len() * 16;
    if p0_bytes > 0 {
        let (dst0, _) = crypt_out[..p0_bytes].as_chunks_mut::<16>();
        ccm_ae_full_blocks(w, p0_full, dst0);
        out_off = p0_bytes;
    }

    let mut p1 = plain_parts[1];
    if !rem0.is_empty() {
        let take = (16 - rem0.len()).min(p1.len());
        let n = rem0.len() + take;
        w.straddle[..rem0.len()].copy_from_slice(rem0);
        w.straddle[rem0.len()..n].copy_from_slice(&p1[..take]);
        w.straddle[n..].fill(0);
        p1 = &p1[take..];

        let mut p_q = bitslice_16_quads(&w.straddle);
        w.counter = w.counter.wrapping_add(1);
        let mut st = pack_ctr_and_xor_hi_quads(&w.a_base, w.counter, &w.x_hi, &p_q);
        w.rk2.encrypt_rounds(&mut st);
        for (xh, &s) in w.x_hi.iter_mut().zip(st.iter()) {
            *xh = s & 0xF0F0_F0F0;
        }
        let mut c_q = [
            p_q[0] ^ ((st[0] & 0x0F0F_0F0F) | ((st[4] & 0x0F0F_0F0F) << 4)),
            p_q[1] ^ ((st[1] & 0x0F0F_0F0F) | ((st[5] & 0x0F0F_0F0F) << 4)),
            p_q[2] ^ ((st[2] & 0x0F0F_0F0F) | ((st[6] & 0x0F0F_0F0F) << 4)),
            p_q[3] ^ ((st[3] & 0x0F0F_0F0F) | ((st[7] & 0x0F0F_0F0F) << 4)),
        ];
        if n == 16 {
            let (dst_blk, _) = crypt_out[out_off..out_off + 16].as_chunks_mut::<16>();
            unbitslice_rb_quads(c_q[0], c_q[1], c_q[2], c_q[3], &mut dst_blk[0]);
        } else {
            unbitslice_rb_quads(c_q[0], c_q[1], c_q[2], c_q[3], &mut w.straddle);
            crypt_out[out_off..out_off + n].copy_from_slice(&w.straddle[..n]);
        }
        zeroize_u32s(&mut p_q);
        zeroize_u32s(&mut c_q);
        zeroize_u32s(&mut st);
        out_off += n;
    }

    let (p1_full, rem1) = p1.as_chunks::<16>();
    let p1_bytes = p1_full.len() * 16;
    if p1_bytes > 0 {
        let (dst1, _) = crypt_out[out_off..out_off + p1_bytes].as_chunks_mut::<16>();
        ccm_ae_full_blocks(w, p1_full, dst1);
        out_off += p1_bytes;
    }

    if !rem1.is_empty() {
        w.encrypt_partial_block(rem1, &mut crypt_out[out_off..out_off + rem1.len()]);
    }
}

/// AES-CCM authenticated encryption (RFC 3610) with L=2 over split plaintext
/// (`plain_parts[0] || plain_parts[1]`), using a pre-expanded [`Aes128Key`].
///
/// # Errors
///
/// Returns [`CcmError`] if `m_len_tag` is not an even value in `4..=16`,
/// `plain_parts` total length exceeds `u16::MAX`, `aad.len() >= 0xFF00`,
/// or output slices are too small.
pub fn aes_ccm_ae_split_with_key(
    aes: &Aes128Key,
    nonce: &[u8; 13],
    m_len_tag: usize,
    plain_parts: [&[u8]; 2],
    aad: &[u8],
    crypt_out: &mut [u8],
    tag_out: &mut [u8],
) -> Result<(), CcmError> {
    if !(4..=16).contains(&m_len_tag) || !m_len_tag.is_multiple_of(2) {
        return Err(CcmError::InvalidTagLength);
    }
    let plain_len = plain_parts[0]
        .len()
        .checked_add(plain_parts[1].len())
        .ok_or(CcmError::InvalidInputLength)?;
    if plain_len > u16::MAX as usize || aad.len() > MAX_CCM_AAD_LEN {
        return Err(CcmError::InvalidInputLength);
    }
    if tag_out.len() < m_len_tag || crypt_out.len() < plain_len {
        return Err(CcmError::BufferTooSmall);
    }

    let mut w = CcmWork::new(aes, nonce, m_len_tag, plain_len, aad, false);
    ccm_ae_stream(&mut w, plain_parts, &mut crypt_out[..plain_len]);
    w.finish_tag(&mut tag_out[..m_len_tag]);
    Ok(())
}

/// AES-CCM authenticated encryption (RFC 3610) with L=2 over split plaintext
/// (`plain_parts[0] || plain_parts[1]`).
fn aes_ccm_ae_split(
    key: &[u8; 16],
    nonce: &[u8; 13],
    m_len_tag: usize,
    plain_parts: [&[u8]; 2],
    aad: &[u8],
    crypt_out: &mut [u8],
    tag_out: &mut [u8],
) -> Result<(), CcmError> {
    let aes = Aes128Key::new(key);
    aes_ccm_ae_split_with_key(&aes, nonce, m_len_tag, plain_parts, aad, crypt_out, tag_out)
}

/// AES-CCM authenticated encryption (RFC 3610) with L=2.
///
/// # Errors
///
/// Returns [`CcmError`] if `m_len_tag` is not an even value in `4..=16`,
/// `plain.len() > u16::MAX`, `aad.len() >= 0xFF00`, or output slices are too
/// small.
pub fn aes_ccm_ae(
    key: &[u8; 16],
    nonce: &[u8; 13],
    m_len_tag: usize,
    plain: &[u8],
    aad: &[u8],
    crypt_out: &mut [u8],
    tag_out: &mut [u8],
) -> Result<(), CcmError> {
    aes_ccm_ae_split(key, nonce, m_len_tag, [plain, &[]], aad, crypt_out, tag_out)
}

#[inline]
fn ccm_ad_partial(w: &mut CcmWork, c_rem: &[u8], p_rem: &mut [u8]) {
    let n = c_rem.len();
    unbitslice_16_lo_clean(&w.s_lo, &mut w.straddle);
    for (i, (dst, &cb)) in p_rem.iter_mut().zip(c_rem.iter()).enumerate() {
        let pt = cb ^ w.straddle[i];
        *dst = pt;
        w.straddle[i] = pt;
    }
    w.straddle[n..].fill(0);
    xor_lo_into_hi(&mut w.x_hi, &w.straddle);
}

fn ccm_ad_stream(w: &mut CcmWork, crypt: &[u8], plain_out: &mut [u8]) {
    if crypt.is_empty() {
        return;
    }

    let (c_full, c_rem) = crypt.as_chunks::<16>();
    let (p_full, p_rem) = plain_out.as_chunks_mut::<16>();
    let mut p_q = [0u32; 4];
    let mut st = [0u32; 8];

    if let (Some((c0, c_rest)), Some((p0, p_rest))) =
        (c_full.split_first(), p_full.split_first_mut())
    {
        // `w.s_lo` already holds `S_1 = E_K(A_1)` prefetched during init.
        let c0_q = bitslice_16_quads(c0);
        for k in 0..4 {
            let pq = c0_q[k] ^ (w.s_lo[k] | (w.s_lo[k + 4] << 4));
            p_q[k] = pq;
            w.x_hi[k] ^= (pq << 4) & 0xF0F0_F0F0;
            w.x_hi[k + 4] ^= pq & 0xF0F0_F0F0;
        }
        unbitslice_rb_quads(p_q[0], p_q[1], p_q[2], p_q[3], p0);

        for (c_blk, p_blk) in c_rest.iter().zip(p_rest.iter_mut()).take(MAX_CCM_BLOCKS) {
            w.counter = w.counter.wrapping_add(1);
            st = pack_ctr_and_hi(&w.a_base, w.counter, &w.x_hi);
            w.rk2.encrypt_rounds(&mut st);
            let c_q = bitslice_16_quads(c_blk);
            for k in 0..4 {
                let s_q = (st[k] & 0x0F0F_0F0F) | ((st[k + 4] & 0x0F0F_0F0F) << 4);
                let pq = c_q[k] ^ s_q;
                p_q[k] = pq;
                w.x_hi[k] = (st[k] & 0xF0F0_F0F0) ^ ((pq << 4) & 0xF0F0_F0F0);
                w.x_hi[k + 4] = (st[k + 4] & 0xF0F0_F0F0) ^ (pq & 0xF0F0_F0F0);
            }
            unbitslice_rb_quads(p_q[0], p_q[1], p_q[2], p_q[3], p_blk);
        }

        if !c_rem.is_empty() {
            w.counter = w.counter.wrapping_add(1);
            st = pack_ctr_and_hi(&w.a_base, w.counter, &w.x_hi);
            w.rk2.encrypt_rounds(&mut st);
            for ((xh, sl), &s) in w.x_hi.iter_mut().zip(w.s_lo.iter_mut()).zip(st.iter()) {
                *xh = s & 0xF0F0_F0F0;
                *sl = s & 0x0F0F_0F0F;
            }
            ccm_ad_partial(w, c_rem, p_rem);
        }
    } else {
        ccm_ad_partial(w, c_rem, p_rem);
    }

    zeroize_u32s(&mut p_q);
    zeroize_u32s(&mut st);
    // Final CBC-MAC block `X_N = E_K(X_{N-1} ^ P_N)`.
    w.rk2.encrypt_rounds(&mut w.x_hi);
}

/// AES-CCM authenticated decryption (RFC 3610) with L=2, using a pre-expanded
/// [`Aes128Key`].
///
/// # Errors
///
/// Returns [`CcmError`] if parameters are invalid, buffers are undersized, or
/// the authentication tag does not match (in which case
/// `plain_out[..crypt.len()]` is volatile-zeroized).
pub fn aes_ccm_ad_with_key(
    aes: &Aes128Key,
    nonce: &[u8; 13],
    m_len_tag: usize,
    crypt: &[u8],
    aad: &[u8],
    tag: &[u8],
    plain_out: &mut [u8],
) -> Result<(), CcmError> {
    if !(4..=16).contains(&m_len_tag) || !m_len_tag.is_multiple_of(2) {
        return Err(CcmError::InvalidTagLength);
    }
    if crypt.len() > u16::MAX as usize || aad.len() > MAX_CCM_AAD_LEN {
        return Err(CcmError::InvalidInputLength);
    }
    if plain_out.len() < crypt.len() || tag.len() < m_len_tag {
        return Err(CcmError::BufferTooSmall);
    }

    let mut w = CcmWork::new(aes, nonce, m_len_tag, crypt.len(), aad, !crypt.is_empty());
    ccm_ad_stream(&mut w, crypt, &mut plain_out[..crypt.len()]);

    let mut expected_tag = [0u8; 16];
    w.finish_tag(&mut expected_tag[..m_len_tag]);

    let auth_ok = ct_eq(&expected_tag[..m_len_tag], &tag[..m_len_tag]);
    zeroize_bytes(&mut expected_tag);

    if auth_ok {
        Ok(())
    } else {
        zeroize_bytes(&mut plain_out[..crypt.len()]);
        Err(CcmError::AuthFailed)
    }
}

/// AES-CCM authenticated decryption (RFC 3610) with L=2.
///
/// # Errors
///
/// Returns [`CcmError`] if parameters are invalid, buffers are undersized, or
/// the authentication tag does not match (in which case
/// `plain_out[..crypt.len()]` is volatile-zeroized).
pub fn aes_ccm_ad(
    key: &[u8; 16],
    nonce: &[u8; 13],
    m_len_tag: usize,
    crypt: &[u8],
    aad: &[u8],
    tag: &[u8],
    plain_out: &mut [u8],
) -> Result<(), CcmError> {
    let aes = Aes128Key::new(key);
    aes_ccm_ad_with_key(&aes, nonce, m_len_tag, crypt, aad, tag, plain_out)
}

/// Parsed 802.11 MAC header metadata required for CCMP AAD/nonce construction.
#[derive(Clone, Copy)]
struct FrameHdrMeta {
    hdr_len: usize,
    frame_type: u8,
    addr4: bool,
    is_qos: bool,
    qc_offset: usize,
}

fn map_mpdu_to_ccm_error(err: CcmpMpduError) -> CcmError {
    match err {
        CcmpMpduError::BufferTooSmall => CcmError::BufferTooSmall,
        CcmpMpduError::InvalidHeader | CcmpMpduError::EncryptedFlagMissing => {
            CcmError::InvalidHeader
        }
        CcmpMpduError::UnsupportedFrame => CcmError::UnsupportedFrame,
        CcmpMpduError::MicMismatch => CcmError::AuthFailed,
        CcmpMpduError::InvalidPacketNumber => CcmError::InvalidPacketNumber,
        CcmpMpduError::InvalidKeyId => CcmError::InvalidKeyId,
        CcmpMpduError::InvalidInputLength => CcmError::InvalidInputLength,
    }
}

/// Extracts the 48-bit CCMP Packet Number from an 8-byte CCMP IV header.
#[inline]
fn ccmp_pn_from_iv(iv: &[u8]) -> u64 {
    (u64::from(iv[0]))
        | (u64::from(iv[1]) << 8)
        | (u64::from(iv[4]) << 16)
        | (u64::from(iv[5]) << 24)
        | (u64::from(iv[6]) << 32)
        | (u64::from(iv[7]) << 40)
}

/// Constructs an 8-byte CCMP IV header (`[PN0, PN1, 0x00, ExtIV|KeyID, PN2..PN5]`)
/// per IEEE 802.11-2016 Clause 12.5.3.2.
#[inline]
const fn ccmp_build_iv(pn: u64, key_id: u8) -> [u8; 8] {
    let b = pn.to_le_bytes();
    [
        b[0],
        b[1],
        0x00,
        0x20 | ((key_id & 0x03) << 6),
        b[2],
        b[3],
        b[4],
        b[5],
    ]
}

/// Computes deterministic 802.11 MAC header length and frame flags for
/// CCMP Data and Management MPDUs (accounting for 4-address, QoS, and `+HTC`).
fn parse_hdr_meta(header: &[u8], allow_addr4_data: bool) -> Result<FrameHdrMeta, CcmpMpduError> {
    if header.len() < 24 {
        return Err(CcmpMpduError::InvalidHeader);
    }
    let frame_type = (header[0] & 0x0C) >> 2;
    if frame_type != 0 && frame_type != 2 {
        return Err(CcmpMpduError::UnsupportedFrame);
    }
    let addr4 = (header[1] & 0x03) == 0x03;
    if addr4 && (!allow_addr4_data || frame_type == 0) {
        return Err(CcmpMpduError::UnsupportedFrame);
    }
    let is_qos = frame_type == 2 && (header[0] & 0x80) != 0;
    let qc_offset = 24 + if addr4 { 6 } else { 0 };
    let has_htc = (is_qos || frame_type == 0) && (header[1] & 0x80) != 0;
    let hdr_len = qc_offset + if is_qos { 2 } else { 0 } + if has_htc { 4 } else { 0 };
    if header.len() < hdr_len {
        return Err(CcmpMpduError::InvalidHeader);
    }
    Ok(FrameHdrMeta {
        hdr_len,
        frame_type,
        addr4,
        is_qos,
        qc_offset,
    })
}

/// Constructs CCMP AAD and Nonce from an 802.11 header and 8-byte CCMP IV
/// header per IEEE 802.11-2016 Clause 12.5.3.3.3–12.5.3.3.4.
///
/// # Errors
///
/// Returns [`CcmError::InvalidHeader`] if `hdr` or `data` is shorter than the
/// required 802.11/CCMP header length, or [`CcmError::UnsupportedFrame`] for
/// Control/Extension frames or 4-address Management frames.
pub fn ccmp_aad_nonce(hdr: &[u8], data: &[u8]) -> Result<([u8; 30], usize, [u8; 13]), CcmError> {
    if data.len() < 8 {
        return Err(CcmError::InvalidHeader);
    }
    let meta = parse_hdr_meta(hdr, true).map_err(map_mpdu_to_ccm_error)?;
    let pn = ccmp_pn_from_iv(data);
    Ok(build_aad_and_nonce_from_meta(hdr, meta, pn))
}

/// Decrypts a CCMP-protected frame payload, always verifying the 8-byte MIC.
///
/// # Errors
///
/// Returns [`CcmError`] if the Protected/ExtIV flags are missing, the extracted
/// PN is zero, buffers are undersized, or MIC verification fails.
pub fn ccmp_decrypt_frame(
    tk: &[u8; 16],
    hdr: &[u8],
    data: &[u8],
    out: &mut [u8],
    espnow_pkt: bool,
) -> Result<usize, CcmError> {
    if data.len() < 16 {
        return Err(CcmError::BufferTooSmall);
    }
    if hdr.len() < 24 || (hdr[1] & 0x40) == 0 || (data[3] & 0x20) == 0 {
        return Err(CcmError::InvalidHeader);
    }
    let pn = ccmp_pn_from_iv(data);
    if pn == 0 || pn > MAX_CCMP_PN {
        return Err(CcmError::InvalidPacketNumber);
    }
    let mlen = data.len() - 16;
    if mlen > u16::MAX as usize {
        return Err(CcmError::InvalidInputLength);
    }
    if out.len() < mlen {
        return Err(CcmError::BufferTooSmall);
    }

    let (aad, aad_len, mut nonce) = ccmp_aad_nonce(hdr, data)?;
    if espnow_pkt {
        nonce[0] = 0;
    }

    aes_ccm_ad(
        tk,
        &nonce,
        8,
        &data[8..8 + mlen],
        &aad[..aad_len],
        &data[8 + mlen..16 + mlen],
        &mut out[..mlen],
    )?;

    Ok(mlen)
}

/// Alias for `ccmp_decrypt_frame`.
#[inline]
pub fn ccmp_decrypt(
    tk: &[u8; 16],
    hdr: &[u8],
    data: &[u8],
    out: &mut [u8],
    espnow_pkt: bool,
) -> Result<usize, CcmError> {
    ccmp_decrypt_frame(tk, hdr, data, out, espnow_pkt)
}

struct CcmpFrameParams {
    iv: [u8; 8],
    aad: [u8; 30],
    aad_len: usize,
    nonce: [u8; 13],
}

fn build_ccmp_frame_aad_nonce(
    hdr: &[u8],
    pn: &[u8; 6],
    keyid: u8,
) -> Result<CcmpFrameParams, CcmError> {
    if keyid > 3 {
        return Err(CcmError::InvalidKeyId);
    }
    let meta = parse_hdr_meta(hdr, true).map_err(map_mpdu_to_ccm_error)?;
    if meta.hdr_len != hdr.len() {
        return Err(CcmError::InvalidHeader);
    }
    let pn_val = u64::from_be_bytes([0, 0, pn[0], pn[1], pn[2], pn[3], pn[4], pn[5]]);
    let iv = ccmp_build_iv(pn_val, keyid);
    let (aad, aad_len, nonce) = build_aad_and_nonce_from_meta(hdr, meta, pn_val);
    Ok(CcmpFrameParams {
        iv,
        aad,
        aad_len,
        nonce,
    })
}

/// Encrypts an 802.11 frame in-place using CCMP and a pre-expanded [`Aes128Key`].
///
/// Validates all header, length, `keyid`, and non-zero `pn` invariants before
/// mutating `frame`.
///
/// # Errors
///
/// Returns [`CcmError`] if `keyid > 3`, `pn` is all-zero, header/buffer lengths
/// are invalid or overflow, or payload length exceeds `u16::MAX`.
pub fn ccmp_encrypt_frame_with_key(
    aes: &Aes128Key,
    frame: &mut [u8],
    len: usize,
    hdrlen: usize,
    pn: &[u8; 6],
    keyid: u8,
) -> Result<usize, CcmError> {
    if keyid > 3 {
        return Err(CcmError::InvalidKeyId);
    }
    if *pn == [0u8; 6] {
        return Err(CcmError::InvalidPacketNumber);
    }
    if hdrlen < 24 || len < hdrlen {
        return Err(CcmError::InvalidHeader);
    }
    let out_len = len.checked_add(16).ok_or(CcmError::BufferTooSmall)?;
    if frame.len() < out_len {
        return Err(CcmError::BufferTooSmall);
    }
    let plen = len - hdrlen;
    if plen > u16::MAX as usize {
        return Err(CcmError::InvalidInputLength);
    }

    let p = build_ccmp_frame_aad_nonce(&frame[..hdrlen], pn, keyid)?;
    let mut w = CcmWork::new(aes, &p.nonce, 8, plen, &p.aad[..p.aad_len], false);
    ccmp_encrypt_frame_body(&mut w, &mut frame[hdrlen..out_len], plen);

    // All plaintext consumed; set Protected bit, write CCMP header, append MIC.
    frame[1] |= 0x40;
    frame[hdrlen..hdrlen + 8].copy_from_slice(&p.iv);
    w.finish_tag(&mut frame[hdrlen + 8 + plen..hdrlen + 16 + plen]);
    Ok(out_len)
}

fn ccmp_encrypt_frame_body(w: &mut CcmWork, body: &mut [u8], plen: usize) {
    // Pipeline 2-lane CTR + CBC-MAC forward in place with a 16-byte deferred
    // write buffer so shifting ciphertext right by 8 bytes never clobbers unread
    // plaintext.
    let full_blocks = plen / 16;
    let rem_len = plen - full_blocks * 16;
    let mut pending_ct = [0u8; 16];
    let mut p_blk = [0u8; 16];
    let mut p_q = [0u32; 4];
    let mut st = [0u32; 8];

    if full_blocks > 0 {
        p_blk.copy_from_slice(&body[..16]);
        w.encrypt_full_block_inline(&p_blk, &mut pending_ct, &mut p_q, &mut st);
        for b in 1..MAX_CCM_BLOCKS {
            if b >= full_blocks {
                break;
            }
            let src_off = b * 16;
            p_blk.copy_from_slice(&body[src_off..src_off + 16]);
            let prev_dst = 8 + (b - 1) * 16;
            body[prev_dst..prev_dst + 16].copy_from_slice(&pending_ct);
            w.encrypt_full_block_inline(&p_blk, &mut pending_ct, &mut p_q, &mut st);
        }
    }
    if rem_len > 0 {
        let rem_src = full_blocks * 16;
        let mut rem_plain = [0u8; 16];
        rem_plain[..rem_len].copy_from_slice(&body[rem_src..rem_src + rem_len]);
        if full_blocks > 0 {
            let prev_dst = 8 + (full_blocks - 1) * 16;
            body[prev_dst..prev_dst + 16].copy_from_slice(&pending_ct);
        }
        let rem_dst = 8 + full_blocks * 16;
        w.encrypt_partial_block(&rem_plain[..rem_len], &mut body[rem_dst..rem_dst + rem_len]);
        zeroize_bytes(&mut rem_plain);
    } else if full_blocks > 0 {
        let last_dst = 8 + (full_blocks - 1) * 16;
        body[last_dst..last_dst + 16].copy_from_slice(&pending_ct);
    }
    zeroize_u32s(&mut p_q);
    zeroize_u32s(&mut st);
    zeroize_bytes(&mut p_blk);
    zeroize_bytes(&mut pending_ct);
}

/// Encrypts an 802.11 frame in-place using CCMP.
///
/// Validates all header, length, `keyid`, and non-zero `pn` invariants before
/// mutating `frame`.
///
/// # Errors
///
/// Returns [`CcmError`] if `keyid > 3`, `pn` is all-zero, header/buffer lengths
/// are invalid or overflow, or payload length exceeds `u16::MAX`.
pub fn ccmp_encrypt_frame(
    tk: &[u8; 16],
    frame: &mut [u8],
    len: usize,
    hdrlen: usize,
    pn: &[u8; 6],
    keyid: u8,
) -> Result<usize, CcmError> {
    let aes = Aes128Key::new(tk);
    ccmp_encrypt_frame_with_key(&aes, frame, len, hdrlen, pn, keyid)
}

/// Alias for `ccmp_encrypt_frame`.
#[inline]
pub fn ccmp_encrypt(
    tk: &[u8; 16],
    frame: &mut [u8],
    len: usize,
    hdrlen: usize,
    pn: &[u8; 6],
    keyid: u8,
) -> Result<usize, CcmError> {
    ccmp_encrypt_frame(tk, frame, len, hdrlen, pn, keyid)
}

/// Errors that can occur during IEEE 802.11i CCMP MPDU encryption and
/// decryption.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CcmpMpduError {
    /// Provided output buffer is too small to hold the result.
    BufferTooSmall,
    /// 802.11 MAC header or CCMP parameter is malformed or invalid.
    InvalidHeader,
    /// Frame format is unsupported (e.g., 4-address WDS or Control/Extension).
    UnsupportedFrame,
    /// Protected Frame flag (bit 14) is missing on an encrypted MPDU.
    EncryptedFlagMissing,
    /// CCMP-128 Message Integrity Code (MIC) verification failed.
    MicMismatch,
    /// Packet Number is zero or exceeds the 48-bit CCMP range.
    InvalidPacketNumber,
    /// Key ID exceeds the 2-bit IEEE 802.11 range (`0..=3`).
    InvalidKeyId,
    /// Payload or AAD length exceeds RFC 3610 `L = 2` bounds.
    InvalidInputLength,
}

impl core::fmt::Display for CcmpMpduError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BufferTooSmall => write!(f, "buffer too small"),
            Self::InvalidHeader => write!(f, "invalid 802.11 header"),
            Self::UnsupportedFrame => write!(f, "unsupported frame format"),
            Self::EncryptedFlagMissing => write!(f, "encrypted flag missing"),
            Self::MicMismatch => write!(f, "CCMP MIC authentication failed"),
            Self::InvalidPacketNumber => write!(f, "invalid CCMP packet number"),
            Self::InvalidKeyId => write!(f, "invalid CCMP key ID"),
            Self::InvalidInputLength => write!(f, "CCMP payload or AAD length out of bounds"),
        }
    }
}

fn map_ccm_error(err: CcmError) -> CcmpMpduError {
    match err {
        CcmError::BufferTooSmall => CcmpMpduError::BufferTooSmall,
        CcmError::InvalidInputLength | CcmError::CounterOverflow => {
            CcmpMpduError::InvalidInputLength
        }
        CcmError::InvalidHeader | CcmError::InvalidTagLength | CcmError::InvalidRc4Param => {
            CcmpMpduError::InvalidHeader
        }
        CcmError::InvalidPacketNumber => CcmpMpduError::InvalidPacketNumber,
        CcmError::InvalidKeyId => CcmpMpduError::InvalidKeyId,
        CcmError::UnsupportedFrame => CcmpMpduError::UnsupportedFrame,
        CcmError::AuthFailed => CcmpMpduError::MicMismatch,
    }
}

/// Constructs a 13-byte CCMP-128 Nonce per IEEE 802.11i / RFC 3610.
///
/// Nonce layout (13 bytes):
/// `[Priority (1 byte), Transmitter Address A2 (6 bytes), Packet Number PN (6
/// bytes BE)]`.
#[must_use]
pub fn ccmp_build_nonce(ta: &[u8; 6], pn: u64, priority: u8) -> [u8; 13] {
    [
        priority,
        ta[0],
        ta[1],
        ta[2],
        ta[3],
        ta[4],
        ta[5],
        ((pn >> 40) & 0xff) as u8,
        ((pn >> 32) & 0xff) as u8,
        ((pn >> 24) & 0xff) as u8,
        ((pn >> 16) & 0xff) as u8,
        ((pn >> 8) & 0xff) as u8,
        (pn & 0xff) as u8,
    ]
}

/// Constructs the Additional Authentication Data (AAD) for CCMP-128 per
/// IEEE 802.11-2016 Clause 12.5.3.3.3 from pre-validated header metadata.
fn build_aad_from_meta(header: &[u8], meta: FrameHdrMeta, out: &mut [u8; 30]) -> usize {
    let is_data = meta.frame_type == 2;

    // Mask Subtype bits 4..6 (0x70) only on Data frames; keep on Mgmt frames.
    out[0] = if is_data { header[0] & 0x8F } else { header[0] };
    // Mask +HTC/Order on QoS Data; clear Retry/PwrMgt/MoreData, set Protected.
    out[1] = if meta.is_qos {
        (header[1] & 0x47) | 0x40
    } else {
        (header[1] & 0xC7) | 0x40
    };
    out[2..20].copy_from_slice(&header[4..22]);
    out[20] = header[22] & 0x0F;
    out[21] = 0x00;

    let mut pos = 22;
    if meta.addr4 {
        out[pos..pos + 6].copy_from_slice(&header[24..30]);
        pos += 6;
    }
    if meta.is_qos {
        out[pos] = header[meta.qc_offset] & 0x0F;
        out[pos + 1] = 0x00;
        pos += 2;
    }
    out[pos..].fill(0);
    pos
}

/// Builds both CCMP AAD and Nonce from pre-validated 802.11 header metadata
/// and a 48-bit packet number.
fn build_aad_and_nonce_from_meta(
    header: &[u8],
    meta: FrameHdrMeta,
    pn: u64,
) -> ([u8; 30], usize, [u8; 13]) {
    let mut aad = [0u8; 30];
    let aad_len = build_aad_from_meta(header, meta, &mut aad);
    let priority = if meta.is_qos {
        header[meta.qc_offset] & 0x0F
    } else if meta.frame_type == 0 {
        0x10
    } else {
        0
    };
    let ta = [
        header[10], header[11], header[12], header[13], header[14], header[15],
    ];
    let nonce = ccmp_build_nonce(&ta, pn, priority);
    (aad, aad_len, nonce)
}

/// Constructs the Additional Authentication Data (AAD) for CCMP-128 per
/// IEEE 802.11-2016 Clause 12.5.3.3.3.
///
/// # Errors
///
/// Returns [`CcmpMpduError::InvalidHeader`] if `header` is shorter than the
/// required 802.11 header length (24 B base, +2 B QoS, +4 B `+HTC`).
/// Returns [`CcmpMpduError::UnsupportedFrame`] if the frame is a 4-address
/// frame (`ToDS == 1` and `FromDS == 1`) or a Control/Extension frame.
pub fn ccmp_build_aad(header: &[u8], out: &mut [u8; 30]) -> Result<usize, CcmpMpduError> {
    let meta = parse_hdr_meta(header, false)?;
    Ok(build_aad_from_meta(header, meta, out))
}

fn ccmp_encrypt_mpdu_parts_with_key(
    aes: &Aes128Key,
    key_id: u8,
    pn: u64,
    hdr: &[u8],
    plain_parts: [&[u8]; 2],
    out_mpdu: &mut [u8],
) -> Result<usize, CcmpMpduError> {
    if key_id > 3 {
        return Err(CcmpMpduError::InvalidKeyId);
    }
    if pn == 0 || pn > MAX_CCMP_PN {
        return Err(CcmpMpduError::InvalidPacketNumber);
    }
    let plain_len = plain_parts[0]
        .len()
        .checked_add(plain_parts[1].len())
        .ok_or(CcmpMpduError::InvalidInputLength)?;
    if plain_len > u16::MAX as usize {
        return Err(CcmpMpduError::InvalidInputLength);
    }
    let meta = parse_hdr_meta(hdr, false)?;
    let hdr_len = meta.hdr_len;

    let total_len = hdr_len
        .checked_add(8)
        .and_then(|v| v.checked_add(plain_len))
        .and_then(|v| v.checked_add(8))
        .ok_or(CcmpMpduError::BufferTooSmall)?;

    if out_mpdu.len() < total_len {
        return Err(CcmpMpduError::BufferTooSmall);
    }

    out_mpdu[..hdr_len].copy_from_slice(&hdr[..hdr_len]);
    out_mpdu[1] |= 0x40;

    let iv = ccmp_build_iv(pn, key_id);
    out_mpdu[hdr_len..hdr_len + 8].copy_from_slice(&iv);

    let (aad, aad_len, nonce) = build_aad_and_nonce_from_meta(&out_mpdu[..hdr_len], meta, pn);

    let payload_start = hdr_len + 8;
    let (crypt_out, tag_out) = out_mpdu[payload_start..total_len].split_at_mut(plain_len);

    aes_ccm_ae_split_with_key(
        aes,
        &nonce,
        8,
        plain_parts,
        &aad[..aad_len],
        crypt_out,
        tag_out,
    )
    .map_err(map_ccm_error)?;

    Ok(total_len)
}

fn ccmp_encrypt_mpdu_parts(
    tk: &[u8; 16],
    key_id: u8,
    pn: u64,
    hdr: &[u8],
    plain_parts: [&[u8]; 2],
    out_mpdu: &mut [u8],
) -> Result<usize, CcmpMpduError> {
    let aes = Aes128Key::new(tk);
    ccmp_encrypt_mpdu_parts_with_key(&aes, key_id, pn, hdr, plain_parts, out_mpdu)
}

/// Encrypts an 802.11 MPDU payload using CCMP-128 and constructs the output
/// MPDU.
///
/// Output format:
/// `[MAC Header (24/26/28/30 B) | CCMP Header (8 B) | Ciphertext | MIC (8 B)]`.
///
/// # Errors
///
/// Returns [`CcmpMpduError::InvalidKeyId`] if `key_id > 3`.
/// Returns [`CcmpMpduError::InvalidPacketNumber`] if `pn` is 0 or `> 2^48 - 1`.
/// Returns [`CcmpMpduError::InvalidHeader`] if `mac_header` is too short.
/// Returns [`CcmpMpduError::UnsupportedFrame`] for WDS/Control/Extension.
/// Returns [`CcmpMpduError::InvalidInputLength`] if plaintext exceeds `65535`.
/// Returns [`CcmpMpduError::BufferTooSmall`] if `out_mpdu` is too small.
pub fn ccmp_encrypt_mpdu(
    tk: &[u8; 16],
    key_id: u8,
    pn: u64,
    mac_header: &[u8],
    plaintext: &[u8],
    out_mpdu: &mut [u8],
) -> Result<usize, CcmpMpduError> {
    ccmp_encrypt_mpdu_parts(tk, key_id, pn, mac_header, [plaintext, &[]], out_mpdu)
}

/// Encrypts an 802.11 MPDU whose plaintext is split across an 8-byte LLC/SNAP
/// header and frame payload without allocating or zeroizing an intermediate
/// plaintext buffer.
///
/// Output format:
/// `[MAC Header (24/26/28/30 B) | CCMP Header (8 B) | Ciphertext | MIC (8 B)]`.
///
/// # Errors
///
/// Returns [`CcmpMpduError::InvalidKeyId`] if `key_id > 3`.
/// Returns [`CcmpMpduError::InvalidPacketNumber`] if `pn` is 0 or `> 2^48 - 1`.
/// Returns [`CcmpMpduError::InvalidHeader`] if `hdr` is too short.
/// Returns [`CcmpMpduError::UnsupportedFrame`] for WDS/Control/Extension.
/// Returns [`CcmpMpduError::InvalidInputLength`] if `8 + payload.len()` exceeds
/// `65535`.
/// Returns [`CcmpMpduError::BufferTooSmall`] if `out_mpdu` is too small.
pub fn ccmp_encrypt_mpdu_split(
    tk: &[u8; 16],
    key_id: u8,
    pn: u64,
    hdr: &[u8],
    llc_snap: &[u8; 8],
    payload: &[u8],
    out_mpdu: &mut [u8],
) -> Result<usize, CcmpMpduError> {
    ccmp_encrypt_mpdu_parts(tk, key_id, pn, hdr, [llc_snap, payload], out_mpdu)
}

/// Encrypts a split 802.11 MPDU using a pre-expanded [`Aes128Key`].
///
/// # Errors
///
/// Same error conditions as [`ccmp_encrypt_mpdu_split`].
pub fn ccmp_encrypt_mpdu_split_with_key(
    aes: &Aes128Key,
    key_id: u8,
    pn: u64,
    hdr: &[u8],
    llc_snap: &[u8; 8],
    payload: &[u8],
    out_mpdu: &mut [u8],
) -> Result<usize, CcmpMpduError> {
    ccmp_encrypt_mpdu_parts_with_key(aes, key_id, pn, hdr, [llc_snap, payload], out_mpdu)
}

/// Decrypts a CCMP-128 protected MPDU and extracts plaintext, Key ID, and
/// Packet Number.
///
/// # Errors
///
/// Returns [`CcmpMpduError::BufferTooSmall`] if `mpdu` is shorter than header +
/// overhead or `out_plaintext` is too small.
/// Returns [`CcmpMpduError::InvalidHeader`] if `ExtIV` bit (bit 5) in CCMP
/// header is not set or the MAC header is truncated.
/// Returns [`CcmpMpduError::UnsupportedFrame`] if frame is 4-address WDS or
/// Control/Extension format.
/// Returns [`CcmpMpduError::EncryptedFlagMissing`] if Protected Frame flag
/// (bit 14) is not set.
/// Returns [`CcmpMpduError::InvalidPacketNumber`] if extracted PN is zero.
/// Returns [`CcmpMpduError::InvalidInputLength`] if payload exceeds `u16::MAX`.
/// Returns [`CcmpMpduError::MicMismatch`] if CCMP-128 MIC check fails.
/// Decrypts a CCMP-128 protected MPDU using a pre-expanded [`Aes128Key`].
///
/// # Errors
///
/// Same error conditions as [`ccmp_decrypt_mpdu`].
pub fn ccmp_decrypt_mpdu_with_key(
    aes: &Aes128Key,
    mpdu: &[u8],
    out_plaintext: &mut [u8],
) -> Result<(usize, u8, u64), CcmpMpduError> {
    if mpdu.len() < 24 {
        return Err(CcmpMpduError::BufferTooSmall);
    }
    let meta = parse_hdr_meta(mpdu, false)?;
    let hdr_len = meta.hdr_len;

    let min_len = hdr_len
        .checked_add(16)
        .ok_or(CcmpMpduError::BufferTooSmall)?;
    if mpdu.len() < min_len {
        return Err(CcmpMpduError::BufferTooSmall);
    }
    if (mpdu[1] & 0x40) == 0 {
        return Err(CcmpMpduError::EncryptedFlagMissing);
    }
    if (mpdu[hdr_len + 3] & 0x20) == 0 {
        return Err(CcmpMpduError::InvalidHeader);
    }

    let key_id = (mpdu[hdr_len + 3] >> 6) & 0x03;
    let pn = ccmp_pn_from_iv(&mpdu[hdr_len..hdr_len + 8]);
    if pn == 0 || pn > MAX_CCMP_PN {
        return Err(CcmpMpduError::InvalidPacketNumber);
    }

    let pt_len = mpdu.len() - min_len;
    if pt_len > u16::MAX as usize {
        return Err(CcmpMpduError::InvalidInputLength);
    }
    if out_plaintext.len() < pt_len {
        return Err(CcmpMpduError::BufferTooSmall);
    }

    let (aad, aad_len, nonce) = build_aad_and_nonce_from_meta(&mpdu[..hdr_len], meta, pn);

    let ciphertext = &mpdu[hdr_len + 8..hdr_len + 8 + pt_len];
    let mic = &mpdu[hdr_len + 8 + pt_len..hdr_len + 16 + pt_len];

    aes_ccm_ad_with_key(
        aes,
        &nonce,
        8,
        ciphertext,
        &aad[..aad_len],
        mic,
        &mut out_plaintext[..pt_len],
    )
    .map_err(map_ccm_error)?;

    Ok((pt_len, key_id, pn))
}

pub fn ccmp_decrypt_mpdu(
    tk: &[u8; 16],
    mpdu: &[u8],
    out_plaintext: &mut [u8],
) -> Result<(usize, u8, u64), CcmpMpduError> {
    let aes = Aes128Key::new(tk);
    ccmp_decrypt_mpdu_with_key(&aes, mpdu, out_plaintext)
}

/// Checked RC4 stream cipher with initial byte skip (RFC 4345 / WPA1 v1).
///
/// # Errors
///
/// Returns [`CcmError::InvalidRc4Param`] if `key` is empty, `key.len() > 256`,
/// or `skip` is outside `256..=4096`.
pub fn rc4_skip_checked(key: &[u8], skip: usize, data: &mut [u8]) -> Result<(), CcmError> {
    if key.is_empty() || key.len() > 256 || !(256..=4096).contains(&skip) {
        return Err(CcmError::InvalidRc4Param);
    }
    let mut s = [0u8; 256];
    for (i, v) in s.iter_mut().enumerate() {
        *v = i as u8;
    }
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }

    let mut i = 0u8;
    j = 0;
    for _ in 0..skip {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[i as usize]);
        s.swap(i as usize, j as usize);
    }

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

/// RC4 stream cipher with initial byte skip (RFC 4345 / legacy WPA1 v1).
///
/// Fails closed by volatile-zeroizing `data` if `key` or `skip` fails
/// [`rc4_skip_checked`] bounds validation.
pub fn rc4_skip(key: &[u8], skip: usize, data: &mut [u8]) {
    if rc4_skip_checked(key, skip, data).is_err() {
        zeroize_bytes(data);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc3610_vector_1() {
        let key = [
            0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd,
            0xce, 0xcf,
        ];
        let nonce = [
            0x00, 0x00, 0x00, 0x03, 0x02, 0x01, 0x00, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5,
        ];
        let aad = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
        let plain = [
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
            0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let expected_cipher = [
            0x58, 0x8c, 0x97, 0x9a, 0x61, 0xc6, 0x63, 0xd2, 0xf0, 0x66, 0xd0, 0xc2, 0xc0, 0xf9,
            0x89, 0x80, 0x6d, 0x5f, 0x6b, 0x61, 0xda, 0xc3, 0x84, 0xe0,
        ];
        let expected_tag = [0x0f, 0xe2, 0xa5, 0x21, 0xc4, 0xf8, 0xf9, 0x43];

        let mut crypt_out = [0u8; 24];
        let mut tag_out = [0u8; 8];
        aes_ccm_ae(&key, &nonce, 8, &plain, &aad, &mut crypt_out, &mut tag_out)
            .expect("aes_ccm_ae vector 1 failed");
        assert_eq!(crypt_out, expected_cipher);
        assert_eq!(tag_out, expected_tag);

        let mut plain_out = [0u8; 24];
        aes_ccm_ad(&key, &nonce, 8, &crypt_out, &aad, &tag_out, &mut plain_out)
            .expect("aes_ccm_ad vector 1 failed");
        assert_eq!(plain_out, plain);
    }

    #[test]
    fn test_ccmp_encrypt_decrypt_roundtrip() {
        let tk = [0x42u8; 16];
        let pn = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
        let mut frame_buf = [0u8; 64];
        // Minimal 24-byte 802.11 Data frame header
        frame_buf[0] = 0x08; // Data
        frame_buf[1] = 0x00;
        frame_buf[4..10].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]); // Addr1
        frame_buf[10..16].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]); // Addr2
        frame_buf[16..22].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]); // Addr3
        frame_buf[22..24].copy_from_slice(&[0x00, 0x00]); // Seq

        let payload = b"Hello IEEE 802.11i CCMP!";
        let hdrlen = 24;
        let plen = payload.len();
        frame_buf[hdrlen..hdrlen + plen].copy_from_slice(payload);
        let unenc_len = hdrlen + plen;

        let total_enc = ccmp_encrypt_frame(&tk, &mut frame_buf, unenc_len, hdrlen, &pn, 0)
            .expect("ccmp_encrypt_frame roundtrip failed");
        assert_eq!(total_enc, unenc_len + 16);

        let mut decrypted = [0u8; 32];
        let dlen = ccmp_decrypt_frame(
            &tk,
            &frame_buf[..hdrlen],
            &frame_buf[hdrlen..total_enc],
            &mut decrypted,
            false,
        )
        .expect("ccmp_decrypt_frame roundtrip failed");
        assert_eq!(dlen, plen);
        assert_eq!(&decrypted[..dlen], payload);
    }

    #[test]
    fn test_espnow_roundtrip_and_zero_tag_rejection() {
        let key = [0x55u8; 16];
        let nonce = [0x11u8; 13];
        let plain = b"espnow packet body";
        let mut crypt = [0u8; 18];
        let mut empty_tag = [0u8; 0];

        // M-006 / C2-001: m_len_tag == 0 MUST be rejected per RFC 3610.
        assert_eq!(
            aes_ccm_ae(&key, &nonce, 0, plain, &[], &mut crypt, &mut empty_tag),
            Err(CcmError::InvalidTagLength)
        );
        let mut decrypted = [0u8; 18];
        assert_eq!(
            aes_ccm_ad(&key, &nonce, 0, &crypt, &[], &empty_tag, &mut decrypted),
            Err(CcmError::InvalidTagLength)
        );

        // Authenticated 8-byte MIC ESP-NOW roundtrip via `ccmp_decrypt_frame`.
        let mut hdr = [0u8; 24];
        hdr[0] = 0xD0; // Management Action frame
        hdr[1] = 0x40; // Protected
        hdr[4..10].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        hdr[10..16].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        hdr[16..22].copy_from_slice(&[0xff; 6]);
        let mut data = [0u8; 8 + 18 + 8];
        data[0] = 0x01; // PN0 = 1
        data[3] = 0x20; // ExtIV = 1
        let (aad, aad_len, mut espnow_nonce) = ccmp_aad_nonce(&hdr, &data[..8]).expect("aad_nonce");
        espnow_nonce[0] = 0; // ESP-NOW nonce flags = 0
        let (ct_out, tag_out) = data[8..].split_at_mut(plain.len());
        aes_ccm_ae(
            &key,
            &espnow_nonce,
            8,
            plain,
            &aad[..aad_len],
            ct_out,
            tag_out,
        )
        .expect("espnow authenticated encrypt");

        let dlen = ccmp_decrypt_frame(&key, &hdr, &data, &mut decrypted, true)
            .expect("espnow authenticated decrypt");
        assert_eq!(dlen, plain.len());
        assert_eq!(&decrypted[..dlen], plain);

        // Tampering with MIC MUST fail even for espnow_pkt == true, and scrub output.
        data[8 + plain.len()] ^= 0x01;
        assert_eq!(
            ccmp_decrypt_frame(&key, &hdr, &data, &mut decrypted, true),
            Err(CcmError::AuthFailed)
        );
        assert_eq!(decrypted, [0u8; 18]);
    }

    #[test]
    fn test_rc4_skip() {
        let key = b"KeyMaterialForWPA1";
        let mut data = *b"Plaintext";
        assert!(rc4_skip_checked(key, 256, &mut data).is_ok());
        assert_ne!(&data, b"Plaintext");
        rc4_skip(key, 256, &mut data);
        assert_eq!(&data, b"Plaintext");

        // Bounds enforcement (C2-036)
        assert_eq!(
            rc4_skip_checked(&[], 256, &mut data),
            Err(CcmError::InvalidRc4Param)
        );
        assert_eq!(
            rc4_skip_checked(&[0u8; 257], 256, &mut data),
            Err(CcmError::InvalidRc4Param)
        );
        assert_eq!(
            rc4_skip_checked(key, 0, &mut data),
            Err(CcmError::InvalidRc4Param)
        );
        assert_eq!(
            rc4_skip_checked(key, 4097, &mut data),
            Err(CcmError::InvalidRc4Param)
        );

        // Fail-closed scrubbing on invalid parameters via legacy rc4_skip
        let mut secret = *b"Sensitive";
        rc4_skip(&[], 256, &mut secret);
        assert_eq!(secret, [0u8; 9]);
    }

    #[test]
    fn test_ccmp_pn_keyid_overflow_and_pre_mutation_validation() {
        let tk = [0x42u8; 16];
        let mut hdr = [0u8; 24];
        hdr[0] = 0x08; // Data
        hdr[4..10].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
        hdr[10..16].copy_from_slice(&[7, 8, 9, 10, 11, 12]);
        hdr[16..22].copy_from_slice(&[13, 14, 15, 16, 17, 18]);
        let mut mpdu_buf = [0u8; 64];

        // PN == 0 and PN > 48-bit MUST be rejected (M-011 / C2-006)
        assert_eq!(
            ccmp_encrypt_mpdu(&tk, 0, 0, &hdr, b"abc", &mut mpdu_buf),
            Err(CcmpMpduError::InvalidPacketNumber)
        );
        assert_eq!(
            ccmp_encrypt_mpdu(&tk, 0, 1u64 << 48, &hdr, b"abc", &mut mpdu_buf),
            Err(CcmpMpduError::InvalidPacketNumber)
        );
        // key_id > 3 MUST be rejected (C2-055)
        assert_eq!(
            ccmp_encrypt_mpdu(&tk, 4, 1, &hdr, b"abc", &mut mpdu_buf),
            Err(CcmpMpduError::InvalidKeyId)
        );

        // `ccmp_encrypt_frame`: overflow, PN=0, key_id>3, no mutation on error.
        let mut frame = [0u8; 64];
        frame[0] = 0x88; // QoS Data requires 26-byte header
        frame[1] = 0x00;
        frame[24..28].copy_from_slice(b"ABCD");
        let snapshot = frame;
        assert_eq!(
            ccmp_encrypt_frame(&tk, &mut frame, 28, 24, &[0, 0, 0, 0, 0, 1], 0),
            Err(CcmError::InvalidHeader)
        );
        assert_eq!(frame, snapshot, "frame must not be mutated on error");
        assert_eq!(
            ccmp_encrypt_frame(&tk, &mut frame, usize::MAX, 24, &[0, 0, 0, 0, 0, 1], 0),
            Err(CcmError::BufferTooSmall)
        );
        assert_eq!(
            ccmp_encrypt_frame(&tk, &mut frame, 28, 24, &[0; 6], 0),
            Err(CcmError::InvalidPacketNumber)
        );
        assert_eq!(
            ccmp_encrypt_frame(&tk, &mut frame, 28, 24, &[0, 0, 0, 0, 0, 1], 4),
            Err(CcmError::InvalidKeyId)
        );
    }

    #[test]
    fn test_ccmp_mgmt_aad_nonce_and_qos_htc_roundtrip() {
        let tk = [0x99u8; 16];
        // Management Deauthentication frame (Type=0, Subtype=0xC -> 0xC0)
        let mut mgmt_hdr = [0u8; 24];
        mgmt_hdr[0] = 0xC0;
        mgmt_hdr[1] = 0x00;
        mgmt_hdr[4..10].copy_from_slice(&[0xaa; 6]);
        mgmt_hdr[10..16].copy_from_slice(&[0xbb; 6]);
        mgmt_hdr[16..22].copy_from_slice(&[0xcc; 6]);
        let mut aad = [0u8; 30];
        let aad_len = ccmp_build_aad(&mgmt_hdr, &mut aad).expect("mgmt aad");
        assert_eq!(aad_len, 22);
        // Subtype bits 0x70 MUST NOT be masked on Management frames (M-054)
        assert_eq!(aad[0], 0xC0);

        let mut mpdu = [0u8; 64];
        let mlen =
            ccmp_encrypt_mpdu(&tk, 0, 7, &mgmt_hdr, b"deauth", &mut mpdu).expect("encrypt mgmt");
        // Verify nonce flag 0x10 by comparing against `ccmp_decrypt_frame`.
        let mut dec = [0u8; 16];
        let dlen = ccmp_decrypt_frame(&tk, &mpdu[..24], &mpdu[24..mlen], &mut dec, false)
            .expect("decrypt mgmt via frame API");
        assert_eq!(&dec[..dlen], b"deauth");
        // Changing management subtype in FC MUST fail MIC check
        let mut forged = mpdu;
        forged[0] = 0xA0; // Disassociation instead of Deauth
        assert_eq!(
            ccmp_decrypt_mpdu(&tk, &forged[..mlen], &mut dec),
            Err(CcmpMpduError::MicMismatch)
        );

        // QoS + HTC (30-byte header: 24 + 2 QoS + 4 HTC)
        let mut htc_hdr = [0u8; 30];
        htc_hdr[0] = 0x88; // QoS Data
        htc_hdr[1] = 0x81; // ToDS=1, +HTC/Order=1
        htc_hdr[4..10].copy_from_slice(&[0x11; 6]);
        htc_hdr[10..16].copy_from_slice(&[0x22; 6]);
        htc_hdr[16..22].copy_from_slice(&[0x33; 6]);
        htc_hdr[24] = 0x03; // TID 3
        htc_hdr[26..30].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]); // HT Control
        let aad_len_htc = ccmp_build_aad(&htc_hdr, &mut aad).expect("qos+htc aad");
        assert_eq!(aad_len_htc, 24);
        assert_eq!(aad[1] & 0x80, 0, "Order/+HTC bit must be masked in QoS AAD");

        let mut htc_mpdu = [0u8; 96];
        let hlen = ccmp_encrypt_mpdu(&tk, 0, 9, &htc_hdr, b"qos+htc", &mut htc_mpdu)
            .expect("encrypt qos+htc");
        assert_eq!(hlen, 30 + 8 + 7 + 8);
        let (pt_len, kid, pn) =
            ccmp_decrypt_mpdu(&tk, &htc_mpdu[..hlen], &mut dec).expect("decrypt qos+htc");
        assert_eq!((pt_len, kid, pn), (7, 0, 9));
        assert_eq!(&dec[..pt_len], b"qos+htc");

        // Control frame (Type=1) MUST be rejected
        let mut ctrl_hdr = [0u8; 24];
        ctrl_hdr[0] = 0xD4; // ACK (Type=1)
        assert_eq!(
            ccmp_build_aad(&ctrl_hdr, &mut aad),
            Err(CcmpMpduError::UnsupportedFrame)
        );
    }

    #[test]
    fn test_ccm_length_bounds_enforced() {
        let key = [0x11u8; 16];
        let nonce = [0x22u8; 13];
        let big_aad = [0u8; 0xFF00];
        let mut ct = [0u8; 4];
        let mut tag = [0u8; 8];
        assert_eq!(
            aes_ccm_ae(&key, &nonce, 8, b"test", &big_aad, &mut ct, &mut tag),
            Err(CcmError::InvalidInputLength)
        );
        assert_eq!(
            aes_ccm_ad(&key, &nonce, 8, b"test", &big_aad, &tag, &mut ct),
            Err(CcmError::InvalidInputLength)
        );
    }

    #[test]
    fn test_ccmp_mpdu_non_qos_roundtrip() {
        let tk = [0x5au8; 16];
        let key_id = 1;
        let pn = 0x1234_5678_9abc_u64;
        let mut header = [0u8; 24];
        header[0] = 0x08; // Data
        header[1] = 0x00;
        header[4..10].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
        header[10..16].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        header[16..22].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02]);
        header[22..24].copy_from_slice(&[0x34, 0x12]); // Fragment + Seq

        let payload = b"CCMP MPDU Non-QoS Test Payload";
        let mut mpdu_buf = [0u8; 128];
        let mpdu_len = ccmp_encrypt_mpdu(&tk, key_id, pn, &header, payload, &mut mpdu_buf)
            .expect("encrypt non-qos");
        assert_eq!(mpdu_len, 24 + 8 + payload.len() + 8);
        assert_ne!(mpdu_buf[1] & 0x40, 0);

        let mut out_pt = [0u8; 64];
        let (pt_len, rx_kid, rx_pn) =
            ccmp_decrypt_mpdu(&tk, &mpdu_buf[..mpdu_len], &mut out_pt).expect("decrypt non-qos");
        assert_eq!(pt_len, payload.len());
        assert_eq!(rx_kid, key_id);
        assert_eq!(rx_pn, pn);
        assert_eq!(&out_pt[..pt_len], payload);
    }

    #[test]
    fn test_ccmp_mpdu_qos_roundtrip() {
        let tk = [0x7bu8; 16];
        let key_id = 2;
        let pn = 42u64;
        let mut header = [0u8; 26];
        header[0] = 0x88; // QoS Data
        header[1] = 0x01; // ToDS=1
        header[4..10].copy_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        header[10..16].copy_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
        header[16..22].copy_from_slice(&[0xcc, 0xdd, 0xee, 0x00, 0x11, 0x22]);
        header[22..24].copy_from_slice(&[0x00, 0x00]);
        header[24] = 0x05; // TID 5
        header[25] = 0x00;

        let payload = b"QoS Voice Frame Payload";
        let mut mpdu_buf = [0u8; 128];
        let mpdu_len = ccmp_encrypt_mpdu(&tk, key_id, pn, &header, payload, &mut mpdu_buf)
            .expect("encrypt qos");
        assert_eq!(mpdu_len, 26 + 8 + payload.len() + 8);

        let mut out_pt = [0u8; 64];
        let (pt_len, rx_kid, rx_pn) =
            ccmp_decrypt_mpdu(&tk, &mpdu_buf[..mpdu_len], &mut out_pt).expect("decrypt qos");
        assert_eq!(pt_len, payload.len());
        assert_eq!(rx_kid, key_id);
        assert_eq!(rx_pn, pn);
        assert_eq!(&out_pt[..pt_len], payload);
    }

    #[test]
    fn test_ccmp_mpdu_tampered_ciphertext_rejection() {
        let tk = [0x33u8; 16];
        let mut header = [0u8; 24];
        header[0] = 0x08;
        header[4..10].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
        header[10..16].copy_from_slice(&[7, 8, 9, 10, 11, 12]);
        header[16..22].copy_from_slice(&[13, 14, 15, 16, 17, 18]);
        let payload = b"Tamper Resistance Test";
        let mut mpdu_buf = [0u8; 128];
        let mpdu_len =
            ccmp_encrypt_mpdu(&tk, 0, 1, &header, payload, &mut mpdu_buf).expect("encrypt");

        // Tamper payload byte
        mpdu_buf[24 + 8] ^= 0x01;
        let mut out_pt = [0u8; 64];
        let res = ccmp_decrypt_mpdu(&tk, &mpdu_buf[..mpdu_len], &mut out_pt);
        assert_eq!(res, Err(CcmpMpduError::MicMismatch));
    }

    #[test]
    fn test_ccmp_mpdu_tampered_aad_rejection() {
        let tk = [0x33u8; 16];
        let mut header = [0u8; 24];
        header[0] = 0x08;
        header[4..10].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
        header[10..16].copy_from_slice(&[7, 8, 9, 10, 11, 12]);
        header[16..22].copy_from_slice(&[13, 14, 15, 16, 17, 18]);
        let payload = b"AAD Tamper Test";
        let mut mpdu_buf = [0u8; 128];
        let mpdu_len =
            ccmp_encrypt_mpdu(&tk, 0, 1, &header, payload, &mut mpdu_buf).expect("encrypt");

        // Tamper A2 (Transmitter Address) in MAC header
        let mut tampered_a2 = mpdu_buf;
        tampered_a2[10] ^= 0x01;
        let mut out_pt = [0u8; 64];
        assert_eq!(
            ccmp_decrypt_mpdu(&tk, &tampered_a2[..mpdu_len], &mut out_pt),
            Err(CcmpMpduError::MicMismatch)
        );

        // Tamper SeqCtrl in MAC header
        let mut tampered_seq = mpdu_buf;
        tampered_seq[22] ^= 0x01;
        assert_eq!(
            ccmp_decrypt_mpdu(&tk, &tampered_seq[..mpdu_len], &mut out_pt),
            Err(CcmpMpduError::MicMismatch)
        );
    }

    #[test]
    fn test_ccmp_mpdu_missing_protected_or_extiv_rejection() {
        let tk = [0x33u8; 16];
        let mut header = [0u8; 24];
        header[0] = 0x08;
        header[4..10].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
        header[10..16].copy_from_slice(&[7, 8, 9, 10, 11, 12]);
        header[16..22].copy_from_slice(&[13, 14, 15, 16, 17, 18]);
        let payload = b"Header Flag Validation";
        let mut mpdu_buf = [0u8; 128];
        let mpdu_len =
            ccmp_encrypt_mpdu(&tk, 0, 1, &header, payload, &mut mpdu_buf).expect("encrypt");

        // Clear Protected bit
        let mut no_prot = mpdu_buf;
        no_prot[1] &= !0x40;
        let mut out_pt = [0u8; 64];
        assert_eq!(
            ccmp_decrypt_mpdu(&tk, &no_prot[..mpdu_len], &mut out_pt),
            Err(CcmpMpduError::EncryptedFlagMissing)
        );

        // Clear ExtIV bit (bit 5 of byte 3 of CCMP header)
        let mut no_extiv = mpdu_buf;
        no_extiv[24 + 3] &= !0x20;
        assert_eq!(
            ccmp_decrypt_mpdu(&tk, &no_extiv[..mpdu_len], &mut out_pt),
            Err(CcmpMpduError::InvalidHeader)
        );
    }

    #[test]
    fn test_ccmp_mpdu_unsupported_wds_frame() {
        let tk = [0x33u8; 16];
        let mut header = [0u8; 24];
        header[0] = 0x08;
        header[1] = 0x03; // ToDS=1 and FromDS=1
        let payload = b"WDS";
        let mut mpdu_buf = [0u8; 64];
        assert_eq!(
            ccmp_encrypt_mpdu(&tk, 0, 1, &header, payload, &mut mpdu_buf),
            Err(CcmpMpduError::UnsupportedFrame)
        );
    }

    #[test]
    fn test_ccmp_encrypt_mpdu_split_matches_encrypt_frame_all_boundaries() {
        let tk = [
            0x13, 0x24, 0x35, 0x46, 0x57, 0x68, 0x79, 0x8a, 0x9b, 0xac, 0xbd, 0xce, 0xdf, 0xe0,
            0xf1, 0x02,
        ];
        let llc_snap: [u8; 8] = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00];

        let mut qos_hdr = [0u8; 26];
        qos_hdr[0] = 0x88; // QoS Data
        qos_hdr[1] = 0x01; // ToDS=1 (unprotected before encrypt)
        qos_hdr[4..10].copy_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        qos_hdr[10..16].copy_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
        qos_hdr[16..22].copy_from_slice(&[0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02]);
        qos_hdr[22..24].copy_from_slice(&[0x50, 0x04]);
        qos_hdr[24] = 0x06; // TID 6

        let mut non_qos_hdr = [0u8; 24];
        non_qos_hdr[0] = 0x08; // Data
        non_qos_hdr[1] = 0x41; // ToDS=1, Protected already set
        non_qos_hdr[4..10].copy_from_slice(&[0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]);
        non_qos_hdr[10..16].copy_from_slice(&[0xde, 0xf0, 0x11, 0x22, 0x33, 0x44]);
        non_qos_hdr[16..22].copy_from_slice(&[0x55, 0x66, 0x77, 0x88, 0x99, 0xaa]);
        non_qos_hdr[22..24].copy_from_slice(&[0x01, 0x00]);

        let mut htc_hdr = [0u8; 30];
        htc_hdr[0] = 0x88; // QoS Data
        htc_hdr[1] = 0x81; // ToDS=1, +HTC/Order=1
        htc_hdr[4..10].copy_from_slice(&[0x21, 0x43, 0x65, 0x87, 0xa9, 0xcb]);
        htc_hdr[10..16].copy_from_slice(&[0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a]);
        htc_hdr[16..22].copy_from_slice(&[0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54]);
        htc_hdr[22..24].copy_from_slice(&[0x70, 0x22]);
        htc_hdr[24] = 0x03; // TID 3
        htc_hdr[26..30].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);

        #[cfg(not(miri))]
        let full_lens: &[usize] = &[0, 1, 7, 8, 9, 15, 16, 17, 32, 64, 1500];
        #[cfg(not(miri))]
        let cases: [(&[u8], u8, u64, &[usize]); 3] = [
            (&qos_hdr, 0, 1, full_lens),
            (&non_qos_hdr, 2, 0x0102_0304_0506, full_lens),
            (&htc_hdr, 3, MAX_CCMP_PN, full_lens),
        ];
        // Miri interprets pure-Rust AES-128 ~1000x slower than native; cover all
        // header variants and AES block/unaligned boundaries quickly under Miri
        // while keeping full 1500 B MTU multi-header sweeps on normal host builds.
        #[cfg(miri)]
        let cases: [(&[u8], u8, u64, &[usize]); 3] = [
            (&qos_hdr, 0, 1, &[0, 1, 15, 16, 64]),
            (&non_qos_hdr, 2, 0x0102_0304_0506, &[9]),
            (&htc_hdr, 3, MAX_CCMP_PN, &[17]),
        ];

        let max_plen = cases
            .iter()
            .flat_map(|c| c.3.iter().copied())
            .max()
            .unwrap_or(0);
        let mut payload_storage = vec![0u8; max_plen];
        for (idx, byte) in payload_storage.iter_mut().enumerate() {
            *byte = ((idx * 73) ^ (idx >> 3) ^ 0x5a) as u8;
        }

        let mut split_mpdu = vec![0u8; 30 + 8 + 8 + max_plen + 8];
        let mut frame_buf = vec![0u8; 30 + 8 + 8 + max_plen + 8];
        let mut plain_contig = vec![0u8; 8 + max_plen];
        let mut contig_mpdu = vec![0u8; 30 + 8 + 8 + max_plen + 8];
        let mut decrypted = vec![0u8; 8 + max_plen];

        for &(hdr, key_id, pn, payload_lens) in &cases {
            let hdr_len = hdr.len();
            let pn_be = pn.to_be_bytes();
            let pn_bytes: [u8; 6] = [pn_be[2], pn_be[3], pn_be[4], pn_be[5], pn_be[6], pn_be[7]];

            for &plen in payload_lens {
                let payload = &payload_storage[..plen];
                let expected_total = hdr_len + 8 + 8 + plen + 8;

                split_mpdu.fill(0xAA);
                let split_len = ccmp_encrypt_mpdu_split(
                    &tk,
                    key_id,
                    pn,
                    hdr,
                    &llc_snap,
                    payload,
                    &mut split_mpdu[..expected_total],
                )
                .expect("ccmp_encrypt_mpdu_split failed");
                assert_eq!(split_len, expected_total);

                // Reference 1: in-place `ccmp_encrypt_frame`
                frame_buf.fill(0x55);
                frame_buf[..hdr_len].copy_from_slice(hdr);
                frame_buf[hdr_len..hdr_len + 8].copy_from_slice(&llc_snap);
                frame_buf[hdr_len + 8..hdr_len + 8 + plen].copy_from_slice(payload);
                let unenc_len = hdr_len + 8 + plen;
                let frame_len =
                    ccmp_encrypt_frame(&tk, &mut frame_buf, unenc_len, hdr_len, &pn_bytes, key_id)
                        .expect("ccmp_encrypt_frame failed");
                assert_eq!(frame_len, expected_total);
                assert_eq!(
                    &split_mpdu[..split_len],
                    &frame_buf[..frame_len],
                    "split vs frame mismatch at hdr_len={hdr_len}, plen={plen}"
                );

                // Reference 2: contiguous `ccmp_encrypt_mpdu`
                plain_contig[..8].copy_from_slice(&llc_snap);
                plain_contig[8..8 + plen].copy_from_slice(payload);
                contig_mpdu.fill(0x33);
                let contig_len = ccmp_encrypt_mpdu(
                    &tk,
                    key_id,
                    pn,
                    hdr,
                    &plain_contig[..8 + plen],
                    &mut contig_mpdu[..expected_total],
                )
                .expect("ccmp_encrypt_mpdu failed");
                assert_eq!(contig_len, expected_total);
                assert_eq!(&split_mpdu[..split_len], &contig_mpdu[..contig_len]);

                // Roundtrip decrypt verification
                let (dec_len, rx_kid, rx_pn) =
                    ccmp_decrypt_mpdu(&tk, &split_mpdu[..split_len], &mut decrypted)
                        .expect("ccmp_decrypt_mpdu failed");
                assert_eq!(dec_len, 8 + plen);
                assert_eq!(rx_kid, key_id);
                assert_eq!(rx_pn, pn);
                assert_eq!(&decrypted[..8], &llc_snap);
                assert_eq!(&decrypted[8..8 + plen], payload);
            }
        }
    }

    #[test]
    fn test_ccmp_encrypt_mpdu_split_errors_and_no_mutation() {
        let tk = [0x42u8; 16];
        let llc_snap = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x08, 0x06];
        let payload = b"arp-payload-15B";

        let mut qos_hdr = [0u8; 26];
        qos_hdr[0] = 0x88; // QoS Data
        qos_hdr[1] = 0x01; // ToDS=1
        qos_hdr[4..10].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
        qos_hdr[10..16].copy_from_slice(&[7, 8, 9, 10, 11, 12]);
        qos_hdr[16..22].copy_from_slice(&[13, 14, 15, 16, 17, 18]);

        let exact_len = 26 + 8 + 8 + payload.len() + 8;
        let mut out = vec![0xA5u8; exact_len];
        let sentinel = out.clone();

        // Invalid key_id
        assert_eq!(
            ccmp_encrypt_mpdu_split(&tk, 4, 1, &qos_hdr, &llc_snap, payload, &mut out),
            Err(CcmpMpduError::InvalidKeyId)
        );
        assert_eq!(out, sentinel);

        // Invalid PN (0 and >= 2^48)
        assert_eq!(
            ccmp_encrypt_mpdu_split(&tk, 0, 0, &qos_hdr, &llc_snap, payload, &mut out),
            Err(CcmpMpduError::InvalidPacketNumber)
        );
        assert_eq!(
            ccmp_encrypt_mpdu_split(&tk, 0, 1u64 << 48, &qos_hdr, &llc_snap, payload, &mut out),
            Err(CcmpMpduError::InvalidPacketNumber)
        );
        assert_eq!(out, sentinel);

        // Truncated MAC header (base < 24, QoS < 26, QoS+HTC < 30)
        assert_eq!(
            ccmp_encrypt_mpdu_split(&tk, 0, 1, &qos_hdr[..23], &llc_snap, payload, &mut out),
            Err(CcmpMpduError::InvalidHeader)
        );
        assert_eq!(
            ccmp_encrypt_mpdu_split(&tk, 0, 1, &qos_hdr[..24], &llc_snap, payload, &mut out),
            Err(CcmpMpduError::InvalidHeader)
        );
        let mut htc_trunc = qos_hdr;
        htc_trunc[1] |= 0x80;
        assert_eq!(
            ccmp_encrypt_mpdu_split(&tk, 0, 1, &htc_trunc, &llc_snap, payload, &mut out),
            Err(CcmpMpduError::InvalidHeader)
        );
        assert_eq!(out, sentinel);

        // Unsupported frames: Control (Type=1) and 4-address WDS
        let mut ctrl_hdr = [0u8; 24];
        ctrl_hdr[0] = 0xD4;
        assert_eq!(
            ccmp_encrypt_mpdu_split(&tk, 0, 1, &ctrl_hdr, &llc_snap, payload, &mut out),
            Err(CcmpMpduError::UnsupportedFrame)
        );
        let mut wds_hdr = qos_hdr;
        wds_hdr[1] = 0x03;
        assert_eq!(
            ccmp_encrypt_mpdu_split(&tk, 0, 1, &wds_hdr, &llc_snap, payload, &mut out),
            Err(CcmpMpduError::UnsupportedFrame)
        );
        assert_eq!(out, sentinel);

        // Plaintext length exceeding u16::MAX once 8-byte LLC/SNAP is added
        let oversized_payload = vec![0u8; (u16::MAX as usize) - 7];
        assert_eq!(
            ccmp_encrypt_mpdu_split(&tk, 0, 1, &qos_hdr, &llc_snap, &oversized_payload, &mut out),
            Err(CcmpMpduError::InvalidInputLength)
        );
        assert_eq!(out, sentinel);

        // Buffer too small (off by 1 byte, and empty output)
        assert_eq!(
            ccmp_encrypt_mpdu_split(
                &tk,
                0,
                1,
                &qos_hdr,
                &llc_snap,
                payload,
                &mut out[..exact_len - 1]
            ),
            Err(CcmpMpduError::BufferTooSmall)
        );
        assert_eq!(
            ccmp_encrypt_mpdu_split(&tk, 0, 1, &qos_hdr, &llc_snap, payload, &mut []),
            Err(CcmpMpduError::BufferTooSmall)
        );
        assert_eq!(out, sentinel);
    }

    #[test]
    fn test_ccmp_mpdu_ieee_annex_j_vector() {
        // IEEE P802.11i / IEEE 802.11-2016 Annex J CCMP Test Vector 1
        let tk: [u8; 16] = [
            0xc9, 0x7c, 0x1f, 0x67, 0xce, 0x37, 0x11, 0x85, 0x51, 0x4a, 0x8a, 0x19, 0xf2, 0xbd,
            0xd5, 0x2f,
        ];
        let pn: u64 = 0xb503_9776_e70c;
        let key_id: u8 = 0;

        let mac_header: [u8; 24] = [
            0x08, 0x48, 0xc3, 0x2c, 0x0f, 0xd2, 0xe1, 0x28, 0xa5, 0x7c, 0x50, 0x30, 0xf1, 0x84,
            0x44, 0x08, 0xab, 0xae, 0xa5, 0xb8, 0xfc, 0xba, 0x80, 0x33,
        ];
        let expected_aad: [u8; 22] = [
            0x08, 0x40, 0x0f, 0xd2, 0xe1, 0x28, 0xa5, 0x7c, 0x50, 0x30, 0xf1, 0x84, 0x44, 0x08,
            0xab, 0xae, 0xa5, 0xb8, 0xfc, 0xba, 0x00, 0x00,
        ];
        let expected_nonce: [u8; 13] = [
            0x00, 0x50, 0x30, 0xf1, 0x84, 0x44, 0x08, 0xb5, 0x03, 0x97, 0x76, 0xe7, 0x0c,
        ];
        let plaintext: [u8; 20] = [
            0xf8, 0xba, 0x1a, 0x55, 0xd0, 0x2f, 0x85, 0xae, 0x96, 0x7b, 0xb6, 0x2f, 0xb6, 0xcd,
            0xa8, 0xeb, 0x7e, 0x78, 0xa0, 0x50,
        ];
        let expected_mpdu: [u8; 60] = [
            // 24B MAC Header
            0x08, 0x48, 0xc3, 0x2c, 0x0f, 0xd2, 0xe1, 0x28, 0xa5, 0x7c, 0x50, 0x30, 0xf1, 0x84,
            0x44, 0x08, 0xab, 0xae, 0xa5, 0xb8, 0xfc, 0xba, 0x80, 0x33,
            // 8B CCMP Header
            0x0c, 0xe7, 0x00, 0x20, 0x76, 0x97, 0x03, 0xb5, // 20B Ciphertext
            0xf3, 0xd0, 0xa2, 0xfe, 0x9a, 0x3d, 0xbf, 0x23, 0x42, 0xa6, 0x43, 0xe4, 0x32, 0x46,
            0xe8, 0x0c, 0x3c, 0x04, 0xd0, 0x19, // 8B MIC
            0x78, 0x45, 0xce, 0x0b, 0x16, 0xf9, 0x76, 0x23,
        ];

        let mut aad = [0u8; 30];
        let aad_len = ccmp_build_aad(&mac_header, &mut aad).expect("annex J aad");
        assert_eq!(aad_len, expected_aad.len());
        assert_eq!(&aad[..aad_len], &expected_aad);

        let ta: [u8; 6] = [0x50, 0x30, 0xf1, 0x84, 0x44, 0x08];
        assert_eq!(ccmp_build_nonce(&ta, pn, 0), expected_nonce);

        let mut out_mpdu = [0u8; 60];
        let enc_len = ccmp_encrypt_mpdu(&tk, key_id, pn, &mac_header, &plaintext, &mut out_mpdu)
            .expect("annex J encrypt");
        assert_eq!(enc_len, expected_mpdu.len());
        assert_eq!(out_mpdu, expected_mpdu);

        let llc_snap: [u8; 8] = plaintext[..8].try_into().expect("8B prefix");
        let mut split_mpdu = [0u8; 60];
        let split_len = ccmp_encrypt_mpdu_split(
            &tk,
            key_id,
            pn,
            &mac_header,
            &llc_snap,
            &plaintext[8..],
            &mut split_mpdu,
        )
        .expect("annex J split encrypt");
        assert_eq!(split_len, expected_mpdu.len());
        assert_eq!(split_mpdu, expected_mpdu);

        let mut dec_plain = [0u8; 20];
        let (dec_len, rx_key_id, rx_pn) =
            ccmp_decrypt_mpdu(&tk, &expected_mpdu, &mut dec_plain).expect("annex J decrypt");
        assert_eq!(dec_len, plaintext.len());
        assert_eq!(rx_key_id, key_id);
        assert_eq!(rx_pn, pn);
        assert_eq!(dec_plain, plaintext);
    }

    #[test]
    fn test_ccmp_mpdu_ieee_80211_annex_j6_vector() {
        // Published IEEE 802.11-2016 Annex J.6.4 / IEEE 802.11i-2004 Annex H.3.2
        // CCMP-128 MPDU test vector (must run under Miri).
        let tk: [u8; 16] = [
            0xc9, 0x7c, 0x1f, 0x67, 0xce, 0x37, 0x11, 0x85, 0x51, 0x4a, 0x8a, 0x19, 0xf2, 0xbd,
            0xd5, 0x2f,
        ];
        let pn: u64 = 0xb503_9776_e70c;
        let pn_be: [u8; 6] = [0xb5, 0x03, 0x97, 0x76, 0xe7, 0x0c];
        let key_id: u8 = 0;

        let expected_mac_hdr: [u8; 24] = [
            0x08, 0x48, 0xc3, 0x2c, 0x0f, 0xd2, 0xe1, 0x28, 0xa5, 0x7c, 0x50, 0x30, 0xf1, 0x84,
            0x44, 0x08, 0xab, 0xae, 0xa5, 0xb8, 0xfc, 0xba, 0x80, 0x33,
        ];
        let expected_ccmp_iv: [u8; 8] = [0x0c, 0xe7, 0x00, 0x20, 0x76, 0x97, 0x03, 0xb5];
        let expected_aad: [u8; 22] = [
            0x08, 0x40, 0x0f, 0xd2, 0xe1, 0x28, 0xa5, 0x7c, 0x50, 0x30, 0xf1, 0x84, 0x44, 0x08,
            0xab, 0xae, 0xa5, 0xb8, 0xfc, 0xba, 0x00, 0x00,
        ];
        let expected_nonce: [u8; 13] = [
            0x00, 0x50, 0x30, 0xf1, 0x84, 0x44, 0x08, 0xb5, 0x03, 0x97, 0x76, 0xe7, 0x0c,
        ];
        let plaintext: [u8; 20] = [
            0xf8, 0xba, 0x1a, 0x55, 0xd0, 0x2f, 0x85, 0xae, 0x96, 0x7b, 0xb6, 0x2f, 0xb6, 0xcd,
            0xa8, 0xeb, 0x7e, 0x78, 0xa0, 0x50,
        ];
        let expected_ciphertext: [u8; 20] = [
            0xf3, 0xd0, 0xa2, 0xfe, 0x9a, 0x3d, 0xbf, 0x23, 0x42, 0xa6, 0x43, 0xe4, 0x32, 0x46,
            0xe8, 0x0c, 0x3c, 0x04, 0xd0, 0x19,
        ];
        let expected_mic: [u8; 8] = [0x78, 0x45, 0xce, 0x0b, 0x16, 0xf9, 0x76, 0x23];

        // Canonical AAD/Nonce/IV helpers must agree byte-for-byte with Annex J.6.
        assert_eq!(ccmp_build_iv(pn, key_id), expected_ccmp_iv);
        let (aad, aad_len, nonce) =
            ccmp_aad_nonce(&expected_mac_hdr, &expected_ccmp_iv).expect("annex J.6 aad_nonce");
        assert_eq!(aad_len, expected_aad.len());
        assert_eq!(&aad[..aad_len], &expected_aad);
        assert_eq!(nonce, expected_nonce);

        // Encrypt from an unprotected input MAC header (Protected bit cleared)
        // via `ccmp_encrypt_mpdu` and verify every segment byte-for-byte.
        let mut unprot_hdr = expected_mac_hdr;
        unprot_hdr[1] &= !0x40;
        let mut out_mpdu = [0u8; 60];
        let enc_len = ccmp_encrypt_mpdu(&tk, key_id, pn, &unprot_hdr, &plaintext, &mut out_mpdu)
            .expect("annex J.6 ccmp_encrypt_mpdu");
        assert_eq!(enc_len, 60);
        assert_eq!(&out_mpdu[0..24], &expected_mac_hdr);
        assert_eq!(&out_mpdu[24..32], &expected_ccmp_iv);
        assert_eq!(&out_mpdu[32..52], &expected_ciphertext);
        assert_eq!(&out_mpdu[52..60], &expected_mic);

        // Verify in-place `ccmp_encrypt_frame` produces the exact same 60-byte MPDU.
        let mut in_place = [0u8; 60];
        in_place[0..24].copy_from_slice(&unprot_hdr);
        in_place[24..44].copy_from_slice(&plaintext);
        let frame_enc_len = ccmp_encrypt_frame(&tk, &mut in_place, 44, 24, &pn_be, key_id)
            .expect("annex J.6 ccmp_encrypt_frame");
        assert_eq!(frame_enc_len, 60);
        assert_eq!(in_place, out_mpdu);

        // Verify `ccmp_decrypt_mpdu` recovers exact plaintext, Key ID, and PN.
        let mut dec_mpdu = [0u8; 20];
        let (dec_len, rx_key_id, rx_pn) =
            ccmp_decrypt_mpdu(&tk, &out_mpdu, &mut dec_mpdu).expect("annex J.6 ccmp_decrypt_mpdu");
        assert_eq!(dec_len, plaintext.len());
        assert_eq!(rx_key_id, key_id);
        assert_eq!(rx_pn, pn);
        assert_eq!(dec_mpdu, plaintext);

        // Verify `ccmp_decrypt_frame` recovers the exact same plaintext from
        // split MAC header + `[CCMP IV | ciphertext | MIC]`.
        let mut dec_frame = [0u8; 20];
        let frame_dec_len = ccmp_decrypt_frame(
            &tk,
            &out_mpdu[0..24],
            &out_mpdu[24..60],
            &mut dec_frame,
            false,
        )
        .expect("annex J.6 ccmp_decrypt_frame");
        assert_eq!(frame_dec_len, plaintext.len());
        assert_eq!(dec_frame, plaintext);
    }

    #[test]
    fn test_ccmp_encrypt_frame_rejects_mismatched_hdrlen() {
        let tk = [0x11u8; 16];
        let mut frame = [0u8; 64];
        // Non-QoS Data frame has a 24-byte MAC header.
        frame[0] = 0x08;
        frame[1] = 0x01;
        // Supplying hdrlen = 26 (> parsed 24) must be rejected.
        assert_eq!(
            ccmp_encrypt_frame(&tk, &mut frame, 32, 26, &[0, 0, 0, 0, 0, 1], 0),
            Err(CcmError::InvalidHeader)
        );
    }
}
