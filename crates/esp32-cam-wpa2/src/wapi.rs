//! Pure-Rust `#![no_std]` WAPI (GB 15629.11): SMS4 block cipher, WPI-SMS4, and WAI (`0x88B4`).

use crate::crypto::hash::{ct_eq, hmac_sha256_vector, sha256_vector, zeroize_bytes, zeroize_u32s};

/// WAI EtherType (`0x88B4`).
pub const WAI_ETHERTYPE: [u8; 2] = [0x88, 0xB4];

/// WAPI WIE (WAPI Information Element) ID.
pub const IE_WAPI: u8 = 68;

/// Errors returned by WAPI / SMS4 / WAI operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WapiError {
    BufferTooSmall,
    InvalidFrame,
    InvalidLength,
    MicMismatch,
    InvalidState,
    UnsupportedSubtype,
}

const SMS4_FK: [u32; 4] = [0xA3B1_BAC6, 0x56AA_3350, 0x677D_9197, 0xB270_22DC];

#[inline]
fn sm4_bitslice_4(bytes: [u8; 4]) -> [u8; 8] {
    let mut bp = [0u8; 8];
    for (i, &byte) in bytes.iter().enumerate() {
        for (bit, plane) in bp.iter_mut().enumerate() {
            *plane |= ((byte >> bit) & 1) << i;
        }
    }
    bp
}

#[inline]
fn sm4_unbitslice_4(bp: &[u8; 8]) -> [u8; 4] {
    let mut out = [0u8; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        let mut v = 0u8;
        for (bit, &plane) in bp.iter().enumerate() {
            v |= ((plane >> i) & 1) << bit;
        }
        *slot = v;
    }
    out
}

/// Constant-time bitsliced affine transform for SM4 S-box (GB/T 32907-2016).
///
/// Maps each byte `x` via `x ^ rol(x,1) ^ rol(x,3) ^ rol(x,6) ^ rol(x,7) ^ 0xD3`.
#[inline]
fn sm4_affine_bs(b: [u8; 8]) -> [u8; 8] {
    [
        b[0] ^ b[1] ^ b[2] ^ b[5] ^ b[7] ^ 0x0F,
        b[1] ^ b[2] ^ b[3] ^ b[6] ^ b[0] ^ 0x0F,
        b[2] ^ b[3] ^ b[4] ^ b[7] ^ b[1],
        b[3] ^ b[4] ^ b[5] ^ b[0] ^ b[2],
        b[4] ^ b[5] ^ b[6] ^ b[1] ^ b[3] ^ 0x0F,
        b[5] ^ b[6] ^ b[7] ^ b[2] ^ b[4],
        b[6] ^ b[7] ^ b[0] ^ b[3] ^ b[5] ^ 0x0F,
        b[7] ^ b[0] ^ b[1] ^ b[4] ^ b[6] ^ 0x0F,
    ]
}

/// Constant-time bitsliced GF(2^8) multiplication modulo `x^8 + x^7 + x^6 + x^5 + x^4 + x^2 + 1` (`0x1F5`).
#[inline]
fn sm4_gf256_mul_bs(a: [u8; 8], b: [u8; 8]) -> [u8; 8] {
    let mut p = [0u8; 8];
    let mut cur = a;
    for bi in b {
        for k in 0..8 {
            p[k] ^= cur[k] & bi;
        }
        let hi = cur[7];
        cur = [
            hi,
            cur[0],
            cur[1] ^ hi,
            cur[2],
            cur[3] ^ hi,
            cur[4] ^ hi,
            cur[5] ^ hi,
            cur[6] ^ hi,
        ];
    }
    p
}

/// Constant-time bitsliced GF(2^8) inversion `x^254` modulo `0x1F5`.
#[inline]
fn sm4_gf256_inv_bs(x: [u8; 8]) -> [u8; 8] {
    let x2 = sm4_gf256_mul_bs(x, x);
    let x3 = sm4_gf256_mul_bs(x2, x);
    let x6 = sm4_gf256_mul_bs(x3, x3);
    let x12 = sm4_gf256_mul_bs(x6, x6);
    let x14 = sm4_gf256_mul_bs(x12, x2);
    let x15 = sm4_gf256_mul_bs(x12, x3);
    let x30 = sm4_gf256_mul_bs(x15, x15);
    let x60 = sm4_gf256_mul_bs(x30, x30);
    let x120 = sm4_gf256_mul_bs(x60, x60);
    let x240 = sm4_gf256_mul_bs(x120, x120);
    sm4_gf256_mul_bs(x240, x14)
}

#[inline]
fn tau(a: u32) -> u32 {
    let bp = sm4_bitslice_4(a.to_be_bytes());
    let s1 = sm4_affine_bs(bp);
    let inv = sm4_gf256_inv_bs(s1);
    let out = sm4_affine_bs(inv);
    u32::from_be_bytes(sm4_unbitslice_4(&out))
}

#[inline]
fn l_linear(b: u32) -> u32 {
    b ^ b.rotate_left(2) ^ b.rotate_left(10) ^ b.rotate_left(18) ^ b.rotate_left(24)
}

#[inline]
fn l_key(b: u32) -> u32 {
    b ^ b.rotate_left(13) ^ b.rotate_left(23)
}

#[inline]
fn ck_word(i: usize) -> u32 {
    let mut b = [0u8; 4];
    for (j, slot) in b.iter_mut().enumerate() {
        *slot = (((i * 4 + j) * 7) & 0xFF) as u8;
    }
    u32::from_be_bytes(b)
}

/// Expanded 32-round key schedule for the SMS4 128-bit block cipher.
#[derive(Clone)]
pub struct Sms4Key {
    rk: [u32; 32],
}

impl Sms4Key {
    /// Expands a 128-bit key into 32 round keys.
    pub fn new(key: &[u8; 16]) -> Self {
        let mut k = [0u32; 4];
        for i in 0..4 {
            let off = i * 4;
            k[i] = u32::from_be_bytes([key[off], key[off + 1], key[off + 2], key[off + 3]])
                ^ SMS4_FK[i];
        }
        let mut rk = [0u32; 32];
        for (i, rk_slot) in rk.iter_mut().enumerate() {
            let t = k[1] ^ k[2] ^ k[3] ^ ck_word(i);
            let next = k[0] ^ l_key(tau(t));
            *rk_slot = next;
            k[0] = k[1];
            k[1] = k[2];
            k[2] = k[3];
            k[3] = next;
        }
        zeroize_u32s(&mut k);
        Self { rk }
    }

    /// Encrypts a single 16-byte block.
    pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        self.crypt_block(block, false)
    }

    /// Decrypts a single 16-byte block.
    pub fn decrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        self.crypt_block(block, true)
    }

    fn crypt_block(&self, block: &[u8; 16], reverse: bool) -> [u8; 16] {
        let mut x = [
            u32::from_be_bytes([block[0], block[1], block[2], block[3]]),
            u32::from_be_bytes([block[4], block[5], block[6], block[7]]),
            u32::from_be_bytes([block[8], block[9], block[10], block[11]]),
            u32::from_be_bytes([block[12], block[13], block[14], block[15]]),
        ];
        for i in 0..32 {
            let rk_i = if reverse { self.rk[31 - i] } else { self.rk[i] };
            let t = x[1] ^ x[2] ^ x[3] ^ rk_i;
            let next = x[0] ^ l_linear(tau(t));
            x[0] = x[1];
            x[1] = x[2];
            x[2] = x[3];
            x[3] = next;
        }
        let mut out = [0u8; 16];
        for i in 0..4 {
            out[i * 4..(i + 1) * 4].copy_from_slice(&x[3 - i].to_be_bytes());
        }
        out
    }
}

impl Drop for Sms4Key {
    fn drop(&mut self) {
        zeroize_u32s(&mut self.rk);
    }
}

/// Computes a 16-byte SMS4 CBC-MAC over a 16-byte `(aad.len(), data.len())` header block,
/// `aad` (padded to 16B), and `data` (padded to 16B).
pub fn sms4_cbc_mac(mic_key: &[u8; 16], aad: &[u8], data: &[u8]) -> [u8; 16] {
    let key = Sms4Key::new(mic_key);
    let mut mac = [0u8; 16];

    let mut len_blk = [0u8; 16];
    len_blk[..8].copy_from_slice(&(aad.len() as u64).to_be_bytes());
    len_blk[8..].copy_from_slice(&(data.len() as u64).to_be_bytes());
    for i in 0..16 {
        mac[i] ^= len_blk[i];
    }
    mac = key.encrypt_block(&mac);

    let mut feed_padded = |bytes: &[u8]| {
        let mut offset = 0;
        while offset < bytes.len() {
            let mut blk = [0u8; 16];
            let take = (bytes.len() - offset).min(16);
            blk[..take].copy_from_slice(&bytes[offset..offset + take]);
            for i in 0..16 {
                mac[i] ^= blk[i];
            }
            mac = key.encrypt_block(&mac);
            offset += take;
        }
    };

    feed_padded(aad);
    feed_padded(data);
    mac
}

/// Applies SMS4-OFB keystream starting from `iv` in-place on `buf`.
pub fn sms4_ofb_crypt(enc_key: &[u8; 16], iv: &[u8; 16], buf: &mut [u8]) {
    let key = Sms4Key::new(enc_key);
    let mut state = *iv;
    let mut offset = 0;
    while offset < buf.len() {
        state = key.encrypt_block(&state);
        let take = (buf.len() - offset).min(16);
        for i in 0..take {
            buf[offset + i] ^= state[i];
        }
        offset += take;
    }
}

/// Encapsulates a plaintext MPDU body using WPI-SMS4 (OFB + CBC-MAC).
/// Output format: `[key_idx, 0x00, PN(16), encrypted(plaintext || mic(16))]`.
pub fn wpi_sms4_encrypt(
    enc_key: &[u8; 16],
    mic_key: &[u8; 16],
    key_idx: u8,
    pn: &[u8; 16],
    aad: &[u8],
    plaintext: &[u8],
    out: &mut [u8],
) -> Result<usize, WapiError> {
    let total = 18usize
        .checked_add(plaintext.len())
        .and_then(|n| n.checked_add(16))
        .ok_or(WapiError::BufferTooSmall)?;
    if out.len() < total {
        return Err(WapiError::BufferTooSmall);
    }

    let mic = sms4_cbc_mac(mic_key, aad, plaintext);
    out[0] = key_idx & 0x01;
    out[1] = 0x00;
    out[2..18].copy_from_slice(pn);
    out[18..18 + plaintext.len()].copy_from_slice(plaintext);
    out[18 + plaintext.len()..total].copy_from_slice(&mic);
    sms4_ofb_crypt(enc_key, pn, &mut out[18..total]);
    Ok(total)
}

/// Decapsulates a WPI-SMS4 protected MPDU payload.
/// Returns `(key_idx, pn, plaintext_len)`.
pub fn wpi_sms4_decrypt(
    enc_key: &[u8; 16],
    mic_key: &[u8; 16],
    frame: &[u8],
    aad: &[u8],
    out: &mut [u8],
) -> Result<(u8, [u8; 16], usize), WapiError> {
    if frame.len() < 18 + 16 {
        return Err(WapiError::InvalidLength);
    }
    let key_idx = frame[0] & 0x01;
    let mut pn = [0u8; 16];
    pn.copy_from_slice(&frame[2..18]);

    let body_len = frame.len() - 18;
    let plain_len = body_len - 16;
    if out.len() < body_len {
        return Err(WapiError::BufferTooSmall);
    }
    out[..body_len].copy_from_slice(&frame[18..]);
    sms4_ofb_crypt(enc_key, &pn, &mut out[..body_len]);

    let expected_mic = sms4_cbc_mac(mic_key, aad, &out[..plain_len]);
    if !ct_eq(&out[plain_len..body_len], &expected_mic) {
        zeroize_bytes(&mut out[..body_len]);
        return Err(WapiError::MicMismatch);
    }
    Ok((key_idx, pn, plain_len))
}

/// WAI packet subtypes (GB 15629.11 §8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WaiSubtype {
    PreAuthStart = 1,
    StaKeyRequest = 2,
    AuthActive = 3,
    AccessAuthReq = 4,
    AccessAuthResp = 5,
    CertAuthReq = 6,
    CertAuthResp = 7,
    UnicastKeyNegReq = 8,
    UnicastKeyNegResp = 9,
    UnicastKeyNegConfirm = 10,
    MulticastKeyNotif = 11,
    MulticastKeyResp = 12,
}

impl WaiSubtype {
    pub fn from_u8(v: u8) -> Result<Self, WapiError> {
        match v {
            1 => Ok(Self::PreAuthStart),
            2 => Ok(Self::StaKeyRequest),
            3 => Ok(Self::AuthActive),
            4 => Ok(Self::AccessAuthReq),
            5 => Ok(Self::AccessAuthResp),
            6 => Ok(Self::CertAuthReq),
            7 => Ok(Self::CertAuthResp),
            8 => Ok(Self::UnicastKeyNegReq),
            9 => Ok(Self::UnicastKeyNegResp),
            10 => Ok(Self::UnicastKeyNegConfirm),
            11 => Ok(Self::MulticastKeyNotif),
            12 => Ok(Self::MulticastKeyResp),
            _ => Err(WapiError::UnsupportedSubtype),
        }
    }
}

/// Parsed WAI header (12 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaiHeader {
    pub version: u16,
    pub pkt_type: u8,
    pub subtype: WaiSubtype,
    pub reserved: u16,
    pub length: u16,
    pub pkt_seq: u16,
    pub frag_seq: u8,
    pub flags: u8,
}

/// Parses a WAI packet into its header and body slice.
pub fn parse_wai_packet(data: &[u8]) -> Result<(WaiHeader, &[u8]), WapiError> {
    if data.len() < 12 {
        return Err(WapiError::InvalidLength);
    }
    let version = u16::from_be_bytes([data[0], data[1]]);
    let pkt_type = data[2];
    if version != 1 || pkt_type != 1 {
        return Err(WapiError::InvalidFrame);
    }
    let subtype = WaiSubtype::from_u8(data[3])?;
    let reserved = u16::from_be_bytes([data[4], data[5]]);
    let length = u16::from_be_bytes([data[6], data[7]]);
    let pkt_seq = u16::from_be_bytes([data[8], data[9]]);
    let frag_seq = data[10];
    let flags = data[11];
    let total = usize::from(length);
    if total < 12 || data.len() < total {
        return Err(WapiError::InvalidLength);
    }
    Ok((
        WaiHeader {
            version,
            pkt_type,
            subtype,
            reserved,
            length,
            pkt_seq,
            frag_seq,
            flags,
        },
        &data[12..total],
    ))
}

/// Builds a WAI packet with the 12-byte header and `body`.
pub fn build_wai_packet(
    subtype: WaiSubtype,
    pkt_seq: u16,
    body: &[u8],
    out: &mut [u8],
) -> Result<usize, WapiError> {
    let total = 12usize
        .checked_add(body.len())
        .ok_or(WapiError::BufferTooSmall)?;
    if total > usize::from(u16::MAX) || out.len() < total {
        return Err(WapiError::BufferTooSmall);
    }
    out[0..2].copy_from_slice(&1u16.to_be_bytes());
    out[2] = 1;
    out[3] = subtype as u8;
    out[4..6].copy_from_slice(&0u16.to_be_bytes());
    out[6..8].copy_from_slice(&(total as u16).to_be_bytes());
    out[8..10].copy_from_slice(&pkt_seq.to_be_bytes());
    out[10] = 0;
    out[11] = 0;
    out[12..total].copy_from_slice(body);
    Ok(total)
}

/// WAPI authentication mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WapiAuthMode {
    Psk,
    Cert,
}

/// Installed WAPI unicast or multicast key pair (16B encryption + 16B integrity).
///
/// Retains `Copy` for `const fn` accessor compatibility in downstream crates;
/// callers should invoke [`WapiKeyPair::zeroize`] when discarding key copies.
#[derive(Clone, Copy, Eq)]
pub struct WapiKeyPair {
    pub enc_key: [u8; 16],
    pub mic_key: [u8; 16],
    pub key_idx: u8,
}

impl WapiKeyPair {
    /// Volatile-zeroizes the encryption and integrity keys.
    pub fn zeroize(&mut self) {
        zeroize_bytes(&mut self.enc_key);
        zeroize_bytes(&mut self.mic_key);
        self.key_idx = 0;
    }
}

impl core::fmt::Debug for WapiKeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WapiKeyPair")
            .field("enc_key", &"[REDACTED]")
            .field("mic_key", &"[REDACTED]")
            .field("key_idx", &self.key_idx)
            .finish()
    }
}

impl PartialEq for WapiKeyPair {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.enc_key, &other.enc_key)
            && ct_eq(&self.mic_key, &other.mic_key)
            && self.key_idx == other.key_idx
    }
}

/// Action returned by `WapiStaStateMachine::on_rx_wai`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaiAction {
    Ignore,
    SendWai(usize),
    KeysInstalled {
        usk: WapiKeyPair,
        msk: Option<WapiKeyPair>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WapiState {
    Init,
    WaitAccessAuthResp,
    WaitUnicastReq,
    WaitUnicastConfirm,
    WaitMulticastNotif,
    Connected,
}

/// KD-HMAC-SHA256 key derivation per GB 15629.11.
pub fn wapi_kd_hmac_sha256(key: &[u8], label: &[u8], context: &[u8], out: &mut [u8]) {
    if out.len() > 255 * 32 {
        zeroize_bytes(out);
        return;
    }
    let mut counter = 1u8;
    let mut offset = 0;
    let mut prev = [0u8; 32];
    while offset < out.len() {
        let mut block = if counter == 1 {
            hmac_sha256_vector(key, &[label, context, &[counter]])
        } else {
            hmac_sha256_vector(key, &[&prev, label, context, &[counter]])
        };
        prev = block;
        let take = (out.len() - offset).min(32);
        out[offset..offset + take].copy_from_slice(&block[..take]);
        zeroize_bytes(&mut block);
        offset += take;
        let Some(next) = counter.checked_add(1) else {
            break;
        };
        counter = next;
    }
    zeroize_bytes(&mut prev);
}

/// Derives the 16-byte Base Key (BK) from a PSK passphrase using KD-HMAC-SHA256.
pub fn wapi_derive_bk_psk(psk: &[u8]) -> [u8; 16] {
    let mut bk = [0u8; 16];
    wapi_kd_hmac_sha256(
        psk,
        b"preshared key expansion for authentication and key negotiation",
        &[],
        &mut bk,
    );
    bk
}

struct PendingWapiUnicast {
    sta_challenge: [u8; 32],
    ap_challenge: [u8; 32],
    usk: WapiKeyPair,
    mak: [u8; 16],
    mck: [u8; 16],
}

impl Drop for PendingWapiUnicast {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl PendingWapiUnicast {
    fn zeroize(&mut self) {
        zeroize_bytes(&mut self.sta_challenge);
        zeroize_bytes(&mut self.ap_challenge);
        self.usk.zeroize();
        zeroize_bytes(&mut self.mak);
        zeroize_bytes(&mut self.mck);
    }
}

/// Pure-Rust WAPI STA supplicant state machine (PSK and Cert WAI key negotiation).
pub struct WapiStaStateMachine {
    mode: WapiAuthMode,
    sta_mac: [u8; 6],
    ap_mac: [u8; 6],
    bk: [u8; 16],
    bkaid: [u8; 16],
    sta_challenge: [u8; 32],
    ap_challenge: [u8; 32],
    usk: Option<WapiKeyPair>,
    msk: Option<WapiKeyPair>,
    /// Message Authentication Key (MAK, derived[32..48]) for WAI handshake MICs.
    mak: [u8; 16],
    /// Key Encryption Key (KEK, derived[48..64]) for decrypting multicast NMK.
    mck: [u8; 16],
    pending_unicast: Option<PendingWapiUnicast>,
    last_key_ann_id: [u8; 16],
    pkt_seq: u16,
    state: WapiState,
}

impl Drop for WapiStaStateMachine {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.bk);
        zeroize_bytes(&mut self.bkaid);
        zeroize_bytes(&mut self.sta_challenge);
        zeroize_bytes(&mut self.ap_challenge);
        zeroize_bytes(&mut self.mak);
        zeroize_bytes(&mut self.mck);
        zeroize_bytes(&mut self.last_key_ann_id);
        if let Some(ref mut u) = self.usk {
            u.zeroize();
        }
        if let Some(ref mut m) = self.msk {
            m.zeroize();
        }
        if let Some(ref mut p) = self.pending_unicast {
            p.zeroize();
        }
    }
}

impl WapiStaStateMachine {
    /// Creates a new WAPI STA state machine in PSK mode.
    pub fn from_psk(psk: &[u8], sta_mac: [u8; 6], ap_mac: [u8; 6]) -> Self {
        let bk = wapi_derive_bk_psk(psk);
        let bkid_hash = sha256_vector(&[&bk, &ap_mac, &sta_mac]);
        let mut bkaid = [0u8; 16];
        bkaid.copy_from_slice(&bkid_hash[..16]);
        Self {
            mode: WapiAuthMode::Psk,
            sta_mac,
            ap_mac,
            bk,
            bkaid,
            sta_challenge: [0u8; 32],
            ap_challenge: [0u8; 32],
            usk: None,
            msk: None,
            mak: [0u8; 16],
            mck: [0u8; 16],
            pending_unicast: None,
            last_key_ann_id: [0u8; 16],
            pkt_seq: 1,
            state: WapiState::WaitUnicastReq,
        }
    }

    /// Creates a new WAPI STA state machine in Certificate mode with a derived BK.
    pub fn from_cert_bk(bk: [u8; 16], sta_mac: [u8; 6], ap_mac: [u8; 6]) -> Self {
        let bkid_hash = sha256_vector(&[&bk, &ap_mac, &sta_mac]);
        let mut bkaid = [0u8; 16];
        bkaid.copy_from_slice(&bkid_hash[..16]);
        Self {
            mode: WapiAuthMode::Cert,
            sta_mac,
            ap_mac,
            bk,
            bkaid,
            sta_challenge: [0u8; 32],
            ap_challenge: [0u8; 32],
            usk: None,
            msk: None,
            mak: [0u8; 16],
            mck: [0u8; 16],
            pending_unicast: None,
            last_key_ann_id: [0u8; 16],
            pkt_seq: 1,
            state: WapiState::Init,
        }
    }

    /// Returns the active authentication mode.
    pub const fn mode(&self) -> WapiAuthMode {
        self.mode
    }

    /// Returns the installed unicast key pair if negotiation succeeded.
    pub const fn unicast_key(&self) -> Option<WapiKeyPair> {
        self.usk
    }

    /// Returns the installed multicast key pair if received.
    pub const fn multicast_key(&self) -> Option<WapiKeyPair> {
        self.msk
    }

    /// Processes an incoming WAI frame (`EtherType 0x88B4` payload).
    pub fn on_rx_wai(
        &mut self,
        wai_bytes: &[u8],
        sta_nonce: &[u8; 32],
        out: &mut [u8],
    ) -> Result<WaiAction, WapiError> {
        let (hdr, body) = parse_wai_packet(wai_bytes)?;
        match hdr.subtype {
            WaiSubtype::AuthActive => {
                if self.mode != WapiAuthMode::Cert || self.state != WapiState::Init {
                    return Err(WapiError::InvalidState);
                }
                // Body: flags(1) + auth_id(32) [+ optional AE identity/ECDH parameters]
                if body.len() < 33 {
                    return Err(WapiError::InvalidLength);
                }
                // Cert mode AuthActive -> send AccessAuthReq with STA nonce & BKID.
                let mut req = [0u8; 54];
                req[0] = 0x00; // flags
                req[1..17].copy_from_slice(&self.bkaid);
                req[17..49].copy_from_slice(sta_nonce);
                req[49..54].copy_from_slice(&[0x00, 0x14, 0x72, 0x01, 0x00]); // WAI suite
                self.sta_challenge = *sta_nonce;
                let n = build_wai_packet(WaiSubtype::AccessAuthReq, self.next_seq(), &req, out)?;
                self.state = WapiState::WaitAccessAuthResp;
                Ok(WaiAction::SendWai(n))
            }
            WaiSubtype::AccessAuthResp => {
                if self.mode != WapiAuthMode::Cert || self.state != WapiState::WaitAccessAuthResp {
                    return Err(WapiError::InvalidState);
                }
                // Body: flags(1) + bkid(16) + sta_challenge(32) + auth_result(1) + mic(20)
                if body.len() < 70 {
                    return Err(WapiError::InvalidLength);
                }
                if !ct_eq(&body[1..17], &self.bkaid)
                    || !ct_eq(&body[17..49], &self.sta_challenge)
                    || body[49] != 0
                {
                    return Err(WapiError::InvalidFrame);
                }
                let expected_mic = hmac_sha256_vector(&self.bk, &[&body[..50]]);
                if !ct_eq(&body[50..70], &expected_mic[..20]) {
                    return Err(WapiError::MicMismatch);
                }
                self.state = WapiState::WaitUnicastReq;
                Ok(WaiAction::Ignore)
            }
            WaiSubtype::UnicastKeyNegReq => {
                if !matches!(
                    self.state,
                    WapiState::WaitUnicastReq
                        | WapiState::WaitUnicastConfirm
                        | WapiState::Connected
                ) {
                    return Err(WapiError::InvalidState);
                }
                // Body: flags(1) + bkid(16) + usk_id(1) + addid(12) + ap_challenge(32)
                if body.len() < 62 {
                    return Err(WapiError::InvalidLength);
                }
                if !ct_eq(&body[1..17], &self.bkaid) {
                    return Err(WapiError::InvalidFrame);
                }
                if body[18..24] != self.ap_mac || body[24..30] != self.sta_mac {
                    return Err(WapiError::InvalidFrame);
                }
                let usk_id = body[17];
                let mut ap_challenge = [0u8; 32];
                ap_challenge.copy_from_slice(&body[30..62]);

                let mut ctx = [0u8; 12 + 32 + 32];
                ctx[0..6].copy_from_slice(&self.ap_mac);
                ctx[6..12].copy_from_slice(&self.sta_mac);
                ctx[12..44].copy_from_slice(&ap_challenge);
                ctx[44..76].copy_from_slice(sta_nonce);

                let mut derived = [0u8; 96];
                wapi_kd_hmac_sha256(
                    &self.bk,
                    b"pairwise key expansion for unicast and additional keys and nonce",
                    &ctx,
                    &mut derived,
                );
                let mut uek = [0u8; 16];
                let mut uck = [0u8; 16];
                let mut mak = [0u8; 16];
                let mut kek = [0u8; 16];
                uek.copy_from_slice(&derived[0..16]);
                uck.copy_from_slice(&derived[16..32]);
                mak.copy_from_slice(&derived[32..48]);
                kek.copy_from_slice(&derived[48..64]);
                zeroize_bytes(&mut derived);

                // Build UnicastKeyNegResp without mutating live session keys.
                let mut resp = [0u8; 114];
                resp[0] = 0x00;
                resp[1..17].copy_from_slice(&self.bkaid);
                resp[17] = usk_id;
                resp[18..24].copy_from_slice(&self.ap_mac);
                resp[24..30].copy_from_slice(&self.sta_mac);
                resp[30..62].copy_from_slice(sta_nonce);
                resp[62..94].copy_from_slice(&ap_challenge);
                let mut mic_full = hmac_sha256_vector(&mak, &[&resp[..94]]);
                resp[94..114].copy_from_slice(&mic_full[..20]);
                zeroize_bytes(&mut mic_full);

                let pkt_res =
                    build_wai_packet(WaiSubtype::UnicastKeyNegResp, self.pkt_seq, &resp, out);
                let n = match pkt_res {
                    Ok(n) => n,
                    Err(e) => {
                        zeroize_bytes(&mut uek);
                        zeroize_bytes(&mut uck);
                        zeroize_bytes(&mut mak);
                        zeroize_bytes(&mut kek);
                        return Err(e);
                    }
                };
                let _ = self.next_seq();
                if let Some(ref mut prev) = self.pending_unicast {
                    prev.zeroize();
                }
                self.pending_unicast = Some(PendingWapiUnicast {
                    sta_challenge: *sta_nonce,
                    ap_challenge,
                    usk: WapiKeyPair {
                        enc_key: uek,
                        mic_key: uck,
                        key_idx: usk_id & 0x01,
                    },
                    mak,
                    mck: kek,
                });
                zeroize_bytes(&mut uek);
                zeroize_bytes(&mut uck);
                zeroize_bytes(&mut mak);
                zeroize_bytes(&mut kek);
                if self.state == WapiState::WaitUnicastReq {
                    self.state = WapiState::WaitUnicastConfirm;
                }
                Ok(WaiAction::SendWai(n))
            }
            WaiSubtype::UnicastKeyNegConfirm => {
                if !matches!(
                    self.state,
                    WapiState::WaitUnicastConfirm | WapiState::Connected
                ) {
                    return Err(WapiError::InvalidState);
                }
                let pending = self
                    .pending_unicast
                    .as_ref()
                    .ok_or(WapiError::InvalidState)?;
                // Body: flags(1)+bkid(16)+usk_id(1)+addid(12)+sta_nonce(32)+[wie]+mic(20)
                if body.len() < 82 {
                    return Err(WapiError::InvalidLength);
                }
                if !ct_eq(&body[1..17], &self.bkaid)
                    || (body[17] & 0x01) != pending.usk.key_idx
                    || body[18..24] != self.ap_mac
                    || body[24..30] != self.sta_mac
                    || !ct_eq(&body[30..62], &pending.sta_challenge)
                {
                    return Err(WapiError::InvalidFrame);
                }
                let mic_off = body.len() - 20;
                let mut expected_mic = hmac_sha256_vector(&pending.mak, &[&body[..mic_off]]);
                let ok = ct_eq(&expected_mic[..20], &body[mic_off..]);
                zeroize_bytes(&mut expected_mic);
                if !ok {
                    return Err(WapiError::MicMismatch);
                }
                if let Some(ref mut old_usk) = self.usk {
                    old_usk.zeroize();
                }
                self.ap_challenge = pending.ap_challenge;
                self.sta_challenge = pending.sta_challenge;
                self.mak = pending.mak;
                self.mck = pending.mck;
                let usk = pending.usk;
                self.usk = Some(usk);
                if let Some(ref mut p) = self.pending_unicast {
                    p.zeroize();
                }
                self.pending_unicast = None;
                self.last_key_ann_id = [0u8; 16];
                if self.state != WapiState::Connected {
                    self.state = WapiState::WaitMulticastNotif;
                }
                Ok(WaiAction::KeysInstalled { usk, msk: self.msk })
            }
            WaiSubtype::MulticastKeyNotif => {
                if self.state != WapiState::WaitMulticastNotif && self.state != WapiState::Connected
                {
                    return Err(WapiError::InvalidState);
                }
                // Body: flags(1)+msk_id(1)+usk_id(1)+addid(12)+key_ann_id(16)+enc_key_len(1)+enc_key(32)+mic(20)
                if body.len() < 84 {
                    return Err(WapiError::InvalidLength);
                }
                if body[3..9] != self.ap_mac || body[9..15] != self.sta_mac || body[31] != 32 {
                    return Err(WapiError::InvalidFrame);
                }
                // Verify 20-byte HMAC-SHA256 MIC using MAK (derived[32..48]) per GB 15629.11
                // before decrypting NMK with KEK (`self.mck`, derived[48..64]).
                let mic_off = body.len() - 20;
                let mut expected_mic = hmac_sha256_vector(&self.mak, &[&body[..mic_off]]);
                let mic_ok = ct_eq(&expected_mic[..20], &body[mic_off..]);
                zeroize_bytes(&mut expected_mic);
                if !mic_ok {
                    return Err(WapiError::MicMismatch);
                }

                let mut iv = [0u8; 16];
                iv.copy_from_slice(&body[15..31]);
                if iv <= self.last_key_ann_id {
                    return Err(WapiError::InvalidFrame);
                }
                let msk_id = body[1] & 0x01;
                let mut nmk = [0u8; 32];
                nmk.copy_from_slice(&body[32..64]);
                sms4_ofb_crypt(&self.mck, &iv, &mut nmk);
                let mut mek = [0u8; 16];
                let mut mck_key = [0u8; 16];
                mek.copy_from_slice(&nmk[0..16]);
                mck_key.copy_from_slice(&nmk[16..32]);
                zeroize_bytes(&mut nmk);

                // MulticastKeyResp: flags(1)+msk_id(1)+usk_id(1)+addid(12)+key_ann_id(16)+mic(20)
                let mut resp = [0u8; 51];
                resp[0] = 0;
                resp[1] = msk_id;
                resp[2] = self.usk.map_or(0, |u| u.key_idx);
                resp[3..9].copy_from_slice(&self.ap_mac);
                resp[9..15].copy_from_slice(&self.sta_mac);
                resp[15..31].copy_from_slice(&body[15..31]);
                let mut resp_mic = hmac_sha256_vector(&self.mak, &[&resp[..31]]);
                resp[31..51].copy_from_slice(&resp_mic[..20]);
                zeroize_bytes(&mut resp_mic);

                let pkt_res =
                    build_wai_packet(WaiSubtype::MulticastKeyResp, self.pkt_seq, &resp, out);
                let n = match pkt_res {
                    Ok(n) => n,
                    Err(e) => {
                        zeroize_bytes(&mut mek);
                        zeroize_bytes(&mut mck_key);
                        return Err(e);
                    }
                };
                let _ = self.next_seq();
                self.last_key_ann_id = iv;
                if let Some(ref mut old_msk) = self.msk {
                    old_msk.zeroize();
                }
                self.msk = Some(WapiKeyPair {
                    enc_key: mek,
                    mic_key: mck_key,
                    key_idx: msk_id,
                });
                zeroize_bytes(&mut mek);
                zeroize_bytes(&mut mck_key);
                self.state = WapiState::Connected;
                Ok(WaiAction::SendWai(n))
            }
            _ => Err(WapiError::UnsupportedSubtype),
        }
    }

    fn next_seq(&mut self) -> u16 {
        let s = self.pkt_seq;
        self.pkt_seq = self.pkt_seq.wrapping_add(1);
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sms4_gbt_32907_vector() {
        let key: [u8; 16] = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];
        let pt: [u8; 16] = key;
        let expected: [u8; 16] = [
            0x68, 0x1e, 0xdf, 0x34, 0xd2, 0x06, 0x96, 0x5e, 0x86, 0xb3, 0xe9, 0x4f, 0x53, 0x6e,
            0x42, 0x46,
        ];
        let sms4 = Sms4Key::new(&key);
        let ct = sms4.encrypt_block(&pt);
        assert_eq!(ct, expected);
        assert_eq!(sms4.decrypt_block(&ct), pt);
    }

    #[test]
    fn test_wpi_sms4_encap_decap_roundtrip() {
        let enc_key = [0x11u8; 16];
        let mic_key = [0x22u8; 16];
        let pn = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10,
        ];
        let aad = [0x08, 0x41, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
        let msg = b"WAPI WPI-SMS4 protected payload";
        let mut frame = [0u8; 128];
        let flen =
            wpi_sms4_encrypt(&enc_key, &mic_key, 1, &pn, &aad, msg, &mut frame).expect("encrypt");
        let mut plain = [0u8; 128];
        let (kidx, out_pn, plen) =
            wpi_sms4_decrypt(&enc_key, &mic_key, &frame[..flen], &aad, &mut plain)
                .expect("decrypt");
        assert_eq!(kidx, 1);
        assert_eq!(out_pn, pn);
        assert_eq!(&plain[..plen], msg);

        // Tamper test -> MicMismatch
        frame[20] ^= 0xFF;
        assert_eq!(
            wpi_sms4_decrypt(&enc_key, &mic_key, &frame[..flen], &aad, &mut plain),
            Err(WapiError::MicMismatch)
        );
    }

    #[test]
    fn test_wai_psk_unicast_negotiation() {
        let sta_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let ap_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
        let psk = b"wapi-secret-passphrase";
        let mut sta = WapiStaStateMachine::from_psk(psk, sta_mac, ap_mac);

        let bk = wapi_derive_bk_psk(psk);
        let bkid_hash = sha256_vector(&[&bk, &ap_mac, &sta_mac]);
        let mut req_body = [0u8; 62];
        req_body[1..17].copy_from_slice(&bkid_hash[..16]);
        req_body[17] = 0; // usk_id
        req_body[18..24].copy_from_slice(&ap_mac);
        req_body[24..30].copy_from_slice(&sta_mac);
        req_body[30..62].copy_from_slice(&[0xAA; 32]);
        let mut pkt = [0u8; 256];
        let plen = build_wai_packet(WaiSubtype::UnicastKeyNegReq, 1, &req_body, &mut pkt)
            .expect("build req");

        let mut out = [0u8; 256];
        let sta_nonce = [0xBB; 32];
        let act = sta
            .on_rx_wai(&pkt[..plen], &sta_nonce, &mut out)
            .expect("rx req");
        assert!(matches!(act, WaiAction::SendWai(_)));

        // Derive MAK and KEK matching STA to construct authenticated confirm + multicast notif.
        let mut ctx = [0u8; 76];
        ctx[0..6].copy_from_slice(&ap_mac);
        ctx[6..12].copy_from_slice(&sta_mac);
        ctx[12..44].copy_from_slice(&[0xAA; 32]);
        ctx[44..76].copy_from_slice(&sta_nonce);
        let mut derived = [0u8; 96];
        wapi_kd_hmac_sha256(
            &bk,
            b"pairwise key expansion for unicast and additional keys and nonce",
            &ctx,
            &mut derived,
        );
        let mak = &derived[32..48];
        let kek: [u8; 16] = derived[48..64].try_into().expect("kek");

        // Unauthenticated / short / bad-MIC UnicastKeyNegConfirm must be rejected.
        let bad_conf_len =
            build_wai_packet(WaiSubtype::UnicastKeyNegConfirm, 2, &[0u8; 16], &mut pkt)
                .expect("build bad conf");
        assert_eq!(
            sta.on_rx_wai(&pkt[..bad_conf_len], &sta_nonce, &mut out),
            Err(WapiError::InvalidLength)
        );

        let mut conf_body = [0u8; 82];
        conf_body[1..17].copy_from_slice(&bkid_hash[..16]);
        conf_body[17] = 0;
        conf_body[18..24].copy_from_slice(&ap_mac);
        conf_body[24..30].copy_from_slice(&sta_mac);
        conf_body[30..62].copy_from_slice(&sta_nonce);
        let conf_mic = hmac_sha256_vector(mak, &[&conf_body[..62]]);
        conf_body[62..82].copy_from_slice(&conf_mic[..20]);

        // Tampered MIC must fail with MicMismatch.
        conf_body[81] ^= 0x01;
        let bad_mic_len =
            build_wai_packet(WaiSubtype::UnicastKeyNegConfirm, 2, &conf_body, &mut pkt)
                .expect("build bad mic conf");
        assert_eq!(
            sta.on_rx_wai(&pkt[..bad_mic_len], &sta_nonce, &mut out),
            Err(WapiError::MicMismatch)
        );
        conf_body[81] ^= 0x01;

        let conf_len = build_wai_packet(WaiSubtype::UnicastKeyNegConfirm, 2, &conf_body, &mut pkt)
            .expect("build conf");
        let act2 = sta
            .on_rx_wai(&pkt[..conf_len], &sta_nonce, &mut out)
            .expect("rx conf");
        assert!(matches!(act2, WaiAction::KeysInstalled { .. }));
        assert!(sta.unicast_key().is_some());

        // MulticastKeyNotif with valid MIC installs MSK.
        let mut mnotif = [0u8; 84];
        mnotif[1] = 1; // msk_id
        mnotif[3..9].copy_from_slice(&ap_mac);
        mnotif[9..15].copy_from_slice(&sta_mac);
        let key_ann_id = [0x55u8; 16];
        mnotif[15..31].copy_from_slice(&key_ann_id);
        mnotif[31] = 32;
        let mut enc_nmk = [0x77u8; 32];
        sms4_ofb_crypt(&kek, &key_ann_id, &mut enc_nmk);
        mnotif[32..64].copy_from_slice(&enc_nmk);
        let m_mic = hmac_sha256_vector(mak, &[&mnotif[..64]]);
        mnotif[64..84].copy_from_slice(&m_mic[..20]);

        // Bad MIC rejected.
        mnotif[83] ^= 0x80;
        let bad_mlen = build_wai_packet(WaiSubtype::MulticastKeyNotif, 3, &mnotif, &mut pkt)
            .expect("build bad mnotif");
        assert_eq!(
            sta.on_rx_wai(&pkt[..bad_mlen], &sta_nonce, &mut out),
            Err(WapiError::MicMismatch)
        );
        mnotif[83] ^= 0x80;

        let mlen = build_wai_packet(WaiSubtype::MulticastKeyNotif, 3, &mnotif, &mut pkt)
            .expect("build mnotif");
        let act3 = sta
            .on_rx_wai(&pkt[..mlen], &sta_nonce, &mut out)
            .expect("rx mnotif");
        assert!(matches!(act3, WaiAction::SendWai(_)));
        let msk = sta.multicast_key().expect("msk installed");
        assert_eq!(msk.enc_key, [0x77u8; 16]);
        assert_eq!(msk.mic_key, [0x77u8; 16]);
        assert_eq!(msk.key_idx, 1);

        // Replaying the same MulticastKeyNotif (equal key_ann_id) is rejected.
        assert_eq!(
            sta.on_rx_wai(&pkt[..mlen], &sta_nonce, &mut out),
            Err(WapiError::InvalidFrame)
        );

        // Cert-mode Init state rejects UnicastKeyNegReq and MulticastKeyNotif.
        let mut cert_sta = WapiStaStateMachine::from_cert_bk(bk, sta_mac, ap_mac);
        assert_eq!(
            cert_sta.on_rx_wai(&pkt[..mlen], &sta_nonce, &mut out),
            Err(WapiError::InvalidState)
        );
        let ulen = build_wai_packet(WaiSubtype::UnicastKeyNegReq, 1, &req_body, &mut pkt)
            .expect("build ureq");
        assert_eq!(
            cert_sta.on_rx_wai(&pkt[..ulen], &sta_nonce, &mut out),
            Err(WapiError::InvalidState)
        );
    }

    #[test]
    fn test_wapi_connected_spoofed_unicast_req_preserves_live_keys() {
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let ap_mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let psk = b"wapi-rekey-secret";
        let mut sta = WapiStaStateMachine::from_psk(psk, sta_mac, ap_mac);
        let bk = wapi_derive_bk_psk(psk);
        let bkid_hash = sha256_vector(&[&bk, &ap_mac, &sta_mac]);

        let mut pkt = [0u8; 256];
        let mut out = [0u8; 256];
        let nonce1 = [0x11u8; 32];
        let ap_chal1 = [0x22u8; 32];

        // 1. Complete initial unicast + multicast negotiation to reach Connected.
        let mut req1 = [0u8; 62];
        req1[1..17].copy_from_slice(&bkid_hash[..16]);
        req1[17] = 0;
        req1[18..24].copy_from_slice(&ap_mac);
        req1[24..30].copy_from_slice(&sta_mac);
        req1[30..62].copy_from_slice(&ap_chal1);
        let rlen =
            build_wai_packet(WaiSubtype::UnicastKeyNegReq, 1, &req1, &mut pkt).expect("req1");
        assert!(sta.unicast_key().is_none());
        sta.on_rx_wai(&pkt[..rlen], &nonce1, &mut out)
            .expect("rx req1");
        assert!(
            sta.unicast_key().is_none(),
            "UnicastKeyNegReq must not install USK before UnicastKeyNegConfirm"
        );

        let mut ctx1 = [0u8; 76];
        ctx1[0..6].copy_from_slice(&ap_mac);
        ctx1[6..12].copy_from_slice(&sta_mac);
        ctx1[12..44].copy_from_slice(&ap_chal1);
        ctx1[44..76].copy_from_slice(&nonce1);
        let mut der1 = [0u8; 96];
        wapi_kd_hmac_sha256(
            &bk,
            b"pairwise key expansion for unicast and additional keys and nonce",
            &ctx1,
            &mut der1,
        );
        let mak1: [u8; 16] = der1[32..48].try_into().expect("mak1");
        let kek1: [u8; 16] = der1[48..64].try_into().expect("kek1");

        let mut conf1 = [0u8; 82];
        conf1[1..17].copy_from_slice(&bkid_hash[..16]);
        conf1[17] = 0;
        conf1[18..24].copy_from_slice(&ap_mac);
        conf1[24..30].copy_from_slice(&sta_mac);
        conf1[30..62].copy_from_slice(&nonce1);
        let cmic1 = hmac_sha256_vector(&mak1, &[&conf1[..62]]);
        conf1[62..82].copy_from_slice(&cmic1[..20]);
        let clen1 =
            build_wai_packet(WaiSubtype::UnicastKeyNegConfirm, 2, &conf1, &mut pkt).expect("conf1");
        sta.on_rx_wai(&pkt[..clen1], &nonce1, &mut out)
            .expect("rx conf1");
        let orig_usk = sta.unicast_key().expect("orig usk");

        let mut mnotif = [0u8; 84];
        mnotif[1] = 1;
        mnotif[3..9].copy_from_slice(&ap_mac);
        mnotif[9..15].copy_from_slice(&sta_mac);
        let key_ann = [0x33u8; 16];
        mnotif[15..31].copy_from_slice(&key_ann);
        mnotif[31] = 32;
        let mut enc_nmk = [0x44u8; 32];
        sms4_ofb_crypt(&kek1, &key_ann, &mut enc_nmk);
        mnotif[32..64].copy_from_slice(&enc_nmk);
        let mmic = hmac_sha256_vector(&mak1, &[&mnotif[..64]]);
        mnotif[64..84].copy_from_slice(&mmic[..20]);
        let mlen =
            build_wai_packet(WaiSubtype::MulticastKeyNotif, 3, &mnotif, &mut pkt).expect("mnotif");
        sta.on_rx_wai(&pkt[..mlen], &nonce1, &mut out)
            .expect("rx mnotif");

        // 2. Spoofed UnicastKeyNegReq in Connected state must NOT overwrite live USK/MAK/MCK.
        let mut spoof_req = req1;
        spoof_req[17] = 1;
        spoof_req[30..62].copy_from_slice(&[0xEE; 32]);
        let srlen = build_wai_packet(WaiSubtype::UnicastKeyNegReq, 4, &spoof_req, &mut pkt)
            .expect("spoof req");
        let nonce2 = [0x99u8; 32];
        sta.on_rx_wai(&pkt[..srlen], &nonce2, &mut out)
            .expect("rx spoof req");
        assert_eq!(sta.unicast_key(), Some(orig_usk));

        // Bad-MIC confirm must fail and leave live USK/MAK/MCK intact.
        let mut bad_conf = conf1;
        bad_conf[17] = 1;
        bad_conf[30..62].copy_from_slice(&nonce2);
        let bclen = build_wai_packet(WaiSubtype::UnicastKeyNegConfirm, 5, &bad_conf, &mut pkt)
            .expect("bad conf");
        assert_eq!(
            sta.on_rx_wai(&pkt[..bclen], &nonce2, &mut out),
            Err(WapiError::MicMismatch)
        );
        assert_eq!(sta.unicast_key(), Some(orig_usk));

        // MulticastKeyNotif signed with original live MAK1/KEK1 and a fresh key_ann_id must still succeed!
        let key_ann2 = [0x34u8; 16];
        mnotif[15..31].copy_from_slice(&key_ann2);
        let mut enc_nmk2 = [0x44u8; 32];
        sms4_ofb_crypt(&kek1, &key_ann2, &mut enc_nmk2);
        mnotif[32..64].copy_from_slice(&enc_nmk2);
        let mmic2 = hmac_sha256_vector(&mak1, &[&mnotif[..64]]);
        mnotif[64..84].copy_from_slice(&mmic2[..20]);
        let mlen2 =
            build_wai_packet(WaiSubtype::MulticastKeyNotif, 6, &mnotif, &mut pkt).expect("mnotif2");
        assert!(sta.on_rx_wai(&pkt[..mlen2], &nonce2, &mut out).is_ok());

        // 3. Valid UnicastKeyNegConfirm with matching MAK2 rotates USK cleanly.
        let mut ctx2 = [0u8; 76];
        ctx2[0..6].copy_from_slice(&ap_mac);
        ctx2[6..12].copy_from_slice(&sta_mac);
        ctx2[12..44].copy_from_slice(&[0xEE; 32]);
        ctx2[44..76].copy_from_slice(&nonce2);
        let mut der2 = [0u8; 96];
        wapi_kd_hmac_sha256(
            &bk,
            b"pairwise key expansion for unicast and additional keys and nonce",
            &ctx2,
            &mut der2,
        );
        let mak2 = &der2[32..48];
        let mut conf2 = bad_conf;
        let cmic2 = hmac_sha256_vector(mak2, &[&conf2[..62]]);
        conf2[62..82].copy_from_slice(&cmic2[..20]);
        let clen2 =
            build_wai_packet(WaiSubtype::UnicastKeyNegConfirm, 7, &conf2, &mut pkt).expect("conf2");
        sta.on_rx_wai(&pkt[..clen2], &nonce2, &mut out)
            .expect("rx conf2");
        let rotated_usk = sta.unicast_key().expect("rotated usk");
        assert_eq!(rotated_usk.key_idx, 1);
        assert_ne!(rotated_usk.enc_key, orig_usk.enc_key);
    }

    #[test]
    fn test_sms4_constant_time_sbox_matches_gbt_32907() {
        #[rustfmt::skip]
        const REF_SBOX: [u8; 256] = [
            214, 144, 233, 254, 204, 225,  61, 183,  22, 182,  20, 194,  40, 251,  44,   5,
             43, 103, 154, 118,  42, 190,   4, 195, 170,  68,  19,  38,  73, 134,   6, 153,
            156,  66,  80, 244, 145, 239, 152, 122,  51,  84,  11,  67, 237, 207, 172,  98,
            228, 179,  28, 169, 201,   8, 232, 149, 128, 223, 148, 250, 117, 143,  63, 166,
             71,   7, 167, 252, 243, 115,  23, 186, 131,  89,  60,  25, 230, 133,  79, 168,
            104, 107, 129, 178, 113, 100, 218, 139, 248, 235,  15,  75, 112,  86, 157,  53,
             30,  36,  14,  94,  99,  88, 209, 162,  37,  34, 124,  59,   1,  33, 120, 135,
            212,   0,  70,  87, 159, 211,  39,  82,  76,  54,   2, 231, 160, 196, 200, 158,
            234, 191, 138, 210,  64, 199,  56, 181, 163, 247, 242, 206, 249,  97,  21, 161,
            224, 174,  93, 164, 155,  52,  26,  85, 173, 147,  50,  48, 245, 140, 177, 227,
             29, 246, 226,  46, 130, 102, 202,  96, 192,  41,  35, 171,  13,  83,  78, 111,
            213, 219,  55,  69, 222, 253, 142,  47,   3, 255, 106, 114, 109, 108,  91,  81,
            141,  27, 175, 146, 187, 221, 188, 127,  17, 217,  92,  65,  31,  16,  90, 216,
             10, 193,  49, 136, 165, 205, 123, 189,  45, 116, 208,  18, 184, 229, 180, 176,
            137, 105, 151,  74,  12, 150, 119, 126, 101, 185, 241,   9, 197, 110, 198, 132,
             24, 240, 125, 236,  58, 220,  77,  32, 121, 238,  95,  62, 215, 203,  57,  72,
        ];
        for base in (0..256).step_by(4) {
            let word = u32::from_be_bytes([
                base as u8,
                (base + 1) as u8,
                (base + 2) as u8,
                (base + 3) as u8,
            ]);
            let got = tau(word).to_be_bytes();
            assert_eq!(got, REF_SBOX[base..base + 4]);
        }
    }

    #[test]
    fn test_wapi_cert_auth_active_and_access_auth_resp_validation() {
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let ap_mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let bk = [0x77u8; 16];
        let bkid_hash = sha256_vector(&[&bk, &ap_mac, &sta_mac]);
        let sta_nonce = [0x11u8; 32];
        let mut pkt = [0u8; 256];
        let mut out = [0u8; 256];

        // PSK mode must reject AuthActive and AccessAuthResp.
        let mut psk_sta = WapiStaStateMachine::from_psk(b"passphrase", sta_mac, ap_mac);
        let aa_len = build_wai_packet(WaiSubtype::AuthActive, 1, &[0u8; 33], &mut pkt).expect("aa");
        assert_eq!(
            psk_sta.on_rx_wai(&pkt[..aa_len], &sta_nonce, &mut out),
            Err(WapiError::InvalidState)
        );
        let aar_len =
            build_wai_packet(WaiSubtype::AccessAuthResp, 2, &[0u8; 70], &mut pkt).expect("aar");
        assert_eq!(
            psk_sta.on_rx_wai(&pkt[..aar_len], &sta_nonce, &mut out),
            Err(WapiError::InvalidState)
        );

        // Cert mode must reject AccessAuthResp in Init before AuthActive.
        let mut sta = WapiStaStateMachine::from_cert_bk(bk, sta_mac, ap_mac);
        assert_eq!(
            sta.on_rx_wai(&pkt[..aar_len], &sta_nonce, &mut out),
            Err(WapiError::InvalidState)
        );

        // Valid AuthActive transitions to WaitAccessAuthResp, not WaitUnicastReq.
        let aa_len = build_wai_packet(WaiSubtype::AuthActive, 1, &[0u8; 33], &mut pkt).expect("aa");
        let action = sta
            .on_rx_wai(&pkt[..aa_len], &sta_nonce, &mut out)
            .expect("auth active");
        assert!(matches!(action, WaiAction::SendWai(_)));

        // UnicastKeyNegReq must be rejected before AccessAuthResp succeeds.
        let mut ureq = [0u8; 62];
        ureq[1..17].copy_from_slice(&bkid_hash[..16]);
        ureq[18..24].copy_from_slice(&ap_mac);
        ureq[24..30].copy_from_slice(&sta_mac);
        let ulen =
            build_wai_packet(WaiSubtype::UnicastKeyNegReq, 3, &ureq, &mut pkt).expect("ureq");
        assert_eq!(
            sta.on_rx_wai(&pkt[..ulen], &sta_nonce, &mut out),
            Err(WapiError::InvalidState)
        );

        // Build valid AccessAuthResp body and verify tamper/mismatch rejections.
        let mut resp = [0u8; 70];
        resp[1..17].copy_from_slice(&bkid_hash[..16]);
        resp[17..49].copy_from_slice(&sta_nonce);
        resp[49] = 0;
        let mic = hmac_sha256_vector(&bk, &[&resp[..50]]);
        resp[50..70].copy_from_slice(&mic[..20]);

        let mut bad_mic = resp;
        bad_mic[50] ^= 0xFF;
        let blen =
            build_wai_packet(WaiSubtype::AccessAuthResp, 4, &bad_mic, &mut pkt).expect("bad mic");
        assert_eq!(
            sta.on_rx_wai(&pkt[..blen], &sta_nonce, &mut out),
            Err(WapiError::MicMismatch)
        );

        let mut bad_nonce = resp;
        bad_nonce[17] ^= 0x01;
        let bnlen = build_wai_packet(WaiSubtype::AccessAuthResp, 5, &bad_nonce, &mut pkt)
            .expect("bad nonce");
        assert_eq!(
            sta.on_rx_wai(&pkt[..bnlen], &sta_nonce, &mut out),
            Err(WapiError::InvalidFrame)
        );

        let vlen =
            build_wai_packet(WaiSubtype::AccessAuthResp, 6, &resp, &mut pkt).expect("valid resp");
        assert_eq!(
            sta.on_rx_wai(&pkt[..vlen], &sta_nonce, &mut out),
            Ok(WaiAction::Ignore)
        );

        // Now UnicastKeyNegReq is accepted.
        let ulen2 =
            build_wai_packet(WaiSubtype::UnicastKeyNegReq, 7, &ureq, &mut pkt).expect("ureq2");
        assert!(matches!(
            sta.on_rx_wai(&pkt[..ulen2], &sta_nonce, &mut out),
            Ok(WaiAction::SendWai(_))
        ));
    }
}
