//! Pure-Rust `#![no_std]` Wi-Fi Protected Setup (WPS M1..M8) and Wi-Fi Easy Connect (DPP).

use crate::crypto::aes::{aes_128_cbc_decrypt, aes_128_cbc_encrypt};
use crate::crypto::hash::{ct_eq, hmac_sha256_vector, sha256_vector, zeroize_bytes, zeroize_u64s};
use crate::sae::{p256_base_point, p256_point_from_x, p256_scalar_mul};

/// WPS Vendor OUI (`00:50:F2:04`).
pub const WPS_IE_OUI: [u8; 4] = [0x00, 0x50, 0xF2, 0x04];
/// WFA DPP Public Action OUI (`50:6F:9A`) and Type (`0x1A`).
pub const DPP_OUI: [u8; 3] = [0x50, 0x6F, 0x9A];
pub const DPP_OUI_TYPE: u8 = 0x1A;

/// Errors returned by WPS operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WpsError {
    BufferTooSmall,
    InvalidPin,
    InvalidMessage,
    InvalidState,
    AuthenticatorMismatch,
    CryptoFailed,
    MissingAttribute,
}

/// Errors returned by DPP operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DppError {
    BufferTooSmall,
    InvalidUri,
    InvalidFrame,
    InvalidState,
    CryptoFailed,
    AuthTagMismatch,
}

/// WPS pairing mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WpsMode {
    /// Push Button Configuration (DevPasswordId = 0x0004).
    Pbc,
    /// 8-digit PIN (DevPasswordId = 0x0000).
    Pin([u8; 8]),
}

/// Validates an 8-digit ASCII WPS PIN including the WFA check digit.
pub fn validate_wps_pin(pin: &[u8; 8]) -> bool {
    if !pin.iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut accum = 0u32;
    for (idx, &b) in pin.iter().enumerate() {
        let d = u32::from(b - b'0');
        accum += if idx % 2 == 0 { d * 3 } else { d };
    }
    accum.is_multiple_of(10)
}

/// Network credentials provisioned by WPS M8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WpsCredential {
    pub ssid: [u8; 32],
    pub ssid_len: usize,
    pub network_key: [u8; 64],
    pub network_key_len: usize,
    pub auth_type: u16,
    pub enc_type: u16,
}

impl WpsCredential {
    pub fn ssid_bytes(&self) -> &[u8] {
        &self.ssid[..self.ssid_len.min(self.ssid.len())]
    }
    pub fn key_bytes(&self) -> &[u8] {
        &self.network_key[..self.network_key_len.min(self.network_key.len())]
    }
    pub fn zeroize(&mut self) {
        zeroize_bytes(&mut self.ssid);
        zeroize_bytes(&mut self.network_key);
        self.ssid_len = 0;
        self.network_key_len = 0;
        self.auth_type = 0;
        self.enc_type = 0;
    }
}

/// Result of processing an incoming EAP-WSC message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WpsStep {
    SendMessage(usize),
    Done {
        tx_len: usize,
        credential: WpsCredential,
    },
}

// WPS TLV attribute IDs (WFA WSC 2.0).
const ATTR_AUTH_TYPE: u16 = 0x1003;
const ATTR_AUTH_TYPE_FLAGS: u16 = 0x1004;
const ATTR_AUTHENTICATOR: u16 = 0x1005;
const ATTR_CONFIG_METHODS: u16 = 0x1008;
const ATTR_CONN_TYPE_FLAGS: u16 = 0x100D;
const ATTR_CREDENTIAL: u16 = 0x100E;
const ATTR_ENCR_TYPE: u16 = 0x100F;
const ATTR_ENCR_TYPE_FLAGS: u16 = 0x1010;
const ATTR_DEV_PASSWORD_ID: u16 = 0x1012;
const ATTR_E_HASH1: u16 = 0x1014;
const ATTR_E_HASH2: u16 = 0x1015;
const ATTR_E_SNONCE1: u16 = 0x1016;
const ATTR_E_SNONCE2: u16 = 0x1017;
const ATTR_ENCR_SETTINGS: u16 = 0x1018;
const ATTR_ENROLLEE_NONCE: u16 = 0x101A;
const ATTR_KEY_WRAP_AUTH: u16 = 0x101E;
const ATTR_MAC_ADDR: u16 = 0x1020;
const ATTR_MSG_TYPE: u16 = 0x1022;
const ATTR_NETWORK_KEY: u16 = 0x1027;
const ATTR_PUBLIC_KEY: u16 = 0x1032;
const ATTR_REGISTRAR_NONCE: u16 = 0x1039;
const ATTR_R_HASH1: u16 = 0x103D;
const ATTR_R_HASH2: u16 = 0x103E;
const ATTR_R_SNONCE1: u16 = 0x103F;
const ATTR_R_SNONCE2: u16 = 0x1040;
const ATTR_SSID: u16 = 0x1045;
const ATTR_UUID_E: u16 = 0x1047;
const ATTR_UUID_R: u16 = 0x1048;
const ATTR_VERSION: u16 = 0x104A;

const WPS_M1: u8 = 0x04;
const WPS_M2: u8 = 0x05;
const WPS_M3: u8 = 0x07;
const WPS_M4: u8 = 0x08;
const WPS_M5: u8 = 0x09;
const WPS_M6: u8 = 0x0A;
const WPS_M7: u8 = 0x0B;
const WPS_M8: u8 = 0x0C;

fn put_tlv(buf: &mut [u8], off: &mut usize, tag: u16, val: &[u8]) -> Result<(), WpsError> {
    let val_len = u16::try_from(val.len()).map_err(|_| WpsError::BufferTooSmall)?;
    let need = 4usize
        .checked_add(val.len())
        .ok_or(WpsError::BufferTooSmall)?;
    let end = off.checked_add(need).ok_or(WpsError::BufferTooSmall)?;
    if end > buf.len() {
        return Err(WpsError::BufferTooSmall);
    }
    buf[*off..*off + 2].copy_from_slice(&tag.to_be_bytes());
    buf[*off + 2..*off + 4].copy_from_slice(&val_len.to_be_bytes());
    buf[*off + 4..end].copy_from_slice(val);
    *off = end;
    Ok(())
}

fn find_tlv(msg: &[u8], tag: u16) -> Option<&[u8]> {
    let mut off = 0;
    while off + 4 <= msg.len() {
        let t = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let l = usize::from(u16::from_be_bytes([msg[off + 2], msg[off + 3]]));
        if off + 4 + l > msg.len() {
            return None;
        }
        if t == tag {
            return Some(&msg[off + 4..off + 4 + l]);
        }
        off += 4 + l;
    }
    None
}

// 1536-bit MODP Group 5 prime (RFC 3526 §2), little-endian [u64; 24].
const DH1536_P: [u64; 24] = [
    0xFFFF_FFFF_FFFF_FFFF,
    0xF174_6C08_CA23_7327,
    0x670C_354E_4ABC_9804,
    0x9ED5_2907_7096_966D,
    0x1C62_F356_2085_52BB,
    0x8365_5D23_DCA3_AD96,
    0x6916_3FA8_FD24_CF5F,
    0x98DA_4836_1C55_D39A,
    0xC200_7CB8_A163_BF05,
    0x4928_6651_ECE4_5B3D,
    0xAE9F_2411_7C4B_1FE6,
    0xEE38_6BFB_5A89_9FA5,
    0x0BFF_5CB6_F406_B7ED,
    0xF44C_42E9_A637_ED6B,
    0xE485_B576_625E_7EC6,
    0x4FE1_3ADD_475F_C8F8,
    0x7F73_B84F_2635_2D81,
    0x0D61_90E5_35F5_6E80,
    0x9227_7A35_890B_8DE2,
    0x8C57_E9F6_8E7D_FB42,
    0x78C0_7982_B99C_5C60,
    0x7984_60B8_C816_B117,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
];

fn u1536_from_be(bytes: &[u8; 192]) -> [u64; 24] {
    let mut out = [0u64; 24];
    for (i, slot) in out.iter_mut().enumerate() {
        let off = (23 - i) * 8;
        *slot = u64::from_be_bytes([
            bytes[off],
            bytes[off + 1],
            bytes[off + 2],
            bytes[off + 3],
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ]);
    }
    out
}

fn u1536_to_be(limbs: &[u64; 24]) -> [u8; 192] {
    let mut out = [0u8; 192];
    for (i, &limb) in limbs.iter().enumerate() {
        let off = (23 - i) * 8;
        out[off..off + 8].copy_from_slice(&limb.to_be_bytes());
    }
    out
}

#[inline]
fn u1536_ct_select(a: &[u64; 24], b: &[u64; 24], choice: u64) -> [u64; 24] {
    let mask = 0u64.wrapping_sub(choice & 1);
    let mut out = [0u64; 24];
    for i in 0..24 {
        out[i] = (a[i] & !mask) | (b[i] & mask);
    }
    out
}

#[inline]
fn u1536_sub_borrow(a: &[u64; 24], b: &[u64; 24]) -> ([u64; 24], u64) {
    let mut out = [0u64; 24];
    let mut borrow = 0u128;
    for i in 0..24 {
        let diff = u128::from(a[i])
            .wrapping_sub(u128::from(b[i]))
            .wrapping_sub(borrow);
        out[i] = diff as u64;
        borrow = (diff >> 127) & 1;
    }
    (out, borrow as u64)
}

#[inline]
fn u1536_add_mod(a: &[u64; 24], b: &[u64; 24]) -> [u64; 24] {
    let mut sum = [0u64; 24];
    let mut carry = 0u128;
    for i in 0..24 {
        let s = u128::from(a[i]) + u128::from(b[i]) + carry;
        sum[i] = s as u64;
        carry = s >> 64;
    }
    let (diff, borrow) = u1536_sub_borrow(&sum, &DH1536_P);
    let reduce = (carry as u64) | (1u64 ^ borrow);
    u1536_ct_select(&sum, &diff, reduce)
}

fn u1536_mul_mod(a: &[u64; 24], b: &[u64; 24]) -> [u64; 24] {
    let mut res = [0u64; 24];
    let mut cur = *a;
    for &limb in b {
        for bit in 0..64 {
            let added = u1536_add_mod(&res, &cur);
            res = u1536_ct_select(&res, &added, (limb >> bit) & 1);
            cur = u1536_add_mod(&cur, &cur);
        }
    }
    zeroize_u64s(&mut cur);
    res
}

/// Constant-time Montgomery ladder modular exponentiation modulo `DH1536_P`.
fn dh1536_modpow(base: &[u64; 24], exp: &[u8; 32]) -> [u8; 192] {
    let mut r0 = [0u64; 24];
    r0[0] = 1;
    let mut r1 = *base;
    for &byte in exp.iter() {
        for bit in (0..8).rev() {
            let b = u64::from((byte >> bit) & 1);
            let mut a_sel = u1536_ct_select(&r0, &r1, b);
            let mut b_sel = u1536_ct_select(&r1, &r0, b);
            let mut a_sq = u1536_mul_mod(&a_sel, &a_sel);
            let mut ab = u1536_mul_mod(&a_sel, &b_sel);
            r0 = u1536_ct_select(&a_sq, &ab, b);
            r1 = u1536_ct_select(&ab, &a_sq, b);
            zeroize_u64s(&mut a_sel);
            zeroize_u64s(&mut b_sel);
            zeroize_u64s(&mut a_sq);
            zeroize_u64s(&mut ab);
        }
    }
    let out = u1536_to_be(&r0);
    zeroize_u64s(&mut r0);
    zeroize_u64s(&mut r1);
    out
}

fn dh1536_validate_peer(peer: &[u64; 24]) -> bool {
    let mut two = [0u64; 24];
    two[0] = 2;
    let mut p_minus_1 = DH1536_P;
    p_minus_1[0] -= 1;
    let (_, lt_two) = u1536_sub_borrow(peer, &two);
    let (_, lt_p_minus_1) = u1536_sub_borrow(peer, &p_minus_1);
    lt_two == 0 && lt_p_minus_1 == 1
}

fn dh1536_gen_pub(priv_exp: &[u8; 32]) -> [u8; 192] {
    let mut g = [0u64; 24];
    g[0] = 2;
    dh1536_modpow(&g, priv_exp)
}

fn dh1536_shared(priv_exp: &[u8; 32], peer_pub: &[u8; 192]) -> Result<[u8; 192], WpsError> {
    let peer = u1536_from_be(peer_pub);
    if !dh1536_validate_peer(&peer) {
        return Err(WpsError::InvalidMessage);
    }
    Ok(dh1536_modpow(&peer, priv_exp))
}

fn kdf_wps(key: &[u8; 32]) -> ([u8; 32], [u8; 16], [u8; 32]) {
    let pers = b"Wi-Fi Easy and Secure Key Derivation";
    let total_bits = 640u32.to_be_bytes();
    let mut out = [0u8; 96];
    for i in 1u32..=3 {
        let block = hmac_sha256_vector(key, &[&i.to_be_bytes(), pers, &total_bits]);
        let off = ((i - 1) as usize) * 32;
        out[off..off + 32].copy_from_slice(&block);
    }
    let mut auth_key = [0u8; 32];
    let mut kwk = [0u8; 16];
    let mut emsk = [0u8; 32];
    auth_key.copy_from_slice(&out[0..32]);
    kwk.copy_from_slice(&out[32..48]);
    emsk.copy_from_slice(&out[48..80]);
    zeroize_bytes(&mut out);
    (auth_key, kwk, emsk)
}

fn compute_wps_auth(auth_key: &[u8; 32], prev_msg: &[u8], cur_without_auth: &[u8]) -> [u8; 8] {
    let full = hmac_sha256_vector(auth_key, &[prev_msg, cur_without_auth]);
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&full[..8]);
    tag
}

fn validate_tlv_stream(buf: &[u8]) -> bool {
    let mut off = 0;
    while off + 4 <= buf.len() {
        let l = usize::from(u16::from_be_bytes([buf[off + 2], buf[off + 3]]));
        let Some(next) = off.checked_add(4).and_then(|n| n.checked_add(l)) else {
            return false;
        };
        if next > buf.len() {
            return false;
        }
        off = next;
    }
    off == buf.len()
}

fn verify_wps_auth(auth_key: &[u8; 32], prev_msg: &[u8], cur_msg: &[u8]) -> Result<(), WpsError> {
    if cur_msg.len() < 12 {
        return Err(WpsError::InvalidMessage);
    }
    let body_len = cur_msg.len() - 12;
    let tail = &cur_msg[body_len..];
    let tail_tag = u16::from_be_bytes([tail[0], tail[1]]);
    let tail_len = u16::from_be_bytes([tail[2], tail[3]]);
    if tail_tag != ATTR_AUTHENTICATOR || tail_len != 8 {
        return Err(WpsError::MissingAttribute);
    }
    let body_without_auth = &cur_msg[..body_len];
    if !validate_tlv_stream(body_without_auth) {
        return Err(WpsError::InvalidMessage);
    }
    let expected = compute_wps_auth(auth_key, prev_msg, body_without_auth);
    if !ct_eq(&tail[4..12], &expected) {
        return Err(WpsError::AuthenticatorMismatch);
    }
    Ok(())
}

fn verify_key_wrap_auth(auth_key: &[u8; 32], plain: &[u8]) -> Result<(), WpsError> {
    if plain.len() < 12 {
        return Err(WpsError::InvalidMessage);
    }
    let body_len = plain.len() - 12;
    let tail = &plain[body_len..];
    let tail_tag = u16::from_be_bytes([tail[0], tail[1]]);
    let tail_len = u16::from_be_bytes([tail[2], tail[3]]);
    if tail_tag != ATTR_KEY_WRAP_AUTH || tail_len != 8 {
        return Err(WpsError::MissingAttribute);
    }
    let body = &plain[..body_len];
    if !validate_tlv_stream(body) {
        return Err(WpsError::InvalidMessage);
    }
    let expected = compute_wps_auth(auth_key, &[], body);
    if !ct_eq(&tail[4..12], &expected) {
        return Err(WpsError::AuthenticatorMismatch);
    }
    Ok(())
}

fn aes_cbc_encrypt_pkcs7(
    kwk: &[u8; 16],
    iv: &[u8; 16],
    plain: &[u8],
    out: &mut [u8],
) -> Result<usize, WpsError> {
    let pad = 16 - (plain.len() % 16);
    let total = plain.len() + pad;
    if out.len() < 16 + total {
        return Err(WpsError::BufferTooSmall);
    }
    out[..16].copy_from_slice(iv);
    out[16..16 + plain.len()].copy_from_slice(plain);
    for b in &mut out[16 + plain.len()..16 + total] {
        *b = pad as u8;
    }
    aes_128_cbc_encrypt(kwk, iv, &mut out[16..16 + total]).map_err(|_| WpsError::CryptoFailed)?;
    Ok(16 + total)
}

fn aes_cbc_decrypt_pkcs7(
    kwk: &[u8; 16],
    enc_attr: &[u8],
    out: &mut [u8],
) -> Result<usize, WpsError> {
    if enc_attr.len() < 32 || !(enc_attr.len() - 16).is_multiple_of(16) {
        return Err(WpsError::InvalidMessage);
    }
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&enc_attr[..16]);
    let ct = &enc_attr[16..];
    if out.len() < ct.len() {
        return Err(WpsError::BufferTooSmall);
    }
    out[..ct.len()].copy_from_slice(ct);
    aes_128_cbc_decrypt(kwk, &iv, &mut out[..ct.len()]).map_err(|_| WpsError::CryptoFailed)?;
    let pad = usize::from(out[ct.len() - 1]);
    if pad == 0 || pad > 16 || pad > ct.len() {
        zeroize_bytes(&mut out[..ct.len()]);
        return Err(WpsError::InvalidMessage);
    }
    let mut bad = 0u8;
    for &b in &out[ct.len() - pad..ct.len()] {
        bad |= b ^ (pad as u8);
    }
    if bad != 0 {
        zeroize_bytes(&mut out[..ct.len()]);
        return Err(WpsError::InvalidMessage);
    }
    Ok(ct.len() - pad)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnrolleeState {
    Init,
    SentM1,
    SentM3,
    SentM5,
    SentM7,
    Done,
}

/// Pure-Rust WPS Enrollee state machine (PBC & 8-digit PIN over EAP-WSC M1..M8).
pub struct WpsEnrollee {
    mode: WpsMode,
    mac: [u8; 6],
    uuid: [u8; 16],
    priv_key: [u8; 32],
    pub_key: [u8; 192],
    e_nonce: [u8; 16],
    r_nonce: [u8; 16],
    r_pub: [u8; 192],
    auth_key: [u8; 32],
    kwk: [u8; 16],
    e_s1: [u8; 16],
    e_s2: [u8; 16],
    psk1: [u8; 16],
    psk2: [u8; 16],
    r_hash1: [u8; 32],
    r_hash2: [u8; 32],
    last_tx: [u8; 512],
    last_tx_len: usize,
    iv_counter: u32,
    state: EnrolleeState,
}

impl Drop for WpsEnrollee {
    fn drop(&mut self) {
        if let WpsMode::Pin(ref mut pin) = self.mode {
            zeroize_bytes(pin);
        }
        zeroize_bytes(&mut self.priv_key);
        zeroize_bytes(&mut self.e_nonce);
        zeroize_bytes(&mut self.r_nonce);
        zeroize_bytes(&mut self.auth_key);
        zeroize_bytes(&mut self.kwk);
        zeroize_bytes(&mut self.e_s1);
        zeroize_bytes(&mut self.e_s2);
        zeroize_bytes(&mut self.psk1);
        zeroize_bytes(&mut self.psk2);
        zeroize_bytes(&mut self.r_hash1);
        zeroize_bytes(&mut self.r_hash2);
        zeroize_bytes(&mut self.last_tx);
    }
}

impl WpsEnrollee {
    /// Creates a new WPS Enrollee. Returns `WpsError::InvalidPin` if an 8-digit PIN fails check-digit validation.
    pub fn new(
        mode: WpsMode,
        mac: [u8; 6],
        uuid: [u8; 16],
        entropy: &[u8; 32],
    ) -> Result<Self, WpsError> {
        if let WpsMode::Pin(ref pin) = mode {
            if !validate_wps_pin(pin) {
                return Err(WpsError::InvalidPin);
            }
        }
        let pub_key = dh1536_gen_pub(entropy);
        let mut e_nonce_h = sha256_vector(&[entropy, b"e_nonce"]);
        let mut s1_h = sha256_vector(&[entropy, b"e_s1"]);
        let mut s2_h = sha256_vector(&[entropy, b"e_s2"]);
        let mut e_nonce = [0u8; 16];
        let mut e_s1 = [0u8; 16];
        let mut e_s2 = [0u8; 16];
        e_nonce.copy_from_slice(&e_nonce_h[..16]);
        e_s1.copy_from_slice(&s1_h[..16]);
        e_s2.copy_from_slice(&s2_h[..16]);
        zeroize_bytes(&mut e_nonce_h);
        zeroize_bytes(&mut s1_h);
        zeroize_bytes(&mut s2_h);
        Ok(Self {
            mode,
            mac,
            uuid,
            priv_key: *entropy,
            pub_key,
            e_nonce,
            r_nonce: [0u8; 16],
            r_pub: [0u8; 192],
            auth_key: [0u8; 32],
            kwk: [0u8; 16],
            e_s1,
            e_s2,
            psk1: [0u8; 16],
            psk2: [0u8; 16],
            r_hash1: [0u8; 32],
            r_hash2: [0u8; 32],
            last_tx: [0u8; 512],
            last_tx_len: 0,
            iv_counter: 0,
            state: EnrolleeState::Init,
        })
    }

    fn next_cbc_iv(&mut self, label: &[u8]) -> [u8; 16] {
        self.iv_counter = self.iv_counter.wrapping_add(1);
        let ctr = self.iv_counter.to_be_bytes();
        let mut h = hmac_sha256_vector(
            &self.priv_key,
            &[label, &ctr, &self.e_nonce, &self.r_nonce, &self.auth_key],
        );
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&h[..16]);
        zeroize_bytes(&mut h);
        iv
    }

    /// Builds WPS M1 message.
    pub fn build_m1(&mut self, out: &mut [u8]) -> Result<usize, WpsError> {
        let mut off = 0;
        put_tlv(out, &mut off, ATTR_VERSION, &[0x10])?;
        put_tlv(out, &mut off, ATTR_MSG_TYPE, &[WPS_M1])?;
        put_tlv(out, &mut off, ATTR_UUID_E, &self.uuid)?;
        put_tlv(out, &mut off, ATTR_MAC_ADDR, &self.mac)?;
        put_tlv(out, &mut off, ATTR_ENROLLEE_NONCE, &self.e_nonce)?;
        put_tlv(out, &mut off, ATTR_PUBLIC_KEY, &self.pub_key)?;
        put_tlv(
            out,
            &mut off,
            ATTR_AUTH_TYPE_FLAGS,
            &0x0022u16.to_be_bytes(),
        )?;
        put_tlv(
            out,
            &mut off,
            ATTR_ENCR_TYPE_FLAGS,
            &0x0008u16.to_be_bytes(),
        )?;
        put_tlv(out, &mut off, ATTR_CONN_TYPE_FLAGS, &[0x01])?;
        put_tlv(out, &mut off, ATTR_CONFIG_METHODS, &0x0088u16.to_be_bytes())?;
        let dev_pw_id: u16 = match self.mode {
            WpsMode::Pbc => 0x0004,
            WpsMode::Pin(_) => 0x0000,
        };
        put_tlv(
            out,
            &mut off,
            ATTR_DEV_PASSWORD_ID,
            &dev_pw_id.to_be_bytes(),
        )?;
        self.last_tx[..off].copy_from_slice(&out[..off]);
        self.last_tx_len = off;
        self.state = EnrolleeState::SentM1;
        Ok(off)
    }

    /// Processes an incoming M2, M4, M6, or M8 message and builds M3, M5, M7, or extracts `WpsCredential`.
    pub fn handle_message(&mut self, msg: &[u8], out: &mut [u8]) -> Result<WpsStep, WpsError> {
        let msg_type = find_tlv(msg, ATTR_MSG_TYPE)
            .and_then(|v| v.first().copied())
            .ok_or(WpsError::MissingAttribute)?;
        match (self.state, msg_type) {
            (EnrolleeState::SentM1, WPS_M2) => self.on_m2(msg, out),
            (EnrolleeState::SentM3, WPS_M4) => self.on_m4(msg, out),
            (EnrolleeState::SentM5, WPS_M6) => self.on_m6(msg, out),
            (EnrolleeState::SentM7, WPS_M8) => self.on_m8(msg, out),
            _ => Err(WpsError::InvalidState),
        }
    }

    fn on_m2(&mut self, msg: &[u8], out: &mut [u8]) -> Result<WpsStep, WpsError> {
        let r_nonce = find_tlv(msg, ATTR_REGISTRAR_NONCE).ok_or(WpsError::MissingAttribute)?;
        let r_pub = find_tlv(msg, ATTR_PUBLIC_KEY).ok_or(WpsError::MissingAttribute)?;
        if r_nonce.len() != 16 || r_pub.len() != 192 || ct_eq(r_nonce, &self.e_nonce) {
            return Err(WpsError::InvalidMessage);
        }
        let mut r_nonce_arr = [0u8; 16];
        let mut r_pub_arr = [0u8; 192];
        r_nonce_arr.copy_from_slice(r_nonce);
        r_pub_arr.copy_from_slice(r_pub);

        let mut shared = dh1536_shared(&self.priv_key, &r_pub_arr)?;
        let mut dh_key = sha256_vector(&[&shared]);
        zeroize_bytes(&mut shared);
        let mut kdk = hmac_sha256_vector(&dh_key, &[&self.e_nonce, &self.mac, &r_nonce_arr]);
        zeroize_bytes(&mut dh_key);
        let (mut auth_key, mut kwk, mut emsk) = kdf_wps(&kdk);
        zeroize_bytes(&mut kdk);
        zeroize_bytes(&mut emsk);

        if let Err(e) = verify_wps_auth(&auth_key, &self.last_tx[..self.last_tx_len], msg) {
            zeroize_bytes(&mut auth_key);
            zeroize_bytes(&mut kwk);
            return Err(e);
        }
        self.r_nonce = r_nonce_arr;
        self.r_pub = r_pub_arr;
        self.auth_key = auth_key;
        self.kwk = kwk;
        zeroize_bytes(&mut auth_key);
        zeroize_bytes(&mut kwk);

        let pin_bytes: &[u8] = match &self.mode {
            WpsMode::Pbc => b"00000000",
            WpsMode::Pin(p) => p,
        };
        let mut p1 = hmac_sha256_vector(&self.auth_key, &[&pin_bytes[..4]]);
        let mut p2 = hmac_sha256_vector(&self.auth_key, &[&pin_bytes[4..8]]);
        self.psk1.copy_from_slice(&p1[..16]);
        self.psk2.copy_from_slice(&p2[..16]);
        zeroize_bytes(&mut p1);
        zeroize_bytes(&mut p2);

        let e_hash1 = hmac_sha256_vector(
            &self.auth_key,
            &[&self.e_s1, &self.psk1, &self.pub_key, &self.r_pub],
        );
        let e_hash2 = hmac_sha256_vector(
            &self.auth_key,
            &[&self.e_s2, &self.psk2, &self.pub_key, &self.r_pub],
        );

        let mut off = 0;
        put_tlv(out, &mut off, ATTR_VERSION, &[0x10])?;
        put_tlv(out, &mut off, ATTR_MSG_TYPE, &[WPS_M3])?;
        put_tlv(out, &mut off, ATTR_REGISTRAR_NONCE, &self.r_nonce)?;
        put_tlv(out, &mut off, ATTR_E_HASH1, &e_hash1)?;
        put_tlv(out, &mut off, ATTR_E_HASH2, &e_hash2)?;
        let auth = compute_wps_auth(&self.auth_key, msg, &out[..off]);
        put_tlv(out, &mut off, ATTR_AUTHENTICATOR, &auth)?;
        self.last_tx[..off].copy_from_slice(&out[..off]);
        self.last_tx_len = off;
        self.state = EnrolleeState::SentM3;
        Ok(WpsStep::SendMessage(off))
    }

    fn on_m4(&mut self, msg: &[u8], out: &mut [u8]) -> Result<WpsStep, WpsError> {
        verify_wps_auth(&self.auth_key, &self.last_tx[..self.last_tx_len], msg)?;
        let rh1 = find_tlv(msg, ATTR_R_HASH1).ok_or(WpsError::MissingAttribute)?;
        let rh2 = find_tlv(msg, ATTR_R_HASH2).ok_or(WpsError::MissingAttribute)?;
        let enc = find_tlv(msg, ATTR_ENCR_SETTINGS).ok_or(WpsError::MissingAttribute)?;
        if rh1.len() != 32 || rh2.len() != 32 {
            return Err(WpsError::InvalidMessage);
        }
        self.r_hash1.copy_from_slice(rh1);
        self.r_hash2.copy_from_slice(rh2);

        let mut plain = [0u8; 128];
        let plen = aes_cbc_decrypt_pkcs7(&self.kwk, enc, &mut plain)?;
        let check_res = (|| -> Result<(), WpsError> {
            verify_key_wrap_auth(&self.auth_key, &plain[..plen])?;
            let rs1 = find_tlv(&plain[..plen], ATTR_R_SNONCE1).ok_or(WpsError::MissingAttribute)?;
            let exp_rh1 = hmac_sha256_vector(
                &self.auth_key,
                &[rs1, &self.psk1, &self.pub_key, &self.r_pub],
            );
            if !ct_eq(&exp_rh1, &self.r_hash1) {
                return Err(WpsError::AuthenticatorMismatch);
            }
            Ok(())
        })();
        zeroize_bytes(&mut plain);
        check_res?;

        let mut inner = [0u8; 64];
        let mut ioff = 0;
        let mut enc_out = [0u8; 128];
        let mut iv = self.next_cbc_iv(b"wps_m5_iv");
        let enc_res = (|| -> Result<usize, WpsError> {
            put_tlv(&mut inner, &mut ioff, ATTR_E_SNONCE1, &self.e_s1)?;
            let kwa = compute_wps_auth(&self.auth_key, &[], &inner[..ioff]);
            put_tlv(&mut inner, &mut ioff, ATTR_KEY_WRAP_AUTH, &kwa)?;
            aes_cbc_encrypt_pkcs7(&self.kwk, &iv, &inner[..ioff], &mut enc_out)
        })();
        zeroize_bytes(&mut iv);
        zeroize_bytes(&mut inner);
        let elen = enc_res?;

        let mut off = 0;
        put_tlv(out, &mut off, ATTR_VERSION, &[0x10])?;
        put_tlv(out, &mut off, ATTR_MSG_TYPE, &[WPS_M5])?;
        put_tlv(out, &mut off, ATTR_REGISTRAR_NONCE, &self.r_nonce)?;
        put_tlv(out, &mut off, ATTR_ENCR_SETTINGS, &enc_out[..elen])?;
        let auth = compute_wps_auth(&self.auth_key, msg, &out[..off]);
        put_tlv(out, &mut off, ATTR_AUTHENTICATOR, &auth)?;
        self.last_tx[..off].copy_from_slice(&out[..off]);
        self.last_tx_len = off;
        self.state = EnrolleeState::SentM5;
        Ok(WpsStep::SendMessage(off))
    }

    fn on_m6(&mut self, msg: &[u8], out: &mut [u8]) -> Result<WpsStep, WpsError> {
        verify_wps_auth(&self.auth_key, &self.last_tx[..self.last_tx_len], msg)?;
        let enc = find_tlv(msg, ATTR_ENCR_SETTINGS).ok_or(WpsError::MissingAttribute)?;
        let mut plain = [0u8; 128];
        let plen = aes_cbc_decrypt_pkcs7(&self.kwk, enc, &mut plain)?;
        let check_res = (|| -> Result<(), WpsError> {
            verify_key_wrap_auth(&self.auth_key, &plain[..plen])?;
            let rs2 = find_tlv(&plain[..plen], ATTR_R_SNONCE2).ok_or(WpsError::MissingAttribute)?;
            let exp_rh2 = hmac_sha256_vector(
                &self.auth_key,
                &[rs2, &self.psk2, &self.pub_key, &self.r_pub],
            );
            if !ct_eq(&exp_rh2, &self.r_hash2) {
                return Err(WpsError::AuthenticatorMismatch);
            }
            Ok(())
        })();
        zeroize_bytes(&mut plain);
        check_res?;

        let mut inner = [0u8; 64];
        let mut ioff = 0;
        let mut enc_out = [0u8; 128];
        let mut iv = self.next_cbc_iv(b"wps_m7_iv");
        let enc_res = (|| -> Result<usize, WpsError> {
            put_tlv(&mut inner, &mut ioff, ATTR_E_SNONCE2, &self.e_s2)?;
            let kwa = compute_wps_auth(&self.auth_key, &[], &inner[..ioff]);
            put_tlv(&mut inner, &mut ioff, ATTR_KEY_WRAP_AUTH, &kwa)?;
            aes_cbc_encrypt_pkcs7(&self.kwk, &iv, &inner[..ioff], &mut enc_out)
        })();
        zeroize_bytes(&mut iv);
        zeroize_bytes(&mut inner);
        let elen = enc_res?;

        let mut off = 0;
        put_tlv(out, &mut off, ATTR_VERSION, &[0x10])?;
        put_tlv(out, &mut off, ATTR_MSG_TYPE, &[WPS_M7])?;
        put_tlv(out, &mut off, ATTR_REGISTRAR_NONCE, &self.r_nonce)?;
        put_tlv(out, &mut off, ATTR_ENCR_SETTINGS, &enc_out[..elen])?;
        let auth = compute_wps_auth(&self.auth_key, msg, &out[..off]);
        put_tlv(out, &mut off, ATTR_AUTHENTICATOR, &auth)?;
        self.last_tx[..off].copy_from_slice(&out[..off]);
        self.last_tx_len = off;
        self.state = EnrolleeState::SentM7;
        Ok(WpsStep::SendMessage(off))
    }

    fn on_m8(&mut self, msg: &[u8], out: &mut [u8]) -> Result<WpsStep, WpsError> {
        verify_wps_auth(&self.auth_key, &self.last_tx[..self.last_tx_len], msg)?;
        let enc = find_tlv(msg, ATTR_ENCR_SETTINGS).ok_or(WpsError::MissingAttribute)?;
        let mut plain = [0u8; 256];
        let plen = aes_cbc_decrypt_pkcs7(&self.kwk, enc, &mut plain)?;
        let parse_res = (|| -> Result<WpsCredential, WpsError> {
            verify_key_wrap_auth(&self.auth_key, &plain[..plen])?;
            let cred_tlv =
                find_tlv(&plain[..plen], ATTR_CREDENTIAL).ok_or(WpsError::MissingAttribute)?;
            let ssid_b = find_tlv(cred_tlv, ATTR_SSID).ok_or(WpsError::MissingAttribute)?;
            let key_b = find_tlv(cred_tlv, ATTR_NETWORK_KEY).ok_or(WpsError::MissingAttribute)?;
            if ssid_b.len() > 32 || key_b.len() > 64 {
                return Err(WpsError::InvalidMessage);
            }
            let auth_type = find_tlv(cred_tlv, ATTR_AUTH_TYPE)
                .and_then(|b| (b.len() == 2).then(|| u16::from_be_bytes([b[0], b[1]])))
                .unwrap_or(0x0020);
            let enc_type = find_tlv(cred_tlv, ATTR_ENCR_TYPE)
                .and_then(|b| (b.len() == 2).then(|| u16::from_be_bytes([b[0], b[1]])))
                .unwrap_or(0x0008);

            let mut cred = WpsCredential {
                ssid: [0u8; 32],
                ssid_len: ssid_b.len(),
                network_key: [0u8; 64],
                network_key_len: key_b.len(),
                auth_type,
                enc_type,
            };
            cred.ssid[..ssid_b.len()].copy_from_slice(ssid_b);
            cred.network_key[..key_b.len()].copy_from_slice(key_b);
            Ok(cred)
        })();
        zeroize_bytes(&mut plain);
        let cred = parse_res?;

        let mut off = 0;
        put_tlv(out, &mut off, ATTR_VERSION, &[0x10])?;
        put_tlv(out, &mut off, ATTR_MSG_TYPE, &[0x0F])?; // WSC_Done
        put_tlv(out, &mut off, ATTR_ENROLLEE_NONCE, &self.e_nonce)?;
        put_tlv(out, &mut off, ATTR_REGISTRAR_NONCE, &self.r_nonce)?;
        self.state = EnrolleeState::Done;
        Ok(WpsStep::Done {
            tx_len: off,
            credential: cred,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegistrarState {
    Init,
    SentM2,
    SentM4,
    SentM6,
    Done,
}

/// Pure-Rust WPS Registrar state machine for M1..M8 credential provisioning.
pub struct WpsRegistrar {
    mode: WpsMode,
    uuid: [u8; 16],
    priv_key: [u8; 32],
    pub_key: [u8; 192],
    r_nonce: [u8; 16],
    r_s1: [u8; 16],
    r_s2: [u8; 16],
    credential: WpsCredential,
    e_nonce: [u8; 16],
    e_mac: [u8; 6],
    e_pub: [u8; 192],
    auth_key: [u8; 32],
    kwk: [u8; 16],
    psk1: [u8; 16],
    psk2: [u8; 16],
    e_hash1: [u8; 32],
    e_hash2: [u8; 32],
    last_tx: [u8; 512],
    last_tx_len: usize,
    iv_counter: u64,
    state: RegistrarState,
}

impl Drop for WpsRegistrar {
    fn drop(&mut self) {
        if let WpsMode::Pin(ref mut pin) = self.mode {
            zeroize_bytes(pin);
        }
        zeroize_bytes(&mut self.priv_key);
        zeroize_bytes(&mut self.r_nonce);
        zeroize_bytes(&mut self.r_s1);
        zeroize_bytes(&mut self.r_s2);
        self.credential.zeroize();
        zeroize_bytes(&mut self.e_nonce);
        zeroize_bytes(&mut self.auth_key);
        zeroize_bytes(&mut self.kwk);
        zeroize_bytes(&mut self.psk1);
        zeroize_bytes(&mut self.psk2);
        zeroize_bytes(&mut self.e_hash1);
        zeroize_bytes(&mut self.e_hash2);
        zeroize_bytes(&mut self.last_tx);
    }
}

impl WpsRegistrar {
    pub fn new(
        mode: WpsMode,
        uuid: [u8; 16],
        entropy: &[u8; 32],
        credential: WpsCredential,
    ) -> Result<Self, WpsError> {
        if let WpsMode::Pin(ref pin) = mode {
            if !validate_wps_pin(pin) {
                return Err(WpsError::InvalidPin);
            }
        }
        let pub_key = dh1536_gen_pub(entropy);
        let mut rn = sha256_vector(&[entropy, b"r_nonce"]);
        let mut s1 = sha256_vector(&[entropy, b"r_s1"]);
        let mut s2 = sha256_vector(&[entropy, b"r_s2"]);
        let mut r_nonce = [0u8; 16];
        let mut r_s1 = [0u8; 16];
        let mut r_s2 = [0u8; 16];
        r_nonce.copy_from_slice(&rn[..16]);
        r_s1.copy_from_slice(&s1[..16]);
        r_s2.copy_from_slice(&s2[..16]);
        zeroize_bytes(&mut rn);
        zeroize_bytes(&mut s1);
        zeroize_bytes(&mut s2);
        Ok(Self {
            mode,
            uuid,
            priv_key: *entropy,
            pub_key,
            r_nonce,
            r_s1,
            r_s2,
            credential,
            e_nonce: [0u8; 16],
            e_mac: [0u8; 6],
            e_pub: [0u8; 192],
            auth_key: [0u8; 32],
            kwk: [0u8; 16],
            psk1: [0u8; 16],
            psk2: [0u8; 16],
            e_hash1: [0u8; 32],
            e_hash2: [0u8; 32],
            last_tx: [0u8; 512],
            last_tx_len: 0,
            iv_counter: 0,
            state: RegistrarState::Init,
        })
    }

    fn next_cbc_iv(&mut self, label: &[u8]) -> [u8; 16] {
        self.iv_counter = self.iv_counter.wrapping_add(1);
        let ctr = self.iv_counter.to_be_bytes();
        let mut h = hmac_sha256_vector(
            &self.priv_key,
            &[label, &ctr, &self.e_nonce, &self.r_nonce, &self.auth_key],
        );
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&h[..16]);
        zeroize_bytes(&mut h);
        iv
    }

    pub fn handle_message(&mut self, msg: &[u8], out: &mut [u8]) -> Result<usize, WpsError> {
        let msg_type = find_tlv(msg, ATTR_MSG_TYPE)
            .and_then(|v| v.first().copied())
            .ok_or(WpsError::MissingAttribute)?;
        match (self.state, msg_type) {
            (RegistrarState::Init, WPS_M1) => self.on_m1(msg, out),
            (RegistrarState::SentM2, WPS_M3) => self.on_m3(msg, out),
            (RegistrarState::SentM4, WPS_M5) => self.on_m5(msg, out),
            (RegistrarState::SentM6, WPS_M7) => self.on_m7(msg, out),
            _ => Err(WpsError::InvalidState),
        }
    }

    fn on_m1(&mut self, msg: &[u8], out: &mut [u8]) -> Result<usize, WpsError> {
        let en = find_tlv(msg, ATTR_ENROLLEE_NONCE).ok_or(WpsError::MissingAttribute)?;
        let mac = find_tlv(msg, ATTR_MAC_ADDR).ok_or(WpsError::MissingAttribute)?;
        let epk = find_tlv(msg, ATTR_PUBLIC_KEY).ok_or(WpsError::MissingAttribute)?;
        if en.len() != 16 || mac.len() != 6 || epk.len() != 192 {
            return Err(WpsError::InvalidMessage);
        }
        let mut e_pub_arr = [0u8; 192];
        e_pub_arr.copy_from_slice(epk);
        let mut shared = dh1536_shared(&self.priv_key, &e_pub_arr)?;

        self.e_nonce.copy_from_slice(en);
        self.e_mac.copy_from_slice(mac);
        self.e_pub = e_pub_arr;

        let mut dh_key = sha256_vector(&[&shared]);
        zeroize_bytes(&mut shared);
        let mut kdk = hmac_sha256_vector(&dh_key, &[&self.e_nonce, &self.e_mac, &self.r_nonce]);
        zeroize_bytes(&mut dh_key);
        let (mut auth_key, mut kwk, mut emsk) = kdf_wps(&kdk);
        zeroize_bytes(&mut kdk);
        zeroize_bytes(&mut emsk);
        self.auth_key = auth_key;
        self.kwk = kwk;
        zeroize_bytes(&mut auth_key);
        zeroize_bytes(&mut kwk);

        let pin_bytes: &[u8] = match &self.mode {
            WpsMode::Pbc => b"00000000",
            WpsMode::Pin(p) => p,
        };
        let mut p1 = hmac_sha256_vector(&self.auth_key, &[&pin_bytes[..4]]);
        let mut p2 = hmac_sha256_vector(&self.auth_key, &[&pin_bytes[4..8]]);
        self.psk1.copy_from_slice(&p1[..16]);
        self.psk2.copy_from_slice(&p2[..16]);
        zeroize_bytes(&mut p1);
        zeroize_bytes(&mut p2);

        let mut off = 0;
        put_tlv(out, &mut off, ATTR_VERSION, &[0x10])?;
        put_tlv(out, &mut off, ATTR_MSG_TYPE, &[WPS_M2])?;
        put_tlv(out, &mut off, ATTR_ENROLLEE_NONCE, &self.e_nonce)?;
        put_tlv(out, &mut off, ATTR_REGISTRAR_NONCE, &self.r_nonce)?;
        put_tlv(out, &mut off, ATTR_UUID_R, &self.uuid)?;
        put_tlv(out, &mut off, ATTR_PUBLIC_KEY, &self.pub_key)?;
        put_tlv(
            out,
            &mut off,
            ATTR_AUTH_TYPE_FLAGS,
            &0x0022u16.to_be_bytes(),
        )?;
        put_tlv(
            out,
            &mut off,
            ATTR_ENCR_TYPE_FLAGS,
            &0x0008u16.to_be_bytes(),
        )?;
        put_tlv(out, &mut off, ATTR_CONN_TYPE_FLAGS, &[0x01])?;
        put_tlv(out, &mut off, ATTR_CONFIG_METHODS, &0x0088u16.to_be_bytes())?;
        let auth = compute_wps_auth(&self.auth_key, msg, &out[..off]);
        put_tlv(out, &mut off, ATTR_AUTHENTICATOR, &auth)?;
        self.last_tx[..off].copy_from_slice(&out[..off]);
        self.last_tx_len = off;
        self.state = RegistrarState::SentM2;
        Ok(off)
    }

    fn on_m3(&mut self, msg: &[u8], out: &mut [u8]) -> Result<usize, WpsError> {
        verify_wps_auth(&self.auth_key, &self.last_tx[..self.last_tx_len], msg)?;
        let eh1 = find_tlv(msg, ATTR_E_HASH1).ok_or(WpsError::MissingAttribute)?;
        let eh2 = find_tlv(msg, ATTR_E_HASH2).ok_or(WpsError::MissingAttribute)?;
        if eh1.len() != 32 || eh2.len() != 32 {
            return Err(WpsError::InvalidMessage);
        }
        self.e_hash1.copy_from_slice(eh1);
        self.e_hash2.copy_from_slice(eh2);

        let rh1 = hmac_sha256_vector(
            &self.auth_key,
            &[&self.r_s1, &self.psk1, &self.e_pub, &self.pub_key],
        );
        let rh2 = hmac_sha256_vector(
            &self.auth_key,
            &[&self.r_s2, &self.psk2, &self.e_pub, &self.pub_key],
        );
        let mut inner = [0u8; 64];
        let mut ioff = 0;
        let mut enc_out = [0u8; 128];
        let mut iv = self.next_cbc_iv(b"wps_m4_iv");
        let enc_res = (|| -> Result<usize, WpsError> {
            put_tlv(&mut inner, &mut ioff, ATTR_R_SNONCE1, &self.r_s1)?;
            let kwa = compute_wps_auth(&self.auth_key, &[], &inner[..ioff]);
            put_tlv(&mut inner, &mut ioff, ATTR_KEY_WRAP_AUTH, &kwa)?;
            aes_cbc_encrypt_pkcs7(&self.kwk, &iv, &inner[..ioff], &mut enc_out)
        })();
        zeroize_bytes(&mut iv);
        zeroize_bytes(&mut inner);
        let elen = enc_res?;

        let mut off = 0;
        put_tlv(out, &mut off, ATTR_VERSION, &[0x10])?;
        put_tlv(out, &mut off, ATTR_MSG_TYPE, &[WPS_M4])?;
        put_tlv(out, &mut off, ATTR_ENROLLEE_NONCE, &self.e_nonce)?;
        put_tlv(out, &mut off, ATTR_R_HASH1, &rh1)?;
        put_tlv(out, &mut off, ATTR_R_HASH2, &rh2)?;
        put_tlv(out, &mut off, ATTR_ENCR_SETTINGS, &enc_out[..elen])?;
        let auth = compute_wps_auth(&self.auth_key, msg, &out[..off]);
        put_tlv(out, &mut off, ATTR_AUTHENTICATOR, &auth)?;
        self.last_tx[..off].copy_from_slice(&out[..off]);
        self.last_tx_len = off;
        self.state = RegistrarState::SentM4;
        Ok(off)
    }

    fn on_m5(&mut self, msg: &[u8], out: &mut [u8]) -> Result<usize, WpsError> {
        verify_wps_auth(&self.auth_key, &self.last_tx[..self.last_tx_len], msg)?;
        let enc = find_tlv(msg, ATTR_ENCR_SETTINGS).ok_or(WpsError::MissingAttribute)?;
        let mut plain = [0u8; 128];
        let plen = aes_cbc_decrypt_pkcs7(&self.kwk, enc, &mut plain)?;
        let check_res = (|| -> Result<(), WpsError> {
            verify_key_wrap_auth(&self.auth_key, &plain[..plen])?;
            let es1 = find_tlv(&plain[..plen], ATTR_E_SNONCE1).ok_or(WpsError::MissingAttribute)?;
            let exp = hmac_sha256_vector(
                &self.auth_key,
                &[es1, &self.psk1, &self.e_pub, &self.pub_key],
            );
            if !ct_eq(&exp, &self.e_hash1) {
                return Err(WpsError::AuthenticatorMismatch);
            }
            Ok(())
        })();
        zeroize_bytes(&mut plain);
        check_res?;

        let mut inner = [0u8; 64];
        let mut ioff = 0;
        let mut enc_out = [0u8; 128];
        let mut iv = self.next_cbc_iv(b"wps_m6_iv");
        let enc_res = (|| -> Result<usize, WpsError> {
            put_tlv(&mut inner, &mut ioff, ATTR_R_SNONCE2, &self.r_s2)?;
            let kwa = compute_wps_auth(&self.auth_key, &[], &inner[..ioff]);
            put_tlv(&mut inner, &mut ioff, ATTR_KEY_WRAP_AUTH, &kwa)?;
            aes_cbc_encrypt_pkcs7(&self.kwk, &iv, &inner[..ioff], &mut enc_out)
        })();
        zeroize_bytes(&mut iv);
        zeroize_bytes(&mut inner);
        let elen = enc_res?;

        let mut off = 0;
        put_tlv(out, &mut off, ATTR_VERSION, &[0x10])?;
        put_tlv(out, &mut off, ATTR_MSG_TYPE, &[WPS_M6])?;
        put_tlv(out, &mut off, ATTR_ENROLLEE_NONCE, &self.e_nonce)?;
        put_tlv(out, &mut off, ATTR_ENCR_SETTINGS, &enc_out[..elen])?;
        let auth = compute_wps_auth(&self.auth_key, msg, &out[..off]);
        put_tlv(out, &mut off, ATTR_AUTHENTICATOR, &auth)?;
        self.last_tx[..off].copy_from_slice(&out[..off]);
        self.last_tx_len = off;
        self.state = RegistrarState::SentM6;
        Ok(off)
    }

    fn on_m7(&mut self, msg: &[u8], out: &mut [u8]) -> Result<usize, WpsError> {
        verify_wps_auth(&self.auth_key, &self.last_tx[..self.last_tx_len], msg)?;
        let enc = find_tlv(msg, ATTR_ENCR_SETTINGS).ok_or(WpsError::MissingAttribute)?;
        let mut plain = [0u8; 128];
        let plen = aes_cbc_decrypt_pkcs7(&self.kwk, enc, &mut plain)?;
        let check_res = (|| -> Result<(), WpsError> {
            verify_key_wrap_auth(&self.auth_key, &plain[..plen])?;
            let es2 = find_tlv(&plain[..plen], ATTR_E_SNONCE2).ok_or(WpsError::MissingAttribute)?;
            let exp = hmac_sha256_vector(
                &self.auth_key,
                &[es2, &self.psk2, &self.e_pub, &self.pub_key],
            );
            if !ct_eq(&exp, &self.e_hash2) {
                return Err(WpsError::AuthenticatorMismatch);
            }
            Ok(())
        })();
        zeroize_bytes(&mut plain);
        check_res?;

        let mut cred_inner = [0u8; 160];
        let mut coff = 0;
        let mut inner = [0u8; 200];
        let mut ioff = 0;
        let mut enc_out = [0u8; 256];
        let mut iv = self.next_cbc_iv(b"wps_m8_iv");
        let enc_res = (|| -> Result<usize, WpsError> {
            put_tlv(
                &mut cred_inner,
                &mut coff,
                ATTR_SSID,
                self.credential.ssid_bytes(),
            )?;
            put_tlv(
                &mut cred_inner,
                &mut coff,
                ATTR_AUTH_TYPE,
                &self.credential.auth_type.to_be_bytes(),
            )?;
            put_tlv(
                &mut cred_inner,
                &mut coff,
                ATTR_ENCR_TYPE,
                &self.credential.enc_type.to_be_bytes(),
            )?;
            put_tlv(
                &mut cred_inner,
                &mut coff,
                ATTR_NETWORK_KEY,
                self.credential.key_bytes(),
            )?;
            put_tlv(&mut inner, &mut ioff, ATTR_CREDENTIAL, &cred_inner[..coff])?;
            let kwa = compute_wps_auth(&self.auth_key, &[], &inner[..ioff]);
            put_tlv(&mut inner, &mut ioff, ATTR_KEY_WRAP_AUTH, &kwa)?;
            aes_cbc_encrypt_pkcs7(&self.kwk, &iv, &inner[..ioff], &mut enc_out)
        })();
        zeroize_bytes(&mut iv);
        zeroize_bytes(&mut cred_inner);
        zeroize_bytes(&mut inner);
        let elen = enc_res?;

        let mut off = 0;
        put_tlv(out, &mut off, ATTR_VERSION, &[0x10])?;
        put_tlv(out, &mut off, ATTR_MSG_TYPE, &[WPS_M8])?;
        put_tlv(out, &mut off, ATTR_ENROLLEE_NONCE, &self.e_nonce)?;
        put_tlv(out, &mut off, ATTR_ENCR_SETTINGS, &enc_out[..elen])?;
        let auth = compute_wps_auth(&self.auth_key, msg, &out[..off]);
        put_tlv(out, &mut off, ATTR_AUTHENTICATOR, &auth)?;
        self.last_tx[..off].copy_from_slice(&out[..off]);
        self.last_tx_len = off;
        self.state = RegistrarState::Done;
        Ok(off)
    }
}

/// Builds a WSC Vendor-Specific Information Element (`0xDD`, OUI `00:50:F2:04`) for Probe/Assoc Req.
pub fn build_wps_ie(is_assoc_req: bool, out: &mut [u8]) -> Result<usize, WpsError> {
    let mut tlv = [0u8; 24];
    let mut toff = 0;
    put_tlv(&mut tlv, &mut toff, ATTR_VERSION, &[0x10])?;
    let req_type = if is_assoc_req { 0x01u8 } else { 0x00u8 };
    put_tlv(&mut tlv, &mut toff, 0x103A, &[req_type])?; // Request Type: Enrollee
    let total = 2 + 4 + toff;
    if out.len() < total {
        return Err(WpsError::BufferTooSmall);
    }
    out[0] = 0xDD;
    out[1] = (4 + toff) as u8;
    out[2..6].copy_from_slice(&WPS_IE_OUI);
    out[6..total].copy_from_slice(&tlv[..toff]);
    Ok(total)
}

// ============================================================================
// Wi-Fi Easy Connect (DPP)
// ============================================================================

const B64_ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(src: &[u8], out: &mut [u8]) -> Result<usize, DppError> {
    let mut oi = 0;
    let mut i = 0;
    while i < src.len() {
        let b0 = src[i];
        let b1 = if i + 1 < src.len() { src[i + 1] } else { 0 };
        let b2 = if i + 2 < src.len() { src[i + 2] } else { 0 };
        if oi + 4 > out.len() {
            return Err(DppError::BufferTooSmall);
        }
        out[oi] = B64_ALPHA[usize::from(b0 >> 2)];
        out[oi + 1] = B64_ALPHA[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))];
        out[oi + 2] = if i + 1 < src.len() {
            B64_ALPHA[usize::from(((b1 & 0x0F) << 2) | (b2 >> 6))]
        } else {
            b'='
        };
        out[oi + 3] = if i + 2 < src.len() {
            B64_ALPHA[usize::from(b2 & 0x3F)]
        } else {
            b'='
        };
        oi += 4;
        i += 3;
    }
    Ok(oi)
}

fn b64_val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn b64_decode(src: &[u8], out: &mut [u8]) -> Result<usize, DppError> {
    if !src.len().is_multiple_of(4) {
        return Err(DppError::InvalidUri);
    }
    let chunks = src.as_chunks::<4>().0;
    let num_chunks = chunks.len();
    let mut oi = 0;
    for (ci, chunk) in chunks.iter().enumerate() {
        let is_last = ci + 1 == num_chunks;
        if (chunk[2] == b'=' || chunk[3] == b'=') && !is_last {
            return Err(DppError::InvalidUri);
        }
        if chunk[2] == b'=' && chunk[3] != b'=' {
            return Err(DppError::InvalidUri);
        }
        let v0 = b64_val(chunk[0]).ok_or(DppError::InvalidUri)?;
        let v1 = b64_val(chunk[1]).ok_or(DppError::InvalidUri)?;
        if oi >= out.len() {
            return Err(DppError::BufferTooSmall);
        }
        out[oi] = (v0 << 2) | (v1 >> 4);
        oi += 1;
        if chunk[2] != b'=' {
            let v2 = b64_val(chunk[2]).ok_or(DppError::InvalidUri)?;
            if oi >= out.len() {
                return Err(DppError::BufferTooSmall);
            }
            out[oi] = (v1 << 4) | (v2 >> 2);
            oi += 1;
            if chunk[3] != b'=' {
                let v3 = b64_val(chunk[3]).ok_or(DppError::InvalidUri)?;
                if oi >= out.len() {
                    return Err(DppError::BufferTooSmall);
                }
                out[oi] = (v2 << 6) | v3;
                oi += 1;
            }
        }
    }
    Ok(oi)
}

/// DPP Bootstrapping Information parsed from or encoded into a `DPP:...;;` QR URI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DppBootstrapInfo {
    pub mac: Option<[u8; 6]>,
    pub channel: u8,
    pub pub_key_compressed: [u8; 33],
}

impl DppBootstrapInfo {
    /// Encodes as `DPP:C:81/<ch>;M:<hex>;K:<base64>;;`.
    pub fn to_qr_uri(&self, out: &mut [u8]) -> Result<usize, DppError> {
        let mut off = 0;
        let push = |out: &mut [u8], off: &mut usize, s: &[u8]| -> Result<(), DppError> {
            if *off + s.len() > out.len() {
                return Err(DppError::BufferTooSmall);
            }
            out[*off..*off + s.len()].copy_from_slice(s);
            *off += s.len();
            Ok(())
        };
        push(out, &mut off, b"DPP:C:81/")?;
        let ch = self.channel;
        if ch >= 100 {
            push(
                out,
                &mut off,
                &[b'0' + (ch / 100), b'0' + ((ch / 10) % 10), b'0' + (ch % 10)],
            )?;
        } else if ch >= 10 {
            push(out, &mut off, &[b'0' + (ch / 10), b'0' + (ch % 10)])?;
        } else {
            push(out, &mut off, &[b'0' + ch])?;
        }
        if let Some(mac) = self.mac {
            push(out, &mut off, b";M:")?;
            const HEX: &[u8; 16] = b"0123456789abcdef";
            for &b in &mac {
                push(
                    out,
                    &mut off,
                    &[HEX[usize::from(b >> 4)], HEX[usize::from(b & 0x0F)]],
                )?;
            }
        }
        push(out, &mut off, b";K:")?;
        let mut b64 = [0u8; 64];
        let blen = b64_encode(&self.pub_key_compressed, &mut b64)?;
        push(out, &mut off, &b64[..blen])?;
        push(out, &mut off, b";;")?;
        Ok(off)
    }

    /// Parses a `DPP:...;;` bootstrapping QR URI.
    pub fn from_qr_uri(uri: &str) -> Result<Self, DppError> {
        let rest = uri.strip_prefix("DPP:").ok_or(DppError::InvalidUri)?;
        let body = rest.strip_suffix(";;").unwrap_or(rest);
        let mut mac = None;
        let mut channel = 6u8;
        let mut pub_key = None;
        for part in body.split(';') {
            if let Some(cval) = part.strip_prefix("C:") {
                if let Some((_, ch_s)) = cval.split_once('/') {
                    if let Ok(ch) = ch_s.parse::<u8>() {
                        channel = ch;
                    }
                }
            } else if let Some(mval) = part.strip_prefix("M:") {
                let mb = mval.as_bytes();
                if mb.len() != 12 {
                    return Err(DppError::InvalidUri);
                }
                let mut m = [0u8; 6];
                for (i, slot) in m.iter_mut().enumerate() {
                    let hi = hex_nibble(mb[i * 2]).ok_or(DppError::InvalidUri)?;
                    let lo = hex_nibble(mb[i * 2 + 1]).ok_or(DppError::InvalidUri)?;
                    *slot = (hi << 4) | lo;
                }
                mac = Some(m);
            } else if let Some(kval) = part.strip_prefix("K:") {
                let mut raw = [0u8; 128];
                let rlen = b64_decode(kval.as_bytes(), &mut raw)?;
                if rlen == 33 && (raw[0] == 0x02 || raw[0] == 0x03) {
                    let mut pk = [0u8; 33];
                    pk.copy_from_slice(&raw[..33]);
                    pub_key = Some(pk);
                }
            }
        }
        Ok(Self {
            mac,
            channel,
            pub_key_compressed: pub_key.ok_or(DppError::InvalidUri)?,
        })
    }
}

const fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// DPP Configuration Object returned after Config Exchange.
///
/// Retains `Copy` for `const fn` accessor compatibility in downstream crates;
/// callers should invoke [`DppConfigObject::zeroize`] when discarding copies.
#[derive(Clone, Copy, Eq)]
pub struct DppConfigObject {
    pub ssid: [u8; 32],
    pub ssid_len: usize,
    pub passphrase: [u8; 64],
    pub passphrase_len: usize,
}

impl DppConfigObject {
    /// Constructs a validated `DppConfigObject`.
    pub fn new(ssid: &[u8], passphrase: &[u8]) -> Result<Self, DppError> {
        if ssid.is_empty() || ssid.len() > 32 || passphrase.len() > 64 {
            return Err(DppError::InvalidFrame);
        }
        let mut out = Self {
            ssid: [0u8; 32],
            ssid_len: ssid.len(),
            passphrase: [0u8; 64],
            passphrase_len: passphrase.len(),
        };
        out.ssid[..ssid.len()].copy_from_slice(ssid);
        out.passphrase[..passphrase.len()].copy_from_slice(passphrase);
        Ok(out)
    }

    pub fn ssid_bytes(&self) -> &[u8] {
        &self.ssid[..self.ssid_len.min(self.ssid.len())]
    }

    pub fn passphrase_bytes(&self) -> &[u8] {
        &self.passphrase[..self.passphrase_len.min(self.passphrase.len())]
    }

    /// Volatile-zeroizes the SSID and passphrase buffers.
    pub fn zeroize(&mut self) {
        zeroize_bytes(&mut self.ssid);
        zeroize_bytes(&mut self.passphrase);
        self.ssid_len = 0;
        self.passphrase_len = 0;
    }
}

impl core::fmt::Debug for DppConfigObject {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DppConfigObject")
            .field("ssid_len", &self.ssid_len)
            .field("passphrase", &"[REDACTED]")
            .field("passphrase_len", &self.passphrase_len)
            .finish()
    }
}

impl PartialEq for DppConfigObject {
    fn eq(&self, other: &Self) -> bool {
        self.ssid_len == other.ssid_len
            && self.passphrase_len == other.passphrase_len
            && ct_eq(self.ssid_bytes(), other.ssid_bytes())
            && ct_eq(self.passphrase_bytes(), other.passphrase_bytes())
    }
}

/// DPP Action frame subtypes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DppFrameType {
    AuthRequest = 0,
    AuthResponse = 1,
    AuthConfirm = 2,
    ConfigRequest = 10,
    ConfigResponse = 11,
}

impl DppFrameType {
    pub fn from_u8(v: u8) -> Result<Self, DppError> {
        match v {
            0 => Ok(Self::AuthRequest),
            1 => Ok(Self::AuthResponse),
            2 => Ok(Self::AuthConfirm),
            10 => Ok(Self::ConfigRequest),
            11 => Ok(Self::ConfigResponse),
            _ => Err(DppError::InvalidFrame),
        }
    }
}

/// Builds a DPP Public Action frame body (`Category=4, Action=9, OUI=50:6F:9A, Type=0x1A, Suite=1, FrameType, Payload`).
pub fn build_dpp_action_frame(
    ftype: DppFrameType,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, DppError> {
    let total = 8usize
        .checked_add(payload.len())
        .ok_or(DppError::BufferTooSmall)?;
    if out.len() < total {
        return Err(DppError::BufferTooSmall);
    }
    out[0] = 4; // Public Action
    out[1] = 9; // Vendor Specific
    out[2..5].copy_from_slice(&DPP_OUI);
    out[5] = DPP_OUI_TYPE;
    out[6] = 1; // Crypto Suite: P-256
    out[7] = ftype as u8;
    out[8..total].copy_from_slice(payload);
    Ok(total)
}

/// Parses a DPP Public Action frame body.
pub fn parse_dpp_action_frame(body: &[u8]) -> Result<(DppFrameType, &[u8]), DppError> {
    if body.len() < 8
        || body[0] != 4
        || body[1] != 9
        || body[2..5] != DPP_OUI
        || body[5] != DPP_OUI_TYPE
        || body[6] != 1
    {
        return Err(DppError::InvalidFrame);
    }
    Ok((DppFrameType::from_u8(body[7])?, &body[8..]))
}

fn p256_pub_compressed(priv_key: &[u8; 32]) -> Result<[u8; 33], DppError> {
    let g = p256_base_point();
    let pt = p256_scalar_mul(priv_key, &g).map_err(|_| DppError::CryptoFailed)?;
    let x = pt.x_bytes();
    let y = pt.y_bytes();
    let mut out = [0u8; 33];
    out[0] = if (y[31] & 1) == 1 { 0x03 } else { 0x02 };
    out[1..33].copy_from_slice(&x);
    Ok(out)
}

fn p256_ecdh_x(priv_key: &[u8; 32], peer_compressed: &[u8; 33]) -> Result<[u8; 32], DppError> {
    if !matches!(peer_compressed[0], 0x02 | 0x03) {
        return Err(DppError::InvalidFrame);
    }
    let mut px = [0u8; 32];
    px.copy_from_slice(&peer_compressed[1..33]);
    let odd = peer_compressed[0] == 0x03;
    let pt = p256_point_from_x(&px, odd).map_err(|_| DppError::CryptoFailed)?;
    let mut shared = p256_scalar_mul(priv_key, &pt).map_err(|_| DppError::CryptoFailed)?;
    let x = shared.x_bytes();
    shared.zeroize();
    Ok(x)
}

fn dpp_derive_cfg_keys(ke: &[u8; 32]) -> ([u8; 16], [u8; 32]) {
    let mut enc_full = sha256_vector(&[ke, b"dpp_cfg_enc"]);
    let mut enc_key = [0u8; 16];
    enc_key.copy_from_slice(&enc_full[..16]);
    zeroize_bytes(&mut enc_full);
    let mac_key = sha256_vector(&[ke, b"dpp_cfg_mac"]);
    (enc_key, mac_key)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DppEnrolleeState {
    Init,
    AuthRespSent,
    Authenticated,
}

/// DPP Enrollee state machine.
pub struct DppEnrollee {
    boot_priv: [u8; 32],
    boot_pub: [u8; 33],
    proto_priv: [u8; 32],
    proto_pub: [u8; 33],
    r_nonce: [u8; 16],
    ke: [u8; 32],
    state: DppEnrolleeState,
}

impl Drop for DppEnrollee {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.boot_priv);
        zeroize_bytes(&mut self.proto_priv);
        zeroize_bytes(&mut self.r_nonce);
        zeroize_bytes(&mut self.ke);
    }
}

impl DppEnrollee {
    pub fn new(boot_entropy: &[u8; 32], proto_entropy: &[u8; 32]) -> Result<Self, DppError> {
        let boot_pub = p256_pub_compressed(boot_entropy)?;
        let proto_pub = p256_pub_compressed(proto_entropy)?;
        let mut rn = sha256_vector(&[proto_entropy, b"dpp_r_nonce"]);
        let mut r_nonce = [0u8; 16];
        r_nonce.copy_from_slice(&rn[..16]);
        zeroize_bytes(&mut rn);
        Ok(Self {
            boot_priv: *boot_entropy,
            boot_pub,
            proto_priv: *proto_entropy,
            proto_pub,
            r_nonce,
            ke: [0u8; 32],
            state: DppEnrolleeState::Init,
        })
    }

    pub fn bootstrap_info(&self, mac: Option<[u8; 6]>, channel: u8) -> DppBootstrapInfo {
        DppBootstrapInfo {
            mac,
            channel,
            pub_key_compressed: self.boot_pub,
        }
    }

    /// Processes DPP Auth Request (`[i_pub(33), i_nonce(16)]`) and builds Auth Response (`[r_pub(33), r_nonce(16), r_auth(32)]`).
    pub fn handle_auth_req(&mut self, req: &[u8], out: &mut [u8]) -> Result<usize, DppError> {
        self.state = DppEnrolleeState::Init;
        zeroize_bytes(&mut self.ke);
        if req.len() < 49 || out.len() < 81 {
            return Err(DppError::InvalidFrame);
        }
        let mut i_pub = [0u8; 33];
        i_pub.copy_from_slice(&req[..33]);
        let i_nonce = &req[33..49];
        let mut mx = p256_ecdh_x(&self.proto_priv, &i_pub)?;
        let nx_res = p256_ecdh_x(&self.boot_priv, &i_pub);
        let mut nx = match nx_res {
            Ok(v) => v,
            Err(e) => {
                zeroize_bytes(&mut mx);
                return Err(e);
            }
        };
        self.ke = sha256_vector(&[&mx, &nx, b"dpp_ke"]);
        zeroize_bytes(&mut mx);
        zeroize_bytes(&mut nx);
        let r_auth =
            hmac_sha256_vector(&self.ke, &[i_nonce, &self.r_nonce, &self.proto_pub, &i_pub]);
        out[0..33].copy_from_slice(&self.proto_pub);
        out[33..49].copy_from_slice(&self.r_nonce);
        out[49..81].copy_from_slice(&r_auth);
        self.state = DppEnrolleeState::AuthRespSent;
        Ok(81)
    }

    /// Verifies DPP Auth Confirm (`[i_auth(32)]`) and marks authenticated.
    pub fn handle_auth_confirm(&mut self, conf: &[u8]) -> Result<(), DppError> {
        if self.state != DppEnrolleeState::AuthRespSent {
            return Err(DppError::InvalidState);
        }
        if conf.len() < 32 {
            return Err(DppError::InvalidFrame);
        }
        let mut exp = hmac_sha256_vector(&self.ke, &[&self.r_nonce, &self.proto_pub, b"confirm"]);
        let ok = ct_eq(&conf[..32], &exp);
        zeroize_bytes(&mut exp);
        if !ok {
            return Err(DppError::AuthTagMismatch);
        }
        self.state = DppEnrolleeState::Authenticated;
        Ok(())
    }

    /// Builds DPP Config Request.
    pub fn build_config_req(&self, out: &mut [u8]) -> Result<usize, DppError> {
        if self.state != DppEnrolleeState::Authenticated {
            return Err(DppError::InvalidState);
        }
        if out.len() < 16 {
            return Err(DppError::BufferTooSmall);
        }
        out[..16].copy_from_slice(&self.r_nonce);
        Ok(16)
    }

    /// Decrypts and parses DPP Config Response (`[iv(16) || aes_128_cbc_ct || hmac_sha256(32)]`)
    /// into `DppConfigObject`.
    pub fn handle_config_resp(&self, resp: &[u8]) -> Result<DppConfigObject, DppError> {
        if self.state != DppEnrolleeState::Authenticated {
            return Err(DppError::InvalidState);
        }
        // Minimum: iv(16) + 1 AES block(16) + HMAC-SHA256(32) = 64 bytes.
        if resp.len() < 64 || !(resp.len() - 48).is_multiple_of(16) {
            return Err(DppError::InvalidFrame);
        }
        let enc_part = &resp[..resp.len() - 32];
        let rx_tag = &resp[resp.len() - 32..];
        let (mut enc_key, mut mac_key) = dpp_derive_cfg_keys(&self.ke);
        let mut expected_tag = hmac_sha256_vector(&mac_key, &[enc_part]);
        zeroize_bytes(&mut mac_key);
        let tag_ok = ct_eq(&expected_tag, rx_tag);
        zeroize_bytes(&mut expected_tag);
        if !tag_ok {
            zeroize_bytes(&mut enc_key);
            return Err(DppError::AuthTagMismatch);
        }

        let mut plain = [0u8; 128];
        let dec_res = aes_cbc_decrypt_pkcs7(&enc_key, enc_part, &mut plain);
        zeroize_bytes(&mut enc_key);
        let plen = match dec_res {
            Ok(n) => n,
            Err(_) => {
                zeroize_bytes(&mut plain);
                return Err(DppError::InvalidFrame);
            }
        };
        let parse_res = (|| -> Result<DppConfigObject, DppError> {
            if plen < 2 {
                return Err(DppError::InvalidFrame);
            }
            let ssid_len = usize::from(plain[0]);
            if ssid_len == 0 || ssid_len > 32 || 1 + ssid_len >= plen {
                return Err(DppError::InvalidFrame);
            }
            let pass_len = usize::from(plain[1 + ssid_len]);
            if pass_len > 64 || 2 + ssid_len + pass_len != plen {
                return Err(DppError::InvalidFrame);
            }
            DppConfigObject::new(
                &plain[1..1 + ssid_len],
                &plain[2 + ssid_len..2 + ssid_len + pass_len],
            )
        })();
        zeroize_bytes(&mut plain);
        parse_res
    }
}

/// DPP Configurator state machine.
pub struct DppConfigurator {
    proto_priv: [u8; 32],
    proto_pub: [u8; 33],
    i_nonce: [u8; 16],
    r_nonce: [u8; 16],
    r_pub: [u8; 33],
    ke: [u8; 32],
    peer_boot_pub: [u8; 33],
    authenticated: bool,
    config_ctr: u64,
}

impl Drop for DppConfigurator {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.proto_priv);
        zeroize_bytes(&mut self.i_nonce);
        zeroize_bytes(&mut self.r_nonce);
        zeroize_bytes(&mut self.ke);
    }
}

impl DppConfigurator {
    pub fn new(proto_entropy: &[u8; 32], peer: &DppBootstrapInfo) -> Result<Self, DppError> {
        let proto_pub = p256_pub_compressed(proto_entropy)?;
        let mut n = sha256_vector(&[proto_entropy, b"dpp_i_nonce"]);
        let mut i_nonce = [0u8; 16];
        i_nonce.copy_from_slice(&n[..16]);
        zeroize_bytes(&mut n);
        Ok(Self {
            proto_priv: *proto_entropy,
            proto_pub,
            i_nonce,
            r_nonce: [0u8; 16],
            r_pub: [0u8; 33],
            ke: [0u8; 32],
            peer_boot_pub: peer.pub_key_compressed,
            authenticated: false,
            config_ctr: 0,
        })
    }

    /// Builds DPP Auth Request (`[i_pub(33), i_nonce(16)]`).
    pub fn build_auth_req(&self, out: &mut [u8]) -> Result<usize, DppError> {
        if out.len() < 49 {
            return Err(DppError::BufferTooSmall);
        }
        out[0..33].copy_from_slice(&self.proto_pub);
        out[33..49].copy_from_slice(&self.i_nonce);
        Ok(49)
    }

    /// Processes DPP Auth Response and builds DPP Auth Confirm (`[i_auth(32)]`).
    pub fn handle_auth_resp(&mut self, resp: &[u8], out: &mut [u8]) -> Result<usize, DppError> {
        self.authenticated = false;
        self.config_ctr = 0;
        zeroize_bytes(&mut self.ke);
        if resp.len() < 81 || out.len() < 32 {
            return Err(DppError::InvalidFrame);
        }
        self.r_pub.copy_from_slice(&resp[0..33]);
        self.r_nonce.copy_from_slice(&resp[33..49]);
        let mut mx = p256_ecdh_x(&self.proto_priv, &self.r_pub)?;
        let nx_res = p256_ecdh_x(&self.proto_priv, &self.peer_boot_pub);
        let mut nx = match nx_res {
            Ok(v) => v,
            Err(e) => {
                zeroize_bytes(&mut mx);
                return Err(e);
            }
        };
        let mut ke = sha256_vector(&[&mx, &nx, b"dpp_ke"]);
        zeroize_bytes(&mut mx);
        zeroize_bytes(&mut nx);
        let mut exp = hmac_sha256_vector(
            &ke,
            &[&self.i_nonce, &self.r_nonce, &self.r_pub, &self.proto_pub],
        );
        let ok = ct_eq(&resp[49..81], &exp);
        zeroize_bytes(&mut exp);
        if !ok {
            zeroize_bytes(&mut ke);
            return Err(DppError::AuthTagMismatch);
        }
        self.ke = ke;
        zeroize_bytes(&mut ke);
        let i_auth = hmac_sha256_vector(&self.ke, &[&self.r_nonce, &self.r_pub, b"confirm"]);
        out[..32].copy_from_slice(&i_auth);
        self.authenticated = true;
        Ok(32)
    }

    /// Processes DPP Config Request and returns encrypted and authenticated
    /// Config Response (`[iv(16) || aes_128_cbc_ct || hmac_sha256(32)]`) with `cfg`.
    pub fn handle_config_req(
        &mut self,
        req: &[u8],
        cfg: &DppConfigObject,
        out: &mut [u8],
    ) -> Result<usize, DppError> {
        if !self.authenticated {
            return Err(DppError::InvalidState);
        }
        let next_ctr = self
            .config_ctr
            .checked_add(1)
            .ok_or(DppError::InvalidState)?;
        if req.len() < 16 || !ct_eq(&req[..16], &self.r_nonce) {
            return Err(DppError::InvalidFrame);
        }
        if cfg.ssid_len == 0 || cfg.ssid_len > 32 || cfg.passphrase_len > 64 {
            return Err(DppError::InvalidFrame);
        }
        let plain_len = 2 + cfg.ssid_len + cfg.passphrase_len;
        let mut plain = [0u8; 98];
        plain[0] = cfg.ssid_len as u8;
        plain[1..1 + cfg.ssid_len].copy_from_slice(cfg.ssid_bytes());
        plain[1 + cfg.ssid_len] = cfg.passphrase_len as u8;
        plain[2 + cfg.ssid_len..plain_len].copy_from_slice(cfg.passphrase_bytes());

        let (mut enc_key, mut mac_key) = dpp_derive_cfg_keys(&self.ke);
        let ctr_bytes = self.config_ctr.to_le_bytes();
        let mut iv_full = sha256_vector(&[&self.ke, &self.r_nonce, &ctr_bytes, b"dpp_cfg_iv"]);
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&iv_full[..16]);
        zeroize_bytes(&mut iv_full);

        let mut enc_buf = [0u8; 128];
        let enc_res = aes_cbc_encrypt_pkcs7(&enc_key, &iv, &plain[..plain_len], &mut enc_buf);
        zeroize_bytes(&mut plain);
        zeroize_bytes(&mut enc_key);
        zeroize_bytes(&mut iv);
        let elen = match enc_res {
            Ok(n) => n,
            Err(_) => {
                zeroize_bytes(&mut mac_key);
                return Err(DppError::CryptoFailed);
            }
        };
        let total = elen + 32;
        if out.len() < total {
            zeroize_bytes(&mut mac_key);
            return Err(DppError::BufferTooSmall);
        }
        out[..elen].copy_from_slice(&enc_buf[..elen]);
        let mut tag = hmac_sha256_vector(&mac_key, &[&out[..elen]]);
        zeroize_bytes(&mut mac_key);
        out[elen..total].copy_from_slice(&tag);
        zeroize_bytes(&mut tag);
        self.config_ctr = next_ctr;
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wps_pin_validation_and_m1_m8_exchange() {
        assert!(validate_wps_pin(b"12345670"));
        assert!(!validate_wps_pin(b"12345671"));

        let cred_src = WpsCredential {
            ssid: {
                let mut s = [0u8; 32];
                s[..7].copy_from_slice(b"WpsTest");
                s
            },
            ssid_len: 7,
            network_key: {
                let mut k = [0u8; 64];
                k[..12].copy_from_slice(b"supersecret!");
                k
            },
            network_key_len: 12,
            auth_type: 0x0020,
            enc_type: 0x0008,
        };

        let mode = WpsMode::Pin(*b"12345670");
        let mut enr = WpsEnrollee::new(mode, [0x02; 6], [0x11; 16], &[0x33; 32]).expect("enr");
        let mut reg = WpsRegistrar::new(mode, [0x22; 16], &[0x44; 32], cred_src).expect("reg");

        let mut b1 = [0u8; 512];
        let mut b2 = [0u8; 512];
        let m1_len = enr.build_m1(&mut b1).expect("m1");
        let m2_len = reg.handle_message(&b1[..m1_len], &mut b2).expect("m2");
        let WpsStep::SendMessage(m3_len) = enr.handle_message(&b2[..m2_len], &mut b1).expect("m3")
        else {
            panic!("expected M3");
        };
        let m4_len = reg.handle_message(&b1[..m3_len], &mut b2).expect("m4");
        let WpsStep::SendMessage(m5_len) = enr.handle_message(&b2[..m4_len], &mut b1).expect("m5")
        else {
            panic!("expected M5");
        };
        let m6_len = reg.handle_message(&b1[..m5_len], &mut b2).expect("m6");
        let WpsStep::SendMessage(m7_len) = enr.handle_message(&b2[..m6_len], &mut b1).expect("m7")
        else {
            panic!("expected M7");
        };
        let m8_len = reg.handle_message(&b1[..m7_len], &mut b2).expect("m8");
        let WpsStep::Done { credential, .. } =
            enr.handle_message(&b2[..m8_len], &mut b1).expect("done")
        else {
            panic!("expected Done");
        };
        assert_eq!(credential.ssid_bytes(), b"WpsTest");
        assert_eq!(credential.key_bytes(), b"supersecret!");
    }

    #[test]
    fn test_dpp_qr_and_auth_config_exchange() {
        let mut enr = DppEnrollee::new(&[0x11; 32], &[0x22; 32]).expect("dpp enr");
        let boot = enr.bootstrap_info(Some([0xAA, 0xBB, 0xCC, 0x01, 0x02, 0x03]), 6);
        let mut uri_buf = [0u8; 160];
        let ulen = boot.to_qr_uri(&mut uri_buf).expect("uri");
        let uri_str = core::str::from_utf8(&uri_buf[..ulen]).expect("utf8");
        let parsed = DppBootstrapInfo::from_qr_uri(uri_str).expect("parse uri");
        assert_eq!(parsed, boot);

        let mut conf = DppConfigurator::new(&[0x55; 32], &parsed).expect("conf");
        let mut f1 = [0u8; 256];
        let mut f2 = [0u8; 256];
        let req_len = conf.build_auth_req(&mut f1).expect("auth req");
        let resp_len = enr
            .handle_auth_req(&f1[..req_len], &mut f2)
            .expect("auth resp");
        let conf_len = conf
            .handle_auth_resp(&f2[..resp_len], &mut f1)
            .expect("auth conf");
        enr.handle_auth_confirm(&f1[..conf_len])
            .expect("verify conf");

        let creq_len = enr.build_config_req(&mut f1).expect("cfg req");
        let cfg_src = DppConfigObject {
            ssid: {
                let mut s = [0u8; 32];
                s[..9].copy_from_slice(b"EasyConAP");
                s
            },
            ssid_len: 9,
            passphrase: {
                let mut p = [0u8; 64];
                p[..10].copy_from_slice(b"dpppass123");
                p
            },
            passphrase_len: 10,
        };
        let cresp_len = conf
            .handle_config_req(&f1[..creq_len], &cfg_src, &mut f2)
            .expect("cfg resp");
        // Verify SSID and passphrase do not appear in plaintext on the wire.
        assert!(!f2[..cresp_len]
            .windows(b"EasyConAP".len())
            .any(|w| w == b"EasyConAP"));
        assert!(!f2[..cresp_len]
            .windows(b"dpppass123".len())
            .any(|w| w == b"dpppass123"));
        let got = enr.handle_config_resp(&f2[..cresp_len]).expect("parse cfg");
        assert_eq!(got.ssid_bytes(), b"EasyConAP");
        assert_eq!(got.passphrase_bytes(), b"dpppass123");

        // Tampered ciphertext/tag must be rejected.
        f2[20] ^= 0x01;
        assert_eq!(
            enr.handle_config_resp(&f2[..cresp_len]),
            Err(DppError::AuthTagMismatch)
        );

        // Config Request with truncated or mismatched r_nonce must be rejected.
        assert_eq!(
            conf.handle_config_req(&f1[..15], &cfg_src, &mut f2),
            Err(DppError::InvalidFrame)
        );
        let mut bad_creq = [0u8; 16];
        bad_creq.copy_from_slice(&f1[..16]);
        bad_creq[0] ^= 0xFF;
        assert_eq!(
            conf.handle_config_req(&bad_creq, &cfg_src, &mut f2),
            Err(DppError::InvalidFrame)
        );
    }

    #[test]
    fn test_wps_registrar_rejects_out_of_order_and_zero_key_bypass() {
        let cred_src = WpsCredential {
            ssid: {
                let mut s = [0u8; 32];
                s[..4].copy_from_slice(b"Corp");
                s
            },
            ssid_len: 4,
            network_key: {
                let mut k = [0u8; 64];
                k[..8].copy_from_slice(b"secret99");
                k
            },
            network_key_len: 8,
            auth_type: 0x0020,
            enc_type: 0x0008,
        };
        let mut reg =
            WpsRegistrar::new(WpsMode::Pbc, [0x22; 16], &[0x44; 32], cred_src).expect("reg");
        let mut out = [0u8; 512];

        // Forged M3 with zero auth_key before M1 must fail with InvalidState.
        let mut forged_m3 = [0u8; 128];
        let mut off = 0;
        put_tlv(&mut forged_m3, &mut off, ATTR_MSG_TYPE, &[WPS_M3]).expect("tlv");
        put_tlv(&mut forged_m3, &mut off, ATTR_E_HASH1, &[0u8; 32]).expect("tlv");
        put_tlv(&mut forged_m3, &mut off, ATTR_E_HASH2, &[0u8; 32]).expect("tlv");
        let auth = compute_wps_auth(&[0u8; 32], &[], &forged_m3[..off]);
        put_tlv(&mut forged_m3, &mut off, ATTR_AUTHENTICATOR, &auth).expect("tlv");
        assert_eq!(
            reg.handle_message(&forged_m3[..off], &mut out),
            Err(WpsError::InvalidState)
        );

        // Forged M7 directly must also fail with InvalidState.
        let mut forged_m7 = [0u8; 64];
        let mut off7 = 0;
        put_tlv(&mut forged_m7, &mut off7, ATTR_MSG_TYPE, &[WPS_M7]).expect("tlv");
        assert_eq!(
            reg.handle_message(&forged_m7[..off7], &mut out),
            Err(WpsError::InvalidState)
        );

        // Skipping M5 after M3 must fail with InvalidState.
        let mut enr =
            WpsEnrollee::new(WpsMode::Pbc, [0x02; 6], [0x11; 16], &[0x33; 32]).expect("enr");
        let mut b1 = [0u8; 512];
        let mut b2 = [0u8; 512];
        let m1_len = enr.build_m1(&mut b1).expect("m1");
        let m2_len = reg.handle_message(&b1[..m1_len], &mut b2).expect("m2");
        let WpsStep::SendMessage(m3_len) = enr.handle_message(&b2[..m2_len], &mut b1).expect("m3")
        else {
            panic!("expected M3");
        };
        let _m4_len = reg.handle_message(&b1[..m3_len], &mut b2).expect("m4");
        assert_eq!(
            reg.handle_message(&forged_m7[..off7], &mut out),
            Err(WpsError::InvalidState)
        );
    }

    #[test]
    fn test_wps_dh1536_validation_and_verify_auth_position() {
        let priv_exp = [0x11u8; 32];
        // Peer pub = 0, 1, p-1, p must all be rejected.
        assert_eq!(
            dh1536_shared(&priv_exp, &[0u8; 192]),
            Err(WpsError::InvalidMessage)
        );
        let mut one = [0u8; 192];
        one[191] = 1;
        assert_eq!(
            dh1536_shared(&priv_exp, &one),
            Err(WpsError::InvalidMessage)
        );
        let p_be = u1536_to_be(&DH1536_P);
        assert_eq!(
            dh1536_shared(&priv_exp, &p_be),
            Err(WpsError::InvalidMessage)
        );
        let mut p_minus_1 = DH1536_P;
        p_minus_1[0] -= 1;
        let pm1_be = u1536_to_be(&p_minus_1);
        assert_eq!(
            dh1536_shared(&priv_exp, &pm1_be),
            Err(WpsError::InvalidMessage)
        );

        // ATTR_AUTHENTICATOR not at tail must be rejected.
        let key = [0x5Au8; 32];
        let mut msg = [0u8; 64];
        let mut off = 0;
        put_tlv(&mut msg, &mut off, ATTR_VERSION, &[0x10]).expect("tlv");
        let auth = compute_wps_auth(&key, &[], &msg[..off]);
        put_tlv(&mut msg, &mut off, ATTR_AUTHENTICATOR, &auth).expect("tlv");
        put_tlv(&mut msg, &mut off, ATTR_MSG_TYPE, &[WPS_M3]).expect("tlv");
        assert_eq!(
            verify_wps_auth(&key, &[], &msg[..off]),
            Err(WpsError::MissingAttribute)
        );
    }

    #[test]
    fn test_dpp_state_machine_utf8_uri_and_3digit_channel() {
        // Multi-byte UTF-8 12-byte M: value must return Err(InvalidUri), never panic.
        let bad_uri = "DPP:C:81/6;M:\u{00E9}\u{00E9}\u{00E9}\u{00E9}\u{00E9}\u{00E9};K:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA;;";
        assert_eq!(
            DppBootstrapInfo::from_qr_uri(bad_uri),
            Err(DppError::InvalidUri)
        );

        // 3-digit 5 GHz channel (149) must round-trip cleanly.
        let mut enr = DppEnrollee::new(&[0x11; 32], &[0x22; 32]).expect("enr");
        let boot = enr.bootstrap_info(Some([0xAA, 0xBB, 0xCC, 0x01, 0x02, 0x03]), 149);
        let mut uri_buf = [0u8; 160];
        let ulen = boot.to_qr_uri(&mut uri_buf).expect("uri");
        let uri_str = core::str::from_utf8(&uri_buf[..ulen]).expect("utf8");
        assert!(uri_str.contains("C:81/149;"));
        let parsed = DppBootstrapInfo::from_qr_uri(uri_str).expect("parse 149");
        assert_eq!(parsed.channel, 149);

        // handle_auth_confirm before handle_auth_req must fail with InvalidState (zero-key bypass).
        let forged_confirm =
            hmac_sha256_vector(&[0u8; 32], &[&enr.r_nonce, &enr.proto_pub, b"confirm"]);
        assert_eq!(
            enr.handle_auth_confirm(&forged_confirm),
            Err(DppError::InvalidState)
        );

        // Invalid compressed point prefix byte must be rejected.
        let mut bad_pub = [0x04u8; 33];
        bad_pub[1..33].copy_from_slice(&boot.pub_key_compressed[1..33]);
        assert_eq!(
            p256_ecdh_x(&[0x11; 32], &bad_pub),
            Err(DppError::InvalidFrame)
        );

        // Oversized DppConfigObject fields must clamp safely and fail validation.
        let bad_cfg = DppConfigObject {
            ssid: [b'A'; 32],
            ssid_len: 99,
            passphrase: [b'B'; 64],
            passphrase_len: 300,
        };
        assert_eq!(bad_cfg.ssid_bytes().len(), 32);
        assert_eq!(bad_cfg.passphrase_bytes().len(), 64);
    }

    #[test]
    fn test_b64_decode_rejects_non_canonical_padding() {
        let mut out = [0u8; 16];
        assert_eq!(b64_decode(b"AB=C", &mut out), Err(DppError::InvalidUri));
        assert_eq!(b64_decode(b"AA==AAAA", &mut out), Err(DppError::InvalidUri));
        assert_eq!(b64_decode(b"AAA=AAAA", &mut out), Err(DppError::InvalidUri));
        assert_eq!(b64_decode(b"AAAAQQ==", &mut out), Ok(4));
    }

    #[test]
    fn test_parse_dpp_action_frame_rejects_invalid_crypto_suite() {
        let mut buf = [0u8; 16];
        let len =
            build_dpp_action_frame(DppFrameType::AuthRequest, b"hi", &mut buf).expect("build");
        assert!(parse_dpp_action_frame(&buf[..len]).is_ok());

        buf[6] = 0;
        assert_eq!(
            parse_dpp_action_frame(&buf[..len]),
            Err(DppError::InvalidFrame)
        );
        buf[6] = 2;
        assert_eq!(
            parse_dpp_action_frame(&buf[..len]),
            Err(DppError::InvalidFrame)
        );
    }

    #[test]
    fn test_dpp_config_req_unique_iv_per_response() {
        let mut enr = DppEnrollee::new(&[0x11; 32], &[0x22; 32]).expect("dpp enr");
        let boot = enr.bootstrap_info(Some([0xAA, 0xBB, 0xCC, 0x01, 0x02, 0x03]), 6);
        let mut conf = DppConfigurator::new(&[0x55; 32], &boot).expect("conf");
        let mut f1 = [0u8; 256];
        let mut f2 = [0u8; 256];
        let req_len = conf.build_auth_req(&mut f1).expect("auth req");
        let resp_len = enr
            .handle_auth_req(&f1[..req_len], &mut f2)
            .expect("auth resp");
        let conf_len = conf
            .handle_auth_resp(&f2[..resp_len], &mut f1)
            .expect("auth conf");
        enr.handle_auth_confirm(&f1[..conf_len])
            .expect("verify conf");

        let creq_len = enr.build_config_req(&mut f1).expect("cfg req");
        let cfg_src = DppConfigObject {
            ssid: {
                let mut s = [0u8; 32];
                s[..9].copy_from_slice(b"EasyConAP");
                s
            },
            ssid_len: 9,
            passphrase: {
                let mut p = [0u8; 64];
                p[..10].copy_from_slice(b"dpppass123");
                p
            },
            passphrase_len: 10,
        };

        let mut r1 = [0u8; 256];
        let mut r2 = [0u8; 256];
        let l1 = conf
            .handle_config_req(&f1[..creq_len], &cfg_src, &mut r1)
            .expect("cfg resp 1");
        let l2 = conf
            .handle_config_req(&f1[..creq_len], &cfg_src, &mut r2)
            .expect("cfg resp 2");

        // Repeated Config Responses must use distinct IVs and ciphertexts.
        assert_ne!(r1[..16], r2[..16]);
        assert_ne!(r1[16..l1 - 32], r2[16..l2 - 32]);

        let got1 = enr.handle_config_resp(&r1[..l1]).expect("parse cfg 1");
        let got2 = enr.handle_config_resp(&r2[..l2]).expect("parse cfg 2");
        assert_eq!(got1.ssid_bytes(), b"EasyConAP");
        assert_eq!(got2.ssid_bytes(), b"EasyConAP");
        assert_eq!(got1.passphrase_bytes(), b"dpppass123");
        assert_eq!(got2.passphrase_bytes(), b"dpppass123");
    }
}
