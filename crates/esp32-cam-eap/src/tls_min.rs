//! Minimal pure-Rust `no_std` TLS 1.2 client/server engine with X25519 ECDHE and AES-128-GCM.
#![deny(unsafe_code)]

use alloc::vec::Vec;
use core::fmt;
use esp32_cam_wpa2::crypto::{ct_eq, hmac_sha256_vector, sha256, Aes128Key};

use crate::x509_min::{
    matches_domain, parse_x509_der, rsa_pkcs1_v15_sha256_sign, rsa_pkcs1_v15_sha256_verify,
    verify_cert_chain_with_intermediates, SubjectPublicKey,
};
use crate::{validate_seed_entropy, zeroize_bytes, zeroize_i64, zeroize_vec, EapError};

// TLS 1.2 record content types (RFC 5246).
pub const CONTENT_CHANGE_CIPHER_SPEC: u8 = 20;
pub const CONTENT_ALERT: u8 = 21;
pub const CONTENT_HANDSHAKE: u8 = 22;
pub const CONTENT_APPLICATION_DATA: u8 = 23;

pub const TLS_VERSION_1_2: u16 = 0x0303;
const MAX_TLS_PLAINTEXT_LEN: usize = 16_384;
const MAX_TLS_HANDSHAKE_LEN: usize = 0x00FF_FFFF;

// Handshake message types.
const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_CERTIFICATE: u8 = 11;
const HS_SERVER_KEY_EXCHANGE: u8 = 12;
const HS_CERTIFICATE_REQUEST: u8 = 13;
const HS_SERVER_HELLO_DONE: u8 = 14;
const HS_CERTIFICATE_VERIFY: u8 = 15;
const HS_CLIENT_KEY_EXCHANGE: u8 = 16;
const HS_FINISHED: u8 = 20;

// SignatureAndHashAlgorithm: SHA-256 (4) + RSA (1) (RFC 5246 Section 7.4.1.4.1).
const HASH_ALG_SHA256: u8 = 4;
const SIG_ALG_RSA: u8 = 1;

/// Cipher suite `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` (`0xC02F`).
pub const TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: u16 = 0xC02F;
/// Cipher suite `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` (`0xC02B`).
pub const TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: u16 = 0xC02B;
/// NamedGroup `x25519` (`0x001D`, RFC 8422).
pub const NAMED_GROUP_X25519: u16 = 0x001D;

// ---------------------------------------------------------------------------
// RFC 7748 X25519 (Curve25519 Montgomery ladder)
// ---------------------------------------------------------------------------

const P25519: [i64; 16] = [
    0xFFFF - 18,
    0xFFFF,
    0xFFFF,
    0xFFFF,
    0xFFFF,
    0xFFFF,
    0xFFFF,
    0xFFFF,
    0xFFFF,
    0xFFFF,
    0xFFFF,
    0xFFFF,
    0xFFFF,
    0xFFFF,
    0xFFFF,
    0x7FFF,
];
const A24: [i64; 16] = [0xDB41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

fn car25519(o: &mut [i64; 16]) {
    for i in 0..16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        o[(i + 1) * usize::from(i < 15)] += c - 1 + 37 * (c - 1) * i64::from(i == 15);
        o[i] -= c << 16;
    }
}

fn sel25519(p: &mut [i64; 16], q: &mut [i64; 16], b: i64) {
    let c = !(b - 1);
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn pack25519(n: &[i64; 16]) -> [u8; 32] {
    let mut t = *n;
    car25519(&mut t);
    car25519(&mut t);
    car25519(&mut t);
    let mut m = [0i64; 16];
    for _ in 0..2 {
        m[0] = t[0] - P25519[0];
        for i in 1..15 {
            m[i] = t[i] - P25519[i] - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xFFFF;
        }
        m[15] = t[15] - P25519[15] - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xFFFF;
        sel25519(&mut t, &mut m, 1 - b);
    }
    let mut out = [0u8; 32];
    for i in 0..16 {
        out[2 * i] = (t[i] & 0xFF) as u8;
        out[2 * i + 1] = ((t[i] >> 8) & 0xFF) as u8;
    }
    zeroize_i64(&mut t);
    zeroize_i64(&mut m);
    out
}

fn unpack25519(n: &[u8; 32]) -> [i64; 16] {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = i64::from(n[2 * i]) + (i64::from(n[2 * i + 1]) << 8);
    }
    o[15] &= 0x7FFF;
    o
}

fn fadd(a: &[i64; 16], b: &[i64; 16]) -> [i64; 16] {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

fn fsub(a: &[i64; 16], b: &[i64; 16]) -> [i64; 16] {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn fmul(a: &[i64; 16], b: &[i64; 16]) -> [i64; 16] {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = [0i64; 16];
    o.copy_from_slice(&t[..16]);
    car25519(&mut o);
    car25519(&mut o);
    o
}

fn finv(i: &[i64; 16]) -> [i64; 16] {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = fmul(&c, &c);
        if a != 2 && a != 4 {
            c = fmul(&c, i);
        }
    }
    c
}

/// Compute RFC 7748 X25519 scalar multiplication `scalar * u_coord`.
pub fn x25519(scalar: &[u8; 32], u_coord: &[u8; 32]) -> [u8; 32] {
    let mut z = *scalar;
    z[0] &= 248;
    z[31] = (z[31] & 127) | 64;

    let mut x = unpack25519(u_coord);
    let mut a = [0i64; 16];
    let mut b = x;
    let mut c = [0i64; 16];
    let mut d = [0i64; 16];
    a[0] = 1;
    d[0] = 1;

    for i in (0..=254).rev() {
        let r = i64::from((z[i >> 3] >> (i & 7)) & 1);
        sel25519(&mut a, &mut b, r);
        sel25519(&mut c, &mut d, r);
        let e = fadd(&a, &c);
        a = fsub(&a, &c);
        c = fadd(&b, &d);
        b = fsub(&b, &d);
        d = fmul(&e, &e);
        let f = fmul(&a, &a);
        a = fmul(&c, &a);
        c = fmul(&b, &e);
        e_set(&mut a, &mut c, &mut b, &mut d, &f, &x);
        sel25519(&mut a, &mut b, r);
        sel25519(&mut c, &mut d, r);
    }

    let mut inv = finv(&c);
    let mut prod = fmul(&a, &inv);
    let out = pack25519(&prod);

    zeroize_bytes(&mut z);
    zeroize_i64(&mut x);
    zeroize_i64(&mut a);
    zeroize_i64(&mut b);
    zeroize_i64(&mut c);
    zeroize_i64(&mut d);
    zeroize_i64(&mut inv);
    zeroize_i64(&mut prod);
    out
}

fn e_set(
    a: &mut [i64; 16],
    c: &mut [i64; 16],
    b: &mut [i64; 16],
    d: &mut [i64; 16],
    f: &[i64; 16],
    x: &[i64; 16],
) {
    let e = fadd(a, c);
    *a = fsub(a, c);
    *b = fmul(a, a);
    let g = fsub(d, f);
    *a = fmul(&g, &A24);
    *a = fadd(a, d);
    *c = fmul(&g, a);
    *a = fmul(d, f);
    *d = fmul(b, x);
    *b = fmul(&e, &e);
}

/// Compute X25519 public key from a 32-byte private scalar.
pub fn x25519_public(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(scalar, &base)
}

// ---------------------------------------------------------------------------
// TLS 1.2 PRF (RFC 5246 Section 5)
// ---------------------------------------------------------------------------

/// RFC 5246 TLS 1.2 `PRF(secret, label, seed)` using HMAC-SHA256.
pub fn tls12_prf_sha256(secret: &[u8], label: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut full_seed = Vec::with_capacity(label.len().saturating_add(seed.len()));
    full_seed.extend_from_slice(label);
    full_seed.extend_from_slice(seed);

    let mut out = Vec::with_capacity(out_len);
    let mut a = hmac_sha256_vector(secret, &[&full_seed]);

    while out.len() < out_len {
        let mut p = hmac_sha256_vector(secret, &[&a, &full_seed]);
        let take = (out_len - out.len()).min(32);
        out.extend_from_slice(&p[..take]);
        zeroize_bytes(&mut p);
        a = hmac_sha256_vector(secret, &[&a]);
    }
    zeroize_bytes(&mut a);
    zeroize_vec(&mut full_seed);
    out
}

// ---------------------------------------------------------------------------
// AES-128-GCM (NIST SP 800-38D)
// ---------------------------------------------------------------------------

fn ghash_mul(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    let mut z = [0u8; 16];
    let mut v = *y;
    for &byte in x {
        for bit in (0..8).rev() {
            // Constant-time conditional XOR without secret-dependent branching.
            let mask = 0u8.wrapping_sub((byte >> bit) & 1);
            for i in 0..16 {
                z[i] ^= v[i] & mask;
            }
            let lsb = v[15] & 1;
            for i in (1..16).rev() {
                v[i] = (v[i] >> 1) | ((v[i - 1] & 1) << 7);
            }
            v[0] >>= 1;
            let r_mask = 0u8.wrapping_sub(lsb);
            v[0] ^= 0xE1 & r_mask;
        }
    }
    zeroize_bytes(&mut v);
    z
}

fn ghash(h: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut y = [0u8; 16];
    let mut process_block = |blk: &[u8; 16]| {
        for i in 0..16 {
            y[i] ^= blk[i];
        }
        y = ghash_mul(&y, h);
    };

    for chunk in aad.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        process_block(&blk);
    }
    for chunk in ciphertext.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        process_block(&blk);
    }
    let mut len_blk = [0u8; 16];
    len_blk[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    len_blk[8..].copy_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
    process_block(&len_blk);
    y
}

fn inc32(counter: &mut [u8; 16]) {
    let c =
        u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]]).wrapping_add(1);
    counter[12..16].copy_from_slice(&c.to_be_bytes());
}

/// Encrypt and authenticate with AES-128-GCM, returning `ciphertext || 16-byte tag`.
pub fn aes_128_gcm_seal(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let aes = Aes128Key::new(key);
    let mut h = [0u8; 16];
    aes.encrypt_block(&[0u8; 16], &mut h);

    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;

    let mut ctr = j0;
    let mut out = Vec::with_capacity(plaintext.len().saturating_add(16));
    let mut keystream = [0u8; 16];
    for chunk in plaintext.chunks(16) {
        inc32(&mut ctr);
        aes.encrypt_block(&ctr, &mut keystream);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ keystream[i]);
        }
    }

    let mut s = ghash(&h, aad, &out);
    let mut e_j0 = [0u8; 16];
    aes.encrypt_block(&j0, &mut e_j0);
    for i in 0..16 {
        out.push(s[i] ^ e_j0[i]);
    }

    zeroize_bytes(&mut h);
    zeroize_bytes(&mut j0);
    zeroize_bytes(&mut ctr);
    zeroize_bytes(&mut keystream);
    zeroize_bytes(&mut s);
    zeroize_bytes(&mut e_j0);
    out
}

/// Decrypt and verify AES-128-GCM (`ciphertext || 16-byte tag`).
pub fn aes_128_gcm_open(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    ct_and_tag: &[u8],
) -> Result<Vec<u8>, EapError> {
    if ct_and_tag.len() < 16 {
        return Err(EapError::TlsHandshakeFailed);
    }
    let split = ct_and_tag.len() - 16;
    let ciphertext = &ct_and_tag[..split];
    let tag = &ct_and_tag[split..];

    let aes = Aes128Key::new(key);
    let mut h = [0u8; 16];
    aes.encrypt_block(&[0u8; 16], &mut h);

    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;

    let mut s = ghash(&h, aad, ciphertext);
    let mut e_j0 = [0u8; 16];
    aes.encrypt_block(&j0, &mut e_j0);
    let mut expected_tag = [0u8; 16];
    for i in 0..16 {
        expected_tag[i] = s[i] ^ e_j0[i];
    }
    let tag_ok = ct_eq(tag, &expected_tag);

    zeroize_bytes(&mut h);
    zeroize_bytes(&mut s);
    zeroize_bytes(&mut e_j0);
    zeroize_bytes(&mut expected_tag);

    if !tag_ok {
        zeroize_bytes(&mut j0);
        return Err(EapError::TlsHandshakeFailed);
    }

    let mut ctr = j0;
    let mut plain = Vec::with_capacity(ciphertext.len());
    let mut keystream = [0u8; 16];
    for chunk in ciphertext.chunks(16) {
        inc32(&mut ctr);
        aes.encrypt_block(&ctr, &mut keystream);
        for (i, &b) in chunk.iter().enumerate() {
            plain.push(b ^ keystream[i]);
        }
    }

    zeroize_bytes(&mut j0);
    zeroize_bytes(&mut ctr);
    zeroize_bytes(&mut keystream);
    Ok(plain)
}

// ---------------------------------------------------------------------------
// TLS 1.2 Record & Handshake Engine (Client & Server)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsRole {
    Client,
    Server,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HsState {
    Init,
    WaitServerHello,
    WaitServerCert,
    WaitServerKeyExchange,
    WaitServerHelloDone,
    WaitClientHello,
    WaitClientCertOrKeyExchange,
    WaitClientFinished,
    WaitServerFinished,
    Established,
}

enum PeerPublicKey {
    Rsa { n: Vec<u8>, e: Vec<u8> },
}

impl fmt::Debug for PeerPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rsa { n, .. } => f
                .debug_struct("PeerPublicKey::Rsa")
                .field("modulus_bytes", &n.len())
                .finish(),
        }
    }
}

struct TrafficKeys {
    client_write_key: [u8; 16],
    server_write_key: [u8; 16],
    client_write_iv: [u8; 4],
    server_write_iv: [u8; 4],
    client_seq: u64,
    server_seq: u64,
}

impl fmt::Debug for TrafficKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrafficKeys")
            .field("client_write_key", &"[REDACTED]")
            .field("server_write_key", &"[REDACTED]")
            .field("client_write_iv", &"[REDACTED]")
            .field("server_write_iv", &"[REDACTED]")
            .field("client_seq", &self.client_seq)
            .field("server_seq", &self.server_seq)
            .finish()
    }
}

impl Drop for TrafficKeys {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.client_write_key);
        zeroize_bytes(&mut self.server_write_key);
        zeroize_bytes(&mut self.client_write_iv);
        zeroize_bytes(&mut self.server_write_iv);
    }
}

/// Configuration for `TlsSession`.
#[derive(Clone)]
pub struct TlsConfig<'a> {
    pub ca_cert_der: Option<&'a [u8]>,
    pub cert_der: Option<&'a [u8]>,
    pub key_der: Option<&'a [u8]>,
    pub domain_match: Option<&'a str>,
    pub disable_time_check: bool,
    pub danger_skip_ca_verification: bool,
    pub now_unix: Option<u64>,
    pub require_client_cert: bool,
    pub suite_b_192: bool,
    pub seed_entropy: [u8; 32],
}

impl<'a> TlsConfig<'a> {
    /// Construct a secure-by-default `TlsConfig` with caller-supplied fresh RNG entropy.
    pub fn new(seed_entropy: [u8; 32]) -> Self {
        Self {
            ca_cert_der: None,
            cert_der: None,
            key_der: None,
            domain_match: None,
            disable_time_check: false,
            danger_skip_ca_verification: false,
            now_unix: None,
            require_client_cert: false,
            suite_b_192: false,
            seed_entropy,
        }
    }
}

impl Drop for TlsConfig<'_> {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.seed_entropy);
    }
}

impl fmt::Debug for TlsConfig<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsConfig")
            .field("ca_cert_der_present", &self.ca_cert_der.is_some())
            .field("cert_der_present", &self.cert_der.is_some())
            .field("key_der", &self.key_der.map(|_| "[REDACTED]"))
            .field("domain_match", &self.domain_match)
            .field("disable_time_check", &self.disable_time_check)
            .field(
                "danger_skip_ca_verification",
                &self.danger_skip_ca_verification,
            )
            .field("now_unix", &self.now_unix)
            .field("require_client_cert", &self.require_client_cert)
            .field("suite_b_192", &self.suite_b_192)
            .field("seed_entropy", &"[REDACTED]")
            .finish()
    }
}

/// Minimal pure-Rust TLS 1.2 session supporting EAP-TLS, PEAPv0, and EAP-TTLS.
pub struct TlsSession {
    role: TlsRole,
    state: HsState,
    seed_valid: bool,
    client_random: [u8; 32],
    server_random: [u8; 32],
    ecdh_priv: [u8; 32],
    peer_ecdh_pub: [u8; 32],
    peer_pub_key: Option<PeerPublicKey>,
    transcript: Vec<u8>,
    master_secret: Option<[u8; 48]>,
    keys: Option<TrafficKeys>,
    client_encrypted: bool,
    server_encrypted: bool,
    ca_cert_der: Option<Vec<u8>>,
    local_cert_der: Option<Vec<u8>>,
    local_key_der: Option<Vec<u8>>,
    domain_match: Option<alloc::string::String>,
    disable_time_check: bool,
    danger_skip_ca_verification: bool,
    now_unix: Option<u64>,
    require_client_cert: bool,
    client_cert_requested: bool,
    client_cert_received: bool,
    client_cert_verified: bool,
    client_cert_verify_ok: bool,
    out_buf: Vec<u8>,
    app_rx_buf: Vec<u8>,
}

impl fmt::Debug for TlsSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsSession")
            .field("role", &self.role)
            .field("state", &self.state)
            .field("ecdh_priv", &"[REDACTED]")
            .field("peer_pub_key", &self.peer_pub_key)
            .field(
                "master_secret",
                &self.master_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("keys", &self.keys)
            .field("client_encrypted", &self.client_encrypted)
            .field("server_encrypted", &self.server_encrypted)
            .field(
                "local_key_der",
                &self.local_key_der.as_ref().map(|_| "[REDACTED]"),
            )
            .field("require_client_cert", &self.require_client_cert)
            .field("client_cert_verified", &self.client_cert_verified)
            .field("client_cert_verify_ok", &self.client_cert_verify_ok)
            .finish()
    }
}

impl Drop for TlsSession {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.ecdh_priv);
        if let Some(ref mut ms) = self.master_secret {
            zeroize_bytes(ms);
        }
        if let Some(ref mut key) = self.local_key_der {
            zeroize_vec(key);
        }
        zeroize_vec(&mut self.app_rx_buf);
    }
}

impl TlsSession {
    /// Create a new TLS 1.2 session (`Client` or `Server`).
    pub fn new(role: TlsRole, cfg: &TlsConfig<'_>) -> Self {
        let seed_valid = validate_seed_entropy(&cfg.seed_entropy).is_ok();
        let random = sha256(&cfg.seed_entropy);
        let mut priv_seed = cfg.seed_entropy;
        priv_seed[0] ^= 0x5C;
        let ecdh_priv = sha256(&priv_seed);
        zeroize_bytes(&mut priv_seed);

        let mut s = Self {
            role,
            state: match role {
                TlsRole::Client => HsState::Init,
                TlsRole::Server => HsState::WaitClientHello,
            },
            seed_valid,
            client_random: if role == TlsRole::Client {
                random
            } else {
                [0u8; 32]
            },
            server_random: if role == TlsRole::Server {
                random
            } else {
                [0u8; 32]
            },
            ecdh_priv,
            peer_ecdh_pub: [0u8; 32],
            peer_pub_key: None,
            transcript: Vec::new(),
            master_secret: None,
            keys: None,
            client_encrypted: false,
            server_encrypted: false,
            ca_cert_der: cfg.ca_cert_der.map(|b| b.to_vec()),
            local_cert_der: cfg.cert_der.map(|b| b.to_vec()),
            local_key_der: cfg.key_der.map(|b| b.to_vec()),
            domain_match: cfg.domain_match.map(alloc::string::String::from),
            disable_time_check: cfg.disable_time_check,
            danger_skip_ca_verification: cfg.danger_skip_ca_verification,
            now_unix: cfg.now_unix,
            require_client_cert: cfg.require_client_cert,
            client_cert_requested: false,
            client_cert_received: false,
            client_cert_verified: false,
            client_cert_verify_ok: false,
            out_buf: Vec::new(),
            app_rx_buf: Vec::new(),
        };

        if role == TlsRole::Client && seed_valid && s.queue_client_hello().is_err() {
            s.state = HsState::Init;
        }
        s
    }

    pub fn is_established(&self) -> bool {
        self.state == HsState::Established
    }

    /// Drain pending outgoing TLS records.
    pub fn take_outgoing(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.out_buf)
    }

    /// Drain decrypted incoming TLS application data.
    pub fn take_app_data(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.app_rx_buf)
    }

    /// Encrypt and queue application data once the handshake is established.
    pub fn send_app_data(&mut self, data: &[u8]) -> Result<(), EapError> {
        if !self.is_established() {
            return Err(EapError::TlsHandshakeFailed);
        }
        self.queue_record(CONTENT_APPLICATION_DATA, data, true)
    }

    /// RFC 5705 `PRF(master_secret, label, client_random || server_random [|| context])`.
    pub fn export_keying_material(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        out_len: usize,
    ) -> Result<Vec<u8>, EapError> {
        let ms = self
            .master_secret
            .as_ref()
            .ok_or(EapError::NotEstablished)?;
        let ctx_extra = match context {
            Some(ctx) => {
                let _ = u16::try_from(ctx.len()).map_err(|_| EapError::MalformedPacket)?;
                2usize
                    .checked_add(ctx.len())
                    .ok_or(EapError::MalformedPacket)?
            }
            None => 0,
        };
        let mut seed = Vec::with_capacity(64usize.saturating_add(ctx_extra));
        seed.extend_from_slice(&self.client_random);
        seed.extend_from_slice(&self.server_random);
        if let Some(ctx) = context {
            let ctx_len = u16::try_from(ctx.len()).map_err(|_| EapError::MalformedPacket)?;
            seed.extend_from_slice(&ctx_len.to_be_bytes());
            seed.extend_from_slice(ctx);
        }
        let out = tls12_prf_sha256(ms, label, &seed, out_len);
        zeroize_vec(&mut seed);
        Ok(out)
    }

    /// Feed raw incoming TLS record bytes.
    pub fn feed_incoming(&mut self, mut input: &[u8]) -> Result<(), EapError> {
        if !self.seed_valid {
            return Err(EapError::TlsHandshakeFailed);
        }
        while !input.is_empty() {
            if input.len() < 5 {
                return Err(EapError::TlsHandshakeFailed);
            }
            let content_type = input[0];
            let rec_len = u16::from_be_bytes([input[3], input[4]]) as usize;
            let rec_end = 5usize
                .checked_add(rec_len)
                .ok_or(EapError::TlsHandshakeFailed)?;
            if input.len() < rec_end {
                return Err(EapError::TlsHandshakeFailed);
            }
            let fragment = &input[5..rec_end];
            input = &input[rec_end..];

            let peer_encrypted = match self.role {
                TlsRole::Client => self.server_encrypted,
                TlsRole::Server => self.client_encrypted,
            };

            let mut plain = if peer_encrypted {
                self.decrypt_record(content_type, fragment)?
            } else {
                if fragment.len() > MAX_TLS_PLAINTEXT_LEN {
                    return Err(EapError::TlsHandshakeFailed);
                }
                fragment.to_vec()
            };

            let res = match content_type {
                CONTENT_CHANGE_CIPHER_SPEC => {
                    let valid_state = match self.role {
                        TlsRole::Client => self.state == HsState::WaitServerFinished,
                        TlsRole::Server => self.state == HsState::WaitClientFinished,
                    };
                    if plain != [1] || peer_encrypted || self.keys.is_none() || !valid_state {
                        Err(EapError::TlsHandshakeFailed)
                    } else {
                        match self.role {
                            TlsRole::Client => self.server_encrypted = true,
                            TlsRole::Server => self.client_encrypted = true,
                        }
                        Ok(())
                    }
                }
                CONTENT_HANDSHAKE => self.process_handshake_bytes(&plain),
                CONTENT_APPLICATION_DATA => {
                    if !self.is_established() || !peer_encrypted {
                        Err(EapError::TlsHandshakeFailed)
                    } else {
                        self.app_rx_buf.extend_from_slice(&plain);
                        Ok(())
                    }
                }
                CONTENT_ALERT => Err(EapError::TlsHandshakeFailed),
                _ => Err(EapError::TlsHandshakeFailed),
            };
            zeroize_vec(&mut plain);
            res?;
        }
        Ok(())
    }

    fn process_handshake_bytes(&mut self, mut data: &[u8]) -> Result<(), EapError> {
        while !data.is_empty() {
            if data.len() < 4 {
                return Err(EapError::TlsHandshakeFailed);
            }
            let hs_type = data[0];
            let hs_len =
                (usize::from(data[1]) << 16) | (usize::from(data[2]) << 8) | usize::from(data[3]);
            let msg_end = 4usize
                .checked_add(hs_len)
                .ok_or(EapError::TlsHandshakeFailed)?;
            if data.len() < msg_end {
                return Err(EapError::TlsHandshakeFailed);
            }
            let full_msg = &data[..msg_end];
            let body = &data[4..msg_end];
            data = &data[msg_end..];

            self.handle_handshake_msg(hs_type, body, full_msg)?;
        }
        Ok(())
    }

    fn verify_peer_cert_message(
        &mut self,
        body: &[u8],
        domain_match: Option<&str>,
    ) -> Result<(), EapError> {
        let certs = parse_certificate_list(body)?;
        if certs.is_empty() {
            return Err(EapError::InvalidCertificate);
        }

        let leaf = if self.danger_skip_ca_verification {
            let parsed = parse_x509_der(certs[0])?;
            if !self.disable_time_check {
                let now = self.now_unix.ok_or(EapError::CertificateExpired)?;
                if now < parsed.not_before || now > parsed.not_after {
                    return Err(EapError::CertificateExpired);
                }
            }
            if let Some(domain) = domain_match {
                if !matches_domain(&parsed, domain) {
                    return Err(EapError::DomainMismatch);
                }
            }
            parsed
        } else {
            let ca_bytes = self
                .ca_cert_der
                .as_deref()
                .ok_or(EapError::InvalidCertificate)?;
            verify_cert_chain_with_intermediates(
                &certs,
                ca_bytes,
                domain_match,
                self.now_unix,
                self.disable_time_check,
            )?
        };

        let SubjectPublicKey::Rsa { n, e } = leaf.pub_key else {
            return Err(EapError::InvalidCertificate);
        };
        self.peer_pub_key = Some(PeerPublicKey::Rsa {
            n: n.to_vec(),
            e: e.to_vec(),
        });
        Ok(())
    }

    fn verify_peer_rsa_signature(&self, message: &[u8], ds_bytes: &[u8]) -> Result<(), EapError> {
        if ds_bytes.len() < 4 {
            return Err(EapError::TlsHandshakeFailed);
        }
        let hash_alg = ds_bytes[0];
        let sig_alg = ds_bytes[1];
        if hash_alg != HASH_ALG_SHA256 || sig_alg != SIG_ALG_RSA {
            return Err(EapError::TlsHandshakeFailed);
        }
        let sig_len = u16::from_be_bytes([ds_bytes[2], ds_bytes[3]]) as usize;
        if 4usize.checked_add(sig_len) != Some(ds_bytes.len()) {
            return Err(EapError::TlsHandshakeFailed);
        }
        let sig = &ds_bytes[4..];
        let Some(PeerPublicKey::Rsa { ref n, ref e }) = self.peer_pub_key else {
            return Err(EapError::InvalidCertificate);
        };
        if !rsa_pkcs1_v15_sha256_verify(n, e, message, sig) {
            return Err(EapError::TlsHandshakeFailed);
        }
        Ok(())
    }

    fn handle_handshake_msg(
        &mut self,
        hs_type: u8,
        body: &[u8],
        full_msg: &[u8],
    ) -> Result<(), EapError> {
        match (self.role, self.state, hs_type) {
            (TlsRole::Client, HsState::WaitServerHello, HS_SERVER_HELLO) => {
                // Version (2) + Random (32) + SessionID len (1) + Cipher (2) + Compression (1)
                if body.len() < 38 {
                    return Err(EapError::TlsHandshakeFailed);
                }
                let version = u16::from_be_bytes([body[0], body[1]]);
                if version != TLS_VERSION_1_2 {
                    return Err(EapError::TlsHandshakeFailed);
                }
                let sid_len = usize::from(body[34]);
                if sid_len > 32 || body.len() < 35 + sid_len + 3 {
                    return Err(EapError::TlsHandshakeFailed);
                }
                let cipher_off = 35 + sid_len;
                let cipher = u16::from_be_bytes([body[cipher_off], body[cipher_off + 1]]);
                if cipher != TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                    && cipher != TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                {
                    return Err(EapError::TlsHandshakeFailed);
                }
                let compression = body[cipher_off + 2];
                if compression != 0 {
                    return Err(EapError::TlsHandshakeFailed);
                }
                let ext_off = cipher_off + 3;
                if ext_off < body.len() {
                    if body.len() < ext_off + 2 {
                        return Err(EapError::TlsHandshakeFailed);
                    }
                    let ext_len = u16::from_be_bytes([body[ext_off], body[ext_off + 1]]) as usize;
                    if ext_off + 2 + ext_len != body.len() {
                        return Err(EapError::TlsHandshakeFailed);
                    }
                }
                self.server_random.copy_from_slice(&body[2..34]);
                self.transcript.extend_from_slice(full_msg);
                self.state = HsState::WaitServerCert;
            }
            (TlsRole::Client, HsState::WaitServerCert, HS_CERTIFICATE) => {
                let domain = self.domain_match.clone();
                self.verify_peer_cert_message(body, domain.as_deref())?;
                self.transcript.extend_from_slice(full_msg);
                self.state = HsState::WaitServerKeyExchange;
            }
            (TlsRole::Client, HsState::WaitServerKeyExchange, HS_SERVER_KEY_EXCHANGE) => {
                // ServerECDHParams: curve_type (1) + named_curve (2) + pub_len (1) + pub (32) = 36 bytes
                // followed by DigitallySigned (min 4 bytes header).
                if body.len() < 40 || body[0] != 3 {
                    return Err(EapError::TlsHandshakeFailed);
                }
                let named_curve = u16::from_be_bytes([body[1], body[2]]);
                if named_curve != NAMED_GROUP_X25519 || body[3] != 32 {
                    return Err(EapError::TlsHandshakeFailed);
                }
                let params = &body[..36];
                let mut signed_buf = [0u8; 32 + 32 + 36];
                signed_buf[..32].copy_from_slice(&self.client_random);
                signed_buf[32..64].copy_from_slice(&self.server_random);
                signed_buf[64..].copy_from_slice(params);
                self.verify_peer_rsa_signature(&signed_buf, &body[36..])?;

                self.peer_ecdh_pub.copy_from_slice(&body[4..36]);
                self.transcript.extend_from_slice(full_msg);
                self.state = HsState::WaitServerHelloDone;
            }
            (TlsRole::Client, HsState::WaitServerHelloDone, HS_CERTIFICATE_REQUEST) => {
                if self.client_cert_requested {
                    return Err(EapError::TlsHandshakeFailed);
                }
                validate_certificate_request_body(body)?;
                self.client_cert_requested = true;
                self.transcript.extend_from_slice(full_msg);
            }
            (TlsRole::Client, HsState::WaitServerHelloDone, HS_SERVER_HELLO_DONE) => {
                if !body.is_empty() {
                    return Err(EapError::TlsHandshakeFailed);
                }
                self.transcript.extend_from_slice(full_msg);
                self.send_client_flight()?;
                self.state = HsState::WaitServerFinished;
            }
            (TlsRole::Client, HsState::WaitServerFinished, HS_FINISHED) => {
                if !self.server_encrypted {
                    return Err(EapError::TlsHandshakeFailed);
                }
                let expected = self.compute_verify_data(b"server finished")?;
                if !ct_eq(body, &expected) {
                    return Err(EapError::TlsHandshakeFailed);
                }
                self.transcript.extend_from_slice(full_msg);
                self.state = HsState::Established;
            }

            // Server state machine (for loopback E2E testing)
            (TlsRole::Server, HsState::WaitClientHello, HS_CLIENT_HELLO) => {
                validate_client_hello_body(body)?;
                self.client_random.copy_from_slice(&body[2..34]);
                self.transcript.extend_from_slice(full_msg);
                self.send_server_flight()?;
                self.state = HsState::WaitClientCertOrKeyExchange;
            }
            (TlsRole::Server, HsState::WaitClientCertOrKeyExchange, HS_CERTIFICATE) => {
                if self.client_cert_received {
                    return Err(EapError::TlsHandshakeFailed);
                }
                self.verify_peer_cert_message(body, None)?;
                self.client_cert_received = true;
                self.client_cert_verified = true;
                self.transcript.extend_from_slice(full_msg);
            }
            (TlsRole::Server, HsState::WaitClientCertOrKeyExchange, HS_CLIENT_KEY_EXCHANGE) => {
                if self.require_client_cert && !self.client_cert_verified {
                    return Err(EapError::InvalidCertificate);
                }
                if body.len() != 33 || body[0] != 32 {
                    return Err(EapError::TlsHandshakeFailed);
                }
                self.peer_ecdh_pub.copy_from_slice(&body[1..33]);
                self.transcript.extend_from_slice(full_msg);
                self.derive_keys()?;
                self.state = HsState::WaitClientFinished;
            }
            (TlsRole::Server, HsState::WaitClientFinished, HS_CERTIFICATE_VERIFY) => {
                if self.client_encrypted || !self.client_cert_verified || self.client_cert_verify_ok
                {
                    return Err(EapError::TlsHandshakeFailed);
                }
                // RFC 5246 Section 7.4.8: signature covers handshake messages up to (not including) CertificateVerify.
                self.verify_peer_rsa_signature(&self.transcript, body)?;
                self.client_cert_verify_ok = true;
                self.transcript.extend_from_slice(full_msg);
            }
            (TlsRole::Server, HsState::WaitClientFinished, HS_FINISHED) => {
                if !self.client_encrypted {
                    return Err(EapError::TlsHandshakeFailed);
                }
                if self.require_client_cert
                    && (!self.client_cert_verified || !self.client_cert_verify_ok)
                {
                    return Err(EapError::TlsHandshakeFailed);
                }
                let expected = self.compute_verify_data(b"client finished")?;
                if !ct_eq(body, &expected) {
                    return Err(EapError::TlsHandshakeFailed);
                }
                self.transcript.extend_from_slice(full_msg);
                let srv_verify = self.compute_verify_data(b"server finished")?;
                self.queue_record(CONTENT_CHANGE_CIPHER_SPEC, &[1], false)?;
                self.server_encrypted = true;
                let fin_msg = wrap_handshake(HS_FINISHED, &srv_verify)?;
                self.transcript.extend_from_slice(&fin_msg);
                self.queue_record(CONTENT_HANDSHAKE, &fin_msg, true)?;
                self.state = HsState::Established;
            }
            _ => return Err(EapError::TlsHandshakeFailed),
        }
        Ok(())
    }

    fn queue_client_hello(&mut self) -> Result<(), EapError> {
        let mut body = Vec::new();
        body.extend_from_slice(&TLS_VERSION_1_2.to_be_bytes());
        body.extend_from_slice(&self.client_random);
        body.push(0); // SessionID len = 0
                      // CipherSuites: ECDHE-RSA-AES128-GCM-SHA256, ECDHE-ECDSA-AES128-GCM-SHA256
        body.extend_from_slice(&4u16.to_be_bytes());
        body.extend_from_slice(&TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256.to_be_bytes());
        body.extend_from_slice(&TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256.to_be_bytes());
        body.extend_from_slice(&[1, 0]); // Compression: null
                                         // Minimal SupportedGroups extension (x25519)
        body.extend_from_slice(&8u16.to_be_bytes()); // extensions len
        body.extend_from_slice(&0x000Au16.to_be_bytes()); // supported_groups
        body.extend_from_slice(&4u16.to_be_bytes());
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&NAMED_GROUP_X25519.to_be_bytes());

        let msg = wrap_handshake(HS_CLIENT_HELLO, &body)?;
        self.transcript.extend_from_slice(&msg);
        self.queue_record(CONTENT_HANDSHAKE, &msg, false)?;
        self.state = HsState::WaitServerHello;
        Ok(())
    }

    fn send_server_flight(&mut self) -> Result<(), EapError> {
        // ServerHello
        let mut sh = Vec::new();
        sh.extend_from_slice(&TLS_VERSION_1_2.to_be_bytes());
        sh.extend_from_slice(&self.server_random);
        sh.push(0); // session_id
        sh.extend_from_slice(&TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256.to_be_bytes());
        sh.push(0); // compression null
        let sh_msg = wrap_handshake(HS_SERVER_HELLO, &sh)?;
        self.transcript.extend_from_slice(&sh_msg);
        self.queue_record(CONTENT_HANDSHAKE, &sh_msg, false)?;

        // Certificate
        let cert_msg = build_certificate_msg(self.local_cert_der.as_deref())?;
        self.transcript.extend_from_slice(&cert_msg);
        self.queue_record(CONTENT_HANDSHAKE, &cert_msg, false)?;

        // ServerKeyExchange (named_curve x25519 + RSA-SHA256 DigitallySigned)
        let key_der = self
            .local_key_der
            .as_deref()
            .ok_or(EapError::TlsHandshakeFailed)?;
        let pub_key = x25519_public(&self.ecdh_priv);
        let mut params = [0u8; 36];
        params[0] = 3; // named_curve
        params[1..3].copy_from_slice(&NAMED_GROUP_X25519.to_be_bytes());
        params[3] = 32;
        params[4..36].copy_from_slice(&pub_key);

        let mut signed_buf = [0u8; 32 + 32 + 36];
        signed_buf[..32].copy_from_slice(&self.client_random);
        signed_buf[32..64].copy_from_slice(&self.server_random);
        signed_buf[64..].copy_from_slice(&params);
        let sig = rsa_pkcs1_v15_sha256_sign(key_der, &signed_buf)?;
        let sig_len = u16::try_from(sig.len()).map_err(|_| EapError::TlsHandshakeFailed)?;

        let mut ske = Vec::with_capacity(36 + 4 + sig.len());
        ske.extend_from_slice(&params);
        ske.push(HASH_ALG_SHA256);
        ske.push(SIG_ALG_RSA);
        ske.extend_from_slice(&sig_len.to_be_bytes());
        ske.extend_from_slice(&sig);
        let ske_msg = wrap_handshake(HS_SERVER_KEY_EXCHANGE, &ske)?;
        self.transcript.extend_from_slice(&ske_msg);
        self.queue_record(CONTENT_HANDSHAKE, &ske_msg, false)?;

        if self.require_client_cert {
            let cr_msg = wrap_handshake(HS_CERTIFICATE_REQUEST, &[1, 1, 0, 0])?;
            self.transcript.extend_from_slice(&cr_msg);
            self.queue_record(CONTENT_HANDSHAKE, &cr_msg, false)?;
        }

        // ServerHelloDone
        let shd_msg = wrap_handshake(HS_SERVER_HELLO_DONE, &[])?;
        self.transcript.extend_from_slice(&shd_msg);
        self.queue_record(CONTENT_HANDSHAKE, &shd_msg, false)?;
        Ok(())
    }

    fn send_client_flight(&mut self) -> Result<(), EapError> {
        if self.client_cert_requested {
            if self.local_cert_der.is_none() || self.local_key_der.is_none() {
                return Err(EapError::InvalidCertificate);
            }
            let cert_msg = build_certificate_msg(self.local_cert_der.as_deref())?;
            self.transcript.extend_from_slice(&cert_msg);
            self.queue_record(CONTENT_HANDSHAKE, &cert_msg, false)?;
        }

        let pub_key = x25519_public(&self.ecdh_priv);
        let mut cke = Vec::with_capacity(33);
        cke.push(32);
        cke.extend_from_slice(&pub_key);
        let cke_msg = wrap_handshake(HS_CLIENT_KEY_EXCHANGE, &cke)?;
        self.transcript.extend_from_slice(&cke_msg);
        self.queue_record(CONTENT_HANDSHAKE, &cke_msg, false)?;

        if self.client_cert_requested {
            let key_der = self
                .local_key_der
                .as_deref()
                .ok_or(EapError::InvalidCertificate)?;
            let sig = rsa_pkcs1_v15_sha256_sign(key_der, &self.transcript)?;
            let sig_len = u16::try_from(sig.len()).map_err(|_| EapError::TlsHandshakeFailed)?;
            let mut cv_body = Vec::with_capacity(4 + sig.len());
            cv_body.push(HASH_ALG_SHA256);
            cv_body.push(SIG_ALG_RSA);
            cv_body.extend_from_slice(&sig_len.to_be_bytes());
            cv_body.extend_from_slice(&sig);
            let cv_msg = wrap_handshake(HS_CERTIFICATE_VERIFY, &cv_body)?;
            self.transcript.extend_from_slice(&cv_msg);
            self.queue_record(CONTENT_HANDSHAKE, &cv_msg, false)?;
        }

        self.derive_keys()?;
        self.queue_record(CONTENT_CHANGE_CIPHER_SPEC, &[1], false)?;
        self.client_encrypted = true;

        let verify_data = self.compute_verify_data(b"client finished")?;
        let fin_msg = wrap_handshake(HS_FINISHED, &verify_data)?;
        self.transcript.extend_from_slice(&fin_msg);
        self.queue_record(CONTENT_HANDSHAKE, &fin_msg, true)?;
        Ok(())
    }

    fn derive_keys(&mut self) -> Result<(), EapError> {
        let mut pms = x25519(&self.ecdh_priv, &self.peer_ecdh_pub);
        // RFC 7748 Section 6.1 / RFC 8422 Section 5.10: reject all-zero shared secret.
        if ct_eq(&pms, &[0u8; 32]) {
            zeroize_bytes(&mut pms);
            return Err(EapError::TlsHandshakeFailed);
        }

        let mut rs = [0u8; 64];
        rs[..32].copy_from_slice(&self.client_random);
        rs[32..].copy_from_slice(&self.server_random);
        let mut ms_vec = tls12_prf_sha256(&pms, b"master secret", &rs, 48);
        zeroize_bytes(&mut pms);
        let mut ms = [0u8; 48];
        ms.copy_from_slice(&ms_vec);
        zeroize_vec(&mut ms_vec);

        let mut sr_cr = [0u8; 64];
        sr_cr[..32].copy_from_slice(&self.server_random);
        sr_cr[32..].copy_from_slice(&self.client_random);
        // AES-128-GCM key_block: 16 client_key + 16 server_key + 4 client_iv + 4 server_iv = 40 bytes
        let mut kb = tls12_prf_sha256(&ms, b"key expansion", &sr_cr, 40);

        let mut cwk = [0u8; 16];
        let mut swk = [0u8; 16];
        let mut cwi = [0u8; 4];
        let mut swi = [0u8; 4];
        cwk.copy_from_slice(&kb[0..16]);
        swk.copy_from_slice(&kb[16..32]);
        cwi.copy_from_slice(&kb[32..36]);
        swi.copy_from_slice(&kb[36..40]);
        zeroize_vec(&mut kb);

        self.master_secret = Some(ms);
        self.keys = Some(TrafficKeys {
            client_write_key: cwk,
            server_write_key: swk,
            client_write_iv: cwi,
            server_write_iv: swi,
            client_seq: 0,
            server_seq: 0,
        });
        zeroize_bytes(&mut ms);
        zeroize_bytes(&mut cwk);
        zeroize_bytes(&mut swk);
        zeroize_bytes(&mut cwi);
        zeroize_bytes(&mut swi);
        Ok(())
    }

    fn compute_verify_data(&self, label: &[u8]) -> Result<[u8; 12], EapError> {
        let ms = self
            .master_secret
            .as_ref()
            .ok_or(EapError::TlsHandshakeFailed)?;
        let hash = sha256(&self.transcript);
        let mut v = tls12_prf_sha256(ms, label, &hash, 12);
        let mut out = [0u8; 12];
        out.copy_from_slice(&v);
        zeroize_vec(&mut v);
        Ok(out)
    }

    fn queue_record(
        &mut self,
        content_type: u8,
        payload: &[u8],
        encrypt: bool,
    ) -> Result<(), EapError> {
        if payload.is_empty() {
            return self.queue_single_record(content_type, payload, encrypt);
        }
        for chunk in payload.chunks(MAX_TLS_PLAINTEXT_LEN) {
            self.queue_single_record(content_type, chunk, encrypt)?;
        }
        Ok(())
    }

    fn queue_single_record(
        &mut self,
        content_type: u8,
        payload: &[u8],
        encrypt: bool,
    ) -> Result<(), EapError> {
        if payload.len() > MAX_TLS_PLAINTEXT_LEN {
            return Err(EapError::TlsHandshakeFailed);
        }
        let payload_len_u16 =
            u16::try_from(payload.len()).map_err(|_| EapError::TlsHandshakeFailed)?;
        let fragment = if encrypt {
            let keys = self.keys.as_mut().ok_or(EapError::TlsHandshakeFailed)?;
            let (key, iv, seq) = match self.role {
                TlsRole::Client => (
                    &keys.client_write_key,
                    &keys.client_write_iv,
                    &mut keys.client_seq,
                ),
                TlsRole::Server => (
                    &keys.server_write_key,
                    &keys.server_write_iv,
                    &mut keys.server_seq,
                ),
            };
            let seq_val = *seq;
            let next_seq = seq_val.checked_add(1).ok_or(EapError::TlsHandshakeFailed)?;
            let seq_bytes = seq_val.to_be_bytes();

            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(iv);
            nonce[4..12].copy_from_slice(&seq_bytes);

            let mut aad = [0u8; 13];
            aad[..8].copy_from_slice(&seq_bytes);
            aad[8] = content_type;
            aad[9..11].copy_from_slice(&TLS_VERSION_1_2.to_be_bytes());
            aad[11..13].copy_from_slice(&payload_len_u16.to_be_bytes());

            let ct = aes_128_gcm_seal(key, &nonce, &aad, payload);
            *seq = next_seq;
            let mut rec = Vec::with_capacity(8 + ct.len());
            rec.extend_from_slice(&seq_bytes);
            rec.extend_from_slice(&ct);
            rec
        } else {
            payload.to_vec()
        };

        let frag_len_u16 =
            u16::try_from(fragment.len()).map_err(|_| EapError::TlsHandshakeFailed)?;
        self.out_buf.push(content_type);
        self.out_buf
            .extend_from_slice(&TLS_VERSION_1_2.to_be_bytes());
        self.out_buf.extend_from_slice(&frag_len_u16.to_be_bytes());
        self.out_buf.extend_from_slice(&fragment);
        Ok(())
    }

    fn decrypt_record(&mut self, content_type: u8, fragment: &[u8]) -> Result<Vec<u8>, EapError> {
        if fragment.len() < 8 + 16 {
            return Err(EapError::TlsHandshakeFailed);
        }
        let keys = self.keys.as_mut().ok_or(EapError::TlsHandshakeFailed)?;
        let (key, iv, seq) = match self.role {
            TlsRole::Client => (
                &keys.server_write_key,
                &keys.server_write_iv,
                &mut keys.server_seq,
            ),
            TlsRole::Server => (
                &keys.client_write_key,
                &keys.client_write_iv,
                &mut keys.client_seq,
            ),
        };
        let explicit_nonce = &fragment[..8];
        let ct_and_tag = &fragment[8..];
        let plain_len = ct_and_tag.len() - 16;
        if plain_len > MAX_TLS_PLAINTEXT_LEN {
            return Err(EapError::TlsHandshakeFailed);
        }
        let plain_len_u16 = u16::try_from(plain_len).map_err(|_| EapError::TlsHandshakeFailed)?;
        let next_seq = seq.checked_add(1).ok_or(EapError::TlsHandshakeFailed)?;

        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(iv);
        nonce[4..12].copy_from_slice(explicit_nonce);

        let mut aad = [0u8; 13];
        aad[..8].copy_from_slice(&seq.to_be_bytes());
        aad[8] = content_type;
        aad[9..11].copy_from_slice(&TLS_VERSION_1_2.to_be_bytes());
        aad[11..13].copy_from_slice(&plain_len_u16.to_be_bytes());

        let plain = aes_128_gcm_open(key, &nonce, &aad, ct_and_tag)?;
        *seq = next_seq;
        Ok(plain)
    }
}

fn parse_certificate_list(body: &[u8]) -> Result<Vec<&[u8]>, EapError> {
    if body.len() < 3 {
        return Err(EapError::InvalidCertificate);
    }
    let list_len =
        (usize::from(body[0]) << 16) | (usize::from(body[1]) << 8) | usize::from(body[2]);
    if 3usize.checked_add(list_len) != Some(body.len()) {
        return Err(EapError::InvalidCertificate);
    }
    let mut certs = Vec::new();
    let mut cur = &body[3..];
    while !cur.is_empty() {
        if cur.len() < 3 {
            return Err(EapError::InvalidCertificate);
        }
        let cert_len =
            (usize::from(cur[0]) << 16) | (usize::from(cur[1]) << 8) | usize::from(cur[2]);
        let end = 3usize
            .checked_add(cert_len)
            .ok_or(EapError::InvalidCertificate)?;
        if cert_len == 0 || end > cur.len() {
            return Err(EapError::InvalidCertificate);
        }
        certs.push(&cur[3..end]);
        cur = &cur[end..];
    }
    Ok(certs)
}

fn validate_client_hello_body(body: &[u8]) -> Result<(), EapError> {
    // Version (2) + Random (32) + SessionID len (1) + CipherSuites len (2) + Compression len (1)
    if body.len() < 38 {
        return Err(EapError::TlsHandshakeFailed);
    }
    let version = u16::from_be_bytes([body[0], body[1]]);
    if version != TLS_VERSION_1_2 {
        return Err(EapError::TlsHandshakeFailed);
    }
    let sid_len = usize::from(body[34]);
    let cs_off = 35usize
        .checked_add(sid_len)
        .ok_or(EapError::TlsHandshakeFailed)?;
    if sid_len > 32 || body.len() < cs_off + 2 {
        return Err(EapError::TlsHandshakeFailed);
    }
    let cs_len = u16::from_be_bytes([body[cs_off], body[cs_off + 1]]) as usize;
    if cs_len < 2 || !cs_len.is_multiple_of(2) {
        return Err(EapError::TlsHandshakeFailed);
    }
    let comp_off = cs_off
        .checked_add(2 + cs_len)
        .ok_or(EapError::TlsHandshakeFailed)?;
    if body.len() < comp_off + 1 {
        return Err(EapError::TlsHandshakeFailed);
    }
    let suites = &body[cs_off + 2..comp_off];
    if !suites
        .as_chunks::<2>()
        .0
        .iter()
        .any(|c| u16::from_be_bytes(*c) == TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
    {
        return Err(EapError::TlsHandshakeFailed);
    }
    let comp_len = usize::from(body[comp_off]);
    let ext_off = comp_off
        .checked_add(1 + comp_len)
        .ok_or(EapError::TlsHandshakeFailed)?;
    if comp_len == 0 || body.len() < ext_off {
        return Err(EapError::TlsHandshakeFailed);
    }
    if !body[comp_off + 1..ext_off].contains(&0) {
        return Err(EapError::TlsHandshakeFailed);
    }
    if ext_off < body.len() {
        if body.len() < ext_off + 2 {
            return Err(EapError::TlsHandshakeFailed);
        }
        let ext_len = u16::from_be_bytes([body[ext_off], body[ext_off + 1]]) as usize;
        if ext_off + 2 + ext_len != body.len() {
            return Err(EapError::TlsHandshakeFailed);
        }
        let mut pos = ext_off + 2;
        while pos < body.len() {
            if body.len() - pos < 4 {
                return Err(EapError::TlsHandshakeFailed);
            }
            let item_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if body.len() - pos < item_len {
                return Err(EapError::TlsHandshakeFailed);
            }
            pos += item_len;
        }
    }
    Ok(())
}

fn validate_certificate_request_body(body: &[u8]) -> Result<(), EapError> {
    // TLS 1.2 CertificateRequest (RFC 5246 §7.4.4):
    //   certificate_types<1..2^8-1>
    //   supported_signature_algorithms<2..2^16-2>
    //   certificate_authorities<0..2^16-1> (omitted in minimal loopback)
    if body.len() < 4 {
        return Err(EapError::TlsHandshakeFailed);
    }
    let cert_types_len = usize::from(body[0]);
    if cert_types_len == 0 {
        return Err(EapError::TlsHandshakeFailed);
    }
    let mut off = 1usize
        .checked_add(cert_types_len)
        .ok_or(EapError::TlsHandshakeFailed)?;
    if off + 2 > body.len() {
        return Err(EapError::TlsHandshakeFailed);
    }
    let sig_algs_len = usize::from(u16::from_be_bytes([body[off], body[off + 1]]));
    if (sig_algs_len & 1) != 0 {
        return Err(EapError::TlsHandshakeFailed);
    }
    off = off
        .checked_add(2 + sig_algs_len)
        .ok_or(EapError::TlsHandshakeFailed)?;
    if off > body.len() {
        return Err(EapError::TlsHandshakeFailed);
    }
    if off == body.len() {
        return Ok(());
    }
    if off + 2 > body.len() {
        return Err(EapError::TlsHandshakeFailed);
    }
    let ca_len = usize::from(u16::from_be_bytes([body[off], body[off + 1]]));
    off += 2;
    if off.checked_add(ca_len) != Some(body.len()) {
        return Err(EapError::TlsHandshakeFailed);
    }
    let mut ca_cur = &body[off..];
    while !ca_cur.is_empty() {
        if ca_cur.len() < 2 {
            return Err(EapError::TlsHandshakeFailed);
        }
        let dn_len = usize::from(u16::from_be_bytes([ca_cur[0], ca_cur[1]]));
        if dn_len == 0 || 2 + dn_len > ca_cur.len() {
            return Err(EapError::TlsHandshakeFailed);
        }
        ca_cur = &ca_cur[2 + dn_len..];
    }
    Ok(())
}

fn wrap_handshake(hs_type: u8, body: &[u8]) -> Result<Vec<u8>, EapError> {
    let len = body.len();
    if len > MAX_TLS_HANDSHAKE_LEN {
        return Err(EapError::TlsHandshakeFailed);
    }
    let mut out = Vec::with_capacity(4 + len);
    out.push(hs_type);
    out.push(((len >> 16) & 0xFF) as u8);
    out.push(((len >> 8) & 0xFF) as u8);
    out.push((len & 0xFF) as u8);
    out.extend_from_slice(body);
    Ok(out)
}

fn build_certificate_msg(cert_der: Option<&[u8]>) -> Result<Vec<u8>, EapError> {
    let mut body = Vec::new();
    if let Some(der) = cert_der {
        if der.len() > MAX_TLS_HANDSHAKE_LEN {
            return Err(EapError::InvalidCertificate);
        }
        let entry_len = 3usize
            .checked_add(der.len())
            .ok_or(EapError::InvalidCertificate)?;
        if entry_len > MAX_TLS_HANDSHAKE_LEN {
            return Err(EapError::InvalidCertificate);
        }
        body.push(((entry_len >> 16) & 0xFF) as u8);
        body.push(((entry_len >> 8) & 0xFF) as u8);
        body.push((entry_len & 0xFF) as u8);
        body.push(((der.len() >> 16) & 0xFF) as u8);
        body.push(((der.len() >> 8) & 0xFF) as u8);
        body.push((der.len() & 0xFF) as u8);
        body.extend_from_slice(der);
    } else {
        body.extend_from_slice(&[0, 0, 0]);
    }
    wrap_handshake(HS_CERTIFICATE, &body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509_min::test_fixtures::{
        CA_CERT_DER, CLI_CERT_DER, CLI_KEY_DER, SRV_CERT_DER, SRV_KEY_DER, TEST_NOW_UNIX,
    };
    use alloc::format;
    use alloc::vec;

    fn test_seed(tag: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(19).wrapping_add(tag);
        }
        s
    }

    fn build_tls_record(content_type: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + payload.len());
        out.push(content_type);
        out.extend_from_slice(&TLS_VERSION_1_2.to_be_bytes());
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn x25519_rfc7748_shared_secret() {
        let alice_priv = [0x77u8; 32];
        let bob_priv = [0x55u8; 32];
        let alice_pub = x25519_public(&alice_priv);
        let bob_pub = x25519_public(&bob_priv);
        assert_eq!(x25519(&alice_priv, &bob_pub), x25519(&bob_priv, &alice_pub));
    }

    #[test]
    fn aes_128_gcm_roundtrip() {
        let key = [0x11u8; 16];
        let nonce = [0x22u8; 12];
        let aad = b"header";
        let pt = b"hello eap-tls";
        let ct = aes_128_gcm_seal(&key, &nonce, aad, pt);
        let dec = aes_128_gcm_open(&key, &nonce, aad, &ct).expect("gcm open");
        assert_eq!(dec, pt);
    }

    #[test]
    fn mutual_tls_handshake_and_app_data_with_real_rsa_2048() {
        let mut cli_cfg = TlsConfig::new(test_seed(1));
        cli_cfg.ca_cert_der = Some(CA_CERT_DER);
        cli_cfg.cert_der = Some(CLI_CERT_DER);
        cli_cfg.key_der = Some(CLI_KEY_DER);
        cli_cfg.domain_match = Some("radius.example.com");
        cli_cfg.now_unix = Some(TEST_NOW_UNIX);

        let mut srv_cfg = TlsConfig::new(test_seed(2));
        srv_cfg.ca_cert_der = Some(CA_CERT_DER);
        srv_cfg.cert_der = Some(SRV_CERT_DER);
        srv_cfg.key_der = Some(SRV_KEY_DER);
        srv_cfg.now_unix = Some(TEST_NOW_UNIX);
        srv_cfg.require_client_cert = true;

        let mut cli = TlsSession::new(TlsRole::Client, &cli_cfg);
        let mut srv = TlsSession::new(TlsRole::Server, &srv_cfg);

        let ch = cli.take_outgoing();
        srv.feed_incoming(&ch).expect("srv ch");
        let sf = srv.take_outgoing();
        cli.feed_incoming(&sf).expect("cli sf");
        let cf = cli.take_outgoing();
        srv.feed_incoming(&cf).expect("srv cf");
        let sfin = srv.take_outgoing();
        cli.feed_incoming(&sfin).expect("cli sfin");

        assert!(cli.is_established());
        assert!(srv.is_established());

        cli.send_app_data(b"mutual tls ok").expect("send");
        let rec = cli.take_outgoing();
        srv.feed_incoming(&rec).expect("recv");
        assert_eq!(srv.take_app_data(), b"mutual tls ok");
    }

    #[test]
    fn client_fails_closed_when_ca_missing_or_cert_list_empty() {
        let mut cli_cfg = TlsConfig::new(test_seed(3));
        cli_cfg.now_unix = Some(TEST_NOW_UNIX);
        // ca_cert_der is None, danger_skip_ca_verification is false.
        let mut srv_cfg = TlsConfig::new(test_seed(4));
        srv_cfg.cert_der = Some(SRV_CERT_DER);
        srv_cfg.key_der = Some(SRV_KEY_DER);
        srv_cfg.now_unix = Some(TEST_NOW_UNIX);

        let mut cli = TlsSession::new(TlsRole::Client, &cli_cfg);
        let mut srv = TlsSession::new(TlsRole::Server, &srv_cfg);
        let ch = cli.take_outgoing();
        srv.feed_incoming(&ch).expect("srv ch");
        let sf = srv.take_outgoing();
        assert_eq!(cli.feed_incoming(&sf), Err(EapError::InvalidCertificate));
    }

    #[test]
    fn client_rejects_forged_server_key_exchange_signature() {
        let mut cli_cfg = TlsConfig::new(test_seed(5));
        cli_cfg.ca_cert_der = Some(CA_CERT_DER);
        cli_cfg.now_unix = Some(TEST_NOW_UNIX);

        let mut srv_cfg = TlsConfig::new(test_seed(6));
        srv_cfg.cert_der = Some(SRV_CERT_DER);
        srv_cfg.key_der = Some(SRV_KEY_DER);
        srv_cfg.now_unix = Some(TEST_NOW_UNIX);

        let mut cli = TlsSession::new(TlsRole::Client, &cli_cfg);
        let mut srv = TlsSession::new(TlsRole::Server, &srv_cfg);
        let ch = cli.take_outgoing();
        srv.feed_incoming(&ch).expect("srv ch");
        let mut sf = srv.take_outgoing();

        // Locate HS_SERVER_KEY_EXCHANGE record (third record: SH, Cert, SKE) and flip a signature byte.
        let mut off = 0usize;
        for _ in 0..2 {
            let rlen = u16::from_be_bytes([sf[off + 3], sf[off + 4]]) as usize;
            off += 5 + rlen;
        }
        let ske_len = u16::from_be_bytes([sf[off + 3], sf[off + 4]]) as usize;
        sf[off + 5 + ske_len - 1] ^= 0xFF;

        assert_eq!(cli.feed_incoming(&sf), Err(EapError::TlsHandshakeFailed));
    }

    #[test]
    fn rejects_unencrypted_finished_without_change_cipher_spec() {
        let mut cli_cfg = TlsConfig::new(test_seed(7));
        cli_cfg.ca_cert_der = Some(CA_CERT_DER);
        cli_cfg.now_unix = Some(TEST_NOW_UNIX);

        let mut srv_cfg = TlsConfig::new(test_seed(8));
        srv_cfg.cert_der = Some(SRV_CERT_DER);
        srv_cfg.key_der = Some(SRV_KEY_DER);
        srv_cfg.now_unix = Some(TEST_NOW_UNIX);

        let mut cli = TlsSession::new(TlsRole::Client, &cli_cfg);
        let mut srv = TlsSession::new(TlsRole::Server, &srv_cfg);
        srv.feed_incoming(&cli.take_outgoing()).expect("ch");
        cli.feed_incoming(&srv.take_outgoing()).expect("sf");
        srv.feed_incoming(&cli.take_outgoing()).expect("cf");

        // Send a plaintext HS_FINISHED without preceding ChangeCipherSpec to client.
        let expected = cli.compute_verify_data(b"server finished").expect("vd");
        let fin_hs = wrap_handshake(HS_FINISHED, &expected).expect("wrap");
        let fin_rec = build_tls_record(CONTENT_HANDSHAKE, &fin_hs);
        assert_eq!(
            cli.feed_incoming(&fin_rec),
            Err(EapError::TlsHandshakeFailed)
        );
    }

    #[test]
    fn server_enforces_client_certificate_and_certificate_verify() {
        let mut cli_cfg = TlsConfig::new(test_seed(9));
        cli_cfg.ca_cert_der = Some(CA_CERT_DER);
        cli_cfg.now_unix = Some(TEST_NOW_UNIX);
        // Client has no client cert/key despite server requiring it.

        let mut srv_cfg = TlsConfig::new(test_seed(10));
        srv_cfg.ca_cert_der = Some(CA_CERT_DER);
        srv_cfg.cert_der = Some(SRV_CERT_DER);
        srv_cfg.key_der = Some(SRV_KEY_DER);
        srv_cfg.now_unix = Some(TEST_NOW_UNIX);
        srv_cfg.require_client_cert = true;

        let mut cli = TlsSession::new(TlsRole::Client, &cli_cfg);
        let mut srv = TlsSession::new(TlsRole::Server, &srv_cfg);
        srv.feed_incoming(&cli.take_outgoing()).expect("ch");
        let sf = srv.take_outgoing();
        assert_eq!(cli.feed_incoming(&sf), Err(EapError::InvalidCertificate));

        // Even if a rogue client sends ClientKeyExchange directly without Certificate, server rejects it.
        let mut cke = Vec::with_capacity(33);
        cke.push(32);
        cke.extend_from_slice(&x25519_public(&test_seed(11)));
        let cke_rec = build_tls_record(
            CONTENT_HANDSHAKE,
            &wrap_handshake(HS_CLIENT_KEY_EXCHANGE, &cke).expect("wrap"),
        );
        assert_eq!(
            srv.feed_incoming(&cke_rec),
            Err(EapError::InvalidCertificate)
        );
    }

    #[test]
    fn rejects_all_zero_x25519_shared_secret() {
        let mut cfg = TlsConfig::new(test_seed(12));
        cfg.now_unix = Some(TEST_NOW_UNIX);
        let mut sess = TlsSession::new(TlsRole::Client, &cfg);
        // All-zero peer public key (small-order point on Curve25519).
        sess.peer_ecdh_pub = [0u8; 32];
        assert_eq!(sess.derive_keys(), Err(EapError::TlsHandshakeFailed));
    }

    #[test]
    fn rejects_bad_server_hello_and_oversized_ekm_context_and_seq_overflow() {
        let cfg = TlsConfig::new(test_seed(13));
        let mut cli = TlsSession::new(TlsRole::Client, &cfg);
        // ServerHello with TLS 1.0 version (0x0301) must be rejected.
        let mut sh = vec![0x03, 0x01];
        sh.extend_from_slice(&[0x11; 32]);
        sh.push(0);
        sh.extend_from_slice(&TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256.to_be_bytes());
        sh.push(0);
        let sh_rec = build_tls_record(
            CONTENT_HANDSHAKE,
            &wrap_handshake(HS_SERVER_HELLO, &sh).expect("wrap"),
        );
        assert_eq!(
            cli.feed_incoming(&sh_rec),
            Err(EapError::TlsHandshakeFailed)
        );

        // Oversized EKM context (> u16::MAX) must fail instead of truncating.
        cli.master_secret = Some([0x44; 48]);
        let huge_ctx = vec![0u8; usize::from(u16::MAX) + 1];
        assert_eq!(
            cli.export_keying_material(b"label", Some(&huge_ctx), 32),
            Err(EapError::MalformedPacket)
        );

        // Sequence number overflow on encrypt must return Err instead of wrapping/panicking.
        cli.keys = Some(TrafficKeys {
            client_write_key: [1; 16],
            server_write_key: [2; 16],
            client_write_iv: [3; 4],
            server_write_iv: [4; 4],
            client_seq: u64::MAX,
            server_seq: 0,
        });
        assert_eq!(
            cli.queue_record(CONTENT_APPLICATION_DATA, b"hi", true),
            Err(EapError::TlsHandshakeFailed)
        );
    }

    #[test]
    fn debug_redacts_tls_secrets() {
        let mut cfg = TlsConfig::new(test_seed(14));
        cfg.key_der = Some(SRV_KEY_DER);
        let sess = TlsSession::new(TlsRole::Server, &cfg);
        let cfg_dbg = format!("{cfg:?}");
        let sess_dbg = format!("{sess:?}");
        assert!(cfg_dbg.contains("[REDACTED]"));
        assert!(sess_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn rejects_duplicate_and_malformed_certificate_request() {
        let cfg = TlsConfig::new(test_seed(15));
        let mut cli = TlsSession::new(TlsRole::Client, &cfg);
        cli.state = HsState::WaitServerHelloDone;

        // Malformed bodies must be rejected without setting client_cert_requested.
        for bad in [
            &[][..],
            &[0, 0, 0, 0],
            &[1, 1, 0, 1],
            &[1, 1, 0, 2, 0x04],
            &[1, 1, 0, 0, 0x00, 0x05],
        ] {
            let rec = build_tls_record(
                CONTENT_HANDSHAKE,
                &wrap_handshake(HS_CERTIFICATE_REQUEST, bad).expect("wrap"),
            );
            assert_eq!(cli.feed_incoming(&rec), Err(EapError::TlsHandshakeFailed));
            assert!(!cli.client_cert_requested);
        }

        // Valid CertificateRequest is accepted once, and a duplicate is rejected.
        let valid_rec = build_tls_record(
            CONTENT_HANDSHAKE,
            &wrap_handshake(HS_CERTIFICATE_REQUEST, &[1, 1, 0, 2, 0x04, 0x01, 0, 0]).expect("wrap"),
        );
        assert_eq!(cli.feed_incoming(&valid_rec), Ok(()));
        assert!(cli.client_cert_requested);
        assert_eq!(
            cli.feed_incoming(&valid_rec),
            Err(EapError::TlsHandshakeFailed)
        );
    }

    #[test]
    fn server_rejects_malformed_client_hello() {
        let mut srv_cfg = TlsConfig::new(test_seed(16));
        srv_cfg.cert_der = Some(SRV_CERT_DER);
        srv_cfg.key_der = Some(SRV_KEY_DER);

        let valid_prefix = || {
            let mut v = Vec::new();
            v.extend_from_slice(&TLS_VERSION_1_2.to_be_bytes());
            v.extend_from_slice(&[0x11; 32]);
            v.push(0); // session_id_len
            v.extend_from_slice(&2u16.to_be_bytes());
            v.extend_from_slice(&TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256.to_be_bytes());
            v.extend_from_slice(&[1, 0]); // compression: null
            v
        };

        // Bad version (TLS 1.0)
        let mut bad_ver = valid_prefix();
        bad_ver[0..2].copy_from_slice(&0x0301u16.to_be_bytes());

        // Oversized session_id_len (33 > 32)
        let mut bad_sid = Vec::new();
        bad_sid.extend_from_slice(&TLS_VERSION_1_2.to_be_bytes());
        bad_sid.extend_from_slice(&[0x11; 32]);
        bad_sid.push(33);
        bad_sid.extend_from_slice(&[0x22; 33]);
        bad_sid.extend_from_slice(&2u16.to_be_bytes());
        bad_sid.extend_from_slice(&TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256.to_be_bytes());
        bad_sid.extend_from_slice(&[1, 0]);

        // Unsupported cipher suite
        let mut bad_cs = valid_prefix();
        bad_cs[37..39].copy_from_slice(&TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256.to_be_bytes());

        // Missing null compression
        let mut bad_comp = valid_prefix();
        bad_comp[40] = 1;

        // Truncated extension framing
        let mut bad_ext = valid_prefix();
        bad_ext.extend_from_slice(&4u16.to_be_bytes());
        bad_ext.extend_from_slice(&[0x00, 0x0A, 0x00, 0x04]);

        for bad in [&[][..], &bad_ver, &bad_sid, &bad_cs, &bad_comp, &bad_ext] {
            let mut srv = TlsSession::new(TlsRole::Server, &srv_cfg);
            let rec = build_tls_record(
                CONTENT_HANDSHAKE,
                &wrap_handshake(HS_CLIENT_HELLO, bad).expect("wrap"),
            );
            assert_eq!(srv.feed_incoming(&rec), Err(EapError::TlsHandshakeFailed));
        }
    }
}
