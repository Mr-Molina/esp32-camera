//! Pure-Rust `no_std` 802.1X EAPOL and EAP-TLS / PEAPv0 / EAP-TTLS / MSCHAPv2 supplicant.
//!
//! Produces a 64-byte Master Session Key (`MSK`), whose first 32 bytes (`&msk[..32]`) serve as
//! the WPA2/WPA3-Enterprise PMK.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod eap_peap;
pub mod eap_tls;
pub mod eap_ttls;
pub mod eapol;
pub mod mschapv2;
pub mod tls_min;
pub mod x509_min;

use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{compiler_fence, Ordering};

use eap_peap::PeapClient;
use eap_tls::EapTlsSession;
use eap_ttls::EapTtlsClient;
use eapol::{
    build_eap_identity_response, build_eap_nak, build_eapol_start, parse_eap, parse_eapol,
    try_build_eapol, EapCode, EapType, EapolPacketType, EAPOL_VERSION_1,
};
use esp32_cam_wpa2::crypto::sha256_vector;
use tls_min::{TlsConfig, TlsRole};

/// Volatile-zeroize a byte slice to prevent compiler dead-store elimination.
pub(crate) fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, uniquely borrowed pointer to an initialized `u8`.
        unsafe {
            core::ptr::write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Volatile-zeroize a `Vec<u8>` and clear its length.
pub(crate) fn zeroize_vec(buf: &mut Vec<u8>) {
    zeroize_bytes(buf.as_mut_slice());
    buf.clear();
}

/// Volatile-zeroize a `u32` slice.
pub(crate) fn zeroize_u32(buf: &mut [u32]) {
    for w in buf.iter_mut() {
        // SAFETY: `w` is a valid, aligned, uniquely borrowed pointer to an initialized `u32`.
        unsafe {
            core::ptr::write_volatile(w, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Volatile-zeroize a `u64` slice.
pub(crate) fn zeroize_u64(buf: &mut [u64]) {
    for w in buf.iter_mut() {
        // SAFETY: `w` is a valid, aligned, uniquely borrowed pointer to an initialized `u64`.
        unsafe {
            core::ptr::write_volatile(w, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Volatile-zeroize an `i64` slice.
pub(crate) fn zeroize_i64(buf: &mut [i64]) {
    for w in buf.iter_mut() {
        // SAFETY: `w` is a valid, aligned, uniquely borrowed pointer to an initialized `i64`.
        unsafe {
            core::ptr::write_volatile(w, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Reject degenerate all-constant `seed_entropy` values (such as `[0x00; 32]`, `[0x3C; 32]`, `[0xA5; 32]`).
pub(crate) fn validate_seed_entropy(seed: &[u8; 32]) -> Result<(), EapError> {
    if seed.iter().all(|&b| b == seed[0]) {
        return Err(EapError::TlsHandshakeFailed);
    }
    Ok(())
}

/// Errors returned by the 802.1X EAP supplicant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EapError {
    MalformedPacket,
    UnsupportedMethod,
    TlsHandshakeFailed,
    InvalidCertificate,
    CertificateExpired,
    DomainMismatch,
    AuthenticationFailed,
    NotEstablished,
}

/// Inner Phase-2 authentication method for EAP-TTLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TtlsPhase2 {
    Pap,
    Chap,
    #[default]
    MschapV2,
}

/// Preferred outer EAP method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EapMethod {
    #[default]
    EapTls,
    Peap,
    EapTtls,
}

/// Configuration for the 802.1X EAP client, matching `esp_eap_client_*` semantics.
#[derive(Clone)]
pub struct EapClientConfig<'a> {
    pub method: EapMethod,
    pub identity: &'a [u8],
    pub username: &'a [u8],
    pub password: &'a [u8],
    pub ca_cert_der: Option<&'a [u8]>,
    pub client_cert_der: Option<&'a [u8]>,
    pub client_key_der: Option<&'a [u8]>,
    pub domain_match: Option<&'a str>,
    pub disable_time_check: bool,
    pub danger_skip_ca_verification: bool,
    pub ttls_phase2: TtlsPhase2,
    pub suite_b_192: bool,
    pub now_unix: Option<u64>,
    pub seed_entropy: [u8; 32],
}

impl<'a> EapClientConfig<'a> {
    /// Create a secure-by-default configuration with caller-supplied hardware TRNG entropy.
    pub fn new(seed_entropy: [u8; 32]) -> Self {
        Self {
            method: EapMethod::EapTls,
            identity: b"anonymous",
            username: b"",
            password: b"",
            ca_cert_der: None,
            client_cert_der: None,
            client_key_der: None,
            domain_match: None,
            disable_time_check: false,
            danger_skip_ca_verification: false,
            ttls_phase2: TtlsPhase2::MschapV2,
            suite_b_192: false,
            now_unix: None,
            seed_entropy,
        }
    }
}

impl fmt::Debug for EapClientConfig<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EapClientConfig")
            .field("method", &self.method)
            .field("identity_len", &self.identity.len())
            .field("username_len", &self.username.len())
            .field("password", &"[REDACTED]")
            .field("ca_cert_der_present", &self.ca_cert_der.is_some())
            .field("client_cert_der_present", &self.client_cert_der.is_some())
            .field("client_key_der", &self.client_key_der.map(|_| "[REDACTED]"))
            .field("domain_match", &self.domain_match)
            .field("disable_time_check", &self.disable_time_check)
            .field(
                "danger_skip_ca_verification",
                &self.danger_skip_ca_verification,
            )
            .field("ttls_phase2", &self.ttls_phase2)
            .field("suite_b_192", &self.suite_b_192)
            .field("now_unix", &self.now_unix)
            .field("seed_entropy", &"[REDACTED]")
            .finish()
    }
}

impl<'a> Default for EapClientConfig<'a> {
    fn default() -> Self {
        Self::new([0u8; 32])
    }
}

impl Drop for EapClientConfig<'_> {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.seed_entropy);
    }
}

#[derive(Debug)]
enum ActiveMethod {
    None,
    Tls(EapTlsSession),
    Peap(PeapClient),
    Ttls(EapTtlsClient),
}

/// High-level 802.1X EAP supplicant state machine.
pub struct EapClient {
    preferred_method: EapMethod,
    identity: Vec<u8>,
    username: Vec<u8>,
    password: Vec<u8>,
    ca_cert_der: Option<Vec<u8>>,
    client_cert_der: Option<Vec<u8>>,
    client_key_der: Option<Vec<u8>>,
    domain_match: Option<alloc::string::String>,
    disable_time_check: bool,
    danger_skip_ca_verification: bool,
    ttls_phase2: TtlsPhase2,
    suite_b_192: bool,
    now_unix: Option<u64>,
    seed_entropy: [u8; 32],
    session_counter: u64,
    active: ActiveMethod,
    msk: Option<[u8; 64]>,
    succeeded: bool,
    failed: bool,
}

impl fmt::Debug for EapClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EapClient")
            .field("preferred_method", &self.preferred_method)
            .field("identity_len", &self.identity.len())
            .field("username_len", &self.username.len())
            .field("password", &"[REDACTED]")
            .field("ca_cert_der_present", &self.ca_cert_der.is_some())
            .field("client_cert_der_present", &self.client_cert_der.is_some())
            .field(
                "client_key_der",
                &self.client_key_der.as_ref().map(|_| "[REDACTED]"),
            )
            .field("domain_match", &self.domain_match)
            .field("disable_time_check", &self.disable_time_check)
            .field(
                "danger_skip_ca_verification",
                &self.danger_skip_ca_verification,
            )
            .field("ttls_phase2", &self.ttls_phase2)
            .field("suite_b_192", &self.suite_b_192)
            .field("now_unix", &self.now_unix)
            .field("seed_entropy", &"[REDACTED]")
            .field("session_counter", &self.session_counter)
            .field("active", &self.active)
            .field("msk", &self.msk.as_ref().map(|_| "[REDACTED]"))
            .field("succeeded", &self.succeeded)
            .field("failed", &self.failed)
            .finish()
    }
}

impl Drop for EapClient {
    fn drop(&mut self) {
        zeroize_vec(&mut self.password);
        if let Some(ref mut key) = self.client_key_der {
            zeroize_vec(key);
        }
        zeroize_bytes(&mut self.seed_entropy);
        if let Some(ref mut msk) = self.msk {
            zeroize_bytes(msk);
        }
    }
}

impl EapClient {
    /// Create a new 802.1X EAP supplicant from `EapClientConfig`.
    pub fn new(cfg: &EapClientConfig<'_>) -> Self {
        Self {
            preferred_method: cfg.method,
            identity: cfg.identity.to_vec(),
            username: cfg.username.to_vec(),
            password: cfg.password.to_vec(),
            ca_cert_der: cfg.ca_cert_der.map(|b| b.to_vec()),
            client_cert_der: cfg.client_cert_der.map(|b| b.to_vec()),
            client_key_der: cfg.client_key_der.map(|b| b.to_vec()),
            domain_match: cfg.domain_match.map(alloc::string::String::from),
            disable_time_check: cfg.disable_time_check,
            danger_skip_ca_verification: cfg.danger_skip_ca_verification,
            ttls_phase2: cfg.ttls_phase2,
            suite_b_192: cfg.suite_b_192,
            now_unix: cfg.now_unix,
            seed_entropy: cfg.seed_entropy,
            session_counter: 0,
            active: ActiveMethod::None,
            msk: None,
            succeeded: false,
            failed: false,
        }
    }

    /// Build an initial `EAPOL-Start` frame.
    pub fn start_eapol(&self) -> Vec<u8> {
        build_eapol_start()
    }

    /// Process an incoming raw EAPOL frame (EtherType `0x888E` payload) and optionally
    /// return an outgoing EAPOL response frame.
    pub fn handle_eapol(&mut self, eapol_bytes: &[u8]) -> Result<Option<Vec<u8>>, EapError> {
        let frame = parse_eapol(eapol_bytes)?;
        if frame.packet_type != EapolPacketType::EapPacket {
            return Ok(None);
        }
        let resp_eap = self.handle_eap(frame.body)?;
        match resp_eap {
            Some(body) => Ok(Some(try_build_eapol(
                EAPOL_VERSION_1,
                EapolPacketType::EapPacket,
                &body,
            )?)),
            None => Ok(None),
        }
    }

    /// Process an incoming raw EAP packet and optionally return an outgoing EAP packet.
    pub fn handle_eap(&mut self, eap_bytes: &[u8]) -> Result<Option<Vec<u8>>, EapError> {
        let pkt = parse_eap(eap_bytes)?;
        match pkt.code {
            EapCode::Success => {
                if self.failed {
                    return Err(EapError::AuthenticationFailed);
                }
                if let ActiveMethod::Ttls(ref mut s) = self.active {
                    s.on_eap_success();
                }
                self.sync_msk();
                let method_authenticated = match &self.active {
                    ActiveMethod::None => false,
                    ActiveMethod::Tls(s) => s.is_established(),
                    ActiveMethod::Peap(s) => s.is_complete(),
                    ActiveMethod::Ttls(s) => s.is_authenticated(),
                };
                if !method_authenticated || self.msk.is_none() {
                    return Err(EapError::NotEstablished);
                }
                self.succeeded = true;
                Ok(None)
            }
            EapCode::Failure => {
                if self.succeeded {
                    return Ok(None);
                }
                self.failed = true;
                if let Some(ref mut msk) = self.msk {
                    zeroize_bytes(msk);
                }
                self.msk = None;
                Err(EapError::AuthenticationFailed)
            }
            EapCode::Request => {
                if self.succeeded {
                    return Ok(None);
                }
                if self.failed {
                    return Err(EapError::AuthenticationFailed);
                }
                let Some(eap_type) = pkt.eap_type else {
                    return Err(EapError::MalformedPacket);
                };
                match eap_type {
                    EapType::Identity => Ok(Some(build_eap_identity_response(
                        pkt.identifier,
                        &self.identity,
                    ))),
                    EapType::EapTls => {
                        if !matches!(self.active, ActiveMethod::Tls(_)) {
                            if !matches!(self.active, ActiveMethod::None) {
                                return Err(EapError::UnsupportedMethod);
                            }
                            if self.preferred_method != EapMethod::EapTls {
                                return Ok(Some(build_eap_nak(
                                    pkt.identifier,
                                    self.preferred_eap_type(),
                                )));
                            }
                            validate_seed_entropy(&self.seed_entropy)?;
                            self.session_counter = self.session_counter.wrapping_add(1);
                            let mut tls_seed =
                                self.derive_domain_seed(b"esp32-cam-eap-tls-seed-v1");
                            let mut tls_cfg = self.make_tls_config(&tls_seed);
                            zeroize_bytes(&mut tls_seed);
                            let sess = EapTlsSession::new(TlsRole::Client, &tls_cfg);
                            zeroize_bytes(&mut tls_cfg.seed_entropy);
                            drop(tls_cfg);
                            self.active = ActiveMethod::Tls(sess);
                        }
                        let ActiveMethod::Tls(ref mut sess) = self.active else {
                            return Err(EapError::UnsupportedMethod);
                        };
                        let resp = sess.step(pkt.identifier, pkt.data)?;
                        self.sync_msk();
                        Ok(Some(resp))
                    }
                    EapType::Peap => {
                        if !matches!(self.active, ActiveMethod::Peap(_)) {
                            if !matches!(self.active, ActiveMethod::None) {
                                return Err(EapError::UnsupportedMethod);
                            }
                            if self.preferred_method != EapMethod::Peap {
                                return Ok(Some(build_eap_nak(
                                    pkt.identifier,
                                    self.preferred_eap_type(),
                                )));
                            }
                            validate_seed_entropy(&self.seed_entropy)?;
                            self.session_counter = self.session_counter.wrapping_add(1);
                            let mut tls_seed =
                                self.derive_domain_seed(b"esp32-cam-eap-tls-seed-v1");
                            let mut peer_ch = self
                                .derive_domain_seed(b"esp32-cam-eap-mschapv2-peer-challenge-v1");
                            let mut ch16 = [0u8; 16];
                            ch16.copy_from_slice(&peer_ch[..16]);
                            let mut tls_cfg = self.make_tls_config(&tls_seed);
                            zeroize_bytes(&mut tls_seed);
                            let sess =
                                PeapClient::new(&tls_cfg, &self.username, &self.password, ch16);
                            zeroize_bytes(&mut tls_cfg.seed_entropy);
                            zeroize_bytes(&mut peer_ch);
                            zeroize_bytes(&mut ch16);
                            drop(tls_cfg);
                            self.active = ActiveMethod::Peap(sess);
                        }
                        let ActiveMethod::Peap(ref mut sess) = self.active else {
                            return Err(EapError::UnsupportedMethod);
                        };
                        let resp = sess.step(pkt.identifier, pkt.data)?;
                        self.sync_msk();
                        Ok(Some(resp))
                    }
                    EapType::EapTtls => {
                        if !matches!(self.active, ActiveMethod::Ttls(_)) {
                            if !matches!(self.active, ActiveMethod::None) {
                                return Err(EapError::UnsupportedMethod);
                            }
                            if self.preferred_method != EapMethod::EapTtls {
                                return Ok(Some(build_eap_nak(
                                    pkt.identifier,
                                    self.preferred_eap_type(),
                                )));
                            }
                            validate_seed_entropy(&self.seed_entropy)?;
                            self.session_counter = self.session_counter.wrapping_add(1);
                            let mut tls_seed =
                                self.derive_domain_seed(b"esp32-cam-eap-tls-seed-v1");
                            let mut peer_ch = self
                                .derive_domain_seed(b"esp32-cam-eap-mschapv2-peer-challenge-v1");
                            let mut ch16 = [0u8; 16];
                            ch16.copy_from_slice(&peer_ch[..16]);
                            let mut tls_cfg = self.make_tls_config(&tls_seed);
                            zeroize_bytes(&mut tls_seed);
                            let sess = EapTtlsClient::new(
                                &tls_cfg,
                                self.ttls_phase2,
                                &self.username,
                                &self.password,
                                ch16,
                            );
                            zeroize_bytes(&mut tls_cfg.seed_entropy);
                            zeroize_bytes(&mut peer_ch);
                            zeroize_bytes(&mut ch16);
                            drop(tls_cfg);
                            self.active = ActiveMethod::Ttls(sess);
                        }
                        let ActiveMethod::Ttls(ref mut sess) = self.active else {
                            return Err(EapError::UnsupportedMethod);
                        };
                        let resp = sess.step(pkt.identifier, pkt.data)?;
                        self.sync_msk();
                        Ok(Some(resp))
                    }
                    _ => {
                        if !matches!(self.active, ActiveMethod::None) {
                            return Err(EapError::UnsupportedMethod);
                        }
                        Ok(Some(build_eap_nak(
                            pkt.identifier,
                            self.preferred_eap_type(),
                        )))
                    }
                }
            }
            EapCode::Response => Err(EapError::MalformedPacket),
        }
    }

    fn derive_domain_seed(&self, label: &[u8]) -> [u8; 32] {
        let ctr = self.session_counter.to_be_bytes();
        sha256_vector(&[label, &ctr, &self.seed_entropy])
    }

    fn preferred_eap_type(&self) -> EapType {
        match self.preferred_method {
            EapMethod::EapTls => EapType::EapTls,
            EapMethod::Peap => EapType::Peap,
            EapMethod::EapTtls => EapType::EapTtls,
        }
    }

    fn make_tls_config(&self, tls_seed: &[u8; 32]) -> TlsConfig<'_> {
        TlsConfig {
            ca_cert_der: self.ca_cert_der.as_deref(),
            cert_der: self.client_cert_der.as_deref(),
            key_der: self.client_key_der.as_deref(),
            domain_match: self.domain_match.as_deref(),
            disable_time_check: self.disable_time_check,
            danger_skip_ca_verification: self.danger_skip_ca_verification,
            now_unix: self.now_unix,
            require_client_cert: false,
            suite_b_192: self.suite_b_192,
            seed_entropy: *tls_seed,
        }
    }

    fn sync_msk(&mut self) {
        let msk_ref = match &self.active {
            ActiveMethod::Tls(s) => s.msk(),
            ActiveMethod::Peap(s) => s.msk(),
            ActiveMethod::Ttls(s) => s.msk(),
            ActiveMethod::None => None,
        };
        if let Some(src) = msk_ref {
            let dst = self.msk.get_or_insert([0u8; 64]);
            dst.copy_from_slice(src);
        }
    }

    /// Return the 64-byte Master Session Key (`MSK`) once EAP-Success is verified.
    pub fn msk(&self) -> Option<&[u8; 64]> {
        if self.succeeded && !self.failed {
            self.msk.as_ref()
        } else {
            None
        }
    }

    /// Return the 32-byte Pairwise Master Key (`&MSK[..32]`) for `WpaStaStateMachine::set_pmk`.
    pub fn pmk(&self) -> Option<[u8; 32]> {
        self.msk().map(|m| {
            let mut pmk = [0u8; 32];
            pmk.copy_from_slice(&m[..32]);
            pmk
        })
    }

    /// Return the 48-byte Pairwise Master Key (`&MSK[..48]`) for Suite-B-192 `WpaStaStateMachine::set_pmk_48`.
    pub fn pmk_48(&self) -> Option<[u8; 48]> {
        self.msk().map(|m| {
            let mut pmk = [0u8; 48];
            pmk.copy_from_slice(&m[..48]);
            pmk
        })
    }

    pub fn is_succeeded(&self) -> bool {
        self.succeeded
    }

    pub fn is_failed(&self) -> bool {
        self.failed
    }

    /// Reference client private key DER if configured.
    pub fn has_client_key(&self) -> bool {
        self.client_key_der.is_some()
    }

    /// Reset per-association session state while preserving credentials,
    /// certificates, options, `seed_entropy`, and `session_counter`.
    pub fn reset(&mut self) {
        self.active = ActiveMethod::None;
        if let Some(ref mut msk) = self.msk {
            zeroize_bytes(msk);
        }
        self.msk = None;
        self.succeeded = false;
        self.failed = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eap_peap::PeapServer;
    use crate::eap_ttls::EapTtlsServer;
    use crate::eapol::{build_eap, build_eapol};
    use crate::x509_min::test_fixtures::{
        CA_CERT_DER, CLI_CERT_DER, CLI_KEY_DER, SRV_CERT_DER, SRV_KEY_DER, TEST_NOW_UNIX,
    };
    use alloc::format;

    fn test_seed(tag: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(tag);
        }
        s
    }

    fn server_tls_config(tag: u8, require_client_cert: bool) -> TlsConfig<'static> {
        let mut cfg = TlsConfig::new(test_seed(tag));
        cfg.ca_cert_der = Some(CA_CERT_DER);
        cfg.cert_der = Some(SRV_CERT_DER);
        cfg.key_der = Some(SRV_KEY_DER);
        cfg.now_unix = Some(TEST_NOW_UNIX);
        cfg.require_client_cert = require_client_cert;
        cfg
    }

    #[test]
    fn eap_tls_loopback_msk_derivation() {
        let mut client_cfg = EapClientConfig::new(test_seed(0x11));
        client_cfg.method = EapMethod::EapTls;
        client_cfg.identity = b"device@example.com";
        client_cfg.ca_cert_der = Some(CA_CERT_DER);
        client_cfg.client_cert_der = Some(CLI_CERT_DER);
        client_cfg.client_key_der = Some(CLI_KEY_DER);
        client_cfg.domain_match = Some("radius.example.com");
        client_cfg.now_unix = Some(TEST_NOW_UNIX);
        let mut supplicant = EapClient::new(&client_cfg);

        let srv_tls_cfg = server_tls_config(0x22, true);
        let mut authenticator = EapTlsSession::new(TlsRole::Server, &srv_tls_cfg);

        // 1. Supplicant sends EAPOL-Start
        let start = supplicant.start_eapol();
        assert_eq!(
            parse_eapol(&start).expect("start").packet_type,
            EapolPacketType::Start
        );

        // 2. Authenticator sends EAP-Request/Identity
        let id_req = build_eapol(
            EAPOL_VERSION_1,
            EapolPacketType::EapPacket,
            &build_eap(EapCode::Request, 1, Some(EapType::Identity), &[]),
        );
        let id_resp = supplicant
            .handle_eapol(&id_req)
            .expect("id req")
            .expect("id resp");
        let parsed_id = parse_eap(parse_eapol(&id_resp).expect("eapol").body).expect("eap");
        assert_eq!(parsed_id.data, b"device@example.com");

        // 3. Authenticator sends EAP-TLS Start -> loop until EAP-Success
        let mut msg_from_srv = build_eapol(
            EAPOL_VERSION_1,
            EapolPacketType::EapPacket,
            &authenticator.build_start_request(2),
        );
        let mut next_id = 3u8;

        for _ in 0..24 {
            let resp_opt = supplicant.handle_eapol(&msg_from_srv).expect("client step");
            let Some(resp_eapol) = resp_opt else {
                break;
            };
            let resp_eap = parse_eap(parse_eapol(&resp_eapol).expect("eapol").body).expect("eap");
            let srv_eap = authenticator
                .step(next_id, resp_eap.data)
                .expect("server step");
            next_id = next_id.wrapping_add(1);
            msg_from_srv = build_eapol(EAPOL_VERSION_1, EapolPacketType::EapPacket, &srv_eap);
        }

        assert!(supplicant.is_succeeded());
        let client_msk = supplicant.msk().expect("client MSK");
        let server_msk = authenticator.msk().expect("server MSK");
        assert_eq!(client_msk, server_msk);
        assert_eq!(supplicant.pmk().expect("PMK"), client_msk[..32]);
    }

    #[test]
    fn peapv0_mschapv2_loopback_msk_derivation() {
        let mut client_cfg = EapClientConfig::new(test_seed(0x33));
        client_cfg.method = EapMethod::Peap;
        client_cfg.identity = b"anonymous";
        client_cfg.username = b"alice";
        client_cfg.password = b"s3cr3tPass!";
        client_cfg.ca_cert_der = Some(CA_CERT_DER);
        client_cfg.domain_match = Some("radius.example.com");
        client_cfg.now_unix = Some(TEST_NOW_UNIX);
        let mut supplicant = EapClient::new(&client_cfg);

        let srv_tls_cfg = server_tls_config(0x44, false);
        let mut authenticator = PeapServer::new(&srv_tls_cfg, b"alice", b"s3cr3tPass!", [0x99; 16]);

        let mut msg_from_srv = authenticator.build_start_request(1);
        let mut next_id = 2u8;

        for _ in 0..32 {
            let resp_opt = supplicant.handle_eap(&msg_from_srv).expect("peap client");
            let Some(resp_eap) = resp_opt else {
                break;
            };
            let parsed = parse_eap(&resp_eap).expect("eap");
            msg_from_srv = authenticator
                .step(next_id, parsed.data)
                .expect("peap server");
            next_id = next_id.wrapping_add(1);
        }

        assert!(supplicant.is_succeeded());
        assert_eq!(
            supplicant.msk().expect("client PEAP MSK"),
            authenticator.msk().expect("server PEAP MSK")
        );
    }

    #[test]
    fn eap_ttls_pap_chap_mschapv2_loopback_msk_derivation() {
        for phase2 in [TtlsPhase2::Pap, TtlsPhase2::Chap, TtlsPhase2::MschapV2] {
            let mut client_cfg = EapClientConfig::new(test_seed(0x55));
            client_cfg.method = EapMethod::EapTtls;
            client_cfg.identity = b"anonymous";
            client_cfg.username = b"bob";
            client_cfg.password = b"ttlsSecret42";
            client_cfg.ttls_phase2 = phase2;
            client_cfg.ca_cert_der = Some(CA_CERT_DER);
            client_cfg.domain_match = Some("radius.example.com");
            client_cfg.now_unix = Some(TEST_NOW_UNIX);
            let mut supplicant = EapClient::new(&client_cfg);

            let srv_tls_cfg = server_tls_config(0x66, false);
            let mut authenticator =
                EapTtlsServer::with_phase2(&srv_tls_cfg, phase2, b"bob", b"ttlsSecret42");

            let mut msg_from_srv = authenticator.build_start_request(1);
            let mut next_id = 2u8;

            for _ in 0..32 {
                let resp_opt = supplicant.handle_eap(&msg_from_srv).expect("ttls client");
                let Some(resp_eap) = resp_opt else {
                    break;
                };
                let parsed = parse_eap(&resp_eap).expect("eap");
                msg_from_srv = authenticator
                    .step(next_id, parsed.data)
                    .expect("ttls server");
                next_id = next_id.wrapping_add(1);
            }

            assert!(supplicant.is_succeeded(), "TTLS failed for {phase2:?}");
            assert_eq!(
                supplicant.msk().expect("client TTLS MSK"),
                authenticator.msk().expect("server TTLS MSK"),
                "MSK mismatch for {phase2:?}"
            );
        }
    }

    #[test]
    fn rejects_unauthenticated_eap_success_before_method_completion() {
        let client_cfg = EapClientConfig::new(test_seed(0x71));
        let mut supplicant = EapClient::new(&client_cfg);
        let forged_success = build_eap(EapCode::Success, 1, None, &[]);
        assert_eq!(
            supplicant.handle_eap(&forged_success),
            Err(EapError::NotEstablished)
        );
        assert!(!supplicant.is_succeeded());
    }

    #[test]
    fn enforces_preferred_method_and_blocks_mid_handshake_switch() {
        let mut client_cfg = EapClientConfig::new(test_seed(0x72));
        client_cfg.method = EapMethod::EapTls;
        client_cfg.ca_cert_der = Some(CA_CERT_DER);
        client_cfg.now_unix = Some(TEST_NOW_UNIX);
        let mut supplicant = EapClient::new(&client_cfg);

        // Server tries to downgrade EapTls supplicant to PEAP -> must return EAP-Nak proposing EapTls.
        let peap_start = build_eap(EapCode::Request, 1, Some(EapType::Peap), &[0x20]);
        let resp = supplicant
            .handle_eap(&peap_start)
            .expect("nak")
            .expect("nak bytes");
        let parsed = parse_eap(&resp).expect("parse nak");
        assert_eq!(parsed.eap_type, Some(EapType::Nak));
        assert_eq!(parsed.data, &[u8::from(EapType::EapTls)]);

        // Same for EAP-TTLS downgrade attempt.
        let ttls_start = build_eap(EapCode::Request, 2, Some(EapType::EapTtls), &[0x20]);
        let resp2 = supplicant
            .handle_eap(&ttls_start)
            .expect("nak2")
            .expect("nak2 bytes");
        let parsed2 = parse_eap(&resp2).expect("parse nak2");
        assert_eq!(parsed2.eap_type, Some(EapType::Nak));
        assert_eq!(parsed2.data, &[u8::from(EapType::EapTls)]);

        // Start legitimate EAP-TLS handshake, then try switching to PEAP mid-handshake -> Err.
        let tls_start = build_eap(EapCode::Request, 3, Some(EapType::EapTls), &[0x20]);
        let _ = supplicant.handle_eap(&tls_start).expect("tls start");
        assert_eq!(
            supplicant.handle_eap(&peap_start),
            Err(EapError::UnsupportedMethod)
        );
    }

    #[test]
    fn rejects_default_or_degenerate_seed_and_redacts_debug() {
        let default_cfg = EapClientConfig::default();
        assert!(!default_cfg.disable_time_check);
        assert!(!default_cfg.danger_skip_ca_verification);

        let mut supplicant = EapClient::new(&default_cfg);
        let tls_start = build_eap(EapCode::Request, 1, Some(EapType::EapTls), &[0x20]);
        assert_eq!(
            supplicant.handle_eap(&tls_start),
            Err(EapError::TlsHandshakeFailed)
        );

        let mut secret_cfg = EapClientConfig::new(test_seed(0x88));
        secret_cfg.password = b"TopSecretWifiPwd";
        secret_cfg.client_key_der = Some(b"PrivateKeyBytes");
        let cfg_dbg = format!("{secret_cfg:?}");
        assert!(cfg_dbg.contains("[REDACTED]"));
        assert!(!cfg_dbg.contains("TopSecretWifiPwd"));
        let cli = EapClient::new(&secret_cfg);
        let cli_dbg = format!("{cli:?}");
        assert!(cli_dbg.contains("[REDACTED]"));
        assert!(!cli_dbg.contains("TopSecretWifiPwd"));
    }

    #[test]
    fn ttls_server_rejects_disallowed_phase2_method() {
        let mut client_cfg = EapClientConfig::new(test_seed(0x91));
        client_cfg.method = EapMethod::EapTtls;
        client_cfg.username = b"bob";
        client_cfg.password = b"ttlsSecret42";
        client_cfg.ttls_phase2 = TtlsPhase2::Pap;
        client_cfg.ca_cert_der = Some(CA_CERT_DER);
        client_cfg.domain_match = Some("radius.example.com");
        client_cfg.now_unix = Some(TEST_NOW_UNIX);
        let mut supplicant = EapClient::new(&client_cfg);

        // Server strictly requires MSCHAPv2, not PAP.
        let srv_tls_cfg = server_tls_config(0x92, false);
        let mut authenticator =
            EapTtlsServer::with_phase2(&srv_tls_cfg, TtlsPhase2::MschapV2, b"bob", b"ttlsSecret42");

        let mut msg_from_srv = authenticator.build_start_request(1);
        let mut next_id = 2u8;
        let mut saw_auth_err = false;
        for _ in 0..32 {
            let Some(resp_eap) = supplicant.handle_eap(&msg_from_srv).expect("client") else {
                break;
            };
            let parsed = parse_eap(&resp_eap).expect("eap");
            match authenticator.step(next_id, parsed.data) {
                Ok(next) => msg_from_srv = next,
                Err(EapError::AuthenticationFailed) => {
                    saw_auth_err = true;
                    break;
                }
                Err(e) => panic!("unexpected error: {e:?}"),
            }
            next_id = next_id.wrapping_add(1);
        }
        assert!(saw_auth_err);
    }

    fn run_peap_handshake(supplicant: &mut EapClient) -> [u8; 64] {
        let srv_tls_cfg = server_tls_config(0x44, false);
        let mut authenticator = PeapServer::new(&srv_tls_cfg, b"alice", b"s3cr3tPass!", [0x99; 16]);
        let mut msg_from_srv = authenticator.build_start_request(1);
        let mut next_id = 2u8;

        for _ in 0..32 {
            let resp_opt = supplicant.handle_eap(&msg_from_srv).expect("peap client");
            let Some(resp_eap) = resp_opt else {
                break;
            };
            let parsed = parse_eap(&resp_eap).expect("parse eap");
            msg_from_srv = authenticator
                .step(next_id, parsed.data)
                .expect("peap server");
            next_id = next_id.wrapping_add(1);
        }

        assert!(supplicant.is_succeeded(), "PEAP handshake must succeed");
        let client_msk = *supplicant.msk().expect("client PEAP MSK");
        let server_msk = *authenticator.msk().expect("server PEAP MSK");
        assert_eq!(client_msk, server_msk);
        assert_eq!(supplicant.pmk().expect("client PEAP PMK"), client_msk[..32]);
        client_msk
    }

    #[test]
    fn reset_clears_session_state_and_preserves_monotonic_counter() {
        let mut client_cfg = EapClientConfig::new(test_seed(0xA1));
        client_cfg.method = EapMethod::Peap;
        client_cfg.identity = b"anonymous";
        client_cfg.username = b"alice";
        client_cfg.password = b"s3cr3tPass!";
        client_cfg.ca_cert_der = Some(CA_CERT_DER);
        client_cfg.domain_match = Some("radius.example.com");
        client_cfg.now_unix = Some(TEST_NOW_UNIX);
        let mut supplicant = EapClient::new(&client_cfg);
        assert_eq!(supplicant.session_counter, 0);

        let first_msk = run_peap_handshake(&mut supplicant);
        assert!(supplicant.is_succeeded());
        assert!(!supplicant.is_failed());
        assert_eq!(supplicant.session_counter, 1);

        supplicant.reset();
        assert!(!supplicant.is_succeeded());
        assert!(!supplicant.is_failed());
        assert!(supplicant.msk().is_none());
        assert!(supplicant.pmk().is_none());
        assert_eq!(supplicant.session_counter, 1);

        let peap_start = build_eap(EapCode::Request, 1, Some(EapType::Peap), &[0x20]);
        let _ = supplicant.handle_eap(&peap_start).expect("peap start");
        assert_eq!(supplicant.session_counter, 2);

        let eap_failure = build_eap(EapCode::Failure, 2, None, &[]);
        assert_eq!(
            supplicant.handle_eap(&eap_failure),
            Err(EapError::AuthenticationFailed)
        );
        assert!(supplicant.is_failed());
        assert!(!supplicant.is_succeeded());
        assert!(supplicant.msk().is_none());
        assert!(supplicant.pmk().is_none());

        supplicant.reset();
        assert!(!supplicant.is_succeeded());
        assert!(!supplicant.is_failed());
        assert!(supplicant.msk().is_none());
        assert!(supplicant.pmk().is_none());
        assert_eq!(supplicant.session_counter, 2);

        let id_req = build_eap(EapCode::Request, 1, Some(EapType::Identity), &[]);
        let id_resp = supplicant
            .handle_eap(&id_req)
            .expect("identity req")
            .expect("identity resp");
        assert_eq!(parse_eap(&id_resp).expect("parse id").data, b"anonymous");

        let second_msk = run_peap_handshake(&mut supplicant);
        assert!(supplicant.is_succeeded());
        assert!(!supplicant.is_failed());
        assert_eq!(supplicant.session_counter, 3);
        assert_ne!(first_msk, second_msk);
    }

    #[test]
    fn suite_b_192_pmk_48_returns_48_bytes_from_msk() {
        let mut cfg = EapClientConfig::new(test_seed(0x55));
        cfg.method = EapMethod::Peap;
        cfg.suite_b_192 = true;
        cfg.identity = b"alice";
        cfg.username = b"alice";
        cfg.password = b"s3cr3tPass!";
        cfg.disable_time_check = true;
        cfg.danger_skip_ca_verification = true;

        let mut supplicant = EapClient::new(&cfg);
        assert!(supplicant.pmk_48().is_none());

        let msk = run_peap_handshake(&mut supplicant);
        let pmk48 = supplicant.pmk_48().expect("48-byte Suite-B-192 PMK");
        assert_eq!(pmk48, msk[..48]);

        supplicant.reset();
        assert!(supplicant.pmk_48().is_none());
    }
}
