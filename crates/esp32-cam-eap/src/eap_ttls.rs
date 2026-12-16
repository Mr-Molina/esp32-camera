//! RFC 5281 EAP-TTLSv0 supplicant and loopback authenticator with PAP, CHAP, and MSCHAPv2 AVPs.
#![deny(unsafe_code)]

use alloc::vec::Vec;
use core::fmt;
use esp32_cam_wpa2::crypto::{ct_eq, md5_vector};

use crate::eap_tls::{build_tls_eap_payload, TlsEapTunnel, FLAG_START};
use crate::eapol::{build_eap, try_build_eap, EapCode, EapType};
use crate::mschapv2::{
    generate_authenticator_response, generate_nt_response, verify_authenticator_response,
};
use crate::tls_min::{TlsConfig, TlsRole};
use crate::{zeroize_bytes, zeroize_vec, EapError, TtlsPhase2};

// Diameter / RADIUS AVP codes (RFC 5281 Section 10).
const AVP_USER_NAME: u32 = 1;
const AVP_USER_PASSWORD: u32 = 2;
const AVP_CHAP_PASSWORD: u32 = 3;
const AVP_CHAP_CHALLENGE: u32 = 60;

// Microsoft Vendor-Id = 311, MS-CHAP-Challenge = 11, MS-CHAP2-Response = 25, MS-CHAP2-Success = 26.
const VENDOR_MICROSOFT: u32 = 311;
const AVP_MS_CHAP_CHALLENGE: u32 = 11;
const AVP_MS_CHAP2_RESPONSE: u32 = 25;
const AVP_MS_CHAP2_SUCCESS: u32 = 26;

const AVP_FLAG_VENDOR: u8 = 0x80;
const AVP_FLAG_MANDATORY: u8 = 0x40;
const MAX_AVP_LEN: usize = 0x00FF_FFFF;

/// Encode a Diameter AVP with 4-byte padding, returning an error if total length exceeds 24 bits.
pub fn encode_avp(code: u32, vendor_id: Option<u32>, data: &[u8]) -> Result<Vec<u8>, EapError> {
    let hdr_len: usize = if vendor_id.is_some() { 12 } else { 8 };
    let total_len = hdr_len
        .checked_add(data.len())
        .ok_or(EapError::MalformedPacket)?;
    if total_len > MAX_AVP_LEN {
        return Err(EapError::MalformedPacket);
    }
    let padded_len = total_len.checked_add(3).ok_or(EapError::MalformedPacket)? & !3;
    let mut out = Vec::with_capacity(padded_len);
    out.extend_from_slice(&code.to_be_bytes());
    let flags = AVP_FLAG_MANDATORY
        | if vendor_id.is_some() {
            AVP_FLAG_VENDOR
        } else {
            0
        };
    out.push(flags);
    out.push(((total_len >> 16) & 0xFF) as u8);
    out.push(((total_len >> 8) & 0xFF) as u8);
    out.push((total_len & 0xFF) as u8);
    if let Some(vid) = vendor_id {
        out.extend_from_slice(&vid.to_be_bytes());
    }
    out.extend_from_slice(data);
    while out.len() < padded_len {
        out.push(0);
    }
    Ok(out)
}

/// Parsed Diameter AVP.
#[derive(Debug, Clone, Copy)]
pub struct Avp<'a> {
    pub code: u32,
    pub flags: u8,
    pub vendor_id: Option<u32>,
    pub data: &'a [u8],
}

/// Parse all Diameter AVPs from a TTLS Phase 2 payload.
pub fn parse_avps(mut buf: &[u8]) -> Result<Vec<Avp<'_>>, EapError> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        if buf.len() < 8 {
            return Err(EapError::MalformedPacket);
        }
        let code = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let flags = buf[4];
        let len = (usize::from(buf[5]) << 16) | (usize::from(buf[6]) << 8) | usize::from(buf[7]);
        let has_vendor = (flags & AVP_FLAG_VENDOR) != 0;
        let hdr_len = if has_vendor { 12 } else { 8 };
        if len < hdr_len || buf.len() < len {
            return Err(EapError::MalformedPacket);
        }
        let vendor_id = if has_vendor {
            Some(u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]))
        } else {
            None
        };
        let data = &buf[hdr_len..len];
        out.push(Avp {
            code,
            flags,
            vendor_id,
            data,
        });
        let padded = len.checked_add(3).ok_or(EapError::MalformedPacket)? & !3;
        if buf.len() < padded {
            return Err(EapError::MalformedPacket);
        }
        buf = &buf[padded..];
    }
    Ok(out)
}

/// EAP-TTLSv0 client session.
pub struct EapTtlsClient {
    tunnel: TlsEapTunnel,
    phase2: TtlsPhase2,
    username: Vec<u8>,
    password: Vec<u8>,
    peer_challenge: [u8; 16],
    phase2_sent: bool,
    phase2_authenticated: bool,
    last_auth_challenge: Option<[u8; 16]>,
    last_nt_response: Option<[u8; 24]>,
    last_mschap_ident: Option<u8>,
    msk: Option<[u8; 64]>,
}

impl fmt::Debug for EapTtlsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EapTtlsClient")
            .field("tunnel", &self.tunnel)
            .field("phase2", &self.phase2)
            .field("username_len", &self.username.len())
            .field("password", &"[REDACTED]")
            .field("phase2_sent", &self.phase2_sent)
            .field("phase2_authenticated", &self.phase2_authenticated)
            .field("msk", &self.msk.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl Drop for EapTtlsClient {
    fn drop(&mut self) {
        zeroize_vec(&mut self.password);
        zeroize_bytes(&mut self.peer_challenge);
        if let Some(ref mut ch) = self.last_auth_challenge {
            zeroize_bytes(ch);
        }
        if let Some(ref mut nt) = self.last_nt_response {
            zeroize_bytes(nt);
        }
        if let Some(ref mut msk) = self.msk {
            zeroize_bytes(msk);
        }
    }
}

impl EapTtlsClient {
    pub fn new(
        cfg: &TlsConfig<'_>,
        phase2: TtlsPhase2,
        username: &[u8],
        password: &[u8],
        peer_challenge: [u8; 16],
    ) -> Self {
        Self {
            tunnel: TlsEapTunnel::new(TlsRole::Client, cfg),
            phase2,
            username: username.to_vec(),
            password: password.to_vec(),
            peer_challenge,
            phase2_sent: false,
            phase2_authenticated: false,
            last_auth_challenge: None,
            last_nt_response: None,
            last_mschap_ident: None,
            msk: None,
        }
    }

    pub fn step(&mut self, identifier: u8, data: &[u8]) -> Result<Vec<u8>, EapError> {
        let complete = self.tunnel.feed_rx_payload(data)?;
        if !complete {
            let ack = build_tls_eap_payload(0, None, &[]);
            return try_build_eap(EapCode::Response, identifier, Some(EapType::EapTtls), &ack);
        }

        if self.tunnel.has_pending_tx() {
            let payload = self.tunnel.next_tx_payload();
            return try_build_eap(
                EapCode::Response,
                identifier,
                Some(EapType::EapTtls),
                &payload,
            );
        }

        self.tunnel.queue_outgoing_tls();

        if self.tunnel.tls.is_established() && !self.phase2_sent {
            let mut exported =
                self.tunnel
                    .tls
                    .export_keying_material(b"ttls keying material", None, 64)?;
            let mut msk = [0u8; 64];
            msk.copy_from_slice(&exported);
            zeroize_vec(&mut exported);
            self.msk = Some(msk);

            let mut avps = self.build_phase2_avps()?;
            let send_res = self.tunnel.tls.send_app_data(&avps);
            zeroize_vec(&mut avps);
            send_res?;
            self.tunnel.queue_outgoing_tls();
            self.phase2_sent = true;
        }

        let mut app_rx = self.tunnel.tls.take_app_data();
        if !app_rx.is_empty() {
            let res = self.handle_server_phase2_avps(&app_rx);
            zeroize_vec(&mut app_rx);
            res?;
        }

        let payload = self.tunnel.next_tx_payload();
        try_build_eap(
            EapCode::Response,
            identifier,
            Some(EapType::EapTtls),
            &payload,
        )
    }

    fn handle_server_phase2_avps(&mut self, data: &[u8]) -> Result<(), EapError> {
        if self.phase2 != TtlsPhase2::MschapV2 || !self.phase2_sent {
            return Err(EapError::AuthenticationFailed);
        }
        let avps = parse_avps(data)?;
        let expected_ident = self
            .last_mschap_ident
            .ok_or(EapError::AuthenticationFailed)?;
        let auth_ch = self
            .last_auth_challenge
            .as_ref()
            .ok_or(EapError::AuthenticationFailed)?;
        let nt_resp = self
            .last_nt_response
            .as_ref()
            .ok_or(EapError::AuthenticationFailed)?;

        let mut authenticated = false;
        for avp in avps {
            if avp.vendor_id == Some(VENDOR_MICROSOFT) && avp.code == AVP_MS_CHAP2_SUCCESS {
                // RFC 2548 / RFC 5281 Section 11.4: Ident (1 byte) || "S=<40 uppercase hex>" (42 bytes)
                if avp.data.len() != 43 || avp.data[0] != expected_ident {
                    return Err(EapError::AuthenticationFailed);
                }
                if !verify_authenticator_response(
                    &avp.data[1..43],
                    &self.password,
                    nt_resp,
                    &self.peer_challenge,
                    auth_ch,
                    &self.username,
                ) {
                    return Err(EapError::AuthenticationFailed);
                }
                authenticated = true;
            } else if (avp.flags & AVP_FLAG_MANDATORY) != 0 {
                return Err(EapError::MalformedPacket);
            }
        }
        if authenticated {
            self.phase2_authenticated = true;
            Ok(())
        } else {
            Err(EapError::AuthenticationFailed)
        }
    }

    fn build_phase2_avps(&mut self) -> Result<Vec<u8>, EapError> {
        let mut out = encode_avp(AVP_USER_NAME, None, &self.username)?;
        match self.phase2 {
            TtlsPhase2::Pap => {
                // RFC 5281 Section 11.2.2: User-Password AVP is NUL-padded to a non-empty multiple of 16 octets.
                let padded_len = self.password.len().max(1).div_ceil(16) * 16;
                let mut padded_pw = Vec::with_capacity(padded_len);
                padded_pw.extend_from_slice(&self.password);
                padded_pw.resize(padded_len, 0);
                let pw_avp_res = encode_avp(AVP_USER_PASSWORD, None, &padded_pw);
                zeroize_vec(&mut padded_pw);
                let mut pw_avp = pw_avp_res?;
                out.extend_from_slice(&pw_avp);
                zeroize_vec(&mut pw_avp);
            }
            TtlsPhase2::Chap => {
                // RFC 5281 Section 11.2: 17-byte ttls challenge (16-byte challenge || 1-byte CHAP ID)
                let mut ttls_ch =
                    self.tunnel
                        .tls
                        .export_keying_material(b"ttls challenge", None, 17)?;
                let chap_challenge = &ttls_ch[..16];
                let chap_id = ttls_ch[16];
                let mut md5_resp = md5_vector(&[&[chap_id], &self.password, chap_challenge]);
                let mut chap_pw = Vec::with_capacity(17);
                chap_pw.push(chap_id);
                chap_pw.extend_from_slice(&md5_resp);
                let ch_avp = encode_avp(AVP_CHAP_CHALLENGE, None, chap_challenge)?;
                let mut pw_avp = encode_avp(AVP_CHAP_PASSWORD, None, &chap_pw)?;
                out.extend_from_slice(&ch_avp);
                out.extend_from_slice(&pw_avp);
                zeroize_vec(&mut ttls_ch);
                zeroize_bytes(&mut md5_resp);
                zeroize_vec(&mut chap_pw);
                zeroize_vec(&mut pw_avp);
            }
            TtlsPhase2::MschapV2 => {
                // RFC 5281 Section 11.4: 17-byte ttls challenge (16-byte challenge || 1-byte ident)
                let mut ttls_ch =
                    self.tunnel
                        .tls
                        .export_keying_material(b"ttls challenge", None, 17)?;
                let mut auth_ch = [0u8; 16];
                auth_ch.copy_from_slice(&ttls_ch[..16]);
                let ident = ttls_ch[16];
                zeroize_vec(&mut ttls_ch);

                let mut nt_resp = generate_nt_response(
                    &auth_ch,
                    &self.peer_challenge,
                    &self.username,
                    &self.password,
                );
                self.last_auth_challenge = Some(auth_ch);
                self.last_nt_response = Some(nt_resp);
                self.last_mschap_ident = Some(ident);

                let mut ms_resp = Vec::with_capacity(50);
                ms_resp.push(ident);
                ms_resp.push(0); // Flags
                ms_resp.extend_from_slice(&self.peer_challenge);
                ms_resp.extend_from_slice(&[0u8; 8]); // Reserved
                ms_resp.extend_from_slice(&nt_resp);
                let ch_avp = encode_avp(AVP_MS_CHAP_CHALLENGE, Some(VENDOR_MICROSOFT), &auth_ch)?;
                let mut resp_avp =
                    encode_avp(AVP_MS_CHAP2_RESPONSE, Some(VENDOR_MICROSOFT), &ms_resp)?;
                out.extend_from_slice(&ch_avp);
                out.extend_from_slice(&resp_avp);
                zeroize_bytes(&mut auth_ch);
                zeroize_bytes(&mut nt_resp);
                zeroize_vec(&mut ms_resp);
                zeroize_vec(&mut resp_avp);
            }
        }
        Ok(out)
    }

    /// Record receipt of the outer `EapCode::Success` packet.
    ///
    /// For PAP and CHAP (which have no server-to-client mutual auth AVP in RFC 5281),
    /// authentication is only completed once Phase-2 credentials have been sent and
    /// `EapCode::Success` is received.
    pub fn on_eap_success(&mut self) {
        if self.tunnel.tls.is_established()
            && self.phase2_sent
            && self.phase2 != TtlsPhase2::MschapV2
        {
            self.phase2_authenticated = true;
        }
    }

    pub fn is_established(&self) -> bool {
        self.tunnel.tls.is_established()
    }

    /// Returns `true` only after TLS establishment and Phase-2 authentication (including
    /// `on_eap_success()` for PAP/CHAP or MS-CHAP2-Success verification for `TtlsPhase2::MschapV2`).
    pub fn is_authenticated(&self) -> bool {
        self.tunnel.tls.is_established() && self.phase2_authenticated
    }

    pub fn msk(&self) -> Option<&[u8; 64]> {
        if self.is_authenticated() {
            self.msk.as_ref()
        } else {
            None
        }
    }
}

/// Loopback EAP-TTLSv0 server for integration testing.
pub struct EapTtlsServer {
    tunnel: TlsEapTunnel,
    allowed_phase2: TtlsPhase2,
    expected_user: Vec<u8>,
    expected_pass: Vec<u8>,
    awaiting_success_ack: bool,
    completed: bool,
    msk: Option<[u8; 64]>,
}

impl fmt::Debug for EapTtlsServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EapTtlsServer")
            .field("tunnel", &self.tunnel)
            .field("allowed_phase2", &self.allowed_phase2)
            .field("expected_user_len", &self.expected_user.len())
            .field("expected_pass", &"[REDACTED]")
            .field("completed", &self.completed)
            .field("msk", &self.msk.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl Drop for EapTtlsServer {
    fn drop(&mut self) {
        zeroize_vec(&mut self.expected_pass);
        if let Some(ref mut msk) = self.msk {
            zeroize_bytes(msk);
        }
    }
}

impl EapTtlsServer {
    /// Create a loopback EAP-TTLSv0 server enforcing `TtlsPhase2::MschapV2` by default.
    pub fn new(cfg: &TlsConfig<'_>, expected_user: &[u8], expected_pass: &[u8]) -> Self {
        Self::with_phase2(cfg, TtlsPhase2::MschapV2, expected_user, expected_pass)
    }

    /// Create a loopback EAP-TTLSv0 server enforcing an explicit `allowed_phase2` method.
    pub fn with_phase2(
        cfg: &TlsConfig<'_>,
        allowed_phase2: TtlsPhase2,
        expected_user: &[u8],
        expected_pass: &[u8],
    ) -> Self {
        Self {
            tunnel: TlsEapTunnel::new(TlsRole::Server, cfg),
            allowed_phase2,
            expected_user: expected_user.to_vec(),
            expected_pass: expected_pass.to_vec(),
            awaiting_success_ack: false,
            completed: false,
            msk: None,
        }
    }

    pub fn build_start_request(&self, identifier: u8) -> Vec<u8> {
        let payload = build_tls_eap_payload(FLAG_START, None, &[]);
        build_eap(
            EapCode::Request,
            identifier,
            Some(EapType::EapTtls),
            &payload,
        )
    }

    pub fn step(&mut self, identifier: u8, data: &[u8]) -> Result<Vec<u8>, EapError> {
        let complete = self.tunnel.feed_rx_payload(data)?;
        if !complete {
            let ack = build_tls_eap_payload(0, None, &[]);
            return try_build_eap(EapCode::Request, identifier, Some(EapType::EapTtls), &ack);
        }

        if self.tunnel.has_pending_tx() {
            let payload = self.tunnel.next_tx_payload();
            return try_build_eap(
                EapCode::Request,
                identifier,
                Some(EapType::EapTtls),
                &payload,
            );
        }

        self.tunnel.queue_outgoing_tls();
        if self.tunnel.tls.is_established() && self.msk.is_none() {
            let mut exported =
                self.tunnel
                    .tls
                    .export_keying_material(b"ttls keying material", None, 64)?;
            let mut msk = [0u8; 64];
            msk.copy_from_slice(&exported);
            zeroize_vec(&mut exported);
            self.msk = Some(msk);
        }

        if self.awaiting_success_ack {
            self.awaiting_success_ack = false;
            self.completed = true;
            return try_build_eap(EapCode::Success, identifier, None, &[]);
        }

        let mut app_rx = self.tunnel.tls.take_app_data();
        if !app_rx.is_empty() {
            let verify_res = self.verify_phase2_avps(&app_rx);
            zeroize_vec(&mut app_rx);
            match verify_res? {
                Some(mut success_avp) => {
                    let send_res = self.tunnel.tls.send_app_data(&success_avp);
                    zeroize_vec(&mut success_avp);
                    send_res?;
                    self.tunnel.queue_outgoing_tls();
                    self.awaiting_success_ack = true;
                }
                None => {
                    self.completed = true;
                    return try_build_eap(EapCode::Success, identifier, None, &[]);
                }
            }
        }

        let payload = self.tunnel.next_tx_payload();
        try_build_eap(
            EapCode::Request,
            identifier,
            Some(EapType::EapTtls),
            &payload,
        )
    }

    fn verify_phase2_avps(&self, data: &[u8]) -> Result<Option<Vec<u8>>, EapError> {
        let avps = parse_avps(data)?;
        let mut user_ok = false;
        let mut challenge_ok = false;
        let mut auth_ok = false;
        let mut seen_user = false;
        let mut seen_challenge = false;
        let mut seen_auth = false;
        let mut ms_success_avp: Option<Vec<u8>> = None;

        let mut ttls_ch = self
            .tunnel
            .tls
            .export_keying_material(b"ttls challenge", None, 17)?;

        let fail_auth = |ttls_ch: &mut Vec<u8>, ms_success_avp: &mut Option<Vec<u8>>| -> EapError {
            zeroize_vec(ttls_ch);
            if let Some(ref mut avp) = ms_success_avp {
                zeroize_vec(avp);
            }
            EapError::AuthenticationFailed
        };

        for avp in &avps {
            match (avp.vendor_id, avp.code) {
                (None, AVP_USER_NAME) => {
                    if seen_user {
                        return Err(fail_auth(&mut ttls_ch, &mut ms_success_avp));
                    }
                    seen_user = true;
                    user_ok = ct_eq(avp.data, &self.expected_user);
                }
                (None, AVP_USER_PASSWORD) => {
                    if self.allowed_phase2 != TtlsPhase2::Pap || seen_auth || seen_challenge {
                        return Err(fail_auth(&mut ttls_ch, &mut ms_success_avp));
                    }
                    seen_auth = true;
                    seen_challenge = true;
                    auth_ok = verify_pap_user_password(avp.data, &self.expected_pass);
                    challenge_ok = true;
                }
                (None, AVP_CHAP_CHALLENGE) => {
                    if self.allowed_phase2 != TtlsPhase2::Chap || seen_challenge {
                        return Err(fail_auth(&mut ttls_ch, &mut ms_success_avp));
                    }
                    seen_challenge = true;
                    challenge_ok = ct_eq(avp.data, &ttls_ch[..16]);
                }
                (None, AVP_CHAP_PASSWORD) => {
                    if self.allowed_phase2 != TtlsPhase2::Chap || seen_auth {
                        return Err(fail_auth(&mut ttls_ch, &mut ms_success_avp));
                    }
                    seen_auth = true;
                    if avp.data.len() == 17 && avp.data[0] == ttls_ch[16] {
                        let mut expected =
                            md5_vector(&[&[ttls_ch[16]], &self.expected_pass, &ttls_ch[..16]]);
                        auth_ok = ct_eq(&avp.data[1..], &expected);
                        zeroize_bytes(&mut expected);
                    }
                }
                (Some(VENDOR_MICROSOFT), AVP_MS_CHAP_CHALLENGE) => {
                    if self.allowed_phase2 != TtlsPhase2::MschapV2 || seen_challenge {
                        return Err(fail_auth(&mut ttls_ch, &mut ms_success_avp));
                    }
                    seen_challenge = true;
                    challenge_ok = ct_eq(avp.data, &ttls_ch[..16]);
                }
                (Some(VENDOR_MICROSOFT), AVP_MS_CHAP2_RESPONSE) => {
                    if self.allowed_phase2 != TtlsPhase2::MschapV2 || seen_auth {
                        return Err(fail_auth(&mut ttls_ch, &mut ms_success_avp));
                    }
                    seen_auth = true;
                    if avp.data.len() == 50 && avp.data[0] == ttls_ch[16] {
                        let mut auth_ch = [0u8; 16];
                        auth_ch.copy_from_slice(&ttls_ch[..16]);
                        let mut peer_ch = [0u8; 16];
                        peer_ch.copy_from_slice(&avp.data[2..18]);
                        let nt_resp = &avp.data[26..50];
                        let mut expected_nt = generate_nt_response(
                            &auth_ch,
                            &peer_ch,
                            &self.expected_user,
                            &self.expected_pass,
                        );
                        if ct_eq(nt_resp, &expected_nt) {
                            let mut auth_resp = generate_authenticator_response(
                                &self.expected_pass,
                                &expected_nt,
                                &peer_ch,
                                &auth_ch,
                                &self.expected_user,
                            );
                            let mut payload = Vec::with_capacity(43);
                            payload.push(ttls_ch[16]);
                            payload.extend_from_slice(&auth_resp);
                            let avp_bytes =
                                encode_avp(AVP_MS_CHAP2_SUCCESS, Some(VENDOR_MICROSOFT), &payload);
                            zeroize_bytes(&mut auth_resp);
                            zeroize_vec(&mut payload);
                            ms_success_avp = Some(avp_bytes?);
                            auth_ok = true;
                        }
                        zeroize_bytes(&mut auth_ch);
                        zeroize_bytes(&mut peer_ch);
                        zeroize_bytes(&mut expected_nt);
                    }
                }
                _ => {
                    if (avp.flags & AVP_FLAG_MANDATORY) != 0 {
                        zeroize_vec(&mut ttls_ch);
                        if let Some(ref mut avp_bytes) = ms_success_avp {
                            zeroize_vec(avp_bytes);
                        }
                        return Err(EapError::MalformedPacket);
                    }
                }
            }
        }

        zeroize_vec(&mut ttls_ch);
        if user_ok && challenge_ok && auth_ok {
            Ok(ms_success_avp)
        } else {
            if let Some(ref mut avp) = ms_success_avp {
                zeroize_vec(avp);
            }
            Err(EapError::AuthenticationFailed)
        }
    }

    pub fn msk(&self) -> Option<&[u8; 64]> {
        if self.completed {
            self.msk.as_ref()
        } else {
            None
        }
    }
}

/// Validate and compare a PAP `AVP_USER_PASSWORD` payload per RFC 5281 Section 11.2.2.
fn verify_pap_user_password(data: &[u8], expected_pass: &[u8]) -> bool {
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return false;
    }
    let (trimmed, padding_ok) = match data.iter().position(|&b| b == 0) {
        Some(pos) => (&data[..pos], data[pos..].iter().all(|&b| b == 0)),
        None => (data, true),
    };
    padding_ok && ct_eq(trimmed, expected_pass)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;

    fn test_seed(offset: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(13).wrapping_add(offset);
        }
        s
    }

    #[test]
    fn encode_avp_rejects_oversized_24bit_length() {
        let huge = vec![0u8; MAX_AVP_LEN];
        assert_eq!(
            encode_avp(AVP_USER_NAME, None, &huge),
            Err(EapError::MalformedPacket)
        );
    }

    #[test]
    fn ttls_debug_redacts_secrets() {
        let cfg = TlsConfig::new(test_seed(5));
        let client = EapTtlsClient::new(
            &cfg,
            TtlsPhase2::MschapV2,
            b"bob",
            b"TtlsPass99",
            [0x22; 16],
        );
        let srv = EapTtlsServer::new(&cfg, b"bob", b"TtlsPass99");
        let cd = format!("{client:?}");
        let sd = format!("{srv:?}");
        assert!(cd.contains("[REDACTED]"));
        assert!(!cd.contains("TtlsPass99"));
        assert!(sd.contains("[REDACTED]"));
        assert!(!sd.contains("TtlsPass99"));
    }

    #[test]
    fn pap_user_password_validates_rfc5281_padding() {
        let mut valid_padded = [0u8; 16];
        valid_padded[..12].copy_from_slice(b"ttlsSecret42");
        assert!(verify_pap_user_password(&valid_padded, b"ttlsSecret42"));

        let exact_16 = b"0123456789abcdef";
        assert!(verify_pap_user_password(exact_16, exact_16));

        let all_zeros = [0u8; 16];
        assert!(verify_pap_user_password(&all_zeros, b""));

        // Non-NUL byte after first NUL must be rejected.
        let mut dirty_tail = valid_padded;
        dirty_tail[15] = b'X';
        assert!(!verify_pap_user_password(&dirty_tail, b"ttlsSecret42"));

        // Empty or non-16-byte-multiple payloads must be rejected.
        assert!(!verify_pap_user_password(&[], b""));
        assert!(!verify_pap_user_password(b"ttlsSecret42", b"ttlsSecret42"));
    }
}
