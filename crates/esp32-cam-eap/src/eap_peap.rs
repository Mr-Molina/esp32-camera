//! PEAPv0 (Protected EAP) supplicant and loopback authenticator with inner EAP-MSCHAPv2.
#![deny(unsafe_code)]

use alloc::vec::Vec;
use core::fmt;
use esp32_cam_wpa2::crypto::ct_eq;

use crate::eap_tls::{build_tls_eap_payload, TlsEapTunnel, FLAG_START};
use crate::eapol::{
    build_eap, build_eap_identity_response, parse_eap, try_build_eap, EapCode, EapType,
};
use crate::mschapv2::{
    build_mschapv2_challenge_request, build_mschapv2_response, build_mschapv2_success_request,
    generate_authenticator_response, generate_nt_response, parse_mschapv2_challenge,
    verify_authenticator_response, MschapV2OpCode,
};
use crate::tls_min::{TlsConfig, TlsRole};
use crate::{zeroize_bytes, zeroize_vec, EapError};

// PEAPv0 Result TLV (RFC 5281 / draft-kamath-pppext-peapv0):
// Mandatory bit (0x8000) | Type 3 (Result TLV) -> 0x8003, Length 2, Value: 1 = Success, 2 = Failure.
const PEAP_TLV_RESULT: u16 = 0x8003;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeapPhase {
    TlsTunnel,
    InnerAuth,
    TlvResult,
    Complete,
}

/// PEAPv0 client session.
pub struct PeapClient {
    tunnel: TlsEapTunnel,
    phase: PeapPhase,
    username: Vec<u8>,
    password: Vec<u8>,
    peer_challenge: [u8; 16],
    last_auth_challenge: Option<[u8; 16]>,
    last_nt_response: Option<[u8; 24]>,
    msk: Option<[u8; 64]>,
}

impl fmt::Debug for PeapClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeapClient")
            .field("tunnel", &self.tunnel)
            .field("phase", &self.phase)
            .field("username_len", &self.username.len())
            .field("password", &"[REDACTED]")
            .field(
                "last_nt_response",
                &self.last_nt_response.as_ref().map(|_| "[REDACTED]"),
            )
            .field("msk", &self.msk.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl Drop for PeapClient {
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

impl PeapClient {
    pub fn new(
        cfg: &TlsConfig<'_>,
        username: &[u8],
        password: &[u8],
        peer_challenge: [u8; 16],
    ) -> Self {
        Self {
            tunnel: TlsEapTunnel::new(TlsRole::Client, cfg),
            phase: PeapPhase::TlsTunnel,
            username: username.to_vec(),
            password: password.to_vec(),
            peer_challenge,
            last_auth_challenge: None,
            last_nt_response: None,
            msk: None,
        }
    }

    /// Process an incoming `EAP-Request/PEAP` body and produce `EAP-Response/PEAP`.
    pub fn step(&mut self, identifier: u8, data: &[u8]) -> Result<Vec<u8>, EapError> {
        let complete = self.tunnel.feed_rx_payload(data)?;
        if !complete {
            let ack = build_tls_eap_payload(0, None, &[]);
            return try_build_eap(EapCode::Response, identifier, Some(EapType::Peap), &ack);
        }

        if self.tunnel.has_pending_tx() {
            let payload = self.tunnel.next_tx_payload();
            return try_build_eap(EapCode::Response, identifier, Some(EapType::Peap), &payload);
        }

        self.tunnel.queue_outgoing_tls();
        if self.phase == PeapPhase::TlsTunnel && self.tunnel.tls.is_established() {
            let mut exported =
                self.tunnel
                    .tls
                    .export_keying_material(b"client EAP encryption", None, 64)?;
            let mut msk = [0u8; 64];
            msk.copy_from_slice(&exported);
            zeroize_vec(&mut exported);
            self.msk = Some(msk);
            zeroize_bytes(&mut msk);
            self.phase = PeapPhase::InnerAuth;
        }

        let mut app_rx = self.tunnel.tls.take_app_data();
        if !app_rx.is_empty() {
            let res = self.handle_inner_eap(&app_rx);
            zeroize_vec(&mut app_rx);
            let mut inner_resp = res?;
            let send_res = self.tunnel.tls.send_app_data(&inner_resp);
            zeroize_vec(&mut inner_resp);
            send_res?;
            self.tunnel.queue_outgoing_tls();
        }

        let payload = self.tunnel.next_tx_payload();
        try_build_eap(EapCode::Response, identifier, Some(EapType::Peap), &payload)
    }

    fn handle_inner_eap(&mut self, inner: &[u8]) -> Result<Vec<u8>, EapError> {
        if let Ok(pkt) = parse_eap(inner) {
            if pkt.code != EapCode::Request {
                return Err(EapError::MalformedPacket);
            }
            match pkt.eap_type {
                Some(EapType::Identity) => {
                    if self.phase != PeapPhase::InnerAuth {
                        return Err(EapError::AuthenticationFailed);
                    }
                    return Ok(build_eap_identity_response(pkt.identifier, &self.username));
                }
                Some(EapType::MschapV2) => {
                    return self.handle_inner_mschapv2(pkt.identifier, pkt.data);
                }
                Some(EapType::Other(33)) => {
                    return self.handle_tlv_payload(pkt.identifier, pkt.data);
                }
                _ => return Err(EapError::UnsupportedMethod),
            }
        }
        // PEAPv0 abbreviated inner EAP (starts directly with EAP Type byte: 0x21 TLV or 0x01 Identity).
        if inner.len() >= 7 && inner[0] == 0x21 {
            return self.handle_tlv_payload(0, &inner[1..]);
        }
        if inner.len() == 1 && inner[0] == u8::from(EapType::Identity) {
            if self.phase != PeapPhase::InnerAuth {
                return Err(EapError::AuthenticationFailed);
            }
            return Ok(build_eap_identity_response(0, &self.username));
        }
        Err(EapError::MalformedPacket)
    }

    fn handle_inner_mschapv2(&mut self, id: u8, data: &[u8]) -> Result<Vec<u8>, EapError> {
        if self.phase != PeapPhase::InnerAuth {
            return Err(EapError::AuthenticationFailed);
        }
        if data.is_empty() {
            return Err(EapError::MalformedPacket);
        }
        match MschapV2OpCode::try_from(data[0])? {
            MschapV2OpCode::Challenge => {
                let ch = parse_mschapv2_challenge(data)?;
                let mut nt_resp = generate_nt_response(
                    &ch.challenge,
                    &self.peer_challenge,
                    &self.username,
                    &self.password,
                );
                if let Some(ref mut prev) = self.last_auth_challenge {
                    zeroize_bytes(prev);
                }
                if let Some(ref mut prev) = self.last_nt_response {
                    zeroize_bytes(prev);
                }
                self.last_auth_challenge = Some(ch.challenge);
                self.last_nt_response = Some(nt_resp);
                let resp_res = build_mschapv2_response(
                    ch.ms_chap_v2_id,
                    &self.peer_challenge,
                    &nt_resp,
                    &self.username,
                );
                zeroize_bytes(&mut nt_resp);
                let mut resp_body = resp_res?;
                let eap = try_build_eap(EapCode::Response, id, Some(EapType::MschapV2), &resp_body);
                zeroize_vec(&mut resp_body);
                eap
            }
            MschapV2OpCode::Success => {
                if data.len() < 4 + 42 {
                    return Err(EapError::MalformedPacket);
                }
                let auth_ch = self
                    .last_auth_challenge
                    .as_ref()
                    .ok_or(EapError::AuthenticationFailed)?;
                let nt_resp = self
                    .last_nt_response
                    .as_ref()
                    .ok_or(EapError::AuthenticationFailed)?;
                if !verify_authenticator_response(
                    &data[4..46],
                    &self.password,
                    nt_resp,
                    &self.peer_challenge,
                    auth_ch,
                    &self.username,
                ) {
                    return Err(EapError::AuthenticationFailed);
                }
                self.phase = PeapPhase::TlvResult;
                // Acknowledge MSCHAPv2 Success with 1-byte OpCode 3.
                try_build_eap(
                    EapCode::Response,
                    id,
                    Some(EapType::MschapV2),
                    &[MschapV2OpCode::Success as u8],
                )
            }
            MschapV2OpCode::Failure => Err(EapError::AuthenticationFailed),
            _ => Err(EapError::MalformedPacket),
        }
    }

    fn handle_tlv_payload(&mut self, id: u8, tlv: &[u8]) -> Result<Vec<u8>, EapError> {
        if self.phase != PeapPhase::TlvResult {
            return Err(EapError::AuthenticationFailed);
        }
        if tlv.len() < 6 {
            return Err(EapError::MalformedPacket);
        }
        let tlv_type = u16::from_be_bytes([tlv[0], tlv[1]]);
        let tlv_len = u16::from_be_bytes([tlv[2], tlv[3]]) as usize;
        if tlv_type != PEAP_TLV_RESULT || tlv_len != 2 || tlv.len() < 6 {
            return Err(EapError::AuthenticationFailed);
        }
        let status = u16::from_be_bytes([tlv[4], tlv[5]]);
        if status != 1 {
            return Err(EapError::AuthenticationFailed);
        }
        self.phase = PeapPhase::Complete;
        let ack_tlv = [0x80, 0x03, 0x00, 0x02, 0x00, 0x01];
        try_build_eap(EapCode::Response, id, Some(EapType::Other(33)), &ack_tlv)
    }

    pub fn is_complete(&self) -> bool {
        self.phase == PeapPhase::Complete
    }

    pub fn msk(&self) -> Option<&[u8; 64]> {
        if self.phase == PeapPhase::Complete {
            self.msk.as_ref()
        } else {
            None
        }
    }
}

/// Loopback PEAPv0 server for integration testing.
pub struct PeapServer {
    tunnel: TlsEapTunnel,
    expected_user: Vec<u8>,
    expected_pass: Vec<u8>,
    auth_challenge: [u8; 16],
    step_idx: u8,
    completed: bool,
    msk: Option<[u8; 64]>,
}

impl fmt::Debug for PeapServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeapServer")
            .field("tunnel", &self.tunnel)
            .field("expected_user_len", &self.expected_user.len())
            .field("expected_pass", &"[REDACTED]")
            .field("step_idx", &self.step_idx)
            .field("completed", &self.completed)
            .field("msk", &self.msk.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl Drop for PeapServer {
    fn drop(&mut self) {
        zeroize_vec(&mut self.expected_pass);
        zeroize_bytes(&mut self.auth_challenge);
        if let Some(ref mut msk) = self.msk {
            zeroize_bytes(msk);
        }
    }
}

impl PeapServer {
    pub fn new(
        cfg: &TlsConfig<'_>,
        expected_user: &[u8],
        expected_pass: &[u8],
        auth_challenge: [u8; 16],
    ) -> Self {
        Self {
            tunnel: TlsEapTunnel::new(TlsRole::Server, cfg),
            expected_user: expected_user.to_vec(),
            expected_pass: expected_pass.to_vec(),
            auth_challenge,
            step_idx: 0,
            completed: false,
            msk: None,
        }
    }

    pub fn build_start_request(&self, identifier: u8) -> Vec<u8> {
        let payload = build_tls_eap_payload(FLAG_START, None, &[]);
        build_eap(EapCode::Request, identifier, Some(EapType::Peap), &payload)
    }

    pub fn step(&mut self, identifier: u8, data: &[u8]) -> Result<Vec<u8>, EapError> {
        let complete = self.tunnel.feed_rx_payload(data)?;
        if !complete {
            let ack = build_tls_eap_payload(0, None, &[]);
            return try_build_eap(EapCode::Request, identifier, Some(EapType::Peap), &ack);
        }

        if self.tunnel.has_pending_tx() {
            let payload = self.tunnel.next_tx_payload();
            return try_build_eap(EapCode::Request, identifier, Some(EapType::Peap), &payload);
        }

        self.tunnel.queue_outgoing_tls();
        if self.tunnel.tls.is_established() && self.msk.is_none() {
            let mut exported =
                self.tunnel
                    .tls
                    .export_keying_material(b"client EAP encryption", None, 64)?;
            let mut msk = [0u8; 64];
            msk.copy_from_slice(&exported);
            zeroize_vec(&mut exported);
            self.msk = Some(msk);

            // Send inner EAP-Request/Identity
            let id_req = try_build_eap(EapCode::Request, 1, Some(EapType::Identity), &[])?;
            self.tunnel.tls.send_app_data(&id_req)?;
            self.tunnel.queue_outgoing_tls();
            self.step_idx = 1;
        } else {
            let mut app_rx = self.tunnel.tls.take_app_data();
            if !app_rx.is_empty() {
                let inner_res = self.handle_server_inner(&app_rx, identifier);
                zeroize_vec(&mut app_rx);
                if let Some(success_pkt) = inner_res? {
                    return Ok(success_pkt);
                }
            }
        }

        let payload = self.tunnel.next_tx_payload();
        try_build_eap(EapCode::Request, identifier, Some(EapType::Peap), &payload)
    }

    fn handle_server_inner(
        &mut self,
        app_rx: &[u8],
        identifier: u8,
    ) -> Result<Option<Vec<u8>>, EapError> {
        let pkt = parse_eap(app_rx)?;
        if pkt.code != EapCode::Response {
            return Err(EapError::AuthenticationFailed);
        }
        match (self.step_idx, pkt.eap_type) {
            (1, Some(EapType::Identity)) => {
                if !ct_eq(pkt.data, &self.expected_user) {
                    return Err(EapError::AuthenticationFailed);
                }
                let ch = build_mschapv2_challenge_request(
                    1,
                    &self.auth_challenge,
                    b"esp32-cam-eap-srv",
                )?;
                let req = try_build_eap(EapCode::Request, 2, Some(EapType::MschapV2), &ch)?;
                self.tunnel.tls.send_app_data(&req)?;
                self.tunnel.queue_outgoing_tls();
                self.step_idx = 2;
                Ok(None)
            }
            (2, Some(EapType::MschapV2)) => {
                if pkt.data.len() < 54 || pkt.data[0] != MschapV2OpCode::Response as u8 {
                    return Err(EapError::AuthenticationFailed);
                }
                let mut peer_ch = [0u8; 16];
                peer_ch.copy_from_slice(&pkt.data[5..21]);
                let mut nt_resp = [0u8; 24];
                nt_resp.copy_from_slice(&pkt.data[29..53]);
                let mut expected_nt = generate_nt_response(
                    &self.auth_challenge,
                    &peer_ch,
                    &self.expected_user,
                    &self.expected_pass,
                );
                let matched = ct_eq(&nt_resp, &expected_nt);
                if !matched {
                    zeroize_bytes(&mut nt_resp);
                    zeroize_bytes(&mut expected_nt);
                    return Err(EapError::AuthenticationFailed);
                }
                let mut auth_resp = generate_authenticator_response(
                    &self.expected_pass,
                    &nt_resp,
                    &peer_ch,
                    &self.auth_challenge,
                    &self.expected_user,
                );
                let mut succ = build_mschapv2_success_request(pkt.data[1], &auth_resp);
                let mut req = try_build_eap(EapCode::Request, 3, Some(EapType::MschapV2), &succ)?;
                let send_res = self.tunnel.tls.send_app_data(&req);
                zeroize_bytes(&mut nt_resp);
                zeroize_bytes(&mut expected_nt);
                zeroize_bytes(&mut auth_resp);
                zeroize_vec(&mut succ);
                zeroize_vec(&mut req);
                send_res?;
                self.tunnel.queue_outgoing_tls();
                self.step_idx = 3;
                Ok(None)
            }
            (3, Some(EapType::MschapV2)) => {
                if pkt.data != [MschapV2OpCode::Success as u8] {
                    return Err(EapError::AuthenticationFailed);
                }
                let tlv = [0x80, 0x03, 0x00, 0x02, 0x00, 0x01];
                let req = try_build_eap(EapCode::Request, 4, Some(EapType::Other(33)), &tlv)?;
                self.tunnel.tls.send_app_data(&req)?;
                self.tunnel.queue_outgoing_tls();
                self.step_idx = 4;
                Ok(None)
            }
            (4, Some(EapType::Other(33))) => {
                if pkt.data.len() < 6 {
                    return Err(EapError::AuthenticationFailed);
                }
                let tlv_type = u16::from_be_bytes([pkt.data[0], pkt.data[1]]);
                let tlv_len = u16::from_be_bytes([pkt.data[2], pkt.data[3]]);
                let status = u16::from_be_bytes([pkt.data[4], pkt.data[5]]);
                if tlv_type != PEAP_TLV_RESULT || tlv_len != 2 || status != 1 {
                    return Err(EapError::AuthenticationFailed);
                }
                self.completed = true;
                Ok(Some(try_build_eap(
                    EapCode::Success,
                    identifier,
                    None,
                    &[],
                )?))
            }
            _ => Err(EapError::AuthenticationFailed),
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

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    fn test_seed(offset: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(11).wrapping_add(offset);
        }
        s
    }

    #[test]
    fn peap_client_rejects_premature_tlv_and_hides_msk_until_complete() {
        let cfg = TlsConfig::new(test_seed(3));
        let mut client = PeapClient::new(&cfg, b"alice", b"SuperSecret99", [0x12; 16]);
        client.phase = PeapPhase::InnerAuth;
        client.msk = Some([0x55; 64]);

        // MSK must not be exposed before PeapPhase::Complete.
        assert!(client.msk().is_none());

        // Sending Result TLV before MSCHAPv2 mutual auth must fail.
        let tlv_req = build_eap(
            EapCode::Request,
            4,
            Some(EapType::Other(33)),
            &[0x80, 0x03, 0x00, 0x02, 0x00, 0x01],
        );
        assert_eq!(
            client.handle_inner_eap(&tlv_req),
            Err(EapError::AuthenticationFailed)
        );
        assert!(!client.is_complete());

        // Inner EAP-Response (non-Request) must fail.
        let bogus_resp = build_eap(EapCode::Response, 1, Some(EapType::Identity), b"alice");
        assert_eq!(
            client.handle_inner_eap(&bogus_resp),
            Err(EapError::MalformedPacket)
        );

        // Once in TlvResult phase, abbreviated 0x21 Result TLV succeeds and echoes ID for full EAP.
        client.phase = PeapPhase::TlvResult;
        let abbr = [0x21, 0x80, 0x03, 0x00, 0x02, 0x00, 0x01];
        let ack = client.handle_inner_eap(&abbr).expect("abbreviated tlv");
        assert!(client.is_complete());
        assert!(client.msk().is_some());
        let parsed_ack = parse_eap(&ack).expect("parse ack");
        assert_eq!(parsed_ack.identifier, 0);

        // Full EAP Result TLV echoes incoming EAP identifier.
        client.phase = PeapPhase::TlvResult;
        let full_tlv_req = build_eap(
            EapCode::Request,
            42,
            Some(EapType::Other(33)),
            &[0x80, 0x03, 0x00, 0x02, 0x00, 0x01],
        );
        let full_ack = client.handle_inner_eap(&full_tlv_req).expect("full tlv");
        let parsed_full = parse_eap(&full_ack).expect("parse full ack");
        assert_eq!(parsed_full.identifier, 42);
    }

    #[test]
    fn peap_debug_redacts_secrets() {
        let cfg = TlsConfig::new(test_seed(7));
        let client = PeapClient::new(&cfg, b"alice", b"MyPlaintextPwd", [0x21; 16]);
        let srv = PeapServer::new(&cfg, b"alice", b"MyPlaintextPwd", [0x31; 16]);
        let cd = format!("{client:?}");
        let sd = format!("{srv:?}");
        assert!(cd.contains("[REDACTED]"));
        assert!(!cd.contains("MyPlaintextPwd"));
        assert!(sd.contains("[REDACTED]"));
        assert!(!sd.contains("MyPlaintextPwd"));
    }
}
