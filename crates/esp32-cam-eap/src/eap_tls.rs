//! RFC 5216 EAP-TLS supplicant and loopback authenticator.
#![deny(unsafe_code)]

use alloc::vec::Vec;
use core::fmt;

use crate::eapol::{build_eap, try_build_eap, EapCode, EapType};
use crate::tls_min::{TlsConfig, TlsRole, TlsSession};
use crate::{zeroize_bytes, zeroize_vec, EapError};

pub const FLAG_LENGTH_INCLUDED: u8 = 0x80;
pub const FLAG_MORE_FRAGMENTS: u8 = 0x40;
pub const FLAG_START: u8 = 0x20;
const DEFAULT_MAX_FRAG: usize = 1020;

/// Strict upper bound on reassembled EAP-TLS / PEAP / TTLS flight bytes (prevents `no_std` OOM).
pub const MAX_TLS_REASM_LEN: usize = 32_768;

/// Parsed EAP-TLS / PEAP / TTLS header inside an EAP packet body.
#[derive(Debug, Clone, Copy)]
pub struct TlsEapHeader<'a> {
    pub flags: u8,
    pub total_len: Option<u32>,
    pub payload: &'a [u8],
}

/// Parse EAP-TLS flags and optional 4-byte length field.
pub fn parse_tls_eap_header(data: &[u8]) -> Result<TlsEapHeader<'_>, EapError> {
    if data.is_empty() {
        return Err(EapError::MalformedPacket);
    }
    let flags = data[0];
    if (flags & FLAG_LENGTH_INCLUDED) != 0 {
        if data.len() < 5 {
            return Err(EapError::MalformedPacket);
        }
        let total_len = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
        Ok(TlsEapHeader {
            flags,
            total_len: Some(total_len),
            payload: &data[5..],
        })
    } else {
        Ok(TlsEapHeader {
            flags,
            total_len: None,
            payload: &data[1..],
        })
    }
}

/// Build an EAP-TLS / PEAP / TTLS packet payload (without the outer EAP header).
pub fn build_tls_eap_payload(flags: u8, total_len: Option<u32>, fragment: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5usize.saturating_add(fragment.len()));
    out.push(flags);
    if let Some(len) = total_len {
        out.extend_from_slice(&len.to_be_bytes());
    }
    out.extend_from_slice(fragment);
    out
}

/// Fragmentation & reassembly helper shared by EAP-TLS, PEAPv0, and EAP-TTLS.
pub struct TlsEapTunnel {
    pub tls: TlsSession,
    rx_reasm: Vec<u8>,
    rx_expected_len: Option<usize>,
    tx_queue: Vec<u8>,
    pending_tx_queue: Vec<u8>,
    tx_offset: usize,
    tx_total_len: usize,
    max_frag: usize,
}

impl fmt::Debug for TlsEapTunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsEapTunnel")
            .field("tls", &self.tls)
            .field("rx_reasm_len", &self.rx_reasm.len())
            .field("rx_expected_len", &self.rx_expected_len)
            .field("tx_queue_len", &self.tx_queue.len())
            .field("tx_offset", &self.tx_offset)
            .field("tx_total_len", &self.tx_total_len)
            .field("max_frag", &self.max_frag)
            .finish()
    }
}

impl TlsEapTunnel {
    pub fn new(role: TlsRole, cfg: &TlsConfig<'_>) -> Self {
        Self {
            tls: TlsSession::new(role, cfg),
            rx_reasm: Vec::new(),
            rx_expected_len: None,
            tx_queue: Vec::new(),
            pending_tx_queue: Vec::new(),
            tx_offset: 0,
            tx_total_len: 0,
            max_frag: DEFAULT_MAX_FRAG,
        }
    }

    pub fn has_pending_tx(&self) -> bool {
        self.tx_offset < self.tx_queue.len() || !self.pending_tx_queue.is_empty()
    }

    pub fn queue_outgoing_tls(&mut self) {
        let out = self.tls.take_outgoing();
        if !out.is_empty() {
            if self.tx_offset > 0 {
                self.pending_tx_queue.extend_from_slice(&out);
            } else {
                self.tx_queue.extend_from_slice(&out);
                self.tx_total_len = self.tx_queue.len();
            }
        }
    }

    /// Pop the next EAP-TLS/PEAP/TTLS payload fragment (or empty ACK if nothing to send).
    pub fn next_tx_payload(&mut self) -> Vec<u8> {
        if self.tx_offset >= self.tx_queue.len() {
            return build_tls_eap_payload(0, None, &[]);
        }
        let rem = self.tx_queue.len() - self.tx_offset;
        let chunk_len = rem.min(self.max_frag);
        let is_first = self.tx_offset == 0;
        let has_more = self.tx_offset + chunk_len < self.tx_queue.len();
        let mut flags = 0u8;
        let total_len = if is_first && has_more {
            flags |= FLAG_LENGTH_INCLUDED;
            Some(u32::try_from(self.tx_total_len).unwrap_or(u32::MAX))
        } else {
            None
        };
        if has_more {
            flags |= FLAG_MORE_FRAGMENTS;
        }
        let chunk = &self.tx_queue[self.tx_offset..self.tx_offset + chunk_len];
        let payload = build_tls_eap_payload(flags, total_len, chunk);
        self.tx_offset += chunk_len;
        if self.tx_offset >= self.tx_queue.len() {
            self.tx_queue.clear();
            self.tx_offset = 0;
            self.tx_total_len = 0;
            if !self.pending_tx_queue.is_empty() {
                core::mem::swap(&mut self.tx_queue, &mut self.pending_tx_queue);
                self.tx_total_len = self.tx_queue.len();
            }
        }
        payload
    }

    fn clear_rx_reasm(&mut self) {
        self.rx_reasm.clear();
        self.rx_expected_len = None;
    }

    /// Feed an incoming EAP-TLS/PEAP/TTLS payload. Returns `true` if a complete TLS flight
    /// was reassembled and fed into `self.tls` (or `false` if waiting for more fragments).
    pub fn feed_rx_payload(&mut self, data: &[u8]) -> Result<bool, EapError> {
        let hdr = match parse_tls_eap_header(data) {
            Ok(h) => h,
            Err(e) => {
                self.clear_rx_reasm();
                return Err(e);
            }
        };
        if (hdr.flags & FLAG_MORE_FRAGMENTS) != 0 && hdr.payload.is_empty() {
            self.clear_rx_reasm();
            return Err(EapError::MalformedPacket);
        }
        if (hdr.flags & FLAG_START) != 0 && hdr.payload.is_empty() {
            self.clear_rx_reasm();
            return Ok(true);
        }
        if let Some(tlen_u32) = hdr.total_len {
            let Ok(tlen) = usize::try_from(tlen_u32) else {
                self.clear_rx_reasm();
                return Err(EapError::MalformedPacket);
            };
            if tlen > MAX_TLS_REASM_LEN {
                self.clear_rx_reasm();
                return Err(EapError::MalformedPacket);
            }
            if self.rx_reasm.is_empty() {
                self.rx_expected_len = Some(tlen);
            } else if self.rx_expected_len != Some(tlen) {
                self.clear_rx_reasm();
                return Err(EapError::MalformedPacket);
            }
        }

        let Some(new_len) = self.rx_reasm.len().checked_add(hdr.payload.len()) else {
            self.clear_rx_reasm();
            return Err(EapError::MalformedPacket);
        };
        if new_len > MAX_TLS_REASM_LEN || self.rx_expected_len.is_some_and(|exp| new_len > exp) {
            self.clear_rx_reasm();
            return Err(EapError::MalformedPacket);
        }
        self.rx_reasm.extend_from_slice(hdr.payload);

        if (hdr.flags & FLAG_MORE_FRAGMENTS) != 0 {
            return Ok(false);
        }

        if let Some(expected) = self.rx_expected_len.take() {
            if self.rx_reasm.len() != expected {
                self.clear_rx_reasm();
                return Err(EapError::MalformedPacket);
            }
        }
        let full = core::mem::take(&mut self.rx_reasm);
        if !full.is_empty() {
            self.tls.feed_incoming(&full)?;
        }
        Ok(true)
    }
}

/// EAP-TLS session (client or server).
pub struct EapTlsSession {
    tunnel: TlsEapTunnel,
    role: TlsRole,
    msk: Option<[u8; 64]>,
}

impl fmt::Debug for EapTlsSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EapTlsSession")
            .field("tunnel", &self.tunnel)
            .field("role", &self.role)
            .field("msk", &self.msk.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl Drop for EapTlsSession {
    fn drop(&mut self) {
        if let Some(ref mut msk) = self.msk {
            zeroize_bytes(msk);
        }
    }
}

impl EapTlsSession {
    pub fn new(role: TlsRole, cfg: &TlsConfig<'_>) -> Self {
        Self {
            tunnel: TlsEapTunnel::new(role, cfg),
            role,
            msk: None,
        }
    }

    /// Start packet for server role (`EAP-Request/EAP-TLS` with `S=1`).
    pub fn build_start_request(&self, identifier: u8) -> Vec<u8> {
        let payload = build_tls_eap_payload(FLAG_START, None, &[]);
        build_eap(
            EapCode::Request,
            identifier,
            Some(EapType::EapTls),
            &payload,
        )
    }

    /// Process an incoming EAP-TLS packet body (after the EAP type byte) and return
    /// an outgoing EAP packet (`Response` for client, `Request` or `Success` for server).
    pub fn step(&mut self, identifier: u8, data: &[u8]) -> Result<Vec<u8>, EapError> {
        let complete = self.tunnel.feed_rx_payload(data)?;
        if !complete {
            // Acknowledge fragment.
            let ack = build_tls_eap_payload(0, None, &[]);
            let code = match self.role {
                TlsRole::Client => EapCode::Response,
                TlsRole::Server => EapCode::Request,
            };
            return try_build_eap(code, identifier, Some(EapType::EapTls), &ack);
        }

        if self.tunnel.has_pending_tx() {
            let payload = self.tunnel.next_tx_payload();
            let code = match self.role {
                TlsRole::Client => EapCode::Response,
                TlsRole::Server => EapCode::Request,
            };
            return try_build_eap(code, identifier, Some(EapType::EapTls), &payload);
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
        }

        if self.role == TlsRole::Server
            && self.tunnel.tls.is_established()
            && !self.tunnel.has_pending_tx()
        {
            return try_build_eap(EapCode::Success, identifier, None, &[]);
        }

        let payload = self.tunnel.next_tx_payload();
        let code = match self.role {
            TlsRole::Client => EapCode::Response,
            TlsRole::Server => EapCode::Request,
        };
        try_build_eap(code, identifier, Some(EapType::EapTls), &payload)
    }

    pub fn is_established(&self) -> bool {
        self.tunnel.tls.is_established()
    }

    pub fn msk(&self) -> Option<&[u8; 64]> {
        self.msk.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;

    fn test_seed() -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(1);
        }
        s
    }

    #[test]
    fn reassembly_rejects_oversized_and_resets_state() {
        let cfg = TlsConfig::new(test_seed());
        let mut tunnel = TlsEapTunnel::new(TlsRole::Client, &cfg);

        // Oversized total_len header must be rejected immediately.
        let oversized_hdr = build_tls_eap_payload(
            FLAG_LENGTH_INCLUDED | FLAG_MORE_FRAGMENTS,
            Some((MAX_TLS_REASM_LEN + 1) as u32),
            &[0x16, 0x03, 0x03],
        );
        assert_eq!(
            tunnel.feed_rx_payload(&oversized_hdr),
            Err(EapError::MalformedPacket)
        );
        assert!(tunnel.rx_reasm.is_empty());
        assert!(tunnel.rx_expected_len.is_none());

        // Repeated fragments without total_len must hit MAX_TLS_REASM_LEN and reset.
        let chunk = vec![0xAAu8; 4096];
        let frag = build_tls_eap_payload(FLAG_MORE_FRAGMENTS, None, &chunk);
        for _ in 0..(MAX_TLS_REASM_LEN / 4096) {
            assert_eq!(tunnel.feed_rx_payload(&frag), Ok(false));
        }
        assert_eq!(
            tunnel.feed_rx_payload(&frag),
            Err(EapError::MalformedPacket)
        );
        assert!(tunnel.rx_reasm.is_empty());

        // Short final fragment (< expected) must fail and clear rx_reasm.
        let short_start = build_tls_eap_payload(FLAG_LENGTH_INCLUDED, Some(100), &[0x16; 10]);
        assert_eq!(
            tunnel.feed_rx_payload(&short_start),
            Err(EapError::MalformedPacket)
        );
        assert!(tunnel.rx_reasm.is_empty());
        assert!(tunnel.rx_expected_len.is_none());
    }

    #[test]
    fn debug_redacts_msk() {
        let cfg = TlsConfig::new(test_seed());
        let mut sess = EapTlsSession::new(TlsRole::Client, &cfg);
        sess.msk = Some([0xAB; 64]);
        let dbg = format!("{sess:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("171, 171"));
    }
}
