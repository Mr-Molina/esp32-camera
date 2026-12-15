//! Pure-Rust SmartConfig (`EspTouch` V1, `EspTouch` V2 AES-128-CBC, and `AirKiss`) decoder.
//!
//! Gated behind the opt-in `smartconfig` Cargo feature so default firmware Flash
//! footprint remains unaffected when SmartConfig is not enabled.

use core::fmt;

use esp32_cam_wpa2::crypto::aes::aes_128_cbc_decrypt;

use crate::frames_80211::volatile_zeroize;

/// Stack buffer wrapper that scrubs its bytes with volatile writes on drop.
struct ZeroizeBuf<const N: usize>([u8; N]);

impl<const N: usize> Drop for ZeroizeBuf<N> {
    fn drop(&mut self) {
        volatile_zeroize(&mut self.0);
    }
}

/// Default channel-hopping sequence covering 2.4 GHz ISM channels 1..=13.
pub const DEFAULT_SCAN_CHANNELS: [u8; 13] = [1, 6, 11, 2, 3, 4, 5, 7, 8, 9, 10, 12, 13];

/// Default dwell interval per channel before hopping (milliseconds).
pub const DEFAULT_HOP_INTERVAL_MS: u64 = 100;

/// Default maximum time to remain locked on a channel/MAC after preamble detection (milliseconds).
pub const DEFAULT_LOCK_TIMEOUT_MS: u64 = 10_000;

/// UDP destination port for `EspTouch` completion ACK.
pub const ESPTOUCH_ACK_UDP_PORT: u16 = 18266;

/// UDP destination port for `AirKiss` completion broadcast ACK.
pub const AIRKISS_ACK_UDP_PORT: u16 = 10000;

/// Maximum SSID length in IEEE 802.11 (bytes).
pub const MAX_SSID_LEN: usize = 32;

/// Maximum WPA2-PSK passphrase length (bytes).
pub const MAX_PASSWORD_LEN: usize = 64;

/// Maximum raw SmartConfig payload buffer length (bytes).
pub const MAX_PAYLOAD_LEN: usize = 128;

/// Maximum UDP completion ACK payload length (bytes).
pub const MAX_ACK_PAYLOAD_LEN: usize = 11;

/// `EspTouch` V2 marker byte in `data[1]` distinguishing V2 encrypted payloads from V1.
const ESPTOUCH_V2_MARKER: u8 = 0xFE;

/// Standard Maxim/Dallas CRC-8 (polynomial `0x31`, reflected `0x8C`, initial `0x00`).
///
/// Used by both `EspTouch` and `AirKiss` to validate encoded byte nibbles,
/// SSID/password-length integrity, and sequence block checksums.
pub fn crc8_maxim(data: &[u8]) -> u8 {
    let mut crc = 0u8;
    for &byte in data {
        crc ^= byte;
        for _ in 0..8 {
            if (crc & 0x01) != 0 {
                crc = (crc >> 1) ^ 0x8c;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

/// SmartConfig provisioning protocol variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmartConfigProtocol {
    /// Espressif `EspTouch` V1 (unencrypted length-encoded multicast/broadcast).
    EspTouchV1,
    /// Espressif `EspTouch` V2 (AES-128-CBC encrypted payload).
    EspTouchV2,
    /// WeChat `AirKiss` (leading/magic/prefix/sequence length-encoded UDP).
    AirKiss,
}

/// Errors returned by [`SmartConfigDecoder`] and ACK builders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmartConfigError {
    /// Decoded length fields exceed protocol or buffer bounds.
    InvalidLength,
    /// CRC-8, CRC-7, or XOR integrity check failed.
    CrcMismatch,
    /// AES-128-CBC decryption or PKCS#7 padding validation failed.
    DecryptError,
    /// Input 802.11 frame is too short or not a multicast/broadcast Data frame.
    InvalidFrame,
    /// `EspTouch` V2 payload received without a configured AES-128 key.
    MissingV2Key,
}

impl fmt::Display for SmartConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => f.write_str("invalid SmartConfig payload length"),
            Self::CrcMismatch => f.write_str("SmartConfig checksum mismatch"),
            Self::DecryptError => f.write_str("SmartConfig AES-128-CBC decryption error"),
            Self::InvalidFrame => f.write_str("invalid 802.11 SmartConfig frame"),
            Self::MissingV2Key => f.write_str("EspTouch V2 payload without configured key"),
        }
    }
}

/// Extracted promiscuous frame metadata fed into [`SmartConfigDecoder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmartConfigRxFrame {
    /// 2.4 GHz channel number (`1..=14`) on which the frame was captured.
    pub channel: u8,
    /// Total frame or UDP payload length used for length-based encoding.
    pub frame_len: u16,
    /// Access Point BSSID extracted from the 802.11 MAC header.
    pub bssid: [u8; 6],
    /// Transmitter / phone station MAC address.
    pub src_mac: [u8; 6],
    /// Destination MAC address (multicast `01:00:5e:xx:xx:xx` or broadcast `ff:ff:ff:ff:ff:ff`).
    pub dst_mac: [u8; 6],
}

impl SmartConfigRxFrame {
    /// Returns `true` if `dst_mac` is an IPv4 multicast or Ethernet broadcast address.
    pub fn is_multicast_or_broadcast(&self) -> bool {
        self.dst_mac == [0xff; 6]
            || (self.dst_mac[0] == 0x01 && self.dst_mac[1] == 0x00 && self.dst_mac[2] == 0x5e)
    }
}

/// Decoded Wi-Fi provisioning credentials and sender metadata.
#[derive(Clone, PartialEq, Eq)]
pub struct SmartConfigResult {
    /// Protocol that produced this result.
    pub protocol: SmartConfigProtocol,
    /// Raw SSID bytes (valid up to `ssid_len`).
    pub ssid: [u8; MAX_SSID_LEN],
    /// Byte length of `ssid`.
    pub ssid_len: u8,
    /// Raw passphrase bytes (valid up to `password_len`).
    pub password: [u8; MAX_PASSWORD_LEN],
    /// Byte length of `password`.
    pub password_len: u8,
    /// BSSID of the target AP observed during provisioning.
    pub bssid: [u8; 6],
    /// IPv4 address of the provisioning phone (`[0; 4]` for `AirKiss` broadcast).
    pub token_ip: [u8; 4],
    /// Provisioning random token (`AirKiss` random byte or `EspTouch` V2 token).
    pub token: u8,
}

impl fmt::Debug for SmartConfigResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmartConfigResult")
            .field("protocol", &self.protocol)
            .field("ssid_len", &self.ssid_len)
            .field("password", &"<redacted>")
            .field("password_len", &self.password_len)
            .field("bssid", &self.bssid)
            .field("token_ip", &self.token_ip)
            .field("token", &self.token)
            .finish()
    }
}

impl Drop for SmartConfigResult {
    fn drop(&mut self) {
        volatile_zeroize(&mut self.password);
        volatile_zeroize(&mut self.ssid);
    }
}

impl SmartConfigResult {
    /// Returns the decoded SSID slice.
    pub fn ssid(&self) -> &[u8] {
        &self.ssid[..usize::from(self.ssid_len).min(self.ssid.len())]
    }

    /// Returns the decoded passphrase slice.
    pub fn password(&self) -> &[u8] {
        &self.password[..usize::from(self.password_len).min(self.password.len())]
    }

    /// Builds the UDP completion ACK packet for the decoded protocol.
    ///
    /// - `EspTouch` V1/V2: unicast/broadcast to [`ESPTOUCH_ACK_UDP_PORT`] (`18266`)
    ///   with `[total_len, sta_mac[0..6], sta_ip[0..4]]` (11 bytes).
    /// - `AirKiss`: broadcast to [`AIRKISS_ACK_UDP_PORT`] (`10000`) with `[token]` (1 byte).
    pub fn build_completion_ack(&self, sta_mac: [u8; 6], sta_ip: [u8; 4]) -> SmartConfigAckPacket {
        let mut payload = [0u8; MAX_ACK_PAYLOAD_LEN];
        match self.protocol {
            SmartConfigProtocol::EspTouchV1 | SmartConfigProtocol::EspTouchV2 => {
                let total_len = 9u8
                    .saturating_add(self.ssid_len)
                    .saturating_add(self.password_len);
                payload[0] = total_len;
                payload[1..7].copy_from_slice(&sta_mac);
                payload[7..11].copy_from_slice(&sta_ip);
                SmartConfigAckPacket {
                    dst_ip: self.token_ip,
                    dst_port: ESPTOUCH_ACK_UDP_PORT,
                    payload,
                    payload_len: 11,
                }
            }
            SmartConfigProtocol::AirKiss => {
                payload[0] = self.token;
                SmartConfigAckPacket {
                    dst_ip: [255, 255, 255, 255],
                    dst_port: AIRKISS_ACK_UDP_PORT,
                    payload,
                    payload_len: 1,
                }
            }
        }
    }
}

/// UDP completion ACK packet to transmit once STA connects to the provisioned AP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmartConfigAckPacket {
    /// Destination IPv4 address (`token_ip` for `EspTouch`, `255.255.255.255` for `AirKiss`).
    pub dst_ip: [u8; 4],
    /// Destination UDP port (`18266` for `EspTouch`, `10000` for `AirKiss`).
    pub dst_port: u16,
    /// Fixed-size payload buffer (valid up to `payload_len`).
    pub payload: [u8; MAX_ACK_PAYLOAD_LEN],
    /// Byte length of `payload`.
    pub payload_len: u8,
}

impl SmartConfigAckPacket {
    /// Returns the valid UDP payload slice.
    pub fn payload(&self) -> &[u8] {
        &self.payload[..usize::from(self.payload_len).min(self.payload.len())]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecoderState {
    /// Scanning channels and looking for `EspTouch` guide or `AirKiss` leading preamble.
    Scanning,
    /// Locked onto an `EspTouch` V1/V2 sender.
    EspTouchLocked,
    /// Locked onto an `AirKiss` sender.
    AirKissLocked,
    /// Provisioning completed.
    Done,
}

/// Internal `EspTouch` V1/V2 datum accumulator.
#[derive(Clone)]
struct EspTouchDecoder {
    base_len: u16,
    pending_idx: Option<u8>,
    pending_high: Option<u16>,
    buf: [u8; MAX_PAYLOAD_LEN],
    received: [bool; MAX_PAYLOAD_LEN],
    expected_len: Option<usize>,
}

impl fmt::Debug for EspTouchDecoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EspTouchDecoder")
            .field("base_len", &self.base_len)
            .field("pending_idx", &self.pending_idx)
            .field("expected_len", &self.expected_len)
            .field("buf", &"<redacted>")
            .finish()
    }
}

impl Drop for EspTouchDecoder {
    fn drop(&mut self) {
        volatile_zeroize(&mut self.buf);
    }
}

impl EspTouchDecoder {
    const fn new() -> Self {
        Self {
            base_len: 0,
            pending_idx: None,
            pending_high: None,
            buf: [0u8; MAX_PAYLOAD_LEN],
            received: [false; MAX_PAYLOAD_LEN],
            expected_len: None,
        }
    }

    fn reset(&mut self, base_len: u16) {
        self.base_len = base_len;
        self.pending_idx = None;
        self.pending_high = None;
        volatile_zeroize(&mut self.buf);
        self.received = [false; MAX_PAYLOAD_LEN];
        self.expected_len = None;
    }

    fn feed(
        &mut self,
        frame_len: u16,
        bssid: [u8; 6],
        v2_key: Option<&([u8; 16], [u8; 16])>,
    ) -> Result<Option<SmartConfigResult>, SmartConfigError> {
        let Some(val) = frame_len.checked_sub(self.base_len) else {
            return Ok(None);
        };
        if (512..=515).contains(&val) {
            // Repeated guide code; ignore while locked.
            return Ok(None);
        }
        if (128..=255).contains(&val) {
            let idx = (val & 0x7f) as u8;
            self.pending_idx = Some(idx);
            self.pending_high = None;
            return Ok(None);
        }
        if (256..=511).contains(&val) {
            let Some(idx) = self.pending_idx else {
                return Ok(None);
            };
            let Some(high) = self.pending_high else {
                self.pending_high = Some(val);
                return Ok(None);
            };
            self.pending_idx = None;
            self.pending_high = None;

            let byte = (((high & 0x0f) << 4) | (val & 0x0f)) as u8;
            let crc_rx = (((high & 0xf0) | ((val >> 4) & 0x0f)) & 0xff) as u8;
            if crc8_maxim(&[byte, idx]) != crc_rx {
                return Err(SmartConfigError::CrcMismatch);
            }

            let idx_usize = usize::from(idx);
            if idx_usize >= MAX_PAYLOAD_LEN {
                return Err(SmartConfigError::InvalidLength);
            }
            self.buf[idx_usize] = byte;
            self.received[idx_usize] = true;

            if idx_usize == 0 {
                let total = usize::from(byte);
                if !(9..=MAX_PAYLOAD_LEN).contains(&total) {
                    return Err(SmartConfigError::InvalidLength);
                }
                self.expected_len = Some(total);
            }

            if let Some(total) = self.expected_len {
                if self.received[..total].iter().all(|&r| r) {
                    return self.try_finalize(total, bssid, v2_key).map(Some);
                }
            }
        }
        Ok(None)
    }

    fn try_finalize(
        &self,
        total: usize,
        bssid: [u8; 6],
        v2_key: Option<&([u8; 16], [u8; 16])>,
    ) -> Result<SmartConfigResult, SmartConfigError> {
        if self.buf[1] == ESPTOUCH_V2_MARKER {
            return self.finalize_v2(total, bssid, v2_key);
        }
        self.finalize_v1(total, bssid)
    }

    fn finalize_v1(
        &self,
        total: usize,
        bssid: [u8; 6],
    ) -> Result<SmartConfigResult, SmartConfigError> {
        let mut xor_acc = 0u8;
        for &b in &self.buf[..total] {
            xor_acc ^= b;
        }
        if xor_acc != 0 {
            return Err(SmartConfigError::CrcMismatch);
        }

        let pwd_len = usize::from(self.buf[1]);
        let ssid_crc = self.buf[2];
        let bssid_crc = self.buf[3];
        if crc8_maxim(&bssid) != bssid_crc {
            return Err(SmartConfigError::CrcMismatch);
        }
        if 9usize.saturating_add(pwd_len) > total {
            return Err(SmartConfigError::InvalidLength);
        }
        let ssid_len = total - 9 - pwd_len;
        if pwd_len > MAX_PASSWORD_LEN || ssid_len > MAX_SSID_LEN {
            return Err(SmartConfigError::InvalidLength);
        }

        let token_ip = [self.buf[5], self.buf[6], self.buf[7], self.buf[8]];
        let pwd_slice = &self.buf[9..9 + pwd_len];
        let ssid_slice = &self.buf[9 + pwd_len..total];
        if crc8_maxim(ssid_slice) != ssid_crc {
            return Err(SmartConfigError::CrcMismatch);
        }

        let mut ssid = [0u8; MAX_SSID_LEN];
        ssid[..ssid_len].copy_from_slice(ssid_slice);
        let mut password = [0u8; MAX_PASSWORD_LEN];
        password[..pwd_len].copy_from_slice(pwd_slice);

        Ok(SmartConfigResult {
            protocol: SmartConfigProtocol::EspTouchV1,
            ssid,
            ssid_len: ssid_len as u8,
            password,
            password_len: pwd_len as u8,
            bssid,
            token_ip,
            token: 0,
        })
    }

    fn finalize_v2(
        &self,
        total: usize,
        bssid: [u8; 6],
        v2_key: Option<&([u8; 16], [u8; 16])>,
    ) -> Result<SmartConfigResult, SmartConfigError> {
        let Some((key, iv)) = v2_key else {
            return Err(SmartConfigError::MissingV2Key);
        };
        if total < 18 {
            return Err(SmartConfigError::InvalidLength);
        }
        let cipher_len = total - 2;
        if !cipher_len.is_multiple_of(16) || cipher_len > MAX_PAYLOAD_LEN {
            return Err(SmartConfigError::DecryptError);
        }

        let mut plain = ZeroizeBuf([0u8; MAX_PAYLOAD_LEN]);
        plain.0[..cipher_len].copy_from_slice(&self.buf[2..total]);
        aes_128_cbc_decrypt(key, iv, &mut plain.0[..cipher_len])
            .map_err(|_| SmartConfigError::DecryptError)?;

        // Constant-time PKCS#7 validation across the full last 16-byte block.
        let pad_byte = plain.0[cipher_len - 1];
        let pad_len = usize::from(pad_byte);
        let mut bad_pad = u8::from(pad_len == 0 || pad_len > 16 || pad_len > cipher_len);
        let last_block = &plain.0[cipher_len - 16..cipher_len];
        let pad_start = 16usize.saturating_sub(pad_len.min(16));
        for (i, &b) in last_block.iter().enumerate() {
            let in_pad = u8::from(i >= pad_start);
            bad_pad |= (b ^ pad_byte) & in_pad.wrapping_neg();
        }
        if bad_pad != 0 {
            return Err(SmartConfigError::DecryptError);
        }
        let unpadded_len = cipher_len - pad_len;
        if unpadded_len < 9 {
            return Err(SmartConfigError::DecryptError);
        }

        let ssid_len = usize::from(plain.0[0]);
        let pwd_len = usize::from(plain.0[1]);
        let bssid_crc = plain.0[2];
        if crc8_maxim(&bssid) != bssid_crc {
            return Err(SmartConfigError::DecryptError);
        }
        if ssid_len > MAX_SSID_LEN || pwd_len > MAX_PASSWORD_LEN {
            return Err(SmartConfigError::DecryptError);
        }
        let expected_unpadded = 8 + pwd_len + ssid_len + 1;
        if unpadded_len != expected_unpadded {
            return Err(SmartConfigError::DecryptError);
        }
        if crc8_maxim(&plain.0[..unpadded_len - 1]) != plain.0[unpadded_len - 1] {
            return Err(SmartConfigError::DecryptError);
        }

        let token_ip = [plain.0[3], plain.0[4], plain.0[5], plain.0[6]];
        let token = plain.0[7];
        let mut password = [0u8; MAX_PASSWORD_LEN];
        password[..pwd_len].copy_from_slice(&plain.0[8..8 + pwd_len]);
        let mut ssid = [0u8; MAX_SSID_LEN];
        ssid[..ssid_len].copy_from_slice(&plain.0[8 + pwd_len..8 + pwd_len + ssid_len]);

        Ok(SmartConfigResult {
            protocol: SmartConfigProtocol::EspTouchV2,
            ssid,
            ssid_len: ssid_len as u8,
            password,
            password_len: pwd_len as u8,
            bssid,
            token_ip,
            token,
        })
    }
}

/// Internal `AirKiss` magic/prefix/sequence accumulator.
#[derive(Clone)]
struct AirKissDecoder {
    base_len: u16,
    magic_nibbles: [Option<u8>; 4],
    prefix_nibbles: [Option<u8>; 4],
    total_len: Option<usize>,
    ssid_crc: Option<u8>,
    pwd_len: Option<usize>,
    seq_crc7: Option<u8>,
    seq_idx: Option<u8>,
    seq_bytes: [u8; 4],
    seq_byte_count: usize,
    payload: [u8; MAX_PAYLOAD_LEN],
    received: [bool; MAX_PAYLOAD_LEN],
}

impl fmt::Debug for AirKissDecoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AirKissDecoder")
            .field("base_len", &self.base_len)
            .field("total_len", &self.total_len)
            .field("pwd_len", &self.pwd_len)
            .field("seq_idx", &self.seq_idx)
            .field("payload", &"<redacted>")
            .finish()
    }
}

impl Drop for AirKissDecoder {
    fn drop(&mut self) {
        volatile_zeroize(&mut self.payload);
        volatile_zeroize(&mut self.seq_bytes);
    }
}

impl AirKissDecoder {
    const fn new() -> Self {
        Self {
            base_len: 0,
            magic_nibbles: [None; 4],
            prefix_nibbles: [None; 4],
            total_len: None,
            ssid_crc: None,
            pwd_len: None,
            seq_crc7: None,
            seq_idx: None,
            seq_bytes: [0u8; 4],
            seq_byte_count: 0,
            payload: [0u8; MAX_PAYLOAD_LEN],
            received: [false; MAX_PAYLOAD_LEN],
        }
    }

    fn reset(&mut self, base_len: u16) {
        self.base_len = base_len;
        self.magic_nibbles = [None; 4];
        self.prefix_nibbles = [None; 4];
        self.total_len = None;
        self.ssid_crc = None;
        self.pwd_len = None;
        self.seq_crc7 = None;
        self.seq_idx = None;
        volatile_zeroize(&mut self.seq_bytes);
        self.seq_byte_count = 0;
        volatile_zeroize(&mut self.payload);
        self.received = [false; MAX_PAYLOAD_LEN];
    }

    fn feed(
        &mut self,
        frame_len: u16,
        bssid: [u8; 6],
    ) -> Result<Option<SmartConfigResult>, SmartConfigError> {
        let Some(val) = frame_len.checked_sub(self.base_len) else {
            return Ok(None);
        };

        if val < 0x40 {
            let slot = usize::from((val >> 4) & 0x03);
            self.magic_nibbles[slot] = Some((val & 0x0f) as u8);
            if let [Some(h_len), Some(l_len), Some(h_crc), Some(l_crc)] = self.magic_nibbles {
                self.magic_nibbles = [None; 4];
                let total = usize::from((h_len << 4) | l_len);
                if total == 0 || total > MAX_PAYLOAD_LEN {
                    return Err(SmartConfigError::InvalidLength);
                }
                self.total_len = Some(total);
                self.ssid_crc = Some((h_crc << 4) | l_crc);
            }
            return Ok(None);
        }

        if (0x40..0x80).contains(&val) {
            let slot = usize::from(((val - 0x40) >> 4) & 0x03);
            self.prefix_nibbles[slot] = Some((val & 0x0f) as u8);
            if let [Some(h_pwd), Some(l_pwd), Some(h_crc), Some(l_crc)] = self.prefix_nibbles {
                self.prefix_nibbles = [None; 4];
                let pwd_len = (h_pwd << 4) | l_pwd;
                let pwd_crc = (h_crc << 4) | l_crc;
                if crc8_maxim(&[pwd_len]) != pwd_crc {
                    return Err(SmartConfigError::CrcMismatch);
                }
                if usize::from(pwd_len) > MAX_PASSWORD_LEN {
                    return Err(SmartConfigError::InvalidLength);
                }
                self.pwd_len = Some(usize::from(pwd_len));
            }
            return Ok(None);
        }

        if (0x80..0x100).contains(&val) {
            // Commit any completed previous sequence block if a new header arrives,
            // preserving the newly arrived header byte even if the prior block fails CRC.
            let commit_res = self.commit_seq_block(bssid);
            if let Ok(Some(res)) = commit_res {
                return Ok(Some(res));
            }
            let byte7 = (val & 0x7f) as u8;
            if self.seq_crc7.is_none() {
                self.seq_crc7 = Some(byte7);
            } else if self.seq_idx.is_none() {
                self.seq_idx = Some(byte7);
                self.seq_byte_count = 0;
            } else {
                // Re-sync if a new CRC-7 header arrived out of order.
                self.seq_crc7 = Some(byte7);
                self.seq_idx = None;
                self.seq_byte_count = 0;
            }
            commit_res?;
            return Ok(None);
        }

        if (0x100..0x200).contains(&val) {
            if self.seq_crc7.is_none() || self.seq_idx.is_none() {
                return Ok(None);
            }
            if self.seq_byte_count < 4 {
                self.seq_bytes[self.seq_byte_count] = (val & 0xff) as u8;
                self.seq_byte_count += 1;
            }
            let expected_block_len = self.expected_current_block_len();
            if self.seq_byte_count == expected_block_len {
                return self.commit_seq_block(bssid);
            }
        }
        Ok(None)
    }

    fn expected_current_block_len(&self) -> usize {
        if let (Some(total), Some(seq_idx)) = (self.total_len, self.seq_idx) {
            let start = usize::from(seq_idx) * 4;
            if start < total {
                let rem = total - start;
                return rem.min(4);
            }
        }
        4
    }

    fn commit_seq_block(
        &mut self,
        bssid: [u8; 6],
    ) -> Result<Option<SmartConfigResult>, SmartConfigError> {
        let (Some(crc7), Some(seq_idx)) = (self.seq_crc7, self.seq_idx) else {
            return Ok(None);
        };
        if self.seq_byte_count == 0 {
            return Ok(None);
        }

        let mut crc_input = [0u8; 5];
        crc_input[0] = seq_idx;
        crc_input[1..1 + self.seq_byte_count]
            .copy_from_slice(&self.seq_bytes[..self.seq_byte_count]);
        let computed = crc8_maxim(&crc_input[..1 + self.seq_byte_count]) & 0x7f;

        self.seq_crc7 = None;
        self.seq_idx = None;
        let count = self.seq_byte_count;
        self.seq_byte_count = 0;

        if computed != crc7 {
            return Err(SmartConfigError::CrcMismatch);
        }

        let start = usize::from(seq_idx) * 4;
        if start + count > MAX_PAYLOAD_LEN {
            return Err(SmartConfigError::InvalidLength);
        }
        for i in 0..count {
            self.payload[start + i] = self.seq_bytes[i];
            self.received[start + i] = true;
        }

        if let (Some(total), Some(ssid_crc), Some(pwd_len)) =
            (self.total_len, self.ssid_crc, self.pwd_len)
        {
            if self.received[..total].iter().all(|&r| r) {
                return self.finalize(total, pwd_len, ssid_crc, bssid).map(Some);
            }
        }
        Ok(None)
    }

    fn finalize(
        &self,
        total: usize,
        pwd_len: usize,
        ssid_crc: u8,
        bssid: [u8; 6],
    ) -> Result<SmartConfigResult, SmartConfigError> {
        if pwd_len + 1 > total {
            return Err(SmartConfigError::InvalidLength);
        }
        let ssid_len = total - pwd_len - 1;
        if ssid_len > MAX_SSID_LEN || pwd_len > MAX_PASSWORD_LEN {
            return Err(SmartConfigError::InvalidLength);
        }
        let token = self.payload[pwd_len];
        let ssid_slice = &self.payload[pwd_len + 1..total];
        if crc8_maxim(ssid_slice) != ssid_crc {
            return Err(SmartConfigError::CrcMismatch);
        }

        let mut password = [0u8; MAX_PASSWORD_LEN];
        password[..pwd_len].copy_from_slice(&self.payload[..pwd_len]);
        let mut ssid = [0u8; MAX_SSID_LEN];
        ssid[..ssid_len].copy_from_slice(ssid_slice);

        Ok(SmartConfigResult {
            protocol: SmartConfigProtocol::AirKiss,
            ssid,
            ssid_len: ssid_len as u8,
            password,
            password_len: pwd_len as u8,
            bssid,
            token_ip: [0; 4],
            token,
        })
    }
}

/// Promiscuous channel-hopping SmartConfig decoder for `EspTouch` V1/V2 and `AirKiss`.
#[derive(Clone)]
pub struct SmartConfigDecoder {
    state: DecoderState,
    channels: [u8; 13],
    channel_idx: usize,
    locked_channel: Option<u8>,
    locked_src_mac: Option<[u8; 6]>,
    hop_interval_ms: u64,
    last_hop_ms: u64,
    lock_timeout_ms: u64,
    locked_since_ms: Option<u64>,
    last_now_ms: u64,
    preamble_lens: [u16; 4],
    preamble_count: usize,
    preamble_src: [u8; 6],
    v2_key: Option<([u8; 16], [u8; 16])>,
    esptouch: EspTouchDecoder,
    airkiss: AirKissDecoder,
}

impl fmt::Debug for SmartConfigDecoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmartConfigDecoder")
            .field("state", &self.state)
            .field("locked_channel", &self.locked_channel)
            .field("locked_src_mac", &self.locked_src_mac)
            .field("v2_key", &self.v2_key.as_ref().map(|_| "<redacted>"))
            .field("esptouch", &self.esptouch)
            .field("airkiss", &self.airkiss)
            .finish()
    }
}

impl Drop for SmartConfigDecoder {
    fn drop(&mut self) {
        if let Some((ref mut key, ref mut iv)) = self.v2_key {
            volatile_zeroize(key);
            volatile_zeroize(iv);
        }
    }
}

impl Default for SmartConfigDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl SmartConfigDecoder {
    /// Creates a new [`SmartConfigDecoder`] scanning `1..=13` with default dwell time.
    pub const fn new() -> Self {
        Self {
            state: DecoderState::Scanning,
            channels: DEFAULT_SCAN_CHANNELS,
            channel_idx: 0,
            locked_channel: None,
            locked_src_mac: None,
            hop_interval_ms: DEFAULT_HOP_INTERVAL_MS,
            last_hop_ms: 0,
            lock_timeout_ms: DEFAULT_LOCK_TIMEOUT_MS,
            locked_since_ms: None,
            last_now_ms: 0,
            preamble_lens: [0; 4],
            preamble_count: 0,
            preamble_src: [0; 6],
            v2_key: None,
            esptouch: EspTouchDecoder::new(),
            airkiss: AirKissDecoder::new(),
        }
    }

    /// Creates a [`SmartConfigDecoder`] configured with an AES-128-CBC key and IV for `EspTouch` V2.
    pub const fn with_esptouch_v2_key(key: [u8; 16], iv: [u8; 16]) -> Self {
        let mut decoder = Self::new();
        decoder.v2_key = Some((key, iv));
        decoder
    }

    /// Sets or updates the AES-128-CBC key and IV used for `EspTouch` V2 decryption.
    pub fn set_esptouch_v2_key(&mut self, key: [u8; 16], iv: [u8; 16]) {
        if let Some((ref mut old_k, ref mut old_iv)) = self.v2_key {
            volatile_zeroize(old_k);
            volatile_zeroize(old_iv);
        }
        self.v2_key = Some((key, iv));
    }

    /// Sets the channel-hopping dwell interval in milliseconds.
    pub fn set_hop_interval_ms(&mut self, interval_ms: u64) {
        self.hop_interval_ms = interval_ms.max(1);
    }

    /// Sets the maximum lock duration in milliseconds before returning to `Scanning`.
    pub fn set_lock_timeout_ms(&mut self, timeout_ms: u64) {
        self.lock_timeout_ms = timeout_ms.max(1);
    }

    /// Resets the decoder to [`DecoderState::Scanning`] and clears any channel/MAC lock.
    pub fn reset(&mut self) {
        self.reset_lock();
        self.channel_idx = 0;
        self.last_hop_ms = 0;
        self.last_now_ms = 0;
        self.preamble_lens = [0; 4];
        self.preamble_src = [0; 6];
    }

    fn reset_lock(&mut self) {
        self.state = DecoderState::Scanning;
        self.locked_channel = None;
        self.locked_src_mac = None;
        self.locked_since_ms = None;
        self.preamble_count = 0;
    }

    /// Returns the currently active 2.4 GHz channel.
    pub fn current_channel(&self) -> u8 {
        self.locked_channel
            .unwrap_or(self.channels[self.channel_idx])
    }

    /// Returns `true` if the decoder has locked onto a SmartConfig sender's channel.
    pub fn is_channel_locked(&self) -> bool {
        self.locked_channel.is_some()
    }

    /// Advances the channel hopper at `now_ms`, returning `Some(new_channel)` if a hop occurred.
    pub fn advance_hop(&mut self, now_ms: u64) -> Option<u8> {
        self.last_now_ms = now_ms;
        if self.state == DecoderState::Done {
            return None;
        }
        if let Some(locked_at) = self.locked_since_ms {
            if now_ms.saturating_sub(locked_at) >= self.lock_timeout_ms {
                self.reset_lock();
                self.last_hop_ms = now_ms;
                self.channel_idx = (self.channel_idx + 1) % self.channels.len();
                return Some(self.channels[self.channel_idx]);
            }
        }
        if self.locked_channel.is_some() {
            return None;
        }
        if now_ms.saturating_sub(self.last_hop_ms) >= self.hop_interval_ms {
            self.last_hop_ms = now_ms;
            self.channel_idx = (self.channel_idx + 1) % self.channels.len();
            self.preamble_count = 0;
            return Some(self.channels[self.channel_idx]);
        }
        None
    }

    /// Parses a raw 802.11 Data MPDU and feeds it into [`Self::feed_frame`].
    pub fn feed_80211_frame(
        &mut self,
        channel: u8,
        mpdu: &[u8],
    ) -> Result<Option<SmartConfigResult>, SmartConfigError> {
        if mpdu.len() < 24 {
            return Err(SmartConfigError::InvalidFrame);
        }
        let fc0 = mpdu[0];
        let fc1 = mpdu[1];
        // Frame type must be Data (0b10 << 2 = 0x08).
        if (fc0 & 0x0c) != 0x08 {
            return Err(SmartConfigError::InvalidFrame);
        }
        let to_ds = (fc1 & 0x01) != 0;
        let from_ds = (fc1 & 0x02) != 0;

        let mut bssid = [0u8; 6];
        let mut src_mac = [0u8; 6];
        let mut dst_mac = [0u8; 6];

        match (to_ds, from_ds) {
            (true, false) => {
                // ToDS: addr1=BSSID, addr2=SA, addr3=DA
                bssid.copy_from_slice(&mpdu[4..10]);
                src_mac.copy_from_slice(&mpdu[10..16]);
                dst_mac.copy_from_slice(&mpdu[16..22]);
            }
            (false, true) => {
                // FromDS: addr1=DA, addr2=BSSID, addr3=SA
                dst_mac.copy_from_slice(&mpdu[4..10]);
                bssid.copy_from_slice(&mpdu[10..16]);
                src_mac.copy_from_slice(&mpdu[16..22]);
            }
            _ => {
                return Err(SmartConfigError::InvalidFrame);
            }
        }

        let frame_len = u16::try_from(mpdu.len()).map_err(|_| SmartConfigError::InvalidFrame)?;
        let frame = SmartConfigRxFrame {
            channel,
            frame_len,
            bssid,
            src_mac,
            dst_mac,
        };
        if !frame.is_multicast_or_broadcast() {
            return Ok(None);
        }
        self.feed_frame(&frame)
    }

    /// Feeds a promiscuous frame into the SmartConfig state machine.
    pub fn feed_frame(
        &mut self,
        frame: &SmartConfigRxFrame,
    ) -> Result<Option<SmartConfigResult>, SmartConfigError> {
        if !frame.is_multicast_or_broadcast() || self.state == DecoderState::Done {
            return Ok(None);
        }

        match self.state {
            DecoderState::Scanning => {
                self.detect_preamble(frame);
                Ok(None)
            }
            DecoderState::EspTouchLocked => {
                if self.locked_channel != Some(frame.channel)
                    || self.locked_src_mac != Some(frame.src_mac)
                {
                    return Ok(None);
                }
                match self
                    .esptouch
                    .feed(frame.frame_len, frame.bssid, self.v2_key.as_ref())
                {
                    Ok(res) => {
                        if res.is_some() {
                            self.state = DecoderState::Done;
                        }
                        Ok(res)
                    }
                    Err(err) => {
                        self.reset_lock();
                        Err(err)
                    }
                }
            }
            DecoderState::AirKissLocked => {
                if self.locked_channel != Some(frame.channel)
                    || self.locked_src_mac != Some(frame.src_mac)
                {
                    return Ok(None);
                }
                match self.airkiss.feed(frame.frame_len, frame.bssid) {
                    Ok(res) => {
                        if res.is_some() {
                            self.state = DecoderState::Done;
                        }
                        Ok(res)
                    }
                    Err(err) => {
                        self.reset_lock();
                        Err(err)
                    }
                }
            }
            DecoderState::Done => Ok(None),
        }
    }

    fn detect_preamble(&mut self, frame: &SmartConfigRxFrame) {
        if self.preamble_count > 0 && self.preamble_src != frame.src_mac {
            self.preamble_count = 0;
        }
        self.preamble_src = frame.src_mac;

        if self.preamble_count < 4 {
            self.preamble_lens[self.preamble_count] = frame.frame_len;
            self.preamble_count += 1;
        } else {
            self.preamble_lens[0] = self.preamble_lens[1];
            self.preamble_lens[1] = self.preamble_lens[2];
            self.preamble_lens[2] = self.preamble_lens[3];
            self.preamble_lens[3] = frame.frame_len;
        }

        if self.preamble_count == 4 {
            let [l0, l1, l2, l3] = self.preamble_lens;
            // EspTouch guide code: [base + 515, base + 514, base + 513, base + 512]
            if l3 >= 512
                && l0.checked_sub(l3) == Some(3)
                && l1.checked_sub(l3) == Some(2)
                && l2.checked_sub(l3) == Some(1)
            {
                self.locked_channel = Some(frame.channel);
                self.locked_src_mac = Some(frame.src_mac);
                self.locked_since_ms = Some(self.last_now_ms);
                self.esptouch.reset(l3 - 512);
                self.state = DecoderState::EspTouchLocked;
                return;
            }
            // AirKiss leading preamble: [base + 1, base + 2, base + 3, base + 4]
            if l0 >= 1
                && l1.checked_sub(l0) == Some(1)
                && l2.checked_sub(l0) == Some(2)
                && l3.checked_sub(l0) == Some(3)
            {
                self.locked_channel = Some(frame.channel);
                self.locked_src_mac = Some(frame.src_mac);
                self.locked_since_ms = Some(self.last_now_ms);
                self.airkiss.reset(l0 - 1);
                self.state = DecoderState::AirKissLocked;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use esp32_cam_wpa2::crypto::aes::aes_128_cbc_encrypt;

    fn make_frame(channel: u8, frame_len: u16, bssid: [u8; 6]) -> SmartConfigRxFrame {
        SmartConfigRxFrame {
            channel,
            frame_len,
            bssid,
            src_mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
            dst_mac: [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01],
        }
    }

    fn encode_esptouch_datum(idx: u8, byte: u8, base: u16) -> [u16; 3] {
        let crc = crc8_maxim(&[byte, idx]);
        let seq = base + (0x80 | u16::from(idx & 0x7f));
        let high = base + (0x100 | u16::from((crc & 0xf0) | ((byte >> 4) & 0x0f)));
        let low = base + (0x100 | u16::from(((crc & 0x0f) << 4) | (byte & 0x0f)));
        [seq, high, low]
    }

    fn build_esptouch_v1_payload(
        ssid: &[u8],
        password: &[u8],
        bssid: [u8; 6],
        token_ip: [u8; 4],
    ) -> ([u8; MAX_PAYLOAD_LEN], usize) {
        let total_len = 9 + password.len() + ssid.len();
        let mut buf = [0u8; MAX_PAYLOAD_LEN];
        buf[0] = total_len as u8;
        buf[1] = password.len() as u8;
        buf[2] = crc8_maxim(ssid);
        buf[3] = crc8_maxim(&bssid);
        buf[4] = 0;
        buf[5..9].copy_from_slice(&token_ip);
        buf[9..9 + password.len()].copy_from_slice(password);
        buf[9 + password.len()..total_len].copy_from_slice(ssid);
        let mut xor_acc = 0u8;
        for (i, &b) in buf[..total_len].iter().enumerate() {
            if i != 4 {
                xor_acc ^= b;
            }
        }
        buf[4] = xor_acc;
        (buf, total_len)
    }

    #[test]
    fn esptouch_v1_decodes_ssid_password_bssid_ip_and_builds_ack() {
        let mut decoder = SmartConfigDecoder::new();
        let bssid = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc];
        let token_ip = [192, 168, 1, 42];
        let ssid = b"TestLab-WiFi";
        let password = b"SuperSecretPass123";
        let base = 60u16; // Simulate 802.11 + LLC + IP + UDP overhead
        let ch = 6u8;

        for guide in [515u16, 514, 513, 512] {
            let res = decoder
                .feed_frame(&make_frame(ch, base + guide, bssid))
                .expect("guide frame should not error");
            assert!(res.is_none());
        }
        assert!(decoder.is_channel_locked());
        assert_eq!(decoder.current_channel(), ch);

        let (payload, total_len) = build_esptouch_v1_payload(ssid, password, bssid, token_ip);
        let mut decoded = None;
        for (idx, &byte) in payload[..total_len].iter().enumerate() {
            for len in encode_esptouch_datum(idx as u8, byte, base) {
                if let Some(res) = decoder
                    .feed_frame(&make_frame(ch, len, bssid))
                    .expect("datum frame should decode cleanly")
                {
                    decoded = Some(res);
                }
            }
        }

        let res = decoded.expect("EspTouch V1 should produce a result");
        assert_eq!(res.protocol, SmartConfigProtocol::EspTouchV1);
        assert_eq!(res.ssid(), ssid);
        assert_eq!(res.password(), password);
        assert_eq!(res.bssid, bssid);
        assert_eq!(res.token_ip, token_ip);

        let sta_mac = [0x24, 0x0a, 0xc4, 0x11, 0x22, 0x33];
        let sta_ip = [192, 168, 1, 99];
        let ack = res.build_completion_ack(sta_mac, sta_ip);
        assert_eq!(ack.dst_ip, token_ip);
        assert_eq!(ack.dst_port, ESPTOUCH_ACK_UDP_PORT);
        assert_eq!(ack.payload().len(), 11);
        assert_eq!(ack.payload()[0], total_len as u8);
        assert_eq!(&ack.payload()[1..7], &sta_mac);
        assert_eq!(&ack.payload()[7..11], &sta_ip);
    }

    #[test]
    fn esptouch_v2_aes128_cbc_decodes_encrypted_payload() {
        let key = [0x42u8; 16];
        let iv = [0x11u8; 16];
        let mut decoder = SmartConfigDecoder::with_esptouch_v2_key(key, iv);
        let bssid = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01];
        let token_ip = [10, 0, 0, 55];
        let token = 0x7a;
        let ssid = b"V2-Encrypted-SSID";
        let password = b"V2-Passphrase!";
        let base = 60u16;
        let ch = 11u8;

        // Plaintext layout: [ssid_len, pwd_len, bssid_crc, ip(4), token, pwd..., ssid..., crc8]
        let unpadded_len = 8 + password.len() + ssid.len() + 1;
        let pad_len = 16 - (unpadded_len % 16);
        let cipher_len = unpadded_len + pad_len;
        let mut cipher_buf = [0u8; MAX_PAYLOAD_LEN];
        cipher_buf[0] = ssid.len() as u8;
        cipher_buf[1] = password.len() as u8;
        cipher_buf[2] = crc8_maxim(&bssid);
        cipher_buf[3..7].copy_from_slice(&token_ip);
        cipher_buf[7] = token;
        cipher_buf[8..8 + password.len()].copy_from_slice(password);
        cipher_buf[8 + password.len()..8 + password.len() + ssid.len()].copy_from_slice(ssid);
        cipher_buf[unpadded_len - 1] = crc8_maxim(&cipher_buf[..unpadded_len - 1]);
        for b in &mut cipher_buf[unpadded_len..cipher_len] {
            *b = pad_len as u8;
        }
        aes_128_cbc_encrypt(&key, &iv, &mut cipher_buf[..cipher_len])
            .expect("AES-128-CBC encrypt should succeed");

        let total_len = 2 + cipher_len;
        let mut wire = [0u8; MAX_PAYLOAD_LEN];
        wire[0] = total_len as u8;
        wire[1] = ESPTOUCH_V2_MARKER;
        wire[2..total_len].copy_from_slice(&cipher_buf[..cipher_len]);

        for guide in [515u16, 514, 513, 512] {
            let _ = decoder.feed_frame(&make_frame(ch, base + guide, bssid));
        }

        let mut decoded = None;
        for (idx, &byte) in wire[..total_len].iter().enumerate() {
            for len in encode_esptouch_datum(idx as u8, byte, base) {
                if let Some(res) = decoder
                    .feed_frame(&make_frame(ch, len, bssid))
                    .expect("V2 datum should decode")
                {
                    decoded = Some(res);
                }
            }
        }

        let res = decoded.expect("EspTouch V2 should produce a result");
        assert_eq!(res.protocol, SmartConfigProtocol::EspTouchV2);
        assert_eq!(res.ssid(), ssid);
        assert_eq!(res.password(), password);
        assert_eq!(res.bssid, bssid);
        assert_eq!(res.token_ip, token_ip);
        assert_eq!(res.token, token);
    }

    #[test]
    fn esptouch_v2_wrong_key_returns_error() {
        let key = [0x42u8; 16];
        let wrong_key = [0x99u8; 16];
        let iv = [0x11u8; 16];
        let mut decoder = SmartConfigDecoder::with_esptouch_v2_key(wrong_key, iv);
        let bssid = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
        let ssid = b"Net";
        let password = b"Pass";

        let unpadded_len = 8 + password.len() + ssid.len() + 1;
        let pad_len = 16 - (unpadded_len % 16);
        let cipher_len = unpadded_len + pad_len;
        let mut cipher_buf = [0u8; MAX_PAYLOAD_LEN];
        cipher_buf[0] = ssid.len() as u8;
        cipher_buf[1] = password.len() as u8;
        cipher_buf[2] = crc8_maxim(&bssid);
        cipher_buf[3..7].copy_from_slice(&[192, 168, 4, 1]);
        cipher_buf[7] = 1;
        cipher_buf[8..8 + password.len()].copy_from_slice(password);
        cipher_buf[8 + password.len()..unpadded_len - 1].copy_from_slice(ssid);
        cipher_buf[unpadded_len - 1] = crc8_maxim(&cipher_buf[..unpadded_len - 1]);
        for b in &mut cipher_buf[unpadded_len..cipher_len] {
            *b = pad_len as u8;
        }
        aes_128_cbc_encrypt(&key, &iv, &mut cipher_buf[..cipher_len])
            .expect("encrypt should succeed");

        let total_len = 2 + cipher_len;
        let mut wire = [0u8; MAX_PAYLOAD_LEN];
        wire[0] = total_len as u8;
        wire[1] = ESPTOUCH_V2_MARKER;
        wire[2..total_len].copy_from_slice(&cipher_buf[..cipher_len]);

        for guide in [515u16, 514, 513, 512] {
            let _ = decoder.feed_frame(&make_frame(1, guide, bssid));
        }

        let mut err = None;
        for (idx, &byte) in wire[..total_len].iter().enumerate() {
            for len in encode_esptouch_datum(idx as u8, byte, 0) {
                if let Err(e) = decoder.feed_frame(&make_frame(1, len, bssid)) {
                    err = Some(e);
                }
            }
        }
        assert!(matches!(
            err,
            Some(
                SmartConfigError::DecryptError
                    | SmartConfigError::CrcMismatch
                    | SmartConfigError::InvalidLength
            )
        ));
    }

    #[test]
    fn airkiss_decodes_magic_prefix_sequence_and_builds_ack() {
        let mut decoder = SmartConfigDecoder::new();
        let bssid = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let ssid = b"AirKissAP";
        let password = b"airkiss_pwd";
        let token = 0x5c;
        let base = 60u16;
        let ch = 1u8;

        // Leading preamble: 1, 2, 3, 4
        for lead in [1u16, 2, 3, 4] {
            let res = decoder
                .feed_frame(&make_frame(ch, base + lead, bssid))
                .expect("leading frame should not error");
            assert!(res.is_none());
        }
        assert!(decoder.is_channel_locked());
        assert_eq!(decoder.current_channel(), ch);

        let total_len = (password.len() + 1 + ssid.len()) as u8;
        let ssid_crc = crc8_maxim(ssid);
        let magic = [
            u16::from(total_len >> 4),
            0x10 | u16::from(total_len & 0x0f),
            0x20 | u16::from(ssid_crc >> 4),
            0x30 | u16::from(ssid_crc & 0x0f),
        ];
        for m in magic {
            let _ = decoder
                .feed_frame(&make_frame(ch, base + m, bssid))
                .expect("magic frame should succeed");
        }

        let pwd_len = password.len() as u8;
        let pwd_crc = crc8_maxim(&[pwd_len]);
        let prefix = [
            0x40 | u16::from(pwd_len >> 4),
            0x50 | u16::from(pwd_len & 0x0f),
            0x60 | u16::from(pwd_crc >> 4),
            0x70 | u16::from(pwd_crc & 0x0f),
        ];
        for p in prefix {
            let _ = decoder
                .feed_frame(&make_frame(ch, base + p, bssid))
                .expect("prefix frame should succeed");
        }

        let mut stream = [0u8; MAX_PAYLOAD_LEN];
        stream[..password.len()].copy_from_slice(password);
        stream[password.len()] = token;
        stream[password.len() + 1..usize::from(total_len)].copy_from_slice(ssid);

        let mut decoded = None;
        for (seq_idx, chunk) in stream[..usize::from(total_len)].chunks(4).enumerate() {
            let mut crc_in = [0u8; 5];
            crc_in[0] = seq_idx as u8;
            crc_in[1..1 + chunk.len()].copy_from_slice(chunk);
            let crc7 = crc8_maxim(&crc_in[..1 + chunk.len()]) & 0x7f;

            let _ = decoder
                .feed_frame(&make_frame(ch, base + (0x80 | u16::from(crc7)), bssid))
                .expect("seq crc7 should succeed");
            let _ = decoder
                .feed_frame(&make_frame(ch, base + (0x80 | seq_idx as u16), bssid))
                .expect("seq idx should succeed");
            for &b in chunk {
                if let Some(res) = decoder
                    .feed_frame(&make_frame(ch, base + (0x100 | u16::from(b)), bssid))
                    .expect("seq data should succeed")
                {
                    decoded = Some(res);
                }
            }
        }

        let res = decoded.expect("AirKiss should produce a result");
        assert_eq!(res.protocol, SmartConfigProtocol::AirKiss);
        assert_eq!(res.ssid(), ssid);
        assert_eq!(res.password(), password);
        assert_eq!(res.bssid, bssid);
        assert_eq!(res.token, token);

        let ack = res.build_completion_ack([0; 6], [0; 4]);
        assert_eq!(ack.dst_ip, [255, 255, 255, 255]);
        assert_eq!(ack.dst_port, AIRKISS_ACK_UDP_PORT);
        assert_eq!(ack.payload(), &[token]);
    }

    #[test]
    fn channel_hopper_and_80211_mpdu_parsing() {
        let mut decoder = SmartConfigDecoder::new();
        assert_eq!(decoder.current_channel(), 1);
        assert_eq!(decoder.advance_hop(50), None);
        assert_eq!(decoder.advance_hop(100), Some(6));
        assert_eq!(decoder.advance_hop(200), Some(11));

        // Build minimal ToDS 802.11 Data frame (24-byte header + payload)
        let bssid = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
        let src = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let dst = [0xff; 6];
        let mut mpdu = [0u8; 515 + 24];
        mpdu[0] = 0x08; // Data
        mpdu[1] = 0x01; // ToDS
        mpdu[4..10].copy_from_slice(&bssid);
        mpdu[10..16].copy_from_slice(&src);
        mpdu[16..22].copy_from_slice(&dst);

        assert!(decoder.feed_80211_frame(11, &mpdu[..515 + 24]).is_ok());
        assert!(decoder.feed_80211_frame(11, &mpdu[..514 + 24]).is_ok());
        assert!(decoder.feed_80211_frame(11, &mpdu[..513 + 24]).is_ok());
        assert!(decoder.feed_80211_frame(11, &mpdu[..512 + 24]).is_ok());
        assert!(decoder.is_channel_locked());
        assert_eq!(decoder.current_channel(), 11);
        assert_eq!(decoder.advance_hop(300), None);
    }

    #[test]
    fn smartconfig_hardening_bounds_redaction_airkiss_resync_and_overflow() {
        // 1. Large frame_len near u16::MAX must not overflow in detect_preamble.
        let mut decoder = SmartConfigDecoder::with_esptouch_v2_key([0x55; 16], [0xAA; 16]);
        let bssid = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc];
        for len in [u16::MAX, u16::MAX, u16::MAX, u16::MAX] {
            assert!(decoder.feed_frame(&make_frame(1, len, bssid)).is_ok());
        }
        assert!(!decoder.is_channel_locked());

        // 2. Oversized MPDU (> u16::MAX) rejected cleanly without truncating length.
        let mut big = [0u8; (u16::MAX as usize) + 10];
        big[0] = 0x08;
        big[1] = 0x01;
        big[16..22].copy_from_slice(&[0xFF; 6]);
        assert_eq!(
            decoder.feed_80211_frame(1, &big),
            Err(SmartConfigError::InvalidFrame)
        );

        // 3. SmartConfigResult & SmartConfigAckPacket clamp out-of-bounds lengths safely.
        struct StackStr {
            buf: [u8; 512],
            len: usize,
        }
        impl fmt::Write for StackStr {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                let bytes = s.as_bytes();
                let take = bytes.len().min(self.buf.len() - self.len);
                self.buf[self.len..self.len + take].copy_from_slice(&bytes[..take]);
                self.len += take;
                Ok(())
            }
        }
        impl StackStr {
            fn as_str(&self) -> &str {
                core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
            }
        }

        let mut res = SmartConfigResult {
            protocol: SmartConfigProtocol::EspTouchV1,
            ssid: [b'S'; MAX_SSID_LEN],
            ssid_len: 200,
            password: [b'P'; MAX_PASSWORD_LEN],
            password_len: 200,
            bssid,
            token_ip: [0; 4],
            token: 0,
        };
        assert_eq!(res.ssid().len(), MAX_SSID_LEN);
        assert_eq!(res.password().len(), MAX_PASSWORD_LEN);
        res.password[..4].copy_from_slice(b"Sec!");
        let mut dbg_res = StackStr {
            buf: [0; 512],
            len: 0,
        };
        let _ = fmt::write(&mut dbg_res, format_args!("{res:?}"));
        assert!(!dbg_res.as_str().contains("Sec!"));
        assert!(dbg_res.as_str().contains("<redacted>"));

        let mut dbg_dec = StackStr {
            buf: [0; 512],
            len: 0,
        };
        let _ = fmt::write(&mut dbg_dec, format_args!("{decoder:?}"));
        assert!(dbg_dec.as_str().contains("<redacted>"));

        let ack = SmartConfigAckPacket {
            dst_ip: [0; 4],
            dst_port: 0,
            payload: [0; MAX_ACK_PAYLOAD_LEN],
            payload_len: 255,
        };
        assert_eq!(ack.payload().len(), MAX_ACK_PAYLOAD_LEN);

        // 4. AirKiss allows updated magic cycles and preserves incoming header on prior CRC fail.
        let mut ak = AirKissDecoder::new();
        ak.reset(0);
        // Corrupted first magic cycle (total_len = 50, ssid_crc = 0xFF)
        for v in [0x03u16, 0x12, 0x2F, 0x3F] {
            assert!(ak.feed(v, bssid).is_ok());
        }
        assert_eq!(ak.total_len, Some(0x32));
        // Retransmitted clean magic cycle updates total_len and ssid_crc.
        for v in [0x01u16, 0x10, 0x2A, 0x3B] {
            assert!(ak.feed(v, bssid).is_ok());
        }
        assert_eq!(ak.total_len, Some(0x10));
        assert_eq!(ak.ssid_crc, Some(0xAB));

        // Partial sequence block with bad CRC followed by new header byte 0x80 | 0x42
        assert!(ak.feed(0x80 | 0x01, bssid).is_ok()); // bad crc7
        assert!(ak.feed(0x80, bssid).is_ok()); // seq_idx = 0
        assert!(ak.feed(0x100 | 0x55, bssid).is_ok()); // 1 byte of data
        assert_eq!(
            ak.feed(0x80 | 0x42, bssid),
            Err(SmartConfigError::CrcMismatch)
        );
        // Incoming header 0x42 must be preserved as the new seq_crc7.
        assert_eq!(ak.seq_crc7, Some(0x42));
    }

    #[test]
    fn smartconfig_decoder_unlocks_on_feed_error_and_timeout() {
        let bssid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let mut dec = SmartConfigDecoder::new();
        dec.set_lock_timeout_ms(500);

        // Lock onto AirKiss preamble: [base + 1, base + 2, base + 3, base + 4] with base = 0.
        for len in [1u16, 2, 3, 4] {
            assert!(dec.feed_frame(&make_frame(6, len, bssid)).is_ok());
        }
        assert!(dec.is_channel_locked());

        // Trigger a CRC mismatch error inside AirKissLocked; decoder must unlock back to Scanning.
        assert!(dec.feed_frame(&make_frame(6, 0x80 | 0x01, bssid)).is_ok());
        assert!(dec.feed_frame(&make_frame(6, 0x80, bssid)).is_ok());
        assert!(dec.feed_frame(&make_frame(6, 0x100 | 0x55, bssid)).is_ok());
        assert_eq!(
            dec.feed_frame(&make_frame(6, 0x80 | 0x42, bssid)),
            Err(SmartConfigError::CrcMismatch)
        );
        assert!(!dec.is_channel_locked());
        assert_eq!(dec.state, DecoderState::Scanning);

        // Lock onto EspTouch preamble: [base + 515, base + 514, base + 513, base + 512].
        assert_eq!(dec.advance_hop(1000), Some(6));
        for len in [515u16, 514, 513, 512] {
            assert!(dec.feed_frame(&make_frame(6, len, bssid)).is_ok());
        }
        assert!(dec.is_channel_locked());
        // Before timeout, advance_hop does not hop.
        assert_eq!(dec.advance_hop(1499), None);
        assert!(dec.is_channel_locked());
        // At timeout, advance_hop unlocks and resumes channel hopping.
        assert!(dec.advance_hop(1500).is_some());
        assert!(!dec.is_channel_locked());
        assert_eq!(dec.state, DecoderState::Scanning);
    }
}
