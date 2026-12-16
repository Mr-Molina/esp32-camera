//! IEEE 802.11w Protected Management Frames (PMF): BIP-CMAC-128, BIP-GMAC-128/256,
//! and stateful 48-bit IPN replay protection.

use crate::crypto::hash::{ct_eq, zeroize_bytes};
use crate::crypto::{aes_gmac, aes_gmac_256, omac1_aes_128_vector};

/// Element ID for Management MIC Information Element (MMIE, IEEE 802.11w).
pub const MMIE_ELEMENT_ID: u8 = 76;

/// Maximum valid 48-bit IGTK Packet Number (`2^48 - 1`).
const MAX_IPN: u64 = 0x0000_FFFF_FFFF_FFFF;

/// Maximum BIP AAD size supported on the stack (`20` bytes header + max 802.11 mgmt body + MMIE).
const MAX_BIP_AAD_LEN: usize = 2400;

/// IEEE 802.11w PMF policy configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PmfConfig {
    /// PMF disabled (`MFPC=0, MFPR=0`).
    #[default]
    Disabled,
    /// PMF capable (`MFPC=1, MFPR=0`).
    Capable,
    /// PMF required (`MFPC=1, MFPR=1`).
    Required,
}

impl PmfConfig {
    /// Returns the IEEE 802.11 RSN Capabilities bits (`MFPC=0x0080`, `MFPR=0x0040`).
    #[must_use]
    pub const fn rsn_caps(self) -> u16 {
        match self {
            Self::Disabled => 0x0000,
            Self::Capable => 0x0080,
            Self::Required => 0x00C0,
        }
    }
}

/// Broadcast/Multicast Integrity Protocol (BIP) cipher suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BipCipher {
    /// BIP-CMAC-128 (cipher suite `00-0F-AC:6`, 16-byte key, 8-byte MIC).
    Cmac128,
    /// BIP-GMAC-128 (cipher suite `00-0F-AC:11`, 16-byte key, 16-byte MIC).
    Gmac128,
    /// BIP-GMAC-256 (cipher suite `00-0F-AC:12`, 32-byte key, 16-byte MIC).
    Gmac256,
}

impl BipCipher {
    /// Expected IGTK key length in bytes.
    #[must_use]
    pub const fn key_len(self) -> u8 {
        match self {
            Self::Cmac128 | Self::Gmac128 => 16,
            Self::Gmac256 => 32,
        }
    }

    /// MMIE MIC length in bytes.
    #[must_use]
    pub const fn mic_len(self) -> usize {
        match self {
            Self::Cmac128 => 8,
            Self::Gmac128 | Self::Gmac256 => 16,
        }
    }

    /// MMIE payload length (`KeyID(2) + IPN(6) + MIC`).
    #[must_use]
    pub const fn mmie_payload_len(self) -> usize {
        8 + self.mic_len()
    }

    /// Total MMIE IE length (`ID(1) + Len(1) + payload`).
    #[must_use]
    pub const fn mmie_total_len(self) -> usize {
        2 + self.mmie_payload_len()
    }
}

/// Errors returned by PMF MMIE verification and generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PmfError {
    /// Key ID is not `4` or `5`, or does not match the installed IGTK.
    InvalidKeyId,
    /// Key length does not match the selected [`BipCipher`].
    InvalidKeyLen,
    /// Frame is missing a valid trailing MMIE.
    MissingOrMalformedMmie,
    /// MMIE IPN is not strictly greater than `last_ipn`, or IPN overflowed 48 bits.
    ReplayDetected,
    /// Constant-time MIC verification failed.
    MicMismatch,
    /// Output buffer or stack AAD buffer is too small.
    BufferTooSmall,
}

/// Stateful Integrity Group Temporal Key (IGTK) context for 802.11w BIP.
#[derive(Clone)]
pub struct IgtkState {
    key_id: u16,
    key: [u8; 32],
    key_len: u8,
    cipher: BipCipher,
    last_ipn: u64,
}

impl Drop for IgtkState {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.key);
    }
}

impl core::fmt::Debug for IgtkState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IgtkState")
            .field("key_id", &self.key_id)
            .field("key_len", &self.key_len)
            .field("cipher", &self.cipher)
            .field("last_ipn", &self.last_ipn)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl IgtkState {
    /// Creates a new [`IgtkState`], validating `key_id` (`4` or `5`), key length,
    /// and 48-bit `initial_ipn`.
    ///
    /// # Errors
    ///
    /// Returns [`PmfError::InvalidKeyId`] if `key_id` is not `4` or `5`,
    /// [`PmfError::InvalidKeyLen`] if `key.len()` does not match `cipher`, or
    /// [`PmfError::ReplayDetected`] if `initial_ipn > 2^48 - 1`.
    pub fn new(
        key_id: u16,
        key: &[u8],
        cipher: BipCipher,
        initial_ipn: u64,
    ) -> Result<Self, PmfError> {
        if key_id != 4 && key_id != 5 {
            return Err(PmfError::InvalidKeyId);
        }
        if key.len() != usize::from(cipher.key_len()) {
            return Err(PmfError::InvalidKeyLen);
        }
        if initial_ipn > MAX_IPN {
            return Err(PmfError::ReplayDetected);
        }
        let mut key_buf = [0u8; 32];
        key_buf[..key.len()].copy_from_slice(key);
        Ok(Self {
            key_id,
            key: key_buf,
            key_len: cipher.key_len(),
            cipher,
            last_ipn: initial_ipn,
        })
    }

    /// Returns the installed IGTK key ID (`4` or `5`).
    #[must_use]
    pub const fn key_id(&self) -> u16 {
        self.key_id
    }

    /// Returns the installed IGTK length in bytes (`16` or `32`).
    #[must_use]
    pub const fn key_len(&self) -> u8 {
        self.key_len
    }

    /// Returns the configured BIP cipher suite.
    #[must_use]
    pub const fn cipher(&self) -> BipCipher {
        self.cipher
    }

    /// Returns the last accepted or transmitted 48-bit IPN.
    #[must_use]
    pub const fn last_ipn(&self) -> u64 {
        self.last_ipn
    }

    /// Zeroizes the stored IGTK key material in place.
    pub fn zeroize(&mut self) {
        zeroize_bytes(&mut self.key);
    }

    /// Constant-time check for whether `key_id` and `key` match the installed IGTK.
    #[must_use]
    pub fn matches_key(&self, key_id: u16, key: &[u8]) -> bool {
        self.key_id == key_id
            && usize::from(self.key_len) == key.len()
            && ct_eq(&self.key[..usize::from(self.key_len)], key)
    }

    /// Serializes an IEEE 802.11w IGTK KDE (`0xDD`, len, OUI `00-0F-AC:9`, KeyID, IPN, IGTK)
    /// into `out` and returns the number of bytes written.
    ///
    /// # Errors
    ///
    /// Returns [`PmfError::BufferTooSmall`] if `out` is shorter than `14 + key_len`.
    pub fn write_kde(&self, out: &mut [u8]) -> Result<usize, PmfError> {
        let klen = usize::from(self.key_len);
        let total_len = 14 + klen;
        if out.len() < total_len {
            return Err(PmfError::BufferTooSmall);
        }
        out[0] = 0xDD;
        out[1] = (12 + klen) as u8;
        out[2..6].copy_from_slice(&[0x00, 0x0F, 0xAC, 0x09]);
        out[6..8].copy_from_slice(&self.key_id.to_le_bytes());
        out[8..14].copy_from_slice(&ipn_to_le_bytes(self.last_ipn));
        out[14..total_len].copy_from_slice(&self.key[..klen]);
        Ok(total_len)
    }

    /// Verifies a trailing MMIE on a received group-addressed management frame
    /// and advances `self.last_ipn` on success.
    ///
    /// # Errors
    ///
    /// Returns [`PmfError`] on malformed MMIE, mismatched `KeyID`, replayed IPN
    /// (`ipn <= self.last_ipn`), or MIC mismatch.
    pub fn verify_mmie(
        &mut self,
        fc: [u8; 2],
        a1: [u8; 6],
        a2: [u8; 6],
        a3: [u8; 6],
        mgmt_body_with_mmie: &[u8],
    ) -> Result<(), PmfError> {
        let total_len = self.cipher.mmie_total_len();
        let payload_len = self.cipher.mmie_payload_len();
        let mic_len = self.cipher.mic_len();

        if mgmt_body_with_mmie.len() < total_len {
            return Err(PmfError::MissingOrMalformedMmie);
        }
        let mmie_start = mgmt_body_with_mmie.len() - total_len;
        let mmie = &mgmt_body_with_mmie[mmie_start..];
        if mmie[0] != MMIE_ELEMENT_ID || usize::from(mmie[1]) != payload_len {
            return Err(PmfError::MissingOrMalformedMmie);
        }

        let rx_key_id = u16::from_le_bytes([mmie[2], mmie[3]]);
        if (rx_key_id != 4 && rx_key_id != 5) || rx_key_id != self.key_id {
            return Err(PmfError::InvalidKeyId);
        }

        let ipn = ipn_from_le_bytes(&mmie[4..10]);
        if ipn <= self.last_ipn || ipn > MAX_IPN {
            return Err(PmfError::ReplayDetected);
        }

        let body_prefix = &mgmt_body_with_mmie[..mmie_start];
        let mmie_hdr = &mmie[..10];
        let rx_mic = &mmie[10..10 + mic_len];

        let mut expected_mic = [0u8; 16];
        self.compute_bip_mic(fc, a1, a2, a3, body_prefix, mmie_hdr, &mut expected_mic)?;

        if !ct_eq(&expected_mic[..mic_len], rx_mic) {
            return Err(PmfError::MicMismatch);
        }

        self.last_ipn = ipn;
        Ok(())
    }

    /// Appends a fresh MMIE to `buf[..body_len]` and advances `self.last_ipn`.
    ///
    /// Returns the new total body length (`body_len + mmie_total_len`).
    ///
    /// # Errors
    ///
    /// Returns [`PmfError::BufferTooSmall`] if `buf` cannot hold the MMIE or
    /// [`PmfError::ReplayDetected`] if the 48-bit IPN would overflow.
    pub fn append_mmie(
        &mut self,
        fc: [u8; 2],
        a1: [u8; 6],
        a2: [u8; 6],
        a3: [u8; 6],
        buf: &mut [u8],
        body_len: usize,
    ) -> Result<usize, PmfError> {
        let next_ipn = self
            .last_ipn
            .checked_add(1)
            .ok_or(PmfError::ReplayDetected)?;
        let new_len = self.append_mmie_for_ipn((fc, a1, a2, a3), buf, body_len, next_ipn)?;
        self.last_ipn = next_ipn;
        Ok(new_len)
    }

    /// Appends an MMIE to `buf[..body_len]` using `base_ipn + 1` without mutating `self.last_ipn`.
    ///
    /// `mac_hdr` is `(fc, a1, a2, a3)`. Returns the new total body length (`body_len + mmie_total_len`).
    ///
    /// # Errors
    ///
    /// Returns [`PmfError::BufferTooSmall`] if `buf` cannot hold the MMIE or
    /// [`PmfError::ReplayDetected`] if the 48-bit IPN would overflow.
    pub fn append_mmie_with_ipn(
        &self,
        mac_hdr: ([u8; 2], [u8; 6], [u8; 6], [u8; 6]),
        buf: &mut [u8],
        body_len: usize,
        base_ipn: u64,
    ) -> Result<usize, PmfError> {
        let next_ipn = base_ipn.checked_add(1).ok_or(PmfError::ReplayDetected)?;
        self.append_mmie_for_ipn(mac_hdr, buf, body_len, next_ipn)
    }

    fn append_mmie_for_ipn(
        &self,
        mac_hdr: ([u8; 2], [u8; 6], [u8; 6], [u8; 6]),
        buf: &mut [u8],
        body_len: usize,
        next_ipn: u64,
    ) -> Result<usize, PmfError> {
        let (fc, a1, a2, a3) = mac_hdr;
        if next_ipn > MAX_IPN {
            return Err(PmfError::ReplayDetected);
        }
        let total_len = self.cipher.mmie_total_len();
        let payload_len = self.cipher.mmie_payload_len();
        let mic_len = self.cipher.mic_len();
        let new_len = body_len
            .checked_add(total_len)
            .ok_or(PmfError::BufferTooSmall)?;
        if buf.len() < new_len {
            return Err(PmfError::BufferTooSmall);
        }

        let mut mmie_hdr = [0u8; 10];
        mmie_hdr[0] = MMIE_ELEMENT_ID;
        mmie_hdr[1] = payload_len as u8;
        mmie_hdr[2..4].copy_from_slice(&self.key_id.to_le_bytes());
        mmie_hdr[4..10].copy_from_slice(&ipn_to_le_bytes(next_ipn));

        let mut mic = [0u8; 16];
        self.compute_bip_mic(fc, a1, a2, a3, &buf[..body_len], &mmie_hdr, &mut mic)?;

        buf[body_len..body_len + 10].copy_from_slice(&mmie_hdr);
        buf[body_len + 10..new_len].copy_from_slice(&mic[..mic_len]);
        Ok(new_len)
    }

    #[allow(clippy::too_many_arguments)]
    fn compute_bip_mic(
        &self,
        fc: [u8; 2],
        a1: [u8; 6],
        a2: [u8; 6],
        a3: [u8; 6],
        body_prefix: &[u8],
        mmie_hdr: &[u8],
        out_mic: &mut [u8; 16],
    ) -> Result<(), PmfError> {
        // IEEE 802.11-2020 Section 12.5.4.4.3: mask Retry (bit 11), PwrMgt (bit 12), MoreData (bit 13).
        let masked_fc = [fc[0], fc[1] & !(0x08 | 0x10 | 0x20)];
        let mic_len = self.cipher.mic_len();

        match self.cipher {
            BipCipher::Cmac128 => {
                let zeros = [0u8; 8];
                let mut key16 = [0u8; 16];
                key16.copy_from_slice(&self.key[..16]);
                let tag = omac1_aes_128_vector(
                    &key16,
                    &[&masked_fc, &a1, &a2, &a3, body_prefix, mmie_hdr, &zeros],
                );
                zeroize_bytes(&mut key16);
                out_mic[..8].copy_from_slice(&tag[..8]);
                Ok(())
            }
            BipCipher::Gmac128 | BipCipher::Gmac256 => {
                let aad_len = 20usize
                    .checked_add(body_prefix.len())
                    .and_then(|n| n.checked_add(10))
                    .and_then(|n| n.checked_add(mic_len))
                    .ok_or(PmfError::BufferTooSmall)?;
                if aad_len > MAX_BIP_AAD_LEN {
                    return Err(PmfError::BufferTooSmall);
                }
                let mut aad = [0u8; MAX_BIP_AAD_LEN];
                aad[0..2].copy_from_slice(&masked_fc);
                aad[2..8].copy_from_slice(&a1);
                aad[8..14].copy_from_slice(&a2);
                aad[14..20].copy_from_slice(&a3);
                let mut pos = 20;
                aad[pos..pos + body_prefix.len()].copy_from_slice(body_prefix);
                pos += body_prefix.len();
                aad[pos..pos + 10].copy_from_slice(mmie_hdr);
                // Trailing 16-byte MIC field remains zeroed in `aad`.

                // IEEE 802.11-2020 Section 12.5.5.3.4: BIP-GMAC Nonce = A2 || IPN (BE: PN5..PN0).
                let mut nonce = [0u8; 12];
                nonce[..6].copy_from_slice(&a2);
                nonce[6] = mmie_hdr[9];
                nonce[7] = mmie_hdr[8];
                nonce[8] = mmie_hdr[7];
                nonce[9] = mmie_hdr[6];
                nonce[10] = mmie_hdr[5];
                nonce[11] = mmie_hdr[4];

                let res = match self.cipher {
                    BipCipher::Gmac128 => {
                        let mut key16 = [0u8; 16];
                        key16.copy_from_slice(&self.key[..16]);
                        let r = aes_gmac(&key16, &nonce, &aad[..aad_len], out_mic);
                        zeroize_bytes(&mut key16);
                        r
                    }
                    BipCipher::Gmac256 => aes_gmac_256(&self.key, &nonce, &aad[..aad_len], out_mic),
                    BipCipher::Cmac128 => {
                        zeroize_bytes(&mut aad[..aad_len]);
                        return Err(PmfError::BufferTooSmall);
                    }
                };
                zeroize_bytes(&mut aad[..aad_len]);
                res.map_err(|_| PmfError::BufferTooSmall)
            }
        }
    }
}

#[inline]
const fn ipn_from_le_bytes(b: &[u8]) -> u64 {
    (b[0] as u64)
        | ((b[1] as u64) << 8)
        | ((b[2] as u64) << 16)
        | ((b[3] as u64) << 24)
        | ((b[4] as u64) << 32)
        | ((b[5] as u64) << 40)
}

#[inline]
const fn ipn_to_le_bytes(ipn: u64) -> [u8; 6] {
    [
        (ipn & 0xFF) as u8,
        ((ipn >> 8) & 0xFF) as u8,
        ((ipn >> 16) & 0xFF) as u8,
        ((ipn >> 24) & 0xFF) as u8,
        ((ipn >> 32) & 0xFF) as u8,
        ((ipn >> 40) & 0xFF) as u8,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_igtk_cmac_128_append_verify_and_ipn_replay() {
        let key = [0x42u8; 16];
        let mut tx = IgtkState::new(4, &key, BipCipher::Cmac128, 0).expect("tx");
        let mut rx = IgtkState::new(4, &key, BipCipher::Cmac128, 0).expect("rx");

        let fc = [0xC0, 0x00]; // Deauth
        let a1 = [0xFF; 6];
        let a2 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
        let a3 = a2;

        let mut body = [0u8; 32];
        body[0..2].copy_from_slice(&3u16.to_le_bytes());
        let len = tx
            .append_mmie(fc, a1, a2, a3, &mut body, 2)
            .expect("append");
        assert_eq!(len, 2 + 18);
        assert_eq!(tx.last_ipn, 1);

        // First verification succeeds and advances rx.last_ipn to 1.
        rx.verify_mmie(fc, a1, a2, a3, &body[..len])
            .expect("verify");
        assert_eq!(rx.last_ipn, 1);

        // Replay of IPN=1 must fail.
        assert_eq!(
            rx.verify_mmie(fc, a1, a2, a3, &body[..len]),
            Err(PmfError::ReplayDetected)
        );

        // Tampered MIC must fail.
        let len2 = tx
            .append_mmie(fc, a1, a2, a3, &mut body, 2)
            .expect("append2");
        let mut tampered = body;
        tampered[len2 - 1] ^= 0xFF;
        assert_eq!(
            rx.verify_mmie(fc, a1, a2, a3, &tampered[..len2]),
            Err(PmfError::MicMismatch)
        );
        // Failed MIC must not advance rx.last_ipn.
        assert_eq!(rx.last_ipn, 1);
        rx.verify_mmie(fc, a1, a2, a3, &body[..len2])
            .expect("verify2");
        assert_eq!(rx.last_ipn, 2);
    }

    #[test]
    fn test_igtk_gmac_128_and_256_roundtrip() {
        let fc = [0xA0, 0x00]; // Disassoc
        let a1 = [0xFF; 6];
        let a2 = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let a3 = a2;

        for (cipher, key_len) in [(BipCipher::Gmac128, 16usize), (BipCipher::Gmac256, 32usize)] {
            let key = [0xABu8; 32];
            let mut tx = IgtkState::new(5, &key[..key_len], cipher, 10).expect("tx");
            let mut rx = IgtkState::new(5, &key[..key_len], cipher, 10).expect("rx");

            let mut body = [0u8; 40];
            body[0..2].copy_from_slice(&8u16.to_le_bytes());
            let len = tx
                .append_mmie(fc, a1, a2, a3, &mut body, 2)
                .expect("append");
            assert_eq!(len, 2 + 26);

            rx.verify_mmie(fc, a1, a2, a3, &body[..len])
                .expect("verify");
            assert_eq!(rx.last_ipn, 11);
            assert_eq!(
                rx.verify_mmie(fc, a1, a2, a3, &body[..len]),
                Err(PmfError::ReplayDetected)
            );
        }
    }

    #[test]
    fn test_igtk_key_id_validation() {
        assert_eq!(
            IgtkState::new(3, &[0u8; 16], BipCipher::Cmac128, 0).err(),
            Some(PmfError::InvalidKeyId)
        );
        assert_eq!(
            IgtkState::new(6, &[0u8; 16], BipCipher::Cmac128, 0).err(),
            Some(PmfError::InvalidKeyId)
        );
    }

    #[test]
    fn test_igtk_accessors_reflect_state() {
        let key = [0x11u8; 16];
        let mut state = IgtkState::new(4, &key, BipCipher::Cmac128, 7).expect("state");
        assert_eq!(state.key_id(), 4);
        assert_eq!(state.key_len(), 16);
        assert_eq!(state.cipher(), BipCipher::Cmac128);
        assert_eq!(state.last_ipn(), 7);

        let mut body = [0u8; 32];
        let len = state
            .append_mmie([0xC0, 0x00], [0xFF; 6], [0x02; 6], [0x02; 6], &mut body, 2)
            .expect("append");
        assert_eq!(len, 20);
        assert_eq!(state.last_ipn(), 8);
    }
}
