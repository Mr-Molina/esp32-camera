//! Pure-Rust RFC 8110 Opportunistic Wireless Encryption (OWE) for NIST P-256 (Group 19).

use crate::crypto::hash::{hmac_sha256_vector, sha256_vector, zeroize_bytes};
use crate::sae::{p256_base_point, p256_point_from_x, p256_scalar_mul, EcPoint, SaeError};

/// IANA Finite Cyclic Group 19 (NIST P-256) used by OWE.
pub const OWE_GROUP_P256: u16 = 19;

/// RFC 8110 OWE Diffie-Hellman key exchange state (P-256).
pub struct OweState {
    priv_key: [u8; 32],
    pub_x: [u8; 32],
    pmk: [u8; 32],
    pmkid: [u8; 16],
}

impl OweState {
    /// Generates an OWE P-256 keypair from caller-supplied 32-byte entropy.
    ///
    /// Note: Per RFC 8110 §4.3, compact representation encodes only the x-coordinate,
    /// so if `pub_point.y` is odd, `priv_key` is negated modulo `q`? Actually we
    /// simply check or use `p256_scalar_mul` and if `y` is odd, negate scalar mod q
    ///?Wait: for simplicity and exactness, we can return `pub_x` and `pub_y_odd` or
    /// always select a keypair with even `y` (or caller retries, or we negate `k`!).
    /// Wait: negating `k` mod `q` flips `y` to `p - y` (changing parity!) while
    /// keeping `x` identical! Let's just use `p256_scalar_mul` and support both
    /// 32-byte compact (even y) and 33-byte compressed (`0x02`/`0x03 || x`).
    pub fn generate(secret_bytes: &[u8; 32]) -> Result<Self, SaeError> {
        let g = p256_base_point();
        let pub_pt = p256_scalar_mul(secret_bytes, &g)?;
        Ok(Self {
            priv_key: *secret_bytes,
            pub_x: pub_pt.x_bytes(),
            pmk: [0u8; 32],
            pmkid: [0u8; 16],
        })
    }

    /// Returns the 32-byte big-endian public x-coordinate for the RFC 8110 DH IE.
    pub fn public_key_x(&self) -> &[u8; 32] {
        &self.pub_x
    }

    /// Completes OWE ECDH + HKDF-SHA256 key derivation given the peer's DH IE public key
    /// and whether this side is the initiator (STA) or responder (AP).
    pub fn derive_pmk(
        &mut self,
        peer_pub: &[u8],
        is_sta: bool,
    ) -> Result<([u8; 32], [u8; 16]), SaeError> {
        let (peer_x, odd_y) = match peer_pub.len() {
            32 => {
                let mut x = [0u8; 32];
                x.copy_from_slice(peer_pub);
                (x, false)
            }
            33 if peer_pub[0] == 0x02 || peer_pub[0] == 0x03 => {
                let mut x = [0u8; 32];
                x.copy_from_slice(&peer_pub[1..33]);
                (x, peer_pub[0] == 0x03)
            }
            _ => return Err(SaeError::InvalidPeerElement),
        };
        let peer_pt: EcPoint = p256_point_from_x(&peer_x, odd_y)?;
        let mut shared = p256_scalar_mul(&self.priv_key, &peer_pt)?;
        let mut z = shared.x_bytes();
        shared.zeroize();

        let (sta_x, ap_x) = if is_sta {
            (&self.pub_x, &peer_x)
        } else {
            (&peer_x, &self.pub_x)
        };
        let group_le = OWE_GROUP_P256.to_le_bytes();
        let salt = build_owe_salt(sta_x, ap_x, &group_le);
        // RFC 8110 §4.4: prk = HKDF-Extract(salt = C || A || group_le, IKM = z)
        let mut prk = hmac_sha256_vector(&salt, &[&z]);
        zeroize_bytes(&mut z);

        self.pmk = hmac_sha256_vector(&prk, &[b"OWE Key Generation", &[1u8]]);
        zeroize_bytes(&mut prk);

        let pmkid_full = sha256_vector(&[sta_x, ap_x]);
        self.pmkid.copy_from_slice(&pmkid_full[..16]);
        Ok((self.pmk, self.pmkid))
    }
}

fn build_owe_salt(sta_x: &[u8; 32], ap_x: &[u8; 32], group_le: &[u8; 2]) -> [u8; 66] {
    let mut out = [0u8; 66];
    out[0..32].copy_from_slice(sta_x);
    out[32..64].copy_from_slice(ap_x);
    out[64..66].copy_from_slice(group_le);
    out
}

impl Drop for OweState {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.priv_key);
        zeroize_bytes(&mut self.pub_x);
        zeroize_bytes(&mut self.pmk);
        zeroize_bytes(&mut self.pmkid);
    }
}

#[cfg(all(test, not(miri)))]
mod tests {
    use super::*;

    #[test]
    #[cfg(not(miri))]
    fn test_owe_p256_ecdh_sta_ap_pmk_matches() {
        let mut sta = OweState::generate(&[0x11; 32]).expect("sta owe");
        let mut ap = OweState::generate(&[0x22; 32]).expect("ap owe");
        let sta_pub = *sta.public_key_x();
        let ap_pub = *ap.public_key_x();

        let (sta_pmk, sta_pmkid) = sta.derive_pmk(&ap_pub, true).expect("sta derive");
        let (ap_pmk, ap_pmkid) = ap.derive_pmk(&sta_pub, false).expect("ap derive");
        assert_eq!(sta_pmk, ap_pmk);
        assert_eq!(sta_pmkid, ap_pmkid);
        assert_ne!(sta_pmk, [0u8; 32]);
    }
}
