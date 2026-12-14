//! IEEE 802.11r Fast BSS Transition (FT) Key Hierarchy.
//!
//! Implements `PMK-R0`, `PMKR0Name`, `PMK-R1`, `PMKR1Name`, `PTK-FT`, and
//! `PTKName` per IEEE 802.11-2020 Clause 12.7.1.7 using `KDF-Hash-Length`
//! (`HMAC-SHA256`) and `SHA-256`.

use crate::crypto::hash::{sha256_vector, zeroize_bytes};
use crate::kdf::{sha256_prf, KdfError, Ptk};

/// Maximum R0KH-ID length per IEEE 802.11-2020 (1..=48 octets).
pub const MAX_R0KH_ID_LEN: usize = 48;

/// Derives `(PMK-R0, PMKR0Name)` from `xxkey` (32-byte PSK/PMK/MSK).
///
/// Per IEEE 802.11-2020 Clause 12.7.1.7.3:
/// - `R0-Key-Data = KDF-384(XXKey, "FT-R0", SSIDlength || SSID || MDID || R0KHidLength || R0KH-ID || S0KH-ID)`
/// - `PMK-R0 = R0-Key-Data[0..32]`
/// - `PMKR0Name = Truncate-128(SHA-256("FT-R0N" || R0-Key-Data[32..48]))`
pub fn derive_pmk_r0(
    xxkey: &[u8; 32],
    ssid: &[u8],
    mdid: [u8; 2],
    r0kh_id: &[u8],
    s0kh_id: [u8; 6],
) -> Result<([u8; 32], [u8; 16]), KdfError> {
    if ssid.is_empty() || ssid.len() > 32 || r0kh_id.is_empty() || r0kh_id.len() > MAX_R0KH_ID_LEN {
        return Err(KdfError);
    }

    // 1 + 32 + 2 + 1 + 48 + 6 = 90 bytes max.
    let mut ctx = [0u8; 90];
    let mut pos = 0usize;
    ctx[pos] = ssid.len() as u8;
    pos += 1;
    ctx[pos..pos + ssid.len()].copy_from_slice(ssid);
    pos += ssid.len();
    ctx[pos..pos + 2].copy_from_slice(&mdid);
    pos += 2;
    ctx[pos] = r0kh_id.len() as u8;
    pos += 1;
    ctx[pos..pos + r0kh_id.len()].copy_from_slice(r0kh_id);
    pos += r0kh_id.len();
    ctx[pos..pos + 6].copy_from_slice(&s0kh_id);
    pos += 6;

    let mut r0_key_data = [0u8; 48];
    sha256_prf(xxkey, b"FT-R0", &ctx[..pos], &mut r0_key_data)?;

    let mut pmk_r0 = [0u8; 32];
    pmk_r0.copy_from_slice(&r0_key_data[..32]);

    let mut name_hash = sha256_vector(&[b"FT-R0N", &r0_key_data[32..48]]);
    let mut pmk_r0_name = [0u8; 16];
    pmk_r0_name.copy_from_slice(&name_hash[..16]);

    zeroize_bytes(&mut r0_key_data);
    zeroize_bytes(&mut name_hash);
    Ok((pmk_r0, pmk_r0_name))
}

/// Derives `(PMK-R1, PMKR1Name)` from `pmk_r0` and `pmk_r0_name`.
///
/// Per IEEE 802.11-2020 Clause 12.7.1.7.4:
/// - `PMK-R1 = KDF-256(PMK-R0, "FT-R1", R1KH-ID || S1KH-ID)`
/// - `PMKR1Name = Truncate-128(SHA-256("FT-R1N" || PMKR0Name || R1KH-ID || S1KH-ID))`
pub fn derive_pmk_r1(
    pmk_r0: &[u8; 32],
    pmk_r0_name: &[u8; 16],
    r1kh_id: [u8; 6],
    s1kh_id: [u8; 6],
) -> Result<([u8; 32], [u8; 16]), KdfError> {
    let mut ctx = [0u8; 12];
    ctx[..6].copy_from_slice(&r1kh_id);
    ctx[6..12].copy_from_slice(&s1kh_id);

    let mut pmk_r1 = [0u8; 32];
    sha256_prf(pmk_r0, b"FT-R1", &ctx, &mut pmk_r1)?;

    let mut name_hash = sha256_vector(&[b"FT-R1N", pmk_r0_name, &r1kh_id, &s1kh_id]);
    let mut pmk_r1_name = [0u8; 16];
    pmk_r1_name.copy_from_slice(&name_hash[..16]);
    zeroize_bytes(&mut name_hash);
    Ok((pmk_r1, pmk_r1_name))
}

/// Derives `PTK-FT` (`KCK || KEK || TK`, 48 bytes for CCMP-128) from `pmk_r1`.
///
/// Per IEEE 802.11-2020 Clause 12.7.1.7.5:
/// - `PTK = KDF-384(PMK-R1, "FT-PTK", SNonce || ANonce || BSSID || STA-ADDR)`
pub fn derive_ptk_ft(
    pmk_r1: &[u8; 32],
    snonce: &[u8; 32],
    anonce: &[u8; 32],
    bssid: [u8; 6],
    sta_addr: [u8; 6],
) -> Result<Ptk, KdfError> {
    let mut ctx = [0u8; 76];
    ctx[..32].copy_from_slice(snonce);
    ctx[32..64].copy_from_slice(anonce);
    ctx[64..70].copy_from_slice(&bssid);
    ctx[70..76].copy_from_slice(&sta_addr);

    let mut raw = [0u8; 48];
    sha256_prf(pmk_r1, b"FT-PTK", &ctx, &mut raw)?;

    let mut ptk = Ptk::zeroed();
    ptk.kck.copy_from_slice(&raw[0..16]);
    ptk.kek.copy_from_slice(&raw[16..32]);
    ptk.tk.copy_from_slice(&raw[32..48]);
    zeroize_bytes(&mut raw);
    Ok(ptk)
}

/// Derives `PTKName` (16 bytes) for FT Reassociation MIC / key identification.
#[must_use]
pub fn derive_ptk_ft_name(
    pmk_r1_name: &[u8; 16],
    snonce: &[u8; 32],
    anonce: &[u8; 32],
    bssid: [u8; 6],
    sta_addr: [u8; 6],
) -> [u8; 16] {
    let mut hash = sha256_vector(&[b"FT-PTKN", pmk_r1_name, snonce, anonce, &bssid, &sta_addr]);
    let mut out = [0u8; 16];
    out.copy_from_slice(&hash[..16]);
    zeroize_bytes(&mut hash);
    out
}

/// Holds active 802.11r Fast BSS Transition key hierarchy for the STA.
#[derive(Clone)]
pub struct FtKeyContext {
    pub mdid: [u8; 2],
    pub r0kh_id: [u8; MAX_R0KH_ID_LEN],
    pub r0kh_id_len: usize,
    pub pmk_r0: [u8; 32],
    pub pmk_r0_name: [u8; 16],
    pub pmk_r1: [u8; 32],
    pub pmk_r1_name: [u8; 16],
    pub has_r0: bool,
    pub has_r1: bool,
}

impl FtKeyContext {
    /// Creates an empty, uninitialized FT key context.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            mdid: [0u8; 2],
            r0kh_id: [0u8; MAX_R0KH_ID_LEN],
            r0kh_id_len: 0,
            pmk_r0: [0u8; 32],
            pmk_r0_name: [0u8; 16],
            pmk_r1: [0u8; 32],
            pmk_r1_name: [0u8; 16],
            has_r0: false,
            has_r1: false,
        }
    }

    /// Initializes `PMK-R0` and `PMKR0Name` for a mobility domain.
    pub fn init_r0(
        &mut self,
        xxkey: &[u8; 32],
        ssid: &[u8],
        mdid: [u8; 2],
        r0kh_id: &[u8],
        s0kh_id: [u8; 6],
    ) -> Result<(), KdfError> {
        let (mut r0, mut r0_name) = derive_pmk_r0(xxkey, ssid, mdid, r0kh_id, s0kh_id)?;
        self.mdid = mdid;
        zeroize_bytes(&mut self.r0kh_id);
        self.r0kh_id[..r0kh_id.len()].copy_from_slice(r0kh_id);
        self.r0kh_id_len = r0kh_id.len();
        self.pmk_r0 = r0;
        self.pmk_r0_name = r0_name;
        zeroize_bytes(&mut r0);
        zeroize_bytes(&mut r0_name);
        zeroize_bytes(&mut self.pmk_r1);
        zeroize_bytes(&mut self.pmk_r1_name);
        self.has_r0 = true;
        self.has_r1 = false;
        Ok(())
    }

    /// Derives `PMK-R1` for a target AP's `R1KH-ID` and `PTK-FT`.
    pub fn derive_target_ptk(
        &mut self,
        r1kh_id: [u8; 6],
        s1kh_id: [u8; 6],
        snonce: &[u8; 32],
        anonce: &[u8; 32],
        bssid: [u8; 6],
    ) -> Result<Ptk, KdfError> {
        if !self.has_r0 {
            return Err(KdfError);
        }
        let (mut r1, mut r1_name) =
            derive_pmk_r1(&self.pmk_r0, &self.pmk_r0_name, r1kh_id, s1kh_id)?;
        self.pmk_r1 = r1;
        self.pmk_r1_name = r1_name;
        zeroize_bytes(&mut r1);
        zeroize_bytes(&mut r1_name);
        self.has_r1 = true;
        derive_ptk_ft(&self.pmk_r1, snonce, anonce, bssid, s1kh_id)
    }

    /// Zeroizes all stored FT key material.
    pub fn zeroize(&mut self) {
        zeroize_bytes(&mut self.pmk_r0);
        zeroize_bytes(&mut self.pmk_r0_name);
        zeroize_bytes(&mut self.pmk_r1);
        zeroize_bytes(&mut self.pmk_r1_name);
        zeroize_bytes(&mut self.r0kh_id);
        self.r0kh_id_len = 0;
        self.has_r0 = false;
        self.has_r1 = false;
    }
}

impl Drop for FtKeyContext {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ft_key_hierarchy_derivation_and_uniqueness() {
        let xxkey = [0x42u8; 32];
        let ssid = b"CorpFT";
        let mdid = [0xAB, 0xCD];
        let r0kh_id = b"r0kh.example.org";
        let sta_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let ap1 = [0x02, 0x11, 0x22, 0x33, 0x44, 0x01];
        let ap2 = [0x02, 0x11, 0x22, 0x33, 0x44, 0x02];

        let (r0, r0_name) = derive_pmk_r0(&xxkey, ssid, mdid, r0kh_id, sta_mac).expect("pmk_r0");
        assert_ne!(r0, [0u8; 32]);
        assert_ne!(r0_name, [0u8; 16]);

        let (r1_ap1, r1_name_ap1) = derive_pmk_r1(&r0, &r0_name, ap1, sta_mac).expect("pmk_r1_1");
        let (r1_ap2, r1_name_ap2) = derive_pmk_r1(&r0, &r0_name, ap2, sta_mac).expect("pmk_r1_2");
        assert_ne!(r1_ap1, r1_ap2);
        assert_ne!(r1_name_ap1, r1_name_ap2);

        let snonce = [0x11u8; 32];
        let anonce = [0x22u8; 32];
        let ptk1 = derive_ptk_ft(&r1_ap2, &snonce, &anonce, ap2, sta_mac).expect("ptk_ft");
        assert_ne!(ptk1.tk, [0u8; 16]);
        assert_ne!(ptk1.kck, ptk1.tk);

        let ptk_name = derive_ptk_ft_name(&r1_name_ap2, &snonce, &anonce, ap2, sta_mac);
        assert_ne!(ptk_name, [0u8; 16]);
    }

    #[test]
    fn test_ft_context_lifecycle_and_validation() {
        let mut ctx = FtKeyContext::empty();
        assert!(derive_pmk_r0(&[1u8; 32], b"", [0, 0], b"r0", [0; 6]).is_err());
        assert!(derive_pmk_r0(&[1u8; 32], b"ok", [0, 0], b"", [0; 6]).is_err());
        ctx.init_r0(&[0x55u8; 32], b"MySSID", [0x01, 0x02], b"R0KH", [0xAA; 6])
            .expect("init_r0");
        assert!(ctx.has_r0);
        let ptk = ctx
            .derive_target_ptk([0xBB; 6], [0xAA; 6], &[0x12; 32], &[0x34; 32], [0xBB; 6])
            .expect("derive_target_ptk");
        assert!(ctx.has_r1);
        assert_ne!(ptk.tk, [0u8; 16]);
        ctx.zeroize();
        assert!(!ctx.has_r0);
        assert!(!ctx.has_r1);
        assert_eq!(ctx.pmk_r0, [0u8; 32]);
    }
}
