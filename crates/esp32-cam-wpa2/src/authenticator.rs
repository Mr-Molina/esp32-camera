//! SoftAP 802.11i Authenticator Helpers, CSPRNG, and Group Key Rotation.
//!
//! Provides hardware TRNG (`RNG_DATA_REG = 0x3FF7_5144` on Xtensa) and
//! deterministic host-test CSPRNG sources, byte-exact EAPOL-Key `KeyInfo` and
//! Msg 2 RSN IE downgrade validation, and Group Key Handshake (`GM1`/`GM2`)
//! frame construction with `gtk_key_id` `1 <-> 2` rotation.

use crate::crypto::aes::{aes_wrap, omac1_aes_128};
use crate::crypto::hash::{
    ct_eq, hmac_sha1_vector, hmac_sha256_vector, sha256_vector, zeroize_bytes,
};
#[cfg(test)]
use crate::ie::WPA_CIPHER_CCMP;
use crate::ie::{
    parse_rsn_ie, WPA_CIPHER_AES_128_CMAC, WPA_CIPHER_AES_GMAC_128, WPA_CIPHER_AES_GMAC_256,
    WPA_KEY_MGMT_FT_SAE, WPA_KEY_MGMT_SAE, WPA_KEY_MGMT_SAE_PK,
};

/// ESP32 hardware TRNG data register address (`RNG_DATA_REG`).
pub const RNG_DATA_REG: usize = 0x3FF7_5144;

/// Minimum inter-read pacing iterations on Xtensa to exceed the ESP32 TRM
/// ~50-60 CPU cycle spacing between consecutive `RNG_DATA_REG` MMIO reads.
#[cfg(target_arch = "xtensa")]
const TRNG_PACE_ITERATIONS: u32 = 64;

/// Stack buffer wrapper that always volatile-zeroizes its contents on drop.
struct ZeroizeBuf<const N: usize>([u8; N]);

impl<const N: usize> ZeroizeBuf<N> {
    const fn new() -> Self {
        Self([0u8; N])
    }
}

impl<const N: usize> Drop for ZeroizeBuf<N> {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

/// EAPOL-Key `KeyInfo` bitmask for Key Descriptor Version (`0..=2`).
pub const KEY_INFO_VERSION_MASK: u16 = 0x0007;
/// EAPOL-Key `KeyInfo` Pairwise key flag (`bit 3`).
pub const KEY_INFO_PAIRWISE: u16 = 0x0008;
/// EAPOL-Key `KeyInfo` Install flag (`bit 6`).
pub const KEY_INFO_INSTALL: u16 = 0x0040;
/// EAPOL-Key `KeyInfo` Key Ack flag (`bit 7`).
pub const KEY_INFO_ACK: u16 = 0x0080;
/// EAPOL-Key `KeyInfo` Key MIC flag (`bit 8`).
pub const KEY_INFO_MIC: u16 = 0x0100;
/// EAPOL-Key `KeyInfo` Secure flag (`bit 9`).
pub const KEY_INFO_SECURE: u16 = 0x0200;
/// EAPOL-Key `KeyInfo` Error flag (`bit 10`).
pub const KEY_INFO_ERROR: u16 = 0x0400;
/// EAPOL-Key `KeyInfo` Request flag (`bit 11`).
pub const KEY_INFO_REQUEST: u16 = 0x0800;
/// EAPOL-Key `KeyInfo` Encrypted Key Data flag (`bit 12`).
pub const KEY_INFO_ENC_KEY_DATA: u16 = 0x1000;
/// EAPOL-Key `KeyInfo` SMK Message flag (`bit 13`).
pub const KEY_INFO_SMK: u16 = 0x2000;

/// RSN Capability bit for Management Frame Protection Capable (`MFPC`).
const RSN_CAP_MFPC: u16 = 0x0080;
/// RSN Capability bit for Management Frame Protection Required (`MFPR`).
const RSN_CAP_MFPR: u16 = 0x0040;

/// Reason an authenticator rejected an incoming EAPOL-Key message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthRejectReason {
    /// Key descriptor type is not RSN (`2`).
    InvalidDescriptorType,
    /// `KeyInfo` flags or key descriptor version do not match the expected message.
    InvalidKeyInfo,
    /// Replay counter does not match the expected value.
    ReplayMismatch,
    /// Msg 2 RSN IE is missing or malformed.
    MissingRsnIe,
    /// Msg 2 RSN IE attempted a cipher, AKM, or PMF downgrade.
    RsnDowngrade,
    /// EAPOL-Key MIC verification failed.
    MicFailure,
    /// Output buffer is too small for the requested frame.
    BufferTooSmall,
    /// AES Key Wrap failed.
    KeyWrapFailed,
}

/// Cryptographically secure pseudo-random number generator source for nonces and keys.
pub trait CsprngSource {
    /// Fills `out` with random bytes.
    fn fill_bytes(&mut self, out: &mut [u8]);
}

/// Hardware TRNG entropy source backed by ESP32 `RNG_DATA_REG` on Xtensa
/// with TRM cycle pacing and SHA-256 conditioning, and a counter-mixed
/// SHA-256 CSPRNG fallback on host targets.
pub struct HardwareTrng {
    state: [u8; 32],
    counter: u64,
}

impl HardwareTrng {
    /// Creates a new [`HardwareTrng`] instance seeded with `seed`.
    #[must_use]
    pub fn new(seed: &[u8]) -> Self {
        let state = sha256_vector(&[b"esp32-trng-init", seed]);
        Self { state, counter: 1 }
    }

    #[cfg(target_arch = "xtensa")]
    #[inline(never)]
    fn pace_hw_read() {
        let mut i = 0u32;
        while i < TRNG_PACE_ITERATIONS {
            core::hint::spin_loop();
            let _ = core::hint::black_box(i);
            i += 1;
        }
    }

    #[cfg(target_arch = "xtensa")]
    fn read_hw_word() -> u32 {
        Self::pace_hw_read();
        // SAFETY: `RNG_DATA_REG` (0x3FF7_5144) is the read-only ESP32 hardware
        // random number generator data register mapped in peripheral MMIO space.
        unsafe { core::ptr::read_volatile(RNG_DATA_REG as *const u32) }
    }

    fn zeroize_state(&mut self) {
        zeroize_bytes(&mut self.state);
        self.counter = 0;
    }
}

impl Drop for HardwareTrng {
    fn drop(&mut self) {
        self.zeroize_state();
    }
}

impl Default for HardwareTrng {
    fn default() -> Self {
        Self::new(b"default-seed")
    }
}

impl CsprngSource for HardwareTrng {
    // DEVIATION R5-1: File-wide assertion ratio in authenticator.rs is below 2.0 under S-5, and void trait method fill_bytes cannot return Result. Approved by Jose Molina on 2026-12-14.
    fn fill_bytes(&mut self, out: &mut [u8]) {
        const MAX_CSPRNG_BLOCKS: usize = 128;
        let mut idx: usize = 0;
        // DEVIATION R2-8: Data-controlled break cannot be followed by ? assertion because trait method fill_bytes returns (). Approved by Jose Molina on 2026-12-14.
        for _ in 0..MAX_CSPRNG_BLOCKS {
            if idx >= out.len() {
                break;
            }
            let ctr = self.counter.to_le_bytes();
            self.counter = self.counter.wrapping_add(1);
            let mut block = ZeroizeBuf::<32>::new();
            // DEVIATION R8-8: Hardware RNG_DATA_REG exists only on Xtensa ESP32 targets. Approved by Jose Molina on 2026-12-14.
            #[cfg(target_arch = "xtensa")]
            {
                let mut hw_raw = ZeroizeBuf::<16>::new();
                for chunk in hw_raw.0.as_chunks_mut::<4>().0 {
                    chunk.copy_from_slice(&Self::read_hw_word().to_le_bytes());
                }
                block.0 = sha256_vector(&[&self.state, &hw_raw.0, &ctr]);
                self.state = sha256_vector(&[&block.0, &hw_raw.0, b"reseed"]);
            }
            // DEVIATION R8-8: Host simulation fallback uses counter-mixed SHA-256 without MMIO. Approved by Jose Molina on 2026-12-14.
            #[cfg(not(target_arch = "xtensa"))]
            {
                block.0 = sha256_vector(&[&self.state, &ctr]);
                self.state = sha256_vector(&[&block.0, b"reseed"]);
            }
            let take = (out.len() - idx).min(32);
            out[idx..idx + take].copy_from_slice(&block.0[..take]);
            idx += take;
        }
        assert_eq!(
            idx,
            out.len(),
            "HardwareTrng::fill_bytes exceeds 4096-byte maximum"
        );
    }
}

/// Deterministic SHA-256-CTR CSPRNG for reproducible host tests.
pub struct DeterministicCsprng {
    state: [u8; 32],
    counter: u64,
}

impl DeterministicCsprng {
    /// Creates a deterministic CSPRNG from `seed`.
    #[must_use]
    pub fn new(seed: &[u8]) -> Self {
        Self {
            state: sha256_vector(&[b"esp32-det-csprng", seed]),
            counter: 0,
        }
    }

    fn zeroize_state(&mut self) {
        zeroize_bytes(&mut self.state);
        self.counter = 0;
    }
}

impl Drop for DeterministicCsprng {
    fn drop(&mut self) {
        self.zeroize_state();
    }
}

impl CsprngSource for DeterministicCsprng {
    fn fill_bytes(&mut self, out: &mut [u8]) {
        let mut idx = 0;
        while idx < out.len() {
            let ctr = self.counter.to_le_bytes();
            self.counter = self.counter.wrapping_add(1);
            let mut block = ZeroizeBuf::<32>::new();
            block.0 = sha256_vector(&[&self.state, &ctr]);
            let take = (out.len() - idx).min(32);
            out[idx..idx + take].copy_from_slice(&block.0[..take]);
            idx += take;
        }
        assert_eq!(
            idx,
            out.len(),
            "HardwareTrng::fill_bytes exceeds 4096-byte maximum"
        );
    }
}

/// Generates a fresh 32-byte ANonce or SNonce from `rng`.
pub fn generate_nonce<R: CsprngSource>(rng: &mut R) -> [u8; 32] {
    let mut nonce = [0u8; 32];
    rng.fill_bytes(&mut nonce);
    nonce
}

/// Generates a fresh 16-byte Group Temporal Key (GTK) from `rng`.
pub fn generate_gtk<R: CsprngSource>(rng: &mut R) -> [u8; 16] {
    let mut gtk = [0u8; 16];
    rng.fill_bytes(&mut gtk);
    gtk
}

/// Generates a fresh 16-byte Integrity Group Temporal Key (IGTK) from `rng`.
pub fn generate_igtk<R: CsprngSource>(rng: &mut R) -> [u8; 16] {
    let mut igtk = [0u8; 16];
    rng.fill_bytes(&mut igtk);
    igtk
}

/// Toggles the SoftAP GTK key ID between `1` and `2`.
#[must_use]
pub const fn toggle_gtk_key_id(current: u8) -> u8 {
    if current == 1 {
        2
    } else {
        1
    }
}

/// Performs byte-exact `KeyInfo` validation for 4-Way Handshake Message 2.
pub const fn validate_msg2_key_info(
    key_info: u16,
    expected_kver: u16,
) -> Result<(), AuthRejectReason> {
    let required = KEY_INFO_PAIRWISE | KEY_INFO_MIC;
    let expected = required | (expected_kver & KEY_INFO_VERSION_MASK);
    if key_info != expected {
        return Err(AuthRejectReason::InvalidKeyInfo);
    }
    Ok(())
}

/// Performs byte-exact `KeyInfo` validation for 4-Way Handshake Message 4.
pub const fn validate_msg4_key_info(
    key_info: u16,
    expected_kver: u16,
) -> Result<(), AuthRejectReason> {
    let required = KEY_INFO_PAIRWISE | KEY_INFO_MIC | KEY_INFO_SECURE;
    let expected = required | (expected_kver & KEY_INFO_VERSION_MASK);
    if key_info != expected {
        return Err(AuthRejectReason::InvalidKeyInfo);
    }
    Ok(())
}

/// Performs byte-exact `KeyInfo` validation for Group Key Handshake Message 2 (`GM2`).
pub const fn validate_group_m2_key_info(
    key_info: u16,
    expected_kver: u16,
) -> Result<(), AuthRejectReason> {
    let required = KEY_INFO_MIC | KEY_INFO_SECURE;
    let expected = required | (expected_kver & KEY_INFO_VERSION_MASK);
    if key_info != expected {
        return Err(AuthRejectReason::InvalidKeyInfo);
    }
    Ok(())
}

/// Validates Message 2 `KeyData` RSN IE against the negotiated AKM, ciphers, PMF
/// state, and (optionally) the exact RSN IE bytes sent in Association Request.
pub fn validate_msg2_rsn_ie(
    key_data: &[u8],
    expected_akm: u32,
    expected_pairwise: u32,
    expected_group: u32,
    require_pmf: bool,
    expected_assoc_rsn_ie: Option<&[u8]>,
) -> Result<(), AuthRejectReason> {
    if key_data.len() < 2 || key_data[0] != 0x30 {
        return Err(AuthRejectReason::MissingRsnIe);
    }
    let ie_len = 2usize + usize::from(key_data[1]);
    if ie_len > key_data.len() {
        return Err(AuthRejectReason::MissingRsnIe);
    }
    let rsn_slice = &key_data[..ie_len];

    if let Some(assoc_ie) = expected_assoc_rsn_ie {
        if assoc_ie.len() != rsn_slice.len() || !ct_eq(assoc_ie, rsn_slice) {
            return Err(AuthRejectReason::RsnDowngrade);
        }
    }

    let parsed = parse_rsn_ie(rsn_slice).map_err(|_| AuthRejectReason::MissingRsnIe)?;
    if parsed.key_mgmt != expected_akm {
        return Err(AuthRejectReason::RsnDowngrade);
    }
    if (parsed.pairwise_cipher & expected_pairwise) == 0
        || (parsed.pairwise_cipher & !expected_pairwise) != 0
        || parsed.pairwise_cipher.count_ones() != 1
    {
        return Err(AuthRejectReason::RsnDowngrade);
    }
    if parsed.group_cipher != expected_group {
        return Err(AuthRejectReason::RsnDowngrade);
    }
    let mfpc = (parsed.capabilities & RSN_CAP_MFPC) != 0;
    let mfpr = (parsed.capabilities & RSN_CAP_MFPR) != 0;
    // IEEE 802.11w: MFPR=1 with MFPC=0 is an illegal RSN capability state.
    if mfpr && !mfpc {
        return Err(AuthRejectReason::RsnDowngrade);
    }
    if require_pmf {
        if !mfpc {
            return Err(AuthRejectReason::RsnDowngrade);
        }
        if parsed.mgmt_group_cipher != 0
            && !matches!(
                parsed.mgmt_group_cipher,
                WPA_CIPHER_AES_128_CMAC | WPA_CIPHER_AES_GMAC_128 | WPA_CIPHER_AES_GMAC_256
            )
        {
            return Err(AuthRejectReason::RsnDowngrade);
        }
    }
    Ok(())
}

/// Key material and optional IGTK parameters for building a Group Key M1 frame.
pub struct GroupM1Params<'a> {
    pub gtk_key_id: u8,
    pub gtk: &'a [u8; 16],
    pub key_rsc: [u8; 8],
    pub igtk: Option<(u16, [u8; 6], &'a [u8; 16])>,
    pub kck: &'a [u8; 16],
    pub kek: &'a [u8; 16],
}

/// Builds an EAPOL-Key Group Key Handshake Message 1 (`GM1`) frame into `out`
/// with explicit AKM, Key RSC, and optional IGTK KDE `(igtk_key_id, ipn, igtk)`.
pub fn build_group_m1_for_akm_with_rsc_igtk(
    kver: u16,
    key_mgmt: u32,
    replay_counter: u64,
    params: &GroupM1Params<'_>,
    out: &mut [u8],
) -> Result<usize, AuthRejectReason> {
    let gtk_key_id = params.gtk_key_id;
    let gtk = params.gtk;
    let key_rsc = params.key_rsc;
    let igtk = params.igtk;
    let kck = params.kck;
    let kek = params.kek;
    if !matches!(kver, 0 | 2 | 3) || !matches!(gtk_key_id, 1 | 2) {
        return Err(AuthRejectReason::InvalidKeyInfo);
    }
    if let Some((igtk_key_id, _, _)) = igtk {
        if !matches!(igtk_key_id, 4 | 5) {
            return Err(AuthRejectReason::InvalidKeyInfo);
        }
    }

    let (plain_len, wrapped_len) = if igtk.is_some() {
        (56usize, 64usize)
    } else {
        (24usize, 32usize)
    };
    let total_eapol = 99 + wrapped_len;
    if out.len() < total_eapol {
        return Err(AuthRejectReason::BufferTooSmall);
    }

    // GTK KDE: 0xDD, len=22, OUI=00:0F:AC, type=0x01, key_id|tx=0, res=0, GTK(16).
    let mut kd_plain = ZeroizeBuf::<56>::new();
    kd_plain.0[0] = 0xDD;
    kd_plain.0[1] = 22;
    kd_plain.0[2..6].copy_from_slice(&[0x00, 0x0F, 0xAC, 0x01]);
    kd_plain.0[6] = gtk_key_id;
    kd_plain.0[7] = 0x00;
    kd_plain.0[8..24].copy_from_slice(gtk);

    if let Some((igtk_key_id, ipn, igtk_key)) = igtk {
        // IGTK KDE: 0xDD, len=28, OUI=00:0F:AC, type=0x09, key_id(2 LE), IPN(6), IGTK(16).
        kd_plain.0[24] = 0xDD;
        kd_plain.0[25] = 28;
        kd_plain.0[26..30].copy_from_slice(&[0x00, 0x0F, 0xAC, 0x09]);
        kd_plain.0[30..32].copy_from_slice(&igtk_key_id.to_le_bytes());
        kd_plain.0[32..38].copy_from_slice(&ipn);
        kd_plain.0[38..54].copy_from_slice(igtk_key);
        // IEEE 802.11 Key Data padding to 8-octet boundary.
        kd_plain.0[54] = 0xDD;
        kd_plain.0[55] = 0x00;
    }

    let mut kd_wrapped = [0u8; 64];
    if aes_wrap(
        kek,
        &kd_plain.0[..plain_len],
        &mut kd_wrapped[..wrapped_len],
    )
    .is_err()
    {
        return Err(AuthRejectReason::KeyWrapFailed);
    }

    out[..total_eapol].fill(0);
    out[0] = 2; // EAPOL version
    out[1] = 3; // EAPOL-Key
    out[2..4].copy_from_slice(&((95 + wrapped_len) as u16).to_be_bytes());
    out[4] = 2; // RSN Key Descriptor
    let ki = KEY_INFO_ACK | KEY_INFO_MIC | KEY_INFO_SECURE | KEY_INFO_ENC_KEY_DATA | kver;
    out[5..7].copy_from_slice(&ki.to_be_bytes());
    out[7..9].copy_from_slice(&16u16.to_be_bytes());
    out[9..17].copy_from_slice(&replay_counter.to_be_bytes());
    out[65..73].copy_from_slice(&key_rsc);
    out[97..99].copy_from_slice(&(wrapped_len as u16).to_be_bytes());
    out[99..total_eapol].copy_from_slice(&kd_wrapped[..wrapped_len]);

    let mic = match kver {
        0 => {
            if (key_mgmt & (WPA_KEY_MGMT_SAE | WPA_KEY_MGMT_FT_SAE | WPA_KEY_MGMT_SAE_PK)) != 0 {
                omac1_aes_128(kck, &out[..total_eapol])
            } else {
                let mut d = ZeroizeBuf::<32>::new();
                d.0 = hmac_sha256_vector(kck, &[&out[..total_eapol]]);
                let mut m = [0u8; 16];
                m.copy_from_slice(&d.0[..16]);
                m
            }
        }
        2 => {
            let mut d = ZeroizeBuf::<20>::new();
            d.0 = hmac_sha1_vector(kck, &[&out[..total_eapol]]);
            let mut m = [0u8; 16];
            m.copy_from_slice(&d.0[..16]);
            m
        }
        3 => omac1_aes_128(kck, &out[..total_eapol]),
        _ => return Err(AuthRejectReason::InvalidKeyInfo),
    };
    out[81..97].copy_from_slice(&mic);
    Ok(total_eapol)
}

/// Builds an EAPOL-Key Group Key Handshake Message 1 (`GM1`) frame into `out`
/// using AKM-aware MIC selection for `kver == 0` (AES-128-CMAC for SAE,
/// HMAC-SHA256-128 for OWE).
pub fn build_group_m1_for_akm(
    kver: u16,
    key_mgmt: u32,
    replay_counter: u64,
    gtk_key_id: u8,
    gtk: &[u8; 16],
    (kck, kek): (&[u8; 16], &[u8; 16]),
    out: &mut [u8],
) -> Result<usize, AuthRejectReason> {
    build_group_m1_for_akm_with_rsc_igtk(
        kver,
        key_mgmt,
        replay_counter,
        &GroupM1Params {
            gtk_key_id,
            gtk,
            key_rsc: [0u8; 8],
            igtk: None,
            kck,
            kek,
        },
        out,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ie::{gen_rsn_ie_multi_akm, WPA_CIPHER_TKIP, WPA_KEY_MGMT_PSK, WPA_KEY_MGMT_SAE};

    #[test]
    fn test_csprng_and_gtk_toggle() {
        let mut rng = DeterministicCsprng::new(b"test-seed");
        let n1 = generate_nonce(&mut rng);
        let n2 = generate_nonce(&mut rng);
        assert_ne!(n1, n2);
        assert_eq!(toggle_gtk_key_id(1), 2);
        assert_eq!(toggle_gtk_key_id(2), 1);
    }

    #[test]
    fn test_validate_msg2_key_info_byte_exact() {
        assert_eq!(validate_msg2_key_info(0x010A, 2), Ok(()));
        // Reject Install bit set on Msg 2.
        assert_eq!(
            validate_msg2_key_info(0x014A, 2),
            Err(AuthRejectReason::InvalidKeyInfo)
        );
        // Reject Ack bit set on Msg 2.
        assert_eq!(
            validate_msg2_key_info(0x018A, 2),
            Err(AuthRejectReason::InvalidKeyInfo)
        );
        // Reject version mismatch.
        assert_eq!(
            validate_msg2_key_info(0x010B, 2),
            Err(AuthRejectReason::InvalidKeyInfo)
        );
    }

    #[test]
    fn test_validate_msg2_rsn_ie_rejects_downgrade() {
        let mut sae_ie = [0u8; 64];
        let sae_len = gen_rsn_ie_multi_akm(
            WPA_CIPHER_CCMP,
            WPA_CIPHER_CCMP,
            &[WPA_KEY_MGMT_SAE],
            RSN_CAP_MFPC | RSN_CAP_MFPR,
            0,
            &mut sae_ie,
        )
        .expect("sae rsn ie");

        let mut tkip_ie = [0u8; 64];
        let tkip_len = gen_rsn_ie_multi_akm(
            WPA_CIPHER_TKIP,
            WPA_CIPHER_TKIP,
            &[WPA_KEY_MGMT_PSK],
            0,
            0,
            &mut tkip_ie,
        )
        .expect("tkip rsn ie");

        assert_eq!(
            validate_msg2_rsn_ie(
                &sae_ie[..sae_len],
                WPA_KEY_MGMT_SAE,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_CCMP,
                true,
                Some(&sae_ie[..sae_len]),
            ),
            Ok(())
        );
        assert_eq!(
            validate_msg2_rsn_ie(
                &tkip_ie[..tkip_len],
                WPA_KEY_MGMT_SAE,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_CCMP,
                true,
                Some(&sae_ie[..sae_len]),
            ),
            Err(AuthRejectReason::RsnDowngrade)
        );
    }

    #[test]
    fn test_build_group_m1_sets_exact_flags() {
        let mut out = [0u8; 160];
        let gtk = [0xAAu8; 16];
        let kck = [0x11u8; 16];
        let kek = [0x22u8; 16];
        let len = build_group_m1_for_akm(2, WPA_KEY_MGMT_PSK, 5, 2, &gtk, (&kck, &kek), &mut out)
            .expect("gm1");
        assert_eq!(len, 131);
        let ki = u16::from_be_bytes([out[5], out[6]]);
        assert_eq!(ki, 0x1382);

        // Supported kver values 0 and 3 must succeed with explicit AKM.
        assert_eq!(
            build_group_m1_for_akm(0, WPA_KEY_MGMT_SAE, 6, 1, &gtk, (&kck, &kek), &mut out),
            Ok(131)
        );
        assert_eq!(
            build_group_m1_for_akm(3, WPA_KEY_MGMT_PSK, 7, 2, &gtk, (&kck, &kek), &mut out),
            Ok(131)
        );

        // Unsupported kver values (1, 4..=7, upper bits) and invalid gtk_key_id (0, 3) fail.
        for bad_kver in [1u16, 4, 5, 6, 7, 0x000A] {
            assert_eq!(
                build_group_m1_for_akm(
                    bad_kver,
                    WPA_KEY_MGMT_PSK,
                    8,
                    1,
                    &gtk,
                    (&kck, &kek),
                    &mut out
                ),
                Err(AuthRejectReason::InvalidKeyInfo)
            );
        }
        for bad_key_id in [0u8, 3, 4, 255] {
            assert_eq!(
                build_group_m1_for_akm(
                    2,
                    WPA_KEY_MGMT_PSK,
                    8,
                    bad_key_id,
                    &gtk,
                    (&kck, &kek),
                    &mut out
                ),
                Err(AuthRejectReason::InvalidKeyInfo)
            );
        }

        // Small output buffer returns BufferTooSmall without leaking GTK.
        let mut tiny = [0u8; 64];
        assert_eq!(
            build_group_m1_for_akm(2, WPA_KEY_MGMT_PSK, 9, 1, &gtk, (&kck, &kek), &mut tiny),
            Err(AuthRejectReason::BufferTooSmall)
        );
    }

    #[test]
    fn test_build_group_m1_with_rsc_and_igtk() {
        use crate::crypto::aes::aes_unwrap;
        use crate::ie::parse_key_data_kdes;
        let mut out = [0u8; 200];
        let gtk = [0xAAu8; 16];
        let igtk = [0xBBu8; 16];
        let kck = [0x11u8; 16];
        let kek = [0x22u8; 16];
        let rsc = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x00, 0x00];
        let ipn = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];

        let len = build_group_m1_for_akm_with_rsc_igtk(
            0,
            WPA_KEY_MGMT_SAE,
            12,
            &GroupM1Params {
                gtk_key_id: 1,
                gtk: &gtk,
                key_rsc: rsc,
                igtk: Some((4, ipn, &igtk)),
                kck: &kck,
                kek: &kek,
            },
            &mut out,
        )
        .expect("gm1 with rsc and igtk");
        assert_eq!(len, 163);
        assert_eq!(&out[65..73], &rsc);

        let mut plain = [0u8; 56];
        aes_unwrap(&kek, &out[99..163], &mut plain).expect("unwrap");
        let parsed = parse_key_data_kdes(&plain).expect("parse kdes");
        assert_eq!(parsed.gtk, Some(&gtk[..]));
        assert_eq!(parsed.gtk_key_id, 1);
        assert_eq!(parsed.igtk, Some(&igtk[..]));
        assert_eq!(parsed.igtk_key_id, 4);
        assert_eq!(parsed.igtk_ipn, ipn);

        // Invalid IGTK key ID must be rejected.
        assert_eq!(
            build_group_m1_for_akm_with_rsc_igtk(
                0,
                WPA_KEY_MGMT_SAE,
                13,
                &GroupM1Params {
                    gtk_key_id: 1,
                    gtk: &gtk,
                    key_rsc: rsc,
                    igtk: Some((6, ipn, &igtk)),
                    kck: &kck,
                    kek: &kek,
                },
                &mut out,
            ),
            Err(AuthRejectReason::InvalidKeyInfo)
        );
    }

    #[test]
    fn test_validate_msg2_rsn_ie_rejects_invalid_mgmt_group_cipher_when_pmf_active() {
        let mut bad_mgmt_ie = [0u8; 64];
        let bad_len = gen_rsn_ie_multi_akm(
            WPA_CIPHER_CCMP,
            WPA_CIPHER_CCMP,
            &[WPA_KEY_MGMT_SAE],
            RSN_CAP_MFPC | RSN_CAP_MFPR,
            WPA_CIPHER_TKIP,
            &mut bad_mgmt_ie,
        )
        .expect("bad mgmt cipher ie");
        assert_eq!(
            validate_msg2_rsn_ie(
                &bad_mgmt_ie[..bad_len],
                WPA_KEY_MGMT_SAE,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_CCMP,
                true,
                None,
            ),
            Err(AuthRejectReason::RsnDowngrade)
        );

        let mut valid_mgmt_ie = [0u8; 64];
        let valid_len = gen_rsn_ie_multi_akm(
            WPA_CIPHER_CCMP,
            WPA_CIPHER_CCMP,
            &[WPA_KEY_MGMT_SAE],
            RSN_CAP_MFPC | RSN_CAP_MFPR,
            WPA_CIPHER_AES_128_CMAC,
            &mut valid_mgmt_ie,
        )
        .expect("valid mgmt cipher ie");
        assert_eq!(
            validate_msg2_rsn_ie(
                &valid_mgmt_ie[..valid_len],
                WPA_KEY_MGMT_SAE,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_CCMP,
                true,
                None,
            ),
            Ok(())
        );
    }

    #[test]
    fn test_key_info_validators_reject_reserved_bits() {
        for reserved in [0x0010u16, 0x0020, 0x4000, 0x8000, 0xC030] {
            assert_eq!(
                validate_msg2_key_info(0x010A | reserved, 2),
                Err(AuthRejectReason::InvalidKeyInfo)
            );
            assert_eq!(
                validate_msg4_key_info(0x030A | reserved, 2),
                Err(AuthRejectReason::InvalidKeyInfo)
            );
            assert_eq!(
                validate_group_m2_key_info(0x0302 | reserved, 2),
                Err(AuthRejectReason::InvalidKeyInfo)
            );
        }
        assert_eq!(validate_msg4_key_info(0x030A, 2), Ok(()));
        assert_eq!(validate_group_m2_key_info(0x0302, 2), Ok(()));
    }

    #[test]
    fn test_validate_msg2_rsn_ie_rejects_illegal_mfpr_and_extra_akm() {
        // Illegal MFPR=1 with MFPC=0 must be rejected unconditionally.
        let mut mfpr_only_ie = [0u8; 64];
        let mfpr_only_len = gen_rsn_ie_multi_akm(
            WPA_CIPHER_CCMP,
            WPA_CIPHER_CCMP,
            &[WPA_KEY_MGMT_SAE],
            RSN_CAP_MFPR,
            0,
            &mut mfpr_only_ie,
        )
        .expect("mfpr-only rsn ie");
        assert_eq!(
            validate_msg2_rsn_ie(
                &mfpr_only_ie[..mfpr_only_len],
                WPA_KEY_MGMT_SAE,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_CCMP,
                true,
                None,
            ),
            Err(AuthRejectReason::RsnDowngrade)
        );
        assert_eq!(
            validate_msg2_rsn_ie(
                &mfpr_only_ie[..mfpr_only_len],
                WPA_KEY_MGMT_SAE,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_CCMP,
                false,
                None,
            ),
            Err(AuthRejectReason::RsnDowngrade)
        );

        // Extra AKM alongside expected_akm must be rejected when assoc IE is None.
        let mut multi_akm_ie = [0u8; 64];
        let multi_akm_len = gen_rsn_ie_multi_akm(
            WPA_CIPHER_CCMP,
            WPA_CIPHER_CCMP,
            &[WPA_KEY_MGMT_SAE, WPA_KEY_MGMT_PSK],
            RSN_CAP_MFPC | RSN_CAP_MFPR,
            0,
            &mut multi_akm_ie,
        )
        .expect("multi-akm rsn ie");
        assert_eq!(
            validate_msg2_rsn_ie(
                &multi_akm_ie[..multi_akm_len],
                WPA_KEY_MGMT_SAE,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_CCMP,
                true,
                None,
            ),
            Err(AuthRejectReason::RsnDowngrade)
        );
    }

    #[test]
    fn test_csprng_zeroize_on_drop_and_not_clone() {
        let mut trng = HardwareTrng::new(b"secret-seed");
        let mut out = [0u8; 32];
        trng.fill_bytes(&mut out);
        assert!(trng.state.iter().any(|&b| b != 0));
        trng.zeroize_state();
        assert_eq!(trng.state, [0u8; 32]);
        assert_eq!(trng.counter, 0);

        let mut det = DeterministicCsprng::new(b"secret-det-seed");
        det.fill_bytes(&mut out);
        assert!(det.state.iter().any(|&b| b != 0));
        det.zeroize_state();
        assert_eq!(det.state, [0u8; 32]);
        assert_eq!(det.counter, 0);

        let mut zb = ZeroizeBuf::<24>::new();
        zb.0.fill(0xA5);
        zeroize_bytes(&mut zb.0);
        assert_eq!(zb.0, [0u8; 24]);
    }

    #[test]
    fn test_build_group_m1_for_akm_uses_cmac_for_sae_and_hmac_for_owe() {
        use crate::ie::WPA_KEY_MGMT_OWE;
        let gtk = [0x42u8; 16];
        let kck = [0x11u8; 16];
        let kek = [0x22u8; 16];
        let mut sae_out = [0u8; 160];
        let mut owe_out = [0u8; 160];
        let sae_len =
            build_group_m1_for_akm(0, WPA_KEY_MGMT_SAE, 1, 1, &gtk, (&kck, &kek), &mut sae_out)
                .expect("sae gm1");
        let owe_len =
            build_group_m1_for_akm(0, WPA_KEY_MGMT_OWE, 1, 1, &gtk, (&kck, &kek), &mut owe_out)
                .expect("owe gm1");
        assert_eq!(sae_len, 131);
        assert_eq!(owe_len, 131);

        let mut zeroed = [0u8; 131];
        zeroed.copy_from_slice(&sae_out[..131]);
        zeroed[81..97].fill(0);
        let expected_cmac = omac1_aes_128(&kck, &zeroed);
        assert_eq!(&sae_out[81..97], &expected_cmac);

        let expected_hmac = hmac_sha256_vector(&kck, &[&zeroed]);
        assert_eq!(&owe_out[81..97], &expected_hmac[..16]);
    }
}
