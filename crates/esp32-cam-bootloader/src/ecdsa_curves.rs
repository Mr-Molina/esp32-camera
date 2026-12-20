//! Pure-Rust `#![no_std]` NIST P-192 and P-384 ECDSA verifiers.
//!
//! Complements [`crate::secure_boot::SoftwareEcdsaP256`] with fixed-limb
//! Montgomery arithmetic and constant loop bounds.

pub use crate::hw_crypto::EcdsaCurve;
use crate::secure_boot::SecureBootError;
use crate::soc::ensure;

type Fe<const W: usize> = [u32; W];

#[derive(Clone, Copy)]
struct CurveParams<const W: usize> {
    p: Fe<W>,
    n: Fe<W>,
    b: Fe<W>,
    gx: Fe<W>,
    gy: Fe<W>,
}

#[derive(Clone, Copy)]
struct JacPoint<const W: usize> {
    x: Fe<W>,
    y: Fe<W>,
    z: Fe<W>,
}

const fn mont_m_dash(m0: u32) -> u32 {
    let mut inv = 1u32;
    let mut i = 0;
    while i < 5 {
        inv = inv.wrapping_mul(2u32.wrapping_sub(m0.wrapping_mul(inv)));
        i += 1;
    }
    inv.wrapping_neg()
}

fn fe_is_zero<const W: usize>(a: &Fe<W>) -> bool {
    let _ = ensure(W >= 6, ());
    let _ = ensure(W <= 12, ());
    a.iter().fold(0u32, |acc, &x| acc | x) == 0
}

fn fe_gte<const W: usize>(a: &Fe<W>, b: &Fe<W>) -> bool {
    let _ = ensure(W >= 6, ());
    let _ = ensure(W <= 12, ());
    for rev in 0..W {
        let idx = W - 1 - rev;
        let av = a.get(idx).copied().unwrap_or(0);
        let bv = b.get(idx).copied().unwrap_or(0);
        if av != bv {
            return av > bv;
        }
    }
    true
}

#[inline]
const fn low_u32(val: u64) -> u32 {
    let [b0, b1, b2, b3, ..] = val.to_le_bytes();
    u32::from_le_bytes([b0, b1, b2, b3])
}

fn fe_add_raw<const W: usize>(a: &Fe<W>, b: &Fe<W>) -> (Fe<W>, u32) {
    let _ = ensure(W >= 6, ());
    let _ = ensure(W <= 12, ());
    let mut out = [0u32; W];
    let mut carry = 0u64;
    for idx in 0..W {
        let av = u64::from(a.get(idx).copied().unwrap_or(0));
        let bv = u64::from(b.get(idx).copied().unwrap_or(0));
        let sum = av + bv + carry;
        if let Some(slot) = out.get_mut(idx) {
            *slot = low_u32(sum);
        }
        carry = sum >> 32;
    }
    (out, low_u32(carry))
}

fn fe_sub_raw<const W: usize>(a: &Fe<W>, b: &Fe<W>) -> (Fe<W>, u32) {
    let _ = ensure(W >= 6, ());
    let _ = ensure(W <= 12, ());
    let mut out = [0u32; W];
    let mut borrow = 0u64;
    for idx in 0..W {
        let av = u64::from(a.get(idx).copied().unwrap_or(0));
        let bv = u64::from(b.get(idx).copied().unwrap_or(0)) + borrow;
        if av >= bv {
            if let Some(slot) = out.get_mut(idx) {
                *slot = low_u32(av - bv);
            }
            borrow = 0;
        } else {
            if let Some(slot) = out.get_mut(idx) {
                *slot = low_u32((1u64 << 32) + av - bv);
            }
            borrow = 1;
        }
    }
    (out, low_u32(borrow))
}

fn fe_add_mod<const W: usize>(a: &Fe<W>, b: &Fe<W>, m: &Fe<W>) -> Fe<W> {
    let _ = ensure(W >= 6, ());
    let _ = ensure(W <= 12, ());
    let (sum, carry) = fe_add_raw(a, b);
    if carry != 0 || fe_gte(&sum, m) {
        fe_sub_raw(&sum, m).0
    } else {
        sum
    }
}

fn fe_sub_mod<const W: usize>(a: &Fe<W>, b: &Fe<W>, m: &Fe<W>) -> Fe<W> {
    let _ = ensure(W >= 6, ());
    let _ = ensure(W <= 12, ());
    let (diff, borrow) = fe_sub_raw(a, b);
    if borrow != 0 {
        fe_add_raw(&diff, m).0
    } else {
        diff
    }
}

fn mont_mul<const W: usize>(left: &Fe<W>, right: &Fe<W>, modulus: &Fe<W>, m_dash: u32) -> Fe<W> {
    let _ = ensure(W >= 6, ());
    let _ = ensure(W <= 12, ());
    let mut acc = [0u32; W];
    let mut top = 0u64;
    for outer in 0..W {
        let left_limb = u64::from(left.get(outer).copied().unwrap_or(0));
        let mut carry = 0u64;
        for inner in 0..W {
            let right_limb = u64::from(right.get(inner).copied().unwrap_or(0));
            let acc_limb = u64::from(acc.get(inner).copied().unwrap_or(0));
            let prod = left_limb * right_limb + acc_limb + carry;
            if let Some(slot) = acc.get_mut(inner) {
                *slot = low_u32(prod);
            }
            carry = prod >> 32;
        }
        let sum_top = top + carry;
        let acc_next = sum_top & 0xFFFF_FFFF;
        let top_hi = sum_top >> 32;

        let factor = u64::from((acc.first().copied().unwrap_or(0)).wrapping_mul(m_dash));
        let mut mod_carry = (u64::from(acc.first().copied().unwrap_or(0))
            + factor * u64::from(modulus.first().copied().unwrap_or(0)))
            >> 32;
        for inner in 1..W {
            let mod_limb = u64::from(modulus.get(inner).copied().unwrap_or(0));
            let acc_limb = u64::from(acc.get(inner).copied().unwrap_or(0));
            let prod = acc_limb + factor * mod_limb + mod_carry;
            if let Some(slot) = acc.get_mut(inner - 1) {
                *slot = low_u32(prod);
            }
            mod_carry = prod >> 32;
        }
        let last_limb = acc_next + mod_carry;
        if let Some(slot) = acc.get_mut(W - 1) {
            *slot = low_u32(last_limb);
        }
        top = top_hi + (last_limb >> 32);
    }
    if top != 0 || fe_gte(&acc, modulus) {
        fe_sub_raw(&acc, modulus).0
    } else {
        acc
    }
}

fn mont_r2<const W: usize>(m: &Fe<W>) -> Fe<W> {
    let _ = ensure(W >= 6, ());
    let _ = ensure((m.first().copied().unwrap_or(0) & 1) == 1, ());
    let mut cur = [0u32; W];
    if let Some(slot) = cur.get_mut(0) {
        *slot = 1;
    }
    for _ in 0..2 {
        for _ in 0..(W * 32) {
            cur = fe_add_mod(&cur, &cur, m);
        }
    }
    cur
}

fn fe_pow_mod<const W: usize>(
    base_mont: &Fe<W>,
    exp: &Fe<W>,
    one_mont: &Fe<W>,
    m: &Fe<W>,
    m_dash: u32,
) -> Fe<W> {
    let _ = ensure(W >= 6, ());
    let _ = ensure(W <= 12, ());
    let mut res = *one_mont;
    let mut cur = *base_mont;
    for limb_idx in 0..W {
        let limb = exp.get(limb_idx).copied().unwrap_or(0);
        for bit in 0..32 {
            if ((limb >> bit) & 1) != 0 {
                res = mont_mul(&res, &cur, m, m_dash);
            }
            cur = mont_mul(&cur, &cur, m, m_dash);
        }
    }
    res
}

fn fe_inv_mont<const W: usize>(a_mont: &Fe<W>, one_mont: &Fe<W>, m: &Fe<W>, m_dash: u32) -> Fe<W> {
    let _ = ensure(W >= 6, ());
    let _ = ensure((m.first().copied().unwrap_or(0) & 1) == 1, ());
    let mut two = [0u32; W];
    if let Some(slot) = two.get_mut(0) {
        *slot = 2;
    }
    let exp = fe_sub_raw(m, &two).0;
    fe_pow_mod(a_mont, &exp, one_mont, m, m_dash)
}

fn fe_from_be_bytes<const W: usize>(bytes: &[u8]) -> Result<Fe<W>, SecureBootError> {
    ensure(bytes.len() <= W * 4, SecureBootError::SignatureInvalid)?;
    let mut out = [0u32; W];
    let mut padded = [0u8; 48];
    let total = W * 4;
    ensure(total <= 48, SecureBootError::SignatureInvalid)?;
    let start = total - bytes.len();
    let dst = padded
        .get_mut(start..total)
        .ok_or(SecureBootError::SignatureInvalid)?;
    dst.copy_from_slice(bytes);
    for limb_idx in 0..W {
        let be_off = (W - 1 - limb_idx) * 4;
        let chunk = padded
            .get(be_off..be_off + 4)
            .ok_or(SecureBootError::SignatureInvalid)?;
        let slot = out
            .get_mut(limb_idx)
            .ok_or(SecureBootError::SignatureInvalid)?;
        *slot = u32::from_be_bytes([
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
            chunk.get(3).copied().unwrap_or(0),
        ]);
    }
    Ok(out)
}

fn jac_double<const W: usize>(pt: &JacPoint<W>, p: &Fe<W>, pd: u32) -> JacPoint<W> {
    let _ = ensure(W >= 6, ());
    let _ = ensure(W <= 12, ());
    if fe_is_zero(&pt.z) {
        return *pt;
    }
    let delta = mont_mul(&pt.z, &pt.z, p, pd);
    let gamma = mont_mul(&pt.y, &pt.y, p, pd);
    let beta = mont_mul(&pt.x, &gamma, p, pd);
    let x_minus_d = fe_sub_mod(&pt.x, &delta, p);
    let x_plus_d = fe_add_mod(&pt.x, &delta, p);
    let prod = mont_mul(&x_minus_d, &x_plus_d, p, pd);
    let alpha = fe_add_mod(&fe_add_mod(&prod, &prod, p), &prod, p);

    let beta2 = fe_add_mod(&beta, &beta, p);
    let beta4 = fe_add_mod(&beta2, &beta2, p);
    let beta8 = fe_add_mod(&beta4, &beta4, p);
    let alpha_sq = mont_mul(&alpha, &alpha, p, pd);
    let x3 = fe_sub_mod(&alpha_sq, &beta8, p);

    let y_plus_z = fe_add_mod(&pt.y, &pt.z, p);
    let yz_sq = mont_mul(&y_plus_z, &y_plus_z, p, pd);
    let z3 = fe_sub_mod(&fe_sub_mod(&yz_sq, &gamma, p), &delta, p);

    let gamma_sq = mont_mul(&gamma, &gamma, p, pd);
    let g2 = fe_add_mod(&gamma_sq, &gamma_sq, p);
    let g4 = fe_add_mod(&g2, &g2, p);
    let g8 = fe_add_mod(&g4, &g4, p);
    let y3 = fe_sub_mod(
        &mont_mul(&alpha, &fe_sub_mod(&beta4, &x3, p), p, pd),
        &g8,
        p,
    );
    JacPoint {
        x: x3,
        y: y3,
        z: z3,
    }
}

fn jac_add<const W: usize>(
    p1: &JacPoint<W>,
    p2: &JacPoint<W>,
    prime: &Fe<W>,
    pd: u32,
) -> JacPoint<W> {
    if fe_is_zero(&p1.z) {
        return *p2;
    }
    if fe_is_zero(&p2.z) {
        return *p1;
    }
    let z1z1 = mont_mul(&p1.z, &p1.z, prime, pd);
    let z2z2 = mont_mul(&p2.z, &p2.z, prime, pd);
    let u1 = mont_mul(&p1.x, &z2z2, prime, pd);
    let u2 = mont_mul(&p2.x, &z1z1, prime, pd);
    let s1 = mont_mul(&p1.y, &mont_mul(&p2.z, &z2z2, prime, pd), prime, pd);
    let s2 = mont_mul(&p2.y, &mont_mul(&p1.z, &z1z1, prime, pd), prime, pd);
    if u1 == u2 {
        return if s1 == s2 {
            jac_double(p1, prime, pd)
        } else {
            JacPoint {
                x: [0u32; W],
                y: [0u32; W],
                z: [0u32; W],
            }
        };
    }
    let delta_u = fe_sub_mod(&u2, &u1, prime);
    let double_du = fe_add_mod(&delta_u, &delta_u, prime);
    let quad_du = mont_mul(&double_du, &double_du, prime, pd);
    let cube_du = mont_mul(&delta_u, &quad_du, prime, pd);
    let s_diff = fe_sub_mod(&s2, &s1, prime);
    let slope = fe_add_mod(&s_diff, &s_diff, prime);
    let u1_quad = mont_mul(&u1, &quad_du, prime, pd);
    let two_u1_quad = fe_add_mod(&u1_quad, &u1_quad, prime);
    let slope_sq = mont_mul(&slope, &slope, prime, pd);
    let x3 = fe_sub_mod(&fe_sub_mod(&slope_sq, &cube_du, prime), &two_u1_quad, prime);
    let s1_cube = mont_mul(&s1, &cube_du, prime, pd);
    let y_term = mont_mul(&slope, &fe_sub_mod(&u1_quad, &x3, prime), prime, pd);
    let y3 = fe_sub_mod(&y_term, &fe_add_mod(&s1_cube, &s1_cube, prime), prime);
    let z_sum = fe_add_mod(&p1.z, &p2.z, prime);
    let z_sq = mont_mul(&z_sum, &z_sum, prime, pd);
    let z_mid = fe_sub_mod(&fe_sub_mod(&z_sq, &z1z1, prime), &z2z2, prime);
    let z3 = mont_mul(&z_mid, &delta_u, prime, pd);
    JacPoint {
        x: x3,
        y: y3,
        z: z3,
    }
}

fn check_on_curve<const W: usize>(
    x_mont: &Fe<W>,
    y_mont: &Fe<W>,
    three_m: &Fe<W>,
    b_m: &Fe<W>,
    p: &Fe<W>,
    pd: u32,
) -> Result<(), SecureBootError> {
    ensure(!fe_is_zero(p), SecureBootError::SignatureInvalid)?;
    ensure(
        !fe_is_zero(x_mont) || !fe_is_zero(y_mont),
        SecureBootError::SignatureInvalid,
    )?;
    let lhs = mont_mul(y_mont, y_mont, p, pd);
    let x2 = mont_mul(x_mont, x_mont, p, pd);
    let x3 = mont_mul(&x2, x_mont, p, pd);
    let ax = mont_mul(three_m, x_mont, p, pd);
    let rhs = fe_add_mod(&fe_sub_mod(&x3, &ax, p), b_m, p);
    ensure(lhs == rhs, SecureBootError::SignatureInvalid)?;
    Ok(())
}

fn shamir_mul<const W: usize>(
    g: &JacPoint<W>,
    q: &JacPoint<W>,
    u1: &Fe<W>,
    u2: &Fe<W>,
    p: &Fe<W>,
    pd: u32,
) -> JacPoint<W> {
    let _ = ensure(W >= 6, ());
    let _ = ensure(W <= 12, ());
    let g_plus_q = jac_add(g, q, p, pd);
    let mut acc = JacPoint {
        x: [0u32; W],
        y: [0u32; W],
        z: [0u32; W],
    };
    for rev in 0..(W * 32) {
        let bit_idx = (W * 32) - 1 - rev;
        let limb = bit_idx / 32;
        let bit = bit_idx % 32;
        acc = jac_double(&acc, p, pd);
        let b1 = (u1.get(limb).copied().unwrap_or(0) >> bit) & 1;
        let b2 = (u2.get(limb).copied().unwrap_or(0) >> bit) & 1;
        match (b1, b2) {
            (1, 0) => acc = jac_add(&acc, g, p, pd),
            (0, 1) => acc = jac_add(&acc, q, p, pd),
            (1, 1) => acc = jac_add(&acc, &g_plus_q, p, pd),
            _ => {}
        }
    }
    acc
}

struct EcdsaInputs<const W: usize> {
    qx: Fe<W>,
    qy: Fe<W>,
    r: Fe<W>,
    s: Fe<W>,
}

fn parse_ecdsa_inputs<const W: usize>(
    curve: &CurveParams<W>,
    pubkey_xy: (&[u8], &[u8]),
    sig_rs: (&[u8], &[u8]),
) -> Result<EcdsaInputs<W>, SecureBootError> {
    ensure(W >= 6 && W <= 12, SecureBootError::SignatureInvalid)?;
    let qx = fe_from_be_bytes::<W>(pubkey_xy.0)?;
    let qy = fe_from_be_bytes::<W>(pubkey_xy.1)?;
    ensure(
        !fe_gte(&qx, &curve.p) && !fe_gte(&qy, &curve.p),
        SecureBootError::SignatureInvalid,
    )?;
    let r = fe_from_be_bytes::<W>(sig_rs.0)?;
    let s = fe_from_be_bytes::<W>(sig_rs.1)?;
    ensure(
        !fe_is_zero(&r) && !fe_gte(&r, &curve.n),
        SecureBootError::SignatureInvalid,
    )?;
    ensure(
        !fe_is_zero(&s) && !fe_gte(&s, &curve.n),
        SecureBootError::SignatureInvalid,
    )?;
    Ok(EcdsaInputs { qx, qy, r, s })
}

fn compute_ecdsa_scalars<const W: usize>(
    n: &Fe<W>,
    r: &Fe<W>,
    s: &Fe<W>,
    digest: &[u8],
    one: &Fe<W>,
) -> Result<(Fe<W>, Fe<W>), SecureBootError> {
    ensure(!fe_is_zero(n), SecureBootError::SignatureInvalid)?;
    ensure(!fe_is_zero(s), SecureBootError::SignatureInvalid)?;
    let nd = mont_m_dash(n.first().copied().unwrap_or(1));
    let r2_n = mont_r2(n);
    let one_n = mont_mul(one, &r2_n, n, nd);
    let z_len = core::cmp::min(digest.len(), W * 4);
    let z_slice = digest
        .get(..z_len)
        .ok_or(SecureBootError::SignatureInvalid)?;
    let mut z = fe_from_be_bytes::<W>(z_slice)?;
    if fe_gte(&z, n) {
        z = fe_sub_raw(&z, n).0;
    }
    let s_m = mont_mul(s, &r2_n, n, nd);
    let w_m = fe_inv_mont(&s_m, &one_n, n, nd);
    let z_m = mont_mul(&z, &r2_n, n, nd);
    let r_m = mont_mul(r, &r2_n, n, nd);
    let u1 = mont_mul(&mont_mul(&z_m, &w_m, n, nd), one, n, nd);
    let u2 = mont_mul(&mont_mul(&r_m, &w_m, n, nd), one, n, nd);
    ensure(!fe_is_zero(&w_m), SecureBootError::SignatureInvalid)?;
    Ok((u1, u2))
}

fn verify_ecdsa_generic<const W: usize>(
    curve: &CurveParams<W>,
    pubkey_xy: (&[u8], &[u8]),
    digest: &[u8],
    sig_rs: (&[u8], &[u8]),
) -> Result<(), SecureBootError> {
    let inputs = parse_ecdsa_inputs::<W>(curve, pubkey_xy, sig_rs)?;
    ensure(!fe_is_zero(&curve.p), SecureBootError::SignatureInvalid)?;
    let pd = mont_m_dash(curve.p.first().copied().unwrap_or(1));
    let r2_p = mont_r2(&curve.p);
    let mut one = [0u32; W];
    if let Some(slot) = one.get_mut(0) {
        *slot = 1;
    }
    let one_p = mont_mul(&one, &r2_p, &curve.p, pd);
    let mut three = [0u32; W];
    if let Some(slot) = three.get_mut(0) {
        *slot = 3;
    }
    let three_p = mont_mul(&three, &r2_p, &curve.p, pd);
    let x_mont = mont_mul(&inputs.qx, &r2_p, &curve.p, pd);
    let y_mont = mont_mul(&inputs.qy, &r2_p, &curve.p, pd);
    let b_m = mont_mul(&curve.b, &r2_p, &curve.p, pd);
    check_on_curve(&x_mont, &y_mont, &three_p, &b_m, &curve.p, pd)?;

    let (u1, u2) = compute_ecdsa_scalars(&curve.n, &inputs.r, &inputs.s, digest, &one)?;
    let g_pt = JacPoint {
        x: mont_mul(&curve.gx, &r2_p, &curve.p, pd),
        y: mont_mul(&curve.gy, &r2_p, &curve.p, pd),
        z: one_p,
    };
    let q_pt = JacPoint {
        x: x_mont,
        y: y_mont,
        z: one_p,
    };
    let res = shamir_mul(&g_pt, &q_pt, &u1, &u2, &curve.p, pd);
    ensure(!fe_is_zero(&res.z), SecureBootError::SignatureInvalid)?;
    let z_inv = fe_inv_mont(&res.z, &one_p, &curve.p, pd);
    let z_inv2 = mont_mul(&z_inv, &z_inv, &curve.p, pd);
    let rx_m = mont_mul(&res.x, &z_inv2, &curve.p, pd);
    let mut rx = mont_mul(&rx_m, &one, &curve.p, pd);
    if fe_gte(&rx, &curve.n) {
        rx = fe_sub_raw(&rx, &curve.n).0;
    }
    ensure(rx == inputs.r, SecureBootError::SignatureInvalid)?;
    Ok(())
}

/// Pure-Rust NIST P-192 (`secp192r1`) ECDSA verifier (`6` x `32`-bit limbs).
///
/// # Security Notice
///
/// NIST P-192 provides ~96-bit security strength and is disallowed for new
/// signature generation under NIST SP 800-131A Rev. 2 and FIPS 186-5 (legacy
/// verification only). This type is retained solely for legacy ESP-IDF
/// hardware ECDSA parity on ESP32-C2/C6/H2; prefer NIST P-256
/// ([`crate::secure_boot::SoftwareEcdsaP256`]) or NIST P-384
/// ([`SoftwareEcdsaP384`]) for new secure boot deployments.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SoftwareEcdsaP192;

impl SoftwareEcdsaP192 {
    /// Verifies a NIST P-192 ECDSA signature `(r, s)` over `digest` (`32` B).
    ///
    /// Expects big-endian byte order for `pubkey` (`Qx[24] || Qy[24]`),
    /// `digest` (big-endian SHA-256 truncated to its leftmost `24` bytes per
    /// FIPS 186-4 / RFC 6979), and `sig` (`r[24] || s[24]`).
    ///
    /// # Security Notice
    ///
    /// NIST P-192 is retained only for legacy ESP-IDF hardware parity
    /// (NIST SP 800-131A Rev. 2 / FIPS 186-5 legacy verification). Prefer
    /// NIST P-256 or P-384 for new secure boot deployments.
    ///
    /// # Errors
    ///
    /// Returns [`SecureBootError::SignatureInvalid`] on non-canonical inputs,
    /// off-curve public keys, or invalid signatures.
    pub fn verify_p192(
        &self,
        pubkey: &[u8; 48],
        digest: &[u8; 32],
        sig: &[u8; 48],
    ) -> Result<(), SecureBootError> {
        const P192_PARAMS: CurveParams<6> = CurveParams {
            p: [
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFE,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
            ],
            n: [
                0xB4D2_2831,
                0x146B_C9B1,
                0x99DE_F836,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
            ],
            b: [
                0xC146_B9B1,
                0xFEB8_DEEC,
                0x7224_3049,
                0x0FA7_E9AB,
                0xE59C_80E7,
                0x6421_0519,
            ],
            gx: [
                0x82FF_1012,
                0xF4FF_0AFD,
                0x43A1_8800,
                0x7CBF_20EB,
                0xB030_90F6,
                0x188D_A80E,
            ],
            gy: [
                0x1E79_4811,
                0x73F9_77A1,
                0x6B24_CDD5,
                0x6310_11ED,
                0xFFC8_DA78,
                0x0719_2B95,
            ],
        };
        ensure(pubkey.len() == 48, SecureBootError::SignatureInvalid)?;
        ensure(digest.len() == 32, SecureBootError::SignatureInvalid)?;
        ensure(sig.len() == 48, SecureBootError::SignatureInvalid)?;
        let qx = pubkey.get(..24).ok_or(SecureBootError::SignatureInvalid)?;
        let qy = pubkey
            .get(24..48)
            .ok_or(SecureBootError::SignatureInvalid)?;
        let r = sig.get(..24).ok_or(SecureBootError::SignatureInvalid)?;
        let s = sig.get(24..48).ok_or(SecureBootError::SignatureInvalid)?;
        verify_ecdsa_generic::<6>(&P192_PARAMS, (qx, qy), digest, (r, s))
    }
}

/// Pure-Rust NIST P-384 (`secp384r1`) ECDSA verifier (`12` x `32`-bit limbs).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SoftwareEcdsaP384;

impl SoftwareEcdsaP384 {
    /// Verifies a NIST P-384 ECDSA signature `(r, s)` over `digest` (`48` B).
    ///
    /// Expects big-endian byte order for `pubkey` (`Qx[48] || Qy[48]`),
    /// `digest` (big-endian SHA-384), and `sig` (`r[48] || s[48]`).
    ///
    /// # Errors
    ///
    /// Returns [`SecureBootError::SignatureInvalid`] on non-canonical inputs,
    /// off-curve public keys, or invalid signatures.
    pub fn verify_p384(
        &self,
        pubkey: &[u8; 96],
        digest: &[u8; 48],
        sig: &[u8; 96],
    ) -> Result<(), SecureBootError> {
        const P384_PARAMS: CurveParams<12> = CurveParams {
            p: [
                0xFFFF_FFFF,
                0x0000_0000,
                0x0000_0000,
                0xFFFF_FFFF,
                0xFFFF_FFFE,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
            ],
            n: [
                0xCCC5_2973,
                0xECEC_196A,
                0x48B0_A77A,
                0x581A_0DB2,
                0xF437_2DDF,
                0xC763_4D81,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
            ],
            b: [
                0xD3EC_2AEF,
                0x2A85_C8ED,
                0x8A2E_D19D,
                0xC656_398D,
                0x5013_875A,
                0x0314_088F,
                0xFE81_4112,
                0x181D_9C6E,
                0xE3F8_2D19,
                0x988E_056B,
                0xE23E_E7E4,
                0xB331_2FA7,
            ],
            gx: [
                0x7276_0AB7,
                0x3A54_5E38,
                0xBF55_296C,
                0x5502_F25D,
                0x8254_2A38,
                0x59F7_41E0,
                0x8BA7_9B98,
                0x6E1D_3B62,
                0xF320_AD74,
                0x8EB1_C71E,
                0xBE8B_0537,
                0xAA87_CA22,
            ],
            gy: [
                0x90EA_0E5F,
                0x7A43_1D7C,
                0x1D7E_819D,
                0x0A60_B1CE,
                0xB5F0_B8C0,
                0xE9DA_3113,
                0x289A_147C,
                0xF8F4_1DBD,
                0x9292_DC29,
                0x5D9E_98BF,
                0x9626_2C6F,
                0x3617_DE4A,
            ],
        };
        ensure(pubkey.len() == 96, SecureBootError::SignatureInvalid)?;
        ensure(digest.len() == 48, SecureBootError::SignatureInvalid)?;
        ensure(sig.len() == 96, SecureBootError::SignatureInvalid)?;
        let qx = pubkey.get(..48).ok_or(SecureBootError::SignatureInvalid)?;
        let qy = pubkey
            .get(48..96)
            .ok_or(SecureBootError::SignatureInvalid)?;
        let r = sig.get(..48).ok_or(SecureBootError::SignatureInvalid)?;
        let s = sig.get(48..96).ok_or(SecureBootError::SignatureInvalid)?;
        verify_ecdsa_generic::<12>(&P384_PARAMS, (qx, qy), digest, (r, s))
    }
}

/// Verifies a NIST P-256 ECDSA signature `(r, s)` over `digest` (`32` B).
///
/// Expects big-endian byte order for `pubkey` (`Qx[32] || Qy[32]`),
/// `digest` (big-endian SHA-256), and `sig` (`r[32] || s[32]`).
pub(crate) fn verify_p256_ecdsa(
    pubkey: &[u8; 64],
    digest: &[u8; 32],
    sig: &[u8; 64],
) -> Result<(), SecureBootError> {
    const P256_PARAMS: CurveParams<8> = CurveParams {
        p: [
            0xFFFF_FFFF,
            0xFFFF_FFFF,
            0xFFFF_FFFF,
            0x0000_0000,
            0x0000_0000,
            0x0000_0000,
            0x0000_0001,
            0xFFFF_FFFF,
        ],
        n: [
            0xFC63_2551,
            0xF3B9_CAC2,
            0xA717_9E84,
            0xBCE6_FAAD,
            0xFFFF_FFFF,
            0xFFFF_FFFF,
            0x0000_0000,
            0xFFFF_FFFF,
        ],
        b: [
            0x27D2_604B,
            0x3BCE_3C3E,
            0xCC53_B0F6,
            0x651D_06B0,
            0x7698_86BC,
            0xB3EB_BD55,
            0xAA3A_93E7,
            0x5AC6_35D8,
        ],
        gx: [
            0xD898_C296,
            0xF4A1_3945,
            0x2DEB_33A0,
            0x7703_7D81,
            0x63A4_40F2,
            0xF8BC_E6E5,
            0xE12C_4247,
            0x6B17_D1F2,
        ],
        gy: [
            0x37BF_51F5,
            0xCBB6_4068,
            0x6B31_5ECE,
            0x2BCE_3357,
            0x7C0F_9E16,
            0x8EE7_EB4A,
            0xFE1A_7F9B,
            0x4FE3_42E2,
        ],
    };
    ensure(pubkey.len() == 64, SecureBootError::SignatureInvalid)?;
    ensure(digest.len() == 32, SecureBootError::SignatureInvalid)?;
    ensure(sig.len() == 64, SecureBootError::SignatureInvalid)?;
    let qx = pubkey.get(..32).ok_or(SecureBootError::SignatureInvalid)?;
    let qy = pubkey
        .get(32..64)
        .ok_or(SecureBootError::SignatureInvalid)?;
    let r = sig.get(..32).ok_or(SecureBootError::SignatureInvalid)?;
    let s = sig.get(32..64).ok_or(SecureBootError::SignatureInvalid)?;
    verify_ecdsa_generic::<8>(&P256_PARAMS, (qx, qy), digest, (r, s))
}

#[cfg(test)]
mod tests {
    use super::*;

    const P192_G_PUBKEY: [u8; 48] = [
        0x18, 0x8d, 0xa8, 0x0e, 0xb0, 0x30, 0x90, 0xf6, 0x7c, 0xbf, 0x20, 0xeb, 0x43, 0xa1, 0x88,
        0x00, 0xf4, 0xff, 0x0a, 0xfd, 0x82, 0xff, 0x10, 0x12, 0x07, 0x19, 0x2b, 0x95, 0xff, 0xc8,
        0xda, 0x78, 0x63, 0x10, 0x11, 0xed, 0x6b, 0x24, 0xcd, 0xd5, 0x73, 0xf9, 0x77, 0xa1, 0x1e,
        0x79, 0x48, 0x11,
    ];

    #[cfg(not(miri))]
    const P384_G_PUBKEY: [u8; 96] = [
        0xaa, 0x87, 0xca, 0x22, 0xbe, 0x8b, 0x05, 0x37, 0x8e, 0xb1, 0xc7, 0x1e, 0xf3, 0x20, 0xad,
        0x74, 0x6e, 0x1d, 0x3b, 0x62, 0x8b, 0xa7, 0x9b, 0x98, 0x59, 0xf7, 0x41, 0xe0, 0x82, 0x54,
        0x2a, 0x38, 0x55, 0x02, 0xf2, 0x5d, 0xbf, 0x55, 0x29, 0x6c, 0x3a, 0x54, 0x5e, 0x38, 0x72,
        0x76, 0x0a, 0xb7, 0x36, 0x17, 0xde, 0x4a, 0x96, 0x26, 0x2c, 0x6f, 0x5d, 0x9e, 0x98, 0xbf,
        0x92, 0x92, 0xdc, 0x29, 0xf8, 0xf4, 0x1d, 0xbd, 0x28, 0x9a, 0x14, 0x7c, 0xe9, 0xda, 0x31,
        0x13, 0xb5, 0xf0, 0xb8, 0xc0, 0x0a, 0x60, 0xb1, 0xce, 0x1d, 0x7e, 0x81, 0x9d, 0x7a, 0x43,
        0x1d, 0x7c, 0x90, 0xea, 0x0e, 0x5f,
    ];

    #[test]
    fn p192_kat_and_malleability_checks() {
        let mut sig = [0u8; 48];
        sig[..24].copy_from_slice(&P192_G_PUBKEY[..24]);
        sig[24..48].copy_from_slice(&P192_G_PUBKEY[..24]);
        let digest = [0u8; 32];
        SoftwareEcdsaP192
            .verify_p192(&P192_G_PUBKEY, &digest, &sig)
            .unwrap();

        let mut bad_pk = P192_G_PUBKEY;
        bad_pk[47] ^= 1;
        assert_eq!(
            SoftwareEcdsaP192.verify_p192(&bad_pk, &digest, &sig),
            Err(SecureBootError::SignatureInvalid)
        );
        let mut zero_r = sig;
        zero_r[..24].fill(0);
        assert_eq!(
            SoftwareEcdsaP192.verify_p192(&P192_G_PUBKEY, &digest, &zero_r),
            Err(SecureBootError::SignatureInvalid)
        );
        let mut max_s = sig;
        max_s[24..48].fill(0xFF);
        assert_eq!(
            SoftwareEcdsaP192.verify_p192(&P192_G_PUBKEY, &digest, &max_s),
            Err(SecureBootError::SignatureInvalid)
        );
    }

    #[test]
    #[cfg(not(miri))]
    fn p384_kat_and_malleability_checks() {
        let mut sig = [0u8; 96];
        sig[..48].copy_from_slice(&P384_G_PUBKEY[..48]);
        sig[48..96].copy_from_slice(&P384_G_PUBKEY[..48]);
        let digest = [0u8; 48];
        SoftwareEcdsaP384
            .verify_p384(&P384_G_PUBKEY, &digest, &sig)
            .unwrap();

        let mut bad_pk = P384_G_PUBKEY;
        bad_pk[95] ^= 1;
        assert_eq!(
            SoftwareEcdsaP384.verify_p384(&bad_pk, &digest, &sig),
            Err(SecureBootError::SignatureInvalid)
        );
        let mut zero_s = sig;
        zero_s[48..96].fill(0);
        assert_eq!(
            SoftwareEcdsaP384.verify_p384(&P384_G_PUBKEY, &digest, &zero_s),
            Err(SecureBootError::SignatureInvalid)
        );
        let mut max_r = sig;
        max_r[..48].fill(0xFF);
        assert_eq!(
            SoftwareEcdsaP384.verify_p384(&P384_G_PUBKEY, &digest, &max_r),
            Err(SecureBootError::SignatureInvalid)
        );
    }

    #[test]
    #[cfg(not(miri))]
    fn p192_rfc6979_sha256_kat_verifies_and_rejects_tamper() {
        // RFC 6979 Section A.2.3 (ECDSA, NIST P-192, SHA-256, msg = "sample").
        let mut sha = crate::image_verify::Sha256::new();
        sha.update(b"sample");
        let digest = sha.finalize();
        let pubkey: [u8; 48] = [
            // Ux
            0xac, 0x2c, 0x77, 0xf5, 0x29, 0xf9, 0x16, 0x89, 0xfe, 0xa0, 0xea, 0x5e, 0xfe, 0xc7,
            0xf2, 0x10, 0xd8, 0xee, 0xa0, 0xb9, 0xe0, 0x47, 0xed, 0x56, // Uy
            0x3b, 0xc7, 0x23, 0xe5, 0x76, 0x70, 0xbd, 0x48, 0x87, 0xeb, 0xc7, 0x32, 0xc5, 0x23,
            0x06, 0x3d, 0x0a, 0x7c, 0x95, 0x7b, 0xc9, 0x7c, 0x1c, 0x43,
        ];
        let sig: [u8; 48] = [
            // r
            0x4b, 0x0b, 0x8c, 0xe9, 0x8a, 0x92, 0x86, 0x6a, 0x28, 0x20, 0xe2, 0x0a, 0xa6, 0xb7,
            0x5b, 0x56, 0x38, 0x2e, 0x0f, 0x9b, 0xfd, 0x5e, 0xcb, 0x55, // s
            0xcc, 0xdb, 0x00, 0x69, 0x26, 0xea, 0x95, 0x65, 0xcb, 0xad, 0xc8, 0x40, 0x82, 0x9d,
            0x8c, 0x38, 0x4e, 0x06, 0xde, 0x1f, 0x1e, 0x38, 0x1b, 0x85,
        ];
        assert_eq!(
            SoftwareEcdsaP192.verify_p192(&pubkey, &digest, &sig),
            Ok(())
        );

        let mut bad_r = sig;
        bad_r[0] ^= 0x01;
        assert_eq!(
            SoftwareEcdsaP192.verify_p192(&pubkey, &digest, &bad_r),
            Err(SecureBootError::SignatureInvalid)
        );
        let mut bad_s = sig;
        bad_s[24] ^= 0x01;
        assert_eq!(
            SoftwareEcdsaP192.verify_p192(&pubkey, &digest, &bad_s),
            Err(SecureBootError::SignatureInvalid)
        );
        let mut bad_pk = pubkey;
        bad_pk[0] ^= 0x01;
        assert_eq!(
            SoftwareEcdsaP192.verify_p192(&bad_pk, &digest, &sig),
            Err(SecureBootError::SignatureInvalid)
        );
        let mut bad_digest = digest;
        bad_digest[0] ^= 0x01;
        assert_eq!(
            SoftwareEcdsaP192.verify_p192(&pubkey, &bad_digest, &sig),
            Err(SecureBootError::SignatureInvalid)
        );
    }

    #[test]
    #[cfg(not(miri))]
    fn p384_rfc6979_sha384_kat_verifies_and_rejects_tamper() {
        // RFC 6979 Section A.2.6 (ECDSA, NIST P-384, SHA-384, msg = "sample").
        let digest = crate::secure_boot_v1::sha384_digest(b"sample").unwrap();
        let pubkey: [u8; 96] = [
            // Ux
            0xec, 0x3a, 0x4e, 0x41, 0x5b, 0x4e, 0x19, 0xa4, 0x56, 0x86, 0x18, 0x02, 0x9f, 0x42,
            0x7f, 0xa5, 0xda, 0x9a, 0x8b, 0xc4, 0xae, 0x92, 0xe0, 0x2e, 0x06, 0xaa, 0xe5, 0x28,
            0x6b, 0x30, 0x0c, 0x64, 0xde, 0xf8, 0xf0, 0xea, 0x90, 0x55, 0x86, 0x60, 0x64, 0xa2,
            0x54, 0x51, 0x54, 0x80, 0xbc, 0x13, // Uy
            0x80, 0x15, 0xd9, 0xb7, 0x2d, 0x7d, 0x57, 0x24, 0x4e, 0xa8, 0xef, 0x9a, 0xc0, 0xc6,
            0x21, 0x89, 0x67, 0x08, 0xa5, 0x93, 0x67, 0xf9, 0xdf, 0xb9, 0xf5, 0x4c, 0xa8, 0x4b,
            0x3f, 0x1c, 0x9d, 0xb1, 0x28, 0x8b, 0x23, 0x1c, 0x3a, 0xe0, 0xd4, 0xfe, 0x73, 0x44,
            0xfd, 0x25, 0x33, 0x26, 0x47, 0x20,
        ];
        let sig: [u8; 96] = [
            // r
            0x94, 0xed, 0xbb, 0x92, 0xa5, 0xec, 0xb8, 0xaa, 0xd4, 0x73, 0x6e, 0x56, 0xc6, 0x91,
            0x91, 0x6b, 0x3f, 0x88, 0x14, 0x06, 0x66, 0xce, 0x9f, 0xa7, 0x3d, 0x64, 0xc4, 0xea,
            0x95, 0xad, 0x13, 0x3c, 0x81, 0xa6, 0x48, 0x15, 0x2e, 0x44, 0xac, 0xf9, 0x6e, 0x36,
            0xdd, 0x1e, 0x80, 0xfa, 0xbe, 0x46, // s
            0x99, 0xef, 0x4a, 0xeb, 0x15, 0xf1, 0x78, 0xce, 0xa1, 0xfe, 0x40, 0xdb, 0x26, 0x03,
            0x13, 0x8f, 0x13, 0x0e, 0x74, 0x0a, 0x19, 0x62, 0x45, 0x26, 0x20, 0x3b, 0x63, 0x51,
            0xd0, 0xa3, 0xa9, 0x4f, 0xa3, 0x29, 0xc1, 0x45, 0x78, 0x6e, 0x67, 0x9e, 0x7b, 0x82,
            0xc7, 0x1a, 0x38, 0x62, 0x8a, 0xc8,
        ];
        assert_eq!(
            SoftwareEcdsaP384.verify_p384(&pubkey, &digest, &sig),
            Ok(())
        );

        let mut bad_r = sig;
        bad_r[0] ^= 0x01;
        assert_eq!(
            SoftwareEcdsaP384.verify_p384(&pubkey, &digest, &bad_r),
            Err(SecureBootError::SignatureInvalid)
        );
        let mut bad_s = sig;
        bad_s[48] ^= 0x01;
        assert_eq!(
            SoftwareEcdsaP384.verify_p384(&pubkey, &digest, &bad_s),
            Err(SecureBootError::SignatureInvalid)
        );
        let mut bad_pk = pubkey;
        bad_pk[0] ^= 0x01;
        assert_eq!(
            SoftwareEcdsaP384.verify_p384(&bad_pk, &digest, &sig),
            Err(SecureBootError::SignatureInvalid)
        );
        let mut bad_digest = digest;
        bad_digest[0] ^= 0x01;
        assert_eq!(
            SoftwareEcdsaP384.verify_p384(&pubkey, &bad_digest, &sig),
            Err(SecureBootError::SignatureInvalid)
        );
    }
}
