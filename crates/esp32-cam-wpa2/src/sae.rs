//! Pure-Rust WPA3-SAE (RFC 7664 / IEEE 802.11-2020) P-256 Dragonfly Key Exchange.
//!
//! Provides `#![no_std]`, zero-`unsafe`, constant-time NIST P-256 modular and
//! elliptic-curve arithmetic for WPA3-SAE Hash-to-Element (H2E) PWE derivation
//! and Commit/Confirm authentication yielding a 32-byte PMK.

use crate::crypto::hash::{
    ct_eq, hmac_sha256_vector, hmac_sha384_vector, sha256_vector, sha384_vector, zeroize_bytes,
    zeroize_u64s,
};

/// IEEE 802.11 SAE status code: success.
pub const SAE_STATUS_SUCCESS: u16 = 0;
/// IEEE 802.11 SAE status code: Anti-Clogging Token Required.
pub const SAE_STATUS_ANTI_CLOGGING_TOKEN_REQUIRED: u16 = 76;
/// IEEE 802.11 SAE status code: Unsupported Finite Cyclic Group.
pub const SAE_STATUS_UNSUPPORTED_FINITE_CYCLIC_GROUP: u16 = 77;
/// IANA / IEEE 802.11 Finite Cyclic Group 19 (NIST P-256).
pub const SAE_GROUP_P256: u16 = 19;
/// IANA / IEEE 802.11 Finite Cyclic Group 20 (NIST P-384).
pub const SAE_GROUP_P384: u16 = 20;

/// Errors returned by WPA3-SAE operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaeError {
    /// Randomness or mask scalar was zero or invalid modulo curve order `q`.
    InvalidScalar,
    /// Peer commit scalar is out of range `[2, q-1]`.
    InvalidPeerScalar,
    /// Peer commit element is not a valid point on NIST P-256.
    InvalidPeerElement,
    /// Peer commit echoed our own scalar and element (reflection attack).
    ReflectionDetected,
    /// Derived shared secret point `K` is the point at infinity.
    DegenerateSharedSecret,
    /// Hash-to-Element failed to find a valid curve point within the iteration bound.
    PweDerivationFailed,
    /// SAE operation invoked in an invalid protocol state.
    InvalidState,
    /// Peer confirm tag did not match expected HMAC-SHA256 value.
    ConfirmMismatch,
}

/// 256-bit unsigned integer in little-endian `[u64; 4]` limb representation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct U256([u64; 4]);

/// NIST P-256 prime modulus:
/// `p = 2^256 - 2^224 + 2^192 + 2^96 - 1`.
const P256_P: U256 = U256([
    0xFFFF_FFFF_FFFF_FFFF,
    0x0000_0000_FFFF_FFFF,
    0x0000_0000_0000_0000,
    0xFFFF_FFFF_0000_0001,
]);

/// `(p + 1) / 4` for constant-time modular square root (`p ≡ 3 (mod 4)`).
const P256_P_PLUS_1_DIV_4: U256 = U256([
    0x0000_0000_0000_0000,
    0x0000_0000_4000_0000,
    0x4000_0000_0000_0000,
    0x3FFF_FFFF_C000_0000,
]);

/// NIST P-256 curve order `q`.
const P256_Q: U256 = U256([
    0xF3B9_CAC2_FC63_2551,
    0xBCE6_FAAD_A717_9E84,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_0000_0000,
]);

/// NIST P-256 curve coefficient `b`.
const P256_B: U256 = U256([
    0x3BCE_3C3E_27D2_604B,
    0x651D_06B0_CC53_B0F6,
    0xB3EB_BD55_7698_86BC,
    0x5AC6_35D8_AA3A_93E7,
]);

impl U256 {
    const ZERO: Self = Self([0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0]);

    fn from_be_bytes(bytes: &[u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        let mut i = 0usize;
        while i < 4 {
            let off = (3 - i) * 8;
            limbs[i] = u64::from_be_bytes([
                bytes[off],
                bytes[off + 1],
                bytes[off + 2],
                bytes[off + 3],
                bytes[off + 4],
                bytes[off + 5],
                bytes[off + 6],
                bytes[off + 7],
            ]);
            i += 1;
        }
        Self(limbs)
    }

    fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut i = 0usize;
        while i < 4 {
            let off = (3 - i) * 8;
            let b = self.0[i].to_be_bytes();
            out[off..off + 8].copy_from_slice(&b);
            i += 1;
        }
        out
    }

    /// Returns `1` if `self == 0`, else `0`, in constant time.
    fn ct_is_zero(self) -> u64 {
        let acc = self.0[0] | self.0[1] | self.0[2] | self.0[3];
        // High bit of `(acc | acc.wrapping_neg())` is 1 iff acc != 0.
        let nz = (acc | acc.wrapping_neg()) >> 63;
        nz ^ 1
    }

    /// Returns `1` if `self == other`, else `0`, in constant time.
    fn ct_eq(self, other: Self) -> u64 {
        let diff = (self.0[0] ^ other.0[0])
            | (self.0[1] ^ other.0[1])
            | (self.0[2] ^ other.0[2])
            | (self.0[3] ^ other.0[3]);
        let nz = (diff | diff.wrapping_neg()) >> 63;
        nz ^ 1
    }

    /// Constant-time selection: returns `a` if `choice == 0`, `b` if `choice == 1`.
    fn ct_select(a: Self, b: Self, choice: u64) -> Self {
        let mask = 0u64.wrapping_sub(choice & 1);
        Self([
            a.0[0] ^ ((a.0[0] ^ b.0[0]) & mask),
            a.0[1] ^ ((a.0[1] ^ b.0[1]) & mask),
            a.0[2] ^ ((a.0[2] ^ b.0[2]) & mask),
            a.0[3] ^ ((a.0[3] ^ b.0[3]) & mask),
        ])
    }

    fn zeroize(&mut self) {
        zeroize_u64s(&mut self.0);
    }

    /// Adds `self + rhs`, returning `(sum, carry_out)` in constant time.
    fn adc(self, rhs: Self) -> (Self, u64) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        let mut i = 0usize;
        while i < 4 {
            let s = (self.0[i] as u128) + (rhs.0[i] as u128) + carry;
            out[i] = s as u64;
            carry = s >> 64;
            i += 1;
        }
        (Self(out), carry as u64)
    }

    /// Subtracts `self - rhs`, returning `(diff, borrow_out)` in constant time.
    fn sbb(self, rhs: Self) -> (Self, u64) {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        let mut i = 0usize;
        while i < 4 {
            let a = self.0[i] as u128;
            let b = (rhs.0[i] as u128) + borrow;
            let d = a.wrapping_sub(b);
            out[i] = d as u64;
            borrow = (a < b) as u128;
            i += 1;
        }
        (Self(out), borrow as u64)
    }

    /// Returns `1` if `self < rhs`, else `0`, in constant time.
    #[allow(dead_code)]
    fn ct_lt(self, rhs: Self) -> u64 {
        let (_, borrow) = self.sbb(rhs);
        borrow
    }

    /// Reduces `self` modulo `m` assuming `self < 2*m`.
    fn reduce_once(self, m: Self) -> Self {
        let (sub, borrow) = self.sbb(m);
        Self::ct_select(sub, self, borrow)
    }

    /// `(self + rhs) mod m` assuming `self, rhs < m`.
    fn add_mod(self, rhs: Self, m: Self) -> Self {
        let (sum, carry) = self.adc(rhs);
        let (sub, borrow) = sum.sbb(m);
        // Use `sub` if `carry == 1 || borrow == 0`.
        let use_sum = (carry ^ 1) & borrow;
        Self::ct_select(sub, sum, use_sum)
    }

    /// `(self - rhs) mod m` assuming `self, rhs < m`.
    fn sub_mod(self, rhs: Self, m: Self) -> Self {
        let (diff, borrow) = self.sbb(rhs);
        let (fixed, _) = diff.adc(m);
        Self::ct_select(diff, fixed, borrow)
    }

    /// Constant-time `(self * rhs) mod m` via 256-step double-and-add.
    fn mul_mod(self, rhs: Self, m: Self) -> Self {
        let mut acc = Self::ZERO;
        let mut bit_idx = 256usize;
        while bit_idx > 0 {
            bit_idx -= 1;
            acc = acc.add_mod(acc, m);
            let word = bit_idx / 64;
            let bit = (rhs.0[word] >> (bit_idx % 64)) & 1;
            let added = acc.add_mod(self, m);
            acc = Self::ct_select(acc, added, bit);
        }
        acc
    }

    /// Constant-time `self^exp mod m`.
    fn pow_mod(self, exp: Self, m: Self) -> Self {
        let mut base = self.reduce_once(m);
        let mut acc = Self::ONE;
        let mut bit_idx = 0usize;
        while bit_idx < 256 {
            let word = bit_idx / 64;
            let bit = (exp.0[word] >> (bit_idx % 64)) & 1;
            let prod = acc.mul_mod(base, m);
            acc = Self::ct_select(acc, prod, bit);
            base = base.mul_mod(base, m);
            bit_idx += 1;
        }
        acc
    }

    /// Modular inverse `self^(m - 2) mod m` for prime `m`.
    fn inv_mod_prime(self, m: Self) -> Self {
        let (exp, _) = m.sbb(Self::from_be_bytes(&[
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 2,
        ]));
        self.pow_mod(exp, m)
    }
}

/// Affine point on NIST P-256.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcPoint {
    x: U256,
    y: U256,
}

impl EcPoint {
    /// Returns the 32-byte big-endian x-coordinate.
    pub fn x_bytes(&self) -> [u8; 32] {
        self.x.to_be_bytes()
    }

    /// Returns the 32-byte big-endian y-coordinate.
    pub fn y_bytes(&self) -> [u8; 32] {
        self.y.to_be_bytes()
    }

    /// Constructs a point from big-endian coordinates, validating that it lies on P-256.
    pub fn from_be_bytes(x_bytes: &[u8; 32], y_bytes: &[u8; 32]) -> Result<Self, SaeError> {
        let x = U256::from_be_bytes(x_bytes);
        let y = U256::from_be_bytes(y_bytes);
        if x.ct_lt(P256_P) == 0 || y.ct_lt(P256_P) == 0 {
            return Err(SaeError::InvalidPeerElement);
        }
        let pt = Self { x, y };
        if !pt.is_on_curve() {
            return Err(SaeError::InvalidPeerElement);
        }
        Ok(pt)
    }

    /// Checks `y^2 == x^3 - 3x + b (mod p)`.
    fn is_on_curve(&self) -> bool {
        let lhs = self.y.mul_mod(self.y, P256_P);
        let rhs = rhs_curve_eq(self.x);
        lhs.ct_eq(rhs) == 1
    }

    /// Volatile-zeroizes both affine coordinates.
    pub(crate) fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
    }
}

/// Evaluates `x^3 - 3x + b (mod p)`.
fn rhs_curve_eq(x: U256) -> U256 {
    let x2 = x.mul_mod(x, P256_P);
    let x3 = x2.mul_mod(x, P256_P);
    let two_x = x.add_mod(x, P256_P);
    let three_x = two_x.add_mod(x, P256_P);
    x3.sub_mod(three_x, P256_P).add_mod(P256_B, P256_P)
}

/// Jacobian projective point `(X, Y, Z)` representing `(X/Z^2, Y/Z^3)` or infinity (`Z == 0`).
#[derive(Clone, Copy)]
struct JacobianPoint {
    x: U256,
    y: U256,
    z: U256,
}

impl JacobianPoint {
    const INFINITY: Self = Self {
        x: U256::ONE,
        y: U256::ONE,
        z: U256::ZERO,
    };

    fn from_affine(p: EcPoint) -> Self {
        Self {
            x: p.x,
            y: p.y,
            z: U256::ONE,
        }
    }

    fn to_affine(self) -> Option<EcPoint> {
        if self.z.ct_is_zero() == 1 {
            return None;
        }
        let z_inv = self.z.inv_mod_prime(P256_P);
        let z_inv2 = z_inv.mul_mod(z_inv, P256_P);
        let z_inv3 = z_inv2.mul_mod(z_inv, P256_P);
        let x = self.x.mul_mod(z_inv2, P256_P);
        let y = self.y.mul_mod(z_inv3, P256_P);
        Some(EcPoint { x, y })
    }

    fn ct_select(a: Self, b: Self, choice: u64) -> Self {
        Self {
            x: U256::ct_select(a.x, b.x, choice),
            y: U256::ct_select(a.y, b.y, choice),
            z: U256::ct_select(a.z, b.z, choice),
        }
    }

    /// Jacobian point doubling for `a = -3` (Cohen-Miyaji-Ono-Takagi).
    fn double(self) -> Self {
        let is_inf = self.z.ct_is_zero() | self.y.ct_is_zero();
        let z2 = self.z.mul_mod(self.z, P256_P);
        let y2 = self.y.mul_mod(self.y, P256_P);
        let y4 = y2.mul_mod(y2, P256_P);

        // S = 4 * X * Y^2
        let xy2 = self.x.mul_mod(y2, P256_P);
        let two_xy2 = xy2.add_mod(xy2, P256_P);
        let s = two_xy2.add_mod(two_xy2, P256_P);

        // M = 3 * (X - Z^2) * (X + Z^2)
        let x_minus_z2 = self.x.sub_mod(z2, P256_P);
        let x_plus_z2 = self.x.add_mod(z2, P256_P);
        let prod = x_minus_z2.mul_mod(x_plus_z2, P256_P);
        let m = prod.add_mod(prod, P256_P).add_mod(prod, P256_P);

        // X' = M^2 - 2*S
        let m2 = m.mul_mod(m, P256_P);
        let two_s = s.add_mod(s, P256_P);
        let x3 = m2.sub_mod(two_s, P256_P);

        // Y' = M * (S - X') - 8 * Y^4
        let two_y4 = y4.add_mod(y4, P256_P);
        let four_y4 = two_y4.add_mod(two_y4, P256_P);
        let eight_y4 = four_y4.add_mod(four_y4, P256_P);
        let y3 = m
            .mul_mod(s.sub_mod(x3, P256_P), P256_P)
            .sub_mod(eight_y4, P256_P);

        // Z' = 2 * Y * Z
        let yz = self.y.mul_mod(self.z, P256_P);
        let z3 = yz.add_mod(yz, P256_P);

        let doubled = Self {
            x: x3,
            y: y3,
            z: z3,
        };
        Self::ct_select(doubled, Self::INFINITY, is_inf)
    }

    /// Jacobian point addition handling infinity and `P == ±Q` safely.
    fn add(self, rhs: Self) -> Self {
        let p_inf = self.z.ct_is_zero();
        let q_inf = rhs.z.ct_is_zero();

        let z1z1 = self.z.mul_mod(self.z, P256_P);
        let z2z2 = rhs.z.mul_mod(rhs.z, P256_P);
        let u1 = self.x.mul_mod(z2z2, P256_P);
        let u2 = rhs.x.mul_mod(z1z1, P256_P);

        let z1z1z1 = z1z1.mul_mod(self.z, P256_P);
        let z2z2z2 = z2z2.mul_mod(rhs.z, P256_P);
        let s1 = self.y.mul_mod(z2z2z2, P256_P);
        let s2 = rhs.y.mul_mod(z1z1z1, P256_P);

        let h = u2.sub_mod(u1, P256_P);
        let r = s2.sub_mod(s1, P256_P);

        let h_zero = h.ct_is_zero();
        let r_zero = r.ct_is_zero();

        let hh = h.mul_mod(h, P256_P);
        let hhh = hh.mul_mod(h, P256_P);
        let v = u1.mul_mod(hh, P256_P);

        let r2 = r.mul_mod(r, P256_P);
        let two_v = v.add_mod(v, P256_P);
        let x3 = r2.sub_mod(hhh, P256_P).sub_mod(two_v, P256_P);
        let y3 = r
            .mul_mod(v.sub_mod(x3, P256_P), P256_P)
            .sub_mod(s1.mul_mod(hhh, P256_P), P256_P);
        let z3 = self.z.mul_mod(rhs.z, P256_P).mul_mod(h, P256_P);

        let mut res = Self {
            x: x3,
            y: y3,
            z: z3,
        };
        // If u1 == u2 and s1 == s2, P == Q -> double(P).
        let is_double = h_zero & r_zero & (p_inf ^ 1) & (q_inf ^ 1);
        res = Self::ct_select(res, self.double(), is_double);
        // If u1 == u2 and s1 != s2, P == -Q -> infinity.
        let is_neg = h_zero & (r_zero ^ 1) & (p_inf ^ 1) & (q_inf ^ 1);
        res = Self::ct_select(res, Self::INFINITY, is_neg);
        // Handle infinity inputs.
        res = Self::ct_select(res, rhs, p_inf);
        res = Self::ct_select(res, self, q_inf);
        res
    }
}

/// Constant-time scalar multiplication `k * P`.
fn scalar_mul(k: U256, p: EcPoint) -> Option<EcPoint> {
    let base = JacobianPoint::from_affine(p);
    let mut acc = JacobianPoint::INFINITY;
    let mut bit_idx = 256usize;
    while bit_idx > 0 {
        bit_idx -= 1;
        acc = acc.double();
        let word = bit_idx / 64;
        let bit = (k.0[word] >> (bit_idx % 64)) & 1;
        let added = acc.add(base);
        acc = JacobianPoint::ct_select(acc, added, bit);
    }
    acc.to_affine()
}

/// RFC 5869 `HKDF-Expand` with HMAC-SHA256 (`1`-byte counter, no NUL suffix).
fn hkdf_expand_sha256(prk: &[u8; 32], info: &[u8], out: &mut [u8]) -> Result<(), SaeError> {
    if out.len() > 255 * 32 {
        return Err(SaeError::PweDerivationFailed);
    }
    let mut prev = [0u8; 32];
    let mut prev_len = 0usize;
    let mut written = 0usize;
    for ctr in 1u8..=255 {
        if written >= out.len() {
            break;
        }
        let ctr_buf = [ctr];
        let mut block = hmac_sha256_vector(prk, &[&prev[..prev_len], info, &ctr_buf]);
        let take = (out.len() - written).min(32);
        out[written..written + take].copy_from_slice(&block[..take]);
        prev = block;
        zeroize_bytes(&mut block);
        prev_len = 32;
        written += take;
    }
    zeroize_bytes(&mut prev);
    Ok(())
}

/// RFC 5869 `HKDF-Expand` with HMAC-SHA384 (`1`-byte counter, no NUL suffix).
fn hkdf_expand_sha384(prk: &[u8; 48], info: &[u8], out: &mut [u8]) -> Result<(), SaeError> {
    if out.len() > 255 * 48 {
        return Err(SaeError::PweDerivationFailed);
    }
    let mut prev = [0u8; 48];
    let mut prev_len = 0usize;
    let mut written = 0usize;
    for ctr in 1u8..=255 {
        if written >= out.len() {
            break;
        }
        let ctr_buf = [ctr];
        let mut block = hmac_sha384_vector(prk, &[&prev[..prev_len], info, &ctr_buf]);
        let take = (out.len() - written).min(48);
        out[written..written + take].copy_from_slice(&block[..take]);
        prev = block;
        zeroize_bytes(&mut block);
        prev_len = 48;
        written += take;
    }
    zeroize_bytes(&mut prev);
    Ok(())
}

/// Derives the P-256 Password Element Token (`PT`) via WPA3-SAE H2E
/// per IEEE 802.11-2020 Clause 12.4.4.2.3 (`sae_derive_pt_ecc`).
pub fn derive_pt_h2e(
    ssid: &[u8],
    password: &[u8],
    identifier: Option<&[u8]>,
) -> Result<EcPoint, SaeError> {
    let id_slice = identifier.unwrap_or(&[]);
    let mut pwd_seed = hmac_sha256_vector(ssid, &[password, id_slice]);
    let mut val1 = [0u8; 48];
    let mut val2 = [0u8; 48];
    hkdf_expand_sha256(&pwd_seed, b"SAE Hash to Element u1 P1", &mut val1)?;
    hkdf_expand_sha256(&pwd_seed, b"SAE Hash to Element u2 P2", &mut val2)?;
    zeroize_bytes(&mut pwd_seed);

    let mut u1 = reduce_48_mod_p256(&val1);
    let mut u2 = reduce_48_mod_p256(&val2);
    zeroize_bytes(&mut val1);
    zeroize_bytes(&mut val2);

    let mut u1_bytes = u1.to_be_bytes();
    let mut u2_bytes = u2.to_be_bytes();
    u1.zeroize();
    u2.zeroize();
    let p1 = map_to_curve_simple_swu_p256(&u1_bytes);
    let p2 = map_to_curve_simple_swu_p256(&u2_bytes);
    zeroize_bytes(&mut u1_bytes);
    zeroize_bytes(&mut u2_bytes);
    let sum = JacobianPoint::from_affine(p1).add(JacobianPoint::from_affine(p2));
    sum.to_affine().ok_or(SaeError::PweDerivationFailed)
}

/// Derives the per-session P-256 `PWE` from `PT` and sorted peer MACs
/// per IEEE 802.11-2020 Clause 12.4.4.3.3 (`sae_derive_pwe_from_pt_ecc`).
pub fn derive_pwe_from_pt(
    pt: &EcPoint,
    addr1: &[u8; 6],
    addr2: &[u8; 6],
) -> Result<EcPoint, SaeError> {
    let (max_addr, min_addr) = if addr1 >= addr2 {
        (addr1, addr2)
    } else {
        (addr2, addr1)
    };
    let zero_salt = [0u8; 32];
    let mut val_bytes = hmac_sha256_vector(&zero_salt, &[max_addr, min_addr]);
    let q_minus_1 = P256_Q.sub_mod(U256::ONE, P256_Q);
    let val = U256::from_be_bytes(&val_bytes)
        .reduce_once(q_minus_1)
        .add_mod(U256::ONE, P256_Q);
    zeroize_bytes(&mut val_bytes);
    scalar_mul(val, *pt).ok_or(SaeError::PweDerivationFailed)
}

/// Derives the P-256 Password Element (`PWE`) via WPA3-SAE H2E with MAC binding
/// per IEEE 802.11-2020 Clauses 12.4.4.2.3 and 12.4.4.3.3.
pub fn derive_pwe_h2e(
    ssid: &[u8],
    password: &[u8],
    identifier: Option<&[u8]>,
    addr1: &[u8; 6],
    addr2: &[u8; 6],
) -> Result<EcPoint, SaeError> {
    let pt = derive_pt_h2e(ssid, password, identifier)?;
    derive_pwe_from_pt(&pt, addr1, addr2)
}

/// Derives the P-384 Password Element Token (`PT`) via WPA3-SAE H2E
/// per IEEE 802.11-2020 Clause 12.4.4.2.3 (`sae_derive_pt_ecc`).
pub fn derive_pt_h2e_p384(
    ssid: &[u8],
    password: &[u8],
    identifier: Option<&[u8]>,
) -> Result<EcPoint384, SaeError> {
    let id_slice = identifier.unwrap_or(&[]);
    let mut pwd_seed = hmac_sha384_vector(ssid, &[password, id_slice]);
    let mut val1 = [0u8; 72];
    let mut val2 = [0u8; 72];
    hkdf_expand_sha384(&pwd_seed, b"SAE Hash to Element u1 P1", &mut val1)?;
    hkdf_expand_sha384(&pwd_seed, b"SAE Hash to Element u2 P2", &mut val2)?;
    zeroize_bytes(&mut pwd_seed);

    let mut u1 = reduce_72_mod_p384(&val1);
    let mut u2 = reduce_72_mod_p384(&val2);
    zeroize_bytes(&mut val1);
    zeroize_bytes(&mut val2);

    let mut u1_bytes = u1.to_be_bytes();
    let mut u2_bytes = u2.to_be_bytes();
    u1.zeroize();
    u2.zeroize();
    let p1 = map_to_curve_simple_swu_p384(&u1_bytes);
    let p2 = map_to_curve_simple_swu_p384(&u2_bytes);
    zeroize_bytes(&mut u1_bytes);
    zeroize_bytes(&mut u2_bytes);
    let sum = JacobianPoint384::from_affine(p1).add(JacobianPoint384::from_affine(p2));
    sum.to_affine().ok_or(SaeError::PweDerivationFailed)
}

/// Derives the per-session P-384 `PWE` from `PT` and sorted peer MACs
/// per IEEE 802.11-2020 Clause 12.4.4.3.3 (`sae_derive_pwe_from_pt_ecc`).
pub fn derive_pwe_from_pt_p384(
    pt: &EcPoint384,
    addr1: &[u8; 6],
    addr2: &[u8; 6],
) -> Result<EcPoint384, SaeError> {
    let (max_addr, min_addr) = if addr1 >= addr2 {
        (addr1, addr2)
    } else {
        (addr2, addr1)
    };
    let zero_salt = [0u8; 48];
    let mut val_bytes = hmac_sha384_vector(&zero_salt, &[max_addr, min_addr]);
    let n_minus_1 = P384_N.sub_mod(U384::ONE, P384_N);
    let val = U384::from_be_bytes(&val_bytes)
        .reduce_once(n_minus_1)
        .add_mod(U384::ONE, P384_N);
    zeroize_bytes(&mut val_bytes);
    scalar_mul_p384(val, *pt).ok_or(SaeError::PweDerivationFailed)
}

/// Derives the P-384 Password Element (`PWE`) via WPA3-SAE H2E with MAC binding
/// per IEEE 802.11-2020 Clauses 12.4.4.2.3 and 12.4.4.3.3.
pub fn derive_pwe_h2e_p384(
    ssid: &[u8],
    password: &[u8],
    identifier: Option<&[u8]>,
    addr1: &[u8; 6],
    addr2: &[u8; 6],
) -> Result<EcPoint384, SaeError> {
    let pt = derive_pt_h2e_p384(ssid, password, identifier)?;
    derive_pwe_from_pt_p384(&pt, addr1, addr2)
}

/// Derives the P-256 Password Element (PWE) via IEEE 802.11-2020 Clause 12.4.4.2.2
/// Hunting-and-Pecking with `k = 40` constant-time iterations.
pub fn derive_pwe_hp(
    addr1: &[u8; 6],
    addr2: &[u8; 6],
    password: &[u8],
) -> Result<EcPoint, SaeError> {
    let mut mac_key = [0u8; 12];
    if addr1 >= addr2 {
        mac_key[..6].copy_from_slice(addr1);
        mac_key[6..].copy_from_slice(addr2);
    } else {
        mac_key[..6].copy_from_slice(addr2);
        mac_key[6..].copy_from_slice(addr1);
    }
    let p_bytes = P256_P.to_be_bytes();
    let one_le = 1u16.to_le_bytes();
    let len_bits = 256u16.to_le_bytes();

    let mut best_x = U256::ZERO;
    let mut best_y = U256::ZERO;
    let mut found = 0u64;

    let mut counter = 1u8;
    while counter <= 40 {
        let ctr_bytes = [counter];
        let mut pwd_seed = hmac_sha256_vector(&mac_key, &[password, &ctr_bytes]);
        let mut pwd_value = hmac_sha256_vector(
            &pwd_seed,
            &[&one_le, b"SAE Hunting and Pecking", &p_bytes, &len_bits],
        );
        let x = U256::from_be_bytes(&pwd_value);
        let parity = (pwd_seed[31] & 1) as u64;
        zeroize_bytes(&mut pwd_seed);
        zeroize_bytes(&mut pwd_value);

        let valid_x = x.ct_lt(P256_P) & (x.ct_is_zero() ^ 1);
        let rhs = rhs_curve_eq(x);
        let y_cand = rhs.pow_mod(P256_P_PLUS_1_DIV_4, P256_P);
        let is_qr = y_cand.mul_mod(y_cand, P256_P).ct_eq(rhs);
        let y_lsb = y_cand.0[0] & 1;
        let neg_y = P256_P.sub_mod(y_cand, P256_P);
        let y = U256::ct_select(y_cand, neg_y, y_lsb ^ parity);

        let take = valid_x & is_qr & (found ^ 1);
        best_x = U256::ct_select(best_x, x, take);
        best_y = U256::ct_select(best_y, y, take);
        found |= take;
        counter += 1;
    }

    zeroize_bytes(&mut mac_key);
    if found == 0 {
        return Err(SaeError::PweDerivationFailed);
    }
    Ok(EcPoint {
        x: best_x,
        y: best_y,
    })
}

/// RFC 9380 `expand_message_xmd` using SHA-256 (`b_in_bytes = 64`, `s_in_bytes = 32`).
fn expand_message_xmd_sha256(msg: &[u8], dst: &[u8], out: &mut [u8]) {
    let ell = out.len().div_ceil(32);
    let Ok(out_len_u16) = u16::try_from(out.len()) else {
        return;
    };
    if ell > 255 {
        return;
    }
    let mut oversize_dst = [0u8; 32];
    let dst_prime: &[u8] = if dst.len() > 255 {
        oversize_dst = sha256_vector(&[b"H2C-OVERSIZE-DST-", dst]);
        &oversize_dst
    } else {
        dst
    };
    let dst_len = [dst_prime.len() as u8];
    let z_pad = [0u8; 64];
    let l_i_b_str = out_len_u16.to_be_bytes();
    let zero_byte = [0u8];

    let mut b0 = sha256_vector(&[&z_pad, msg, &l_i_b_str, &zero_byte, dst_prime, &dst_len]);
    let mut b_prev = sha256_vector(&[&b0, &[1u8], dst_prime, &dst_len]);

    let mut written = 0usize;
    let first_copy = out.len().min(32);
    out[..first_copy].copy_from_slice(&b_prev[..first_copy]);
    written += first_copy;

    let mut xored = [0u8; 32];
    let mut i = 2usize;
    while i <= ell {
        let mut j = 0usize;
        while j < 32 {
            xored[j] = b0[j] ^ b_prev[j];
            j += 1;
        }
        b_prev = sha256_vector(&[&xored, &[i as u8], dst_prime, &dst_len]);
        let take = (out.len() - written).min(32);
        out[written..written + take].copy_from_slice(&b_prev[..take]);
        written += take;
        i += 1;
    }
    zeroize_bytes(&mut b0);
    zeroize_bytes(&mut b_prev);
    zeroize_bytes(&mut xored);
    zeroize_bytes(&mut oversize_dst);
}

/// Reduces a 48-byte big-endian integer modulo `P256_P`.
fn reduce_48_mod_p256(bytes: &[u8]) -> U256 {
    // 2^256 mod P256_P
    const R256: U256 = U256([
        0x0000_0000_0000_0001,
        0xFFFF_FFFF_0000_0000,
        0xFFFF_FFFF_FFFF_FFFF,
        0x0000_0000_FFFF_FFFE,
    ]);
    let mut hi_bytes = [0u8; 32];
    hi_bytes[16..32].copy_from_slice(&bytes[0..16]);
    let mut lo_bytes = [0u8; 32];
    lo_bytes.copy_from_slice(&bytes[16..48]);

    let hi = U256::from_be_bytes(&hi_bytes).reduce_once(P256_P);
    let lo = U256::from_be_bytes(&lo_bytes);
    let lo_mod = lo.reduce_once(P256_P).reduce_once(P256_P);
    hi.mul_mod(R256, P256_P).add_mod(lo_mod, P256_P)
}

/// RFC 9380 §6.6.2 Simplified Shallue-van de Woestijne-Ulas map for NIST P-256 (`Z = -10`).
pub fn map_to_curve_simple_swu_p256(u: &[u8; 32]) -> EcPoint {
    let u = U256::from_be_bytes(u).reduce_once(P256_P);
    let z = P256_P.sub_mod(
        U256::from_be_bytes(&[
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 10,
        ]),
        P256_P,
    );
    let a = P256_P.sub_mod(
        U256::from_be_bytes(&[
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 3,
        ]),
        P256_P,
    );
    let three = U256::from_be_bytes(&[
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 3,
    ]);
    let thirty = U256::from_be_bytes(&[
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 30,
    ]);
    // -B / A = B / 3 mod p
    let neg_b_div_a = P256_B.mul_mod(three.inv_mod_prime(P256_P), P256_P);
    // B / (Z * A) = B / 30 mod p
    let b_div_za = P256_B.mul_mod(thirty.inv_mod_prime(P256_P), P256_P);

    let u2 = u.mul_mod(u, P256_P);
    let zu2 = z.mul_mod(u2, P256_P);
    let tv1 = zu2.mul_mod(zu2, P256_P).add_mod(zu2, P256_P);
    let tv1_zero = tv1.ct_is_zero();
    let x1_nz = neg_b_div_a.mul_mod(U256::ONE.add_mod(tv1.inv_mod_prime(P256_P), P256_P), P256_P);
    let x1 = U256::ct_select(x1_nz, b_div_za, tv1_zero);

    let gx1 = x1
        .mul_mod(x1, P256_P)
        .mul_mod(x1, P256_P)
        .add_mod(a.mul_mod(x1, P256_P), P256_P)
        .add_mod(P256_B, P256_P);
    let x2 = zu2.mul_mod(x1, P256_P);
    let gx2 = x2
        .mul_mod(x2, P256_P)
        .mul_mod(x2, P256_P)
        .add_mod(a.mul_mod(x2, P256_P), P256_P)
        .add_mod(P256_B, P256_P);

    let y1_cand = gx1.pow_mod(P256_P_PLUS_1_DIV_4, P256_P);
    let is_gx1_sq = y1_cand.mul_mod(y1_cand, P256_P).ct_eq(gx1);
    let x = U256::ct_select(x2, x1, is_gx1_sq);
    let y2 = U256::ct_select(gx2, gx1, is_gx1_sq);
    let y_cand = y2.pow_mod(P256_P_PLUS_1_DIV_4, P256_P);
    let flip = (y_cand.0[0] ^ u.0[0]) & 1;
    let y = U256::ct_select(y_cand, P256_P.sub_mod(y_cand, P256_P), flip);
    EcPoint { x, y }
}

/// RFC 9380 `hash_to_curve` for `P256_XMD:SHA-256_SSWU_RO_`.
pub fn hash_to_curve_p256(msg: &[u8], dst: &[u8]) -> EcPoint {
    let mut uniform = [0u8; 96];
    expand_message_xmd_sha256(msg, dst, &mut uniform);
    let u0 = reduce_48_mod_p256(&uniform[0..48]);
    let u1 = reduce_48_mod_p256(&uniform[48..96]);
    zeroize_bytes(&mut uniform);

    let q0 = map_to_curve_simple_swu_p256(&u0.to_be_bytes());
    let q1 = map_to_curve_simple_swu_p256(&u1.to_be_bytes());
    let sum = JacobianPoint::from_affine(q0).add(JacobianPoint::from_affine(q1));
    sum.to_affine().unwrap_or(q0)
}

/// NIST P-256 standard generator point `G` (SEC 2).
pub(crate) fn p256_base_point() -> EcPoint {
    EcPoint {
        x: U256::from_be_bytes(&[
            0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4,
            0x40, 0xF2, 0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45,
            0xD8, 0x98, 0xC2, 0x96,
        ]),
        y: U256::from_be_bytes(&[
            0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B, 0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F,
            0x9E, 0x16, 0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE, 0xCB, 0xB6, 0x40, 0x68,
            0x37, 0xBF, 0x51, 0xF5,
        ]),
    }
}

/// Constant-time P-256 scalar multiplication exposed for `owe.rs`.
pub(crate) fn p256_scalar_mul(scalar: &[u8; 32], point: &EcPoint) -> Result<EcPoint, SaeError> {
    let k = parse_nonzero_scalar(scalar)?;
    scalar_mul(k, *point).ok_or(SaeError::DegenerateSharedSecret)
}

/// Recovers a P-256 point from its x-coordinate and y-parity (RFC 8110 compact representation).
pub(crate) fn p256_point_from_x(x_bytes: &[u8; 32], odd_y: bool) -> Result<EcPoint, SaeError> {
    let x = U256::from_be_bytes(x_bytes);
    if x.ct_lt(P256_P) == 0 || x.ct_is_zero() == 1 {
        return Err(SaeError::InvalidPeerElement);
    }
    let rhs = rhs_curve_eq(x);
    let y_cand = rhs.pow_mod(P256_P_PLUS_1_DIV_4, P256_P);
    if y_cand.mul_mod(y_cand, P256_P).ct_eq(rhs) == 0 {
        return Err(SaeError::InvalidPeerElement);
    }
    let y_lsb = y_cand.0[0] & 1;
    let neg_y = P256_P.sub_mod(y_cand, P256_P);
    let y = U256::ct_select(y_cand, neg_y, y_lsb ^ (odd_y as u64));
    Ok(EcPoint { x, y })
}

// ---------------------------------------------------------------------------
// NIST P-384 (Group 20) & RFC 9380 P384_XMD:SHA-384_SSWU_RO_
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct U384([u64; 6]);

const P384_P: U384 = U384([
    0x0000_0000_FFFF_FFFF,
    0xFFFF_FFFF_0000_0000,
    0xFFFF_FFFF_FFFF_FFFE,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
]);

const P384_P_PLUS_1_DIV_4: U384 = U384([
    0x0000_0000_4000_0000,
    0xBFFF_FFFF_C000_0000,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0x3FFF_FFFF_FFFF_FFFF,
]);

const P384_B: U384 = U384([
    0x2A85_C8ED_D3EC_2AEF,
    0xC656_398D_8A2E_D19D,
    0x0314_088F_5013_875A,
    0x181D_9C6E_FE81_4112,
    0x988E_056B_E3F8_2D19,
    0xB331_2FA7_E23E_E7E4,
]);

const P384_N: U384 = U384([
    0xECEC_196A_CCC5_2973,
    0x581A_0DB2_48B0_A77A,
    0xC763_4D81_F437_2DDF,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
]);

impl U384 {
    const ZERO: Self = Self([0; 6]);
    const ONE: Self = Self([1, 0, 0, 0, 0, 0]);

    fn zeroize(&mut self) {
        zeroize_u64s(&mut self.0);
    }

    fn from_be_bytes(bytes: &[u8; 48]) -> Self {
        let mut limbs = [0u64; 6];
        let mut i = 0usize;
        while i < 6 {
            let off = (5 - i) * 8;
            limbs[i] = u64::from_be_bytes([
                bytes[off],
                bytes[off + 1],
                bytes[off + 2],
                bytes[off + 3],
                bytes[off + 4],
                bytes[off + 5],
                bytes[off + 6],
                bytes[off + 7],
            ]);
            i += 1;
        }
        Self(limbs)
    }

    fn to_be_bytes(self) -> [u8; 48] {
        let mut out = [0u8; 48];
        let mut i = 0usize;
        while i < 6 {
            let off = (5 - i) * 8;
            out[off..off + 8].copy_from_slice(&self.0[i].to_be_bytes());
            i += 1;
        }
        out
    }

    fn ct_is_zero(self) -> u64 {
        let acc = self.0[0] | self.0[1] | self.0[2] | self.0[3] | self.0[4] | self.0[5];
        ((acc | acc.wrapping_neg()) >> 63) ^ 1
    }

    fn ct_eq(self, other: Self) -> u64 {
        let diff = (self.0[0] ^ other.0[0])
            | (self.0[1] ^ other.0[1])
            | (self.0[2] ^ other.0[2])
            | (self.0[3] ^ other.0[3])
            | (self.0[4] ^ other.0[4])
            | (self.0[5] ^ other.0[5]);
        ((diff | diff.wrapping_neg()) >> 63) ^ 1
    }

    fn ct_select(a: Self, b: Self, choice: u64) -> Self {
        let mask = 0u64.wrapping_sub(choice & 1);
        Self([
            a.0[0] ^ ((a.0[0] ^ b.0[0]) & mask),
            a.0[1] ^ ((a.0[1] ^ b.0[1]) & mask),
            a.0[2] ^ ((a.0[2] ^ b.0[2]) & mask),
            a.0[3] ^ ((a.0[3] ^ b.0[3]) & mask),
            a.0[4] ^ ((a.0[4] ^ b.0[4]) & mask),
            a.0[5] ^ ((a.0[5] ^ b.0[5]) & mask),
        ])
    }

    fn adc(self, rhs: Self) -> (Self, u64) {
        let mut out = [0u64; 6];
        let mut carry = 0u128;
        let mut i = 0usize;
        while i < 6 {
            let s = (self.0[i] as u128) + (rhs.0[i] as u128) + carry;
            out[i] = s as u64;
            carry = s >> 64;
            i += 1;
        }
        (Self(out), carry as u64)
    }

    fn sbb(self, rhs: Self) -> (Self, u64) {
        let mut out = [0u64; 6];
        let mut borrow = 0u128;
        let mut i = 0usize;
        while i < 6 {
            let a = self.0[i] as u128;
            let b = (rhs.0[i] as u128) + borrow;
            out[i] = a.wrapping_sub(b) as u64;
            borrow = (a < b) as u128;
            i += 1;
        }
        (Self(out), borrow as u64)
    }

    #[allow(dead_code)]
    fn ct_lt(self, rhs: Self) -> u64 {
        self.sbb(rhs).1
    }

    fn reduce_once(self, m: Self) -> Self {
        let (sub, borrow) = self.sbb(m);
        Self::ct_select(sub, self, borrow)
    }

    fn add_mod(self, rhs: Self, m: Self) -> Self {
        let (sum, carry) = self.adc(rhs);
        let (sub, borrow) = sum.sbb(m);
        Self::ct_select(sub, sum, (carry ^ 1) & borrow)
    }

    fn sub_mod(self, rhs: Self, m: Self) -> Self {
        let (diff, borrow) = self.sbb(rhs);
        let (fixed, _) = diff.adc(m);
        Self::ct_select(diff, fixed, borrow)
    }

    fn mul_mod(self, rhs: Self, m: Self) -> Self {
        let mut acc = Self::ZERO;
        let mut bit_idx = 384usize;
        while bit_idx > 0 {
            bit_idx -= 1;
            acc = acc.add_mod(acc, m);
            let bit = (rhs.0[bit_idx / 64] >> (bit_idx % 64)) & 1;
            let added = acc.add_mod(self, m);
            acc = Self::ct_select(acc, added, bit);
        }
        acc
    }

    fn pow_mod(self, exp: Self, m: Self) -> Self {
        let mut base = self.reduce_once(m);
        let mut acc = Self::ONE;
        let mut bit_idx = 0usize;
        while bit_idx < 384 {
            let bit = (exp.0[bit_idx / 64] >> (bit_idx % 64)) & 1;
            let prod = acc.mul_mod(base, m);
            acc = Self::ct_select(acc, prod, bit);
            base = base.mul_mod(base, m);
            bit_idx += 1;
        }
        acc
    }

    fn inv_mod_prime(self, m: Self) -> Self {
        let mut two = Self::ZERO;
        two.0[0] = 2;
        let (exp, _) = m.sbb(two);
        self.pow_mod(exp, m)
    }
}

/// Affine point on NIST P-384 (Group 20).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcPoint384 {
    x: U384,
    y: U384,
}

impl EcPoint384 {
    pub fn x_bytes(&self) -> [u8; 48] {
        self.x.to_be_bytes()
    }

    pub fn y_bytes(&self) -> [u8; 48] {
        self.y.to_be_bytes()
    }

    pub fn is_on_curve(&self) -> bool {
        let lhs = self.y.mul_mod(self.y, P384_P);
        let x2 = self.x.mul_mod(self.x, P384_P);
        let x3 = x2.mul_mod(self.x, P384_P);
        let two_x = self.x.add_mod(self.x, P384_P);
        let three_x = two_x.add_mod(self.x, P384_P);
        let rhs = x3.sub_mod(three_x, P384_P).add_mod(P384_B, P384_P);
        lhs.ct_eq(rhs) == 1
    }
}

#[derive(Clone, Copy)]
struct JacobianPoint384 {
    x: U384,
    y: U384,
    z: U384,
}

impl JacobianPoint384 {
    const INFINITY: Self = Self {
        x: U384::ONE,
        y: U384::ONE,
        z: U384::ZERO,
    };

    fn from_affine(p: EcPoint384) -> Self {
        Self {
            x: p.x,
            y: p.y,
            z: U384::ONE,
        }
    }

    fn to_affine(self) -> Option<EcPoint384> {
        if self.z.ct_is_zero() == 1 {
            return None;
        }
        let z_inv = self.z.inv_mod_prime(P384_P);
        let z_inv2 = z_inv.mul_mod(z_inv, P384_P);
        let z_inv3 = z_inv2.mul_mod(z_inv, P384_P);
        Some(EcPoint384 {
            x: self.x.mul_mod(z_inv2, P384_P),
            y: self.y.mul_mod(z_inv3, P384_P),
        })
    }

    fn ct_select(a: Self, b: Self, choice: u64) -> Self {
        Self {
            x: U384::ct_select(a.x, b.x, choice),
            y: U384::ct_select(a.y, b.y, choice),
            z: U384::ct_select(a.z, b.z, choice),
        }
    }

    fn double(self) -> Self {
        let is_inf = self.z.ct_is_zero() | self.y.ct_is_zero();
        let z2 = self.z.mul_mod(self.z, P384_P);
        let y2 = self.y.mul_mod(self.y, P384_P);
        let y4 = y2.mul_mod(y2, P384_P);
        let xy2 = self.x.mul_mod(y2, P384_P);
        let two_xy2 = xy2.add_mod(xy2, P384_P);
        let s = two_xy2.add_mod(two_xy2, P384_P);
        let prod = self
            .x
            .sub_mod(z2, P384_P)
            .mul_mod(self.x.add_mod(z2, P384_P), P384_P);
        let m = prod.add_mod(prod, P384_P).add_mod(prod, P384_P);
        let x3 = m.mul_mod(m, P384_P).sub_mod(s.add_mod(s, P384_P), P384_P);
        let two_y4 = y4.add_mod(y4, P384_P);
        let four_y4 = two_y4.add_mod(two_y4, P384_P);
        let eight_y4 = four_y4.add_mod(four_y4, P384_P);
        let y3 = m
            .mul_mod(s.sub_mod(x3, P384_P), P384_P)
            .sub_mod(eight_y4, P384_P);
        let yz = self.y.mul_mod(self.z, P384_P);
        Self::ct_select(
            Self {
                x: x3,
                y: y3,
                z: yz.add_mod(yz, P384_P),
            },
            Self::INFINITY,
            is_inf,
        )
    }

    fn add(self, rhs: Self) -> Self {
        let p_inf = self.z.ct_is_zero();
        let q_inf = rhs.z.ct_is_zero();
        let z1z1 = self.z.mul_mod(self.z, P384_P);
        let z2z2 = rhs.z.mul_mod(rhs.z, P384_P);
        let u1 = self.x.mul_mod(z2z2, P384_P);
        let u2 = rhs.x.mul_mod(z1z1, P384_P);
        let s1 = self.y.mul_mod(z2z2.mul_mod(rhs.z, P384_P), P384_P);
        let s2 = rhs.y.mul_mod(z1z1.mul_mod(self.z, P384_P), P384_P);
        let h = u2.sub_mod(u1, P384_P);
        let r = s2.sub_mod(s1, P384_P);
        let h_zero = h.ct_is_zero();
        let r_zero = r.ct_is_zero();
        let hh = h.mul_mod(h, P384_P);
        let hhh = hh.mul_mod(h, P384_P);
        let v = u1.mul_mod(hh, P384_P);
        let x3 = r
            .mul_mod(r, P384_P)
            .sub_mod(hhh, P384_P)
            .sub_mod(v.add_mod(v, P384_P), P384_P);
        let y3 = r
            .mul_mod(v.sub_mod(x3, P384_P), P384_P)
            .sub_mod(s1.mul_mod(hhh, P384_P), P384_P);
        let z3 = self.z.mul_mod(rhs.z, P384_P).mul_mod(h, P384_P);
        let mut res = Self {
            x: x3,
            y: y3,
            z: z3,
        };
        let is_double = h_zero & r_zero & (p_inf ^ 1) & (q_inf ^ 1);
        res = Self::ct_select(res, self.double(), is_double);
        let is_neg = h_zero & (r_zero ^ 1) & (p_inf ^ 1) & (q_inf ^ 1);
        res = Self::ct_select(res, Self::INFINITY, is_neg);
        res = Self::ct_select(res, rhs, p_inf);
        Self::ct_select(res, self, q_inf)
    }
}

/// Constant-time P-384 scalar multiplication `k * P`.
fn scalar_mul_p384(k: U384, p: EcPoint384) -> Option<EcPoint384> {
    let base = JacobianPoint384::from_affine(p);
    let mut acc = JacobianPoint384::INFINITY;
    let mut bit_idx = 384usize;
    while bit_idx > 0 {
        bit_idx -= 1;
        acc = acc.double();
        let word = bit_idx / 64;
        let bit = (k.0[word] >> (bit_idx % 64)) & 1;
        let added = acc.add(base);
        acc = JacobianPoint384::ct_select(acc, added, bit);
    }
    acc.to_affine()
}

fn expand_message_xmd_sha384(msg: &[u8], dst: &[u8], out: &mut [u8]) {
    let ell = out.len().div_ceil(48);
    let Ok(out_len_u16) = u16::try_from(out.len()) else {
        return;
    };
    if ell > 255 {
        return;
    }
    let mut oversize_dst = [0u8; 48];
    let dst_prime: &[u8] = if dst.len() > 255 {
        oversize_dst = sha384_vector(&[b"H2C-OVERSIZE-DST-", dst]);
        &oversize_dst
    } else {
        dst
    };
    let dst_len = [dst_prime.len() as u8];
    let z_pad = [0u8; 128];
    let l_i_b_str = out_len_u16.to_be_bytes();
    let zero_byte = [0u8];

    let mut b0 = sha384_vector(&[&z_pad, msg, &l_i_b_str, &zero_byte, dst_prime, &dst_len]);
    let mut b_prev = sha384_vector(&[&b0, &[1u8], dst_prime, &dst_len]);

    let mut written = 0usize;
    let first_copy = out.len().min(48);
    out[..first_copy].copy_from_slice(&b_prev[..first_copy]);
    written += first_copy;

    let mut xored = [0u8; 48];
    let mut i = 2usize;
    while i <= ell {
        let mut j = 0usize;
        while j < 48 {
            xored[j] = b0[j] ^ b_prev[j];
            j += 1;
        }
        b_prev = sha384_vector(&[&xored, &[i as u8], dst_prime, &dst_len]);
        let take = (out.len() - written).min(48);
        out[written..written + take].copy_from_slice(&b_prev[..take]);
        written += take;
        i += 1;
    }
    zeroize_bytes(&mut b0);
    zeroize_bytes(&mut b_prev);
    zeroize_bytes(&mut xored);
    zeroize_bytes(&mut oversize_dst);
}

fn reduce_72_mod_p384(bytes: &[u8]) -> U384 {
    const R384: U384 = U384([
        0xFFFF_FFFF_0000_0001,
        0x0000_0000_FFFF_FFFF,
        0x0000_0000_0000_0001,
        0,
        0,
        0,
    ]);
    let mut hi_bytes = [0u8; 48];
    hi_bytes[24..48].copy_from_slice(&bytes[0..24]);
    let mut lo_bytes = [0u8; 48];
    lo_bytes.copy_from_slice(&bytes[24..72]);

    let hi = U384::from_be_bytes(&hi_bytes).reduce_once(P384_P);
    let lo_mod = U384::from_be_bytes(&lo_bytes)
        .reduce_once(P384_P)
        .reduce_once(P384_P);
    hi.mul_mod(R384, P384_P).add_mod(lo_mod, P384_P)
}

/// RFC 9380 §6.6.2 Simplified SWU map for NIST P-384 (`Z = -12`).
pub fn map_to_curve_simple_swu_p384(u: &[u8; 48]) -> EcPoint384 {
    let u = U384::from_be_bytes(u).reduce_once(P384_P);
    let mut twelve = U384::ZERO;
    twelve.0[0] = 12;
    let mut three = U384::ZERO;
    three.0[0] = 3;
    let mut thirtysix = U384::ZERO;
    thirtysix.0[0] = 36;

    let z = P384_P.sub_mod(twelve, P384_P);
    let a = P384_P.sub_mod(three, P384_P);
    let neg_b_div_a = P384_B.mul_mod(three.inv_mod_prime(P384_P), P384_P);
    let b_div_za = P384_B.mul_mod(thirtysix.inv_mod_prime(P384_P), P384_P);

    let u2 = u.mul_mod(u, P384_P);
    let zu2 = z.mul_mod(u2, P384_P);
    let tv1 = zu2.mul_mod(zu2, P384_P).add_mod(zu2, P384_P);
    let tv1_zero = tv1.ct_is_zero();
    let x1_nz = neg_b_div_a.mul_mod(U384::ONE.add_mod(tv1.inv_mod_prime(P384_P), P384_P), P384_P);
    let x1 = U384::ct_select(x1_nz, b_div_za, tv1_zero);

    let gx1 = x1
        .mul_mod(x1, P384_P)
        .mul_mod(x1, P384_P)
        .add_mod(a.mul_mod(x1, P384_P), P384_P)
        .add_mod(P384_B, P384_P);
    let x2 = zu2.mul_mod(x1, P384_P);
    let gx2 = x2
        .mul_mod(x2, P384_P)
        .mul_mod(x2, P384_P)
        .add_mod(a.mul_mod(x2, P384_P), P384_P)
        .add_mod(P384_B, P384_P);

    let y1_cand = gx1.pow_mod(P384_P_PLUS_1_DIV_4, P384_P);
    let is_gx1_sq = y1_cand.mul_mod(y1_cand, P384_P).ct_eq(gx1);
    let x = U384::ct_select(x2, x1, is_gx1_sq);
    let y2 = U384::ct_select(gx2, gx1, is_gx1_sq);
    let y_cand = y2.pow_mod(P384_P_PLUS_1_DIV_4, P384_P);
    let flip = (y_cand.0[0] ^ u.0[0]) & 1;
    let y = U384::ct_select(y_cand, P384_P.sub_mod(y_cand, P384_P), flip);
    EcPoint384 { x, y }
}

/// RFC 9380 `hash_to_curve` for `P384_XMD:SHA-384_SSWU_RO_`.
pub fn hash_to_curve_p384(msg: &[u8], dst: &[u8]) -> EcPoint384 {
    let mut uniform = [0u8; 144];
    expand_message_xmd_sha384(msg, dst, &mut uniform);
    let u0 = reduce_72_mod_p384(&uniform[0..72]);
    let u1 = reduce_72_mod_p384(&uniform[72..144]);
    zeroize_bytes(&mut uniform);

    let q0 = map_to_curve_simple_swu_p384(&u0.to_be_bytes());
    let q1 = map_to_curve_simple_swu_p384(&u1.to_be_bytes());
    let sum = JacobianPoint384::from_affine(q0).add(JacobianPoint384::from_affine(q1));
    sum.to_affine().unwrap_or(q0)
}

/// Computes an HMAC-SHA256 Anti-Clogging Token for `sta_mac` and `group`.
pub fn compute_anticlog_token(secret: &[u8; 32], sta_mac: &[u8; 6], group: u16) -> [u8; 32] {
    hmac_sha256_vector(secret, &[sta_mac, &group.to_le_bytes()])
}

/// Verifies a peer's reflected Anti-Clogging Token in constant time.
pub fn verify_anticlog_token(
    secret: &[u8; 32],
    sta_mac: &[u8; 6],
    group: u16,
    token: &[u8],
) -> bool {
    if token.len() != 32 {
        return false;
    }
    let expected = compute_anticlog_token(secret, sta_mac, group);
    ct_eq(&expected, token)
}

/// Verifies an SAE-PK (`AKM 00-0F-AC:24`) public key fingerprint against the SAE-PK modifier.
pub fn verify_sae_pk_fingerprint(k_ap_der: &[u8], modifier: &[u8], expected_fp: &[u8]) -> bool {
    if expected_fp.is_empty() || expected_fp.len() > 32 {
        return false;
    }
    let hash = sha256_vector(&[k_ap_der, modifier]);
    ct_eq(&hash[..expected_fp.len()], expected_fp)
}

/// WPA3-SAE Commit message payload (group 19: P-256).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SaeCommit {
    pub scalar: [u8; 32],
    pub element_x: [u8; 32],
    pub element_y: [u8; 32],
}

/// WPA3-SAE Confirm message payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SaeConfirm {
    pub send_confirm: u16,
    pub confirm: [u8; 32],
}

/// Internal protocol phase of [`SaeState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SaePhase {
    Init,
    Committed,
    Confirmed,
    Accepted,
}

/// WPA3-SAE P-256 Dragonfly peer state machine.
pub struct SaeState {
    phase: SaePhase,
    pwe: EcPoint,
    rand: U256,
    own_scalar: U256,
    own_element: EcPoint,
    peer_scalar: U256,
    peer_element: EcPoint,
    kck: [u8; 32],
    pmk: [u8; 32],
    send_confirm: u16,
    peer_send_confirm: u16,
}

impl SaeState {
    /// Creates a new SAE state machine initialized with a derived PWE.
    pub fn new(pwe: EcPoint) -> Self {
        Self {
            phase: SaePhase::Init,
            pwe,
            rand: U256::ZERO,
            own_scalar: U256::ZERO,
            own_element: pwe,
            peer_scalar: U256::ZERO,
            peer_element: pwe,
            kck: [0u8; 32],
            pmk: [0u8; 32],
            send_confirm: 0,
            peer_send_confirm: 0,
        }
    }

    /// Builds the local SAE Commit message using caller-supplied `rand_bytes` and `mask_bytes`.
    pub fn build_commit(
        &mut self,
        rand_bytes: &[u8; 32],
        mask_bytes: &[u8; 32],
    ) -> Result<SaeCommit, SaeError> {
        if self.phase != SaePhase::Init {
            return Err(SaeError::InvalidState);
        }
        let mut rand = parse_nonzero_scalar(rand_bytes)?;
        let mut mask = match parse_nonzero_scalar(mask_bytes) {
            Ok(m) => m,
            Err(err) => {
                rand.zeroize();
                return Err(err);
            }
        };
        let scalar = rand.add_mod(mask, P256_Q);
        if scalar.ct_is_zero() == 1 || scalar.ct_eq(U256::ONE) == 1 {
            rand.zeroize();
            mask.zeroize();
            return Err(SaeError::InvalidScalar);
        }

        // element = -(mask * PWE) = (q - mask) * PWE
        let mut neg_mask = P256_Q.sub_mod(mask, P256_Q);
        let Some(element) = scalar_mul(neg_mask, self.pwe) else {
            rand.zeroize();
            mask.zeroize();
            neg_mask.zeroize();
            return Err(SaeError::InvalidScalar);
        };

        self.rand = rand;
        self.own_scalar = scalar;
        self.own_element = element;
        self.phase = SaePhase::Committed;

        rand.zeroize();
        mask.zeroize();
        neg_mask.zeroize();

        Ok(SaeCommit {
            scalar: scalar.to_be_bytes(),
            element_x: element.x_bytes(),
            element_y: element.y_bytes(),
        })
    }

    /// Processes a peer's SAE Commit message and derives `KCK` and `PMK`.
    pub fn process_commit(&mut self, peer: &SaeCommit) -> Result<(), SaeError> {
        if self.phase != SaePhase::Committed {
            return Err(SaeError::InvalidState);
        }

        let peer_scalar = U256::from_be_bytes(&peer.scalar);
        if peer_scalar.ct_lt(P256_Q) == 0
            || peer_scalar.ct_is_zero() == 1
            || peer_scalar.ct_eq(U256::ONE) == 1
        {
            return Err(SaeError::InvalidPeerScalar);
        }

        let peer_element = EcPoint::from_be_bytes(&peer.element_x, &peer.element_y)?;
        if peer_scalar.ct_eq(self.own_scalar) == 1 && peer_element == self.own_element {
            return Err(SaeError::ReflectionDetected);
        }

        // K = rand * (peer_scalar * PWE + peer_element)
        let sp = scalar_mul(peer_scalar, self.pwe).ok_or(SaeError::DegenerateSharedSecret)?;
        let sum_jac = JacobianPoint::from_affine(sp).add(JacobianPoint::from_affine(peer_element));
        let sum_aff = sum_jac
            .to_affine()
            .ok_or(SaeError::DegenerateSharedSecret)?;
        let mut k_pt = scalar_mul(self.rand, sum_aff).ok_or(SaeError::DegenerateSharedSecret)?;

        let mut k_bytes = k_pt.x_bytes();
        k_pt.zeroize();
        let mut keyseed = hmac_sha256_vector(&[0u8; 32], &[&k_bytes]);
        zeroize_bytes(&mut k_bytes);

        let context = self.own_scalar.add_mod(peer_scalar, P256_Q).to_be_bytes();
        // KDF-512(keyseed, "SAE KCK and PMK", context) -> 32B KCK || 32B PMK
        let len_bits: [u8; 2] = 512u16.to_le_bytes();
        self.kck = hmac_sha256_vector(
            &keyseed,
            &[&1u16.to_le_bytes(), b"SAE KCK and PMK", &context, &len_bits],
        );
        self.pmk = hmac_sha256_vector(
            &keyseed,
            &[&2u16.to_le_bytes(), b"SAE KCK and PMK", &context, &len_bits],
        );
        zeroize_bytes(&mut keyseed);

        self.peer_scalar = peer_scalar;
        self.peer_element = peer_element;
        self.phase = SaePhase::Confirmed;
        Ok(())
    }

    /// Builds the local SAE Confirm message.
    pub fn build_confirm(&mut self) -> Result<SaeConfirm, SaeError> {
        if self.phase != SaePhase::Confirmed && self.phase != SaePhase::Accepted {
            return Err(SaeError::InvalidState);
        }
        self.send_confirm = self
            .send_confirm
            .checked_add(1)
            .ok_or(SaeError::InvalidState)?;
        let confirm = compute_confirm_tag(
            &self.kck,
            self.send_confirm,
            self.own_scalar,
            self.own_element,
            self.peer_scalar,
            self.peer_element,
        );
        Ok(SaeConfirm {
            send_confirm: self.send_confirm,
            confirm,
        })
    }

    /// Verifies the peer's SAE Confirm message and returns the 32-byte `PMK` on success.
    pub fn process_confirm(&mut self, peer_confirm: &SaeConfirm) -> Result<[u8; 32], SaeError> {
        if self.phase != SaePhase::Confirmed && self.phase != SaePhase::Accepted {
            return Err(SaeError::InvalidState);
        }
        if peer_confirm.send_confirm == 0 || peer_confirm.send_confirm <= self.peer_send_confirm {
            return Err(SaeError::ConfirmMismatch);
        }
        let expected = compute_confirm_tag(
            &self.kck,
            peer_confirm.send_confirm,
            self.peer_scalar,
            self.peer_element,
            self.own_scalar,
            self.own_element,
        );
        if !ct_eq(&expected, &peer_confirm.confirm) {
            return Err(SaeError::ConfirmMismatch);
        }
        self.peer_send_confirm = peer_confirm.send_confirm;
        self.phase = SaePhase::Accepted;
        Ok(self.pmk)
    }
}

impl Drop for SaeState {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.kck);
        zeroize_bytes(&mut self.pmk);
        self.pwe.x.zeroize();
        self.pwe.y.zeroize();
        self.rand.zeroize();
        self.own_scalar.zeroize();
        self.own_element.x.zeroize();
        self.own_element.y.zeroize();
        self.peer_scalar.zeroize();
        self.peer_element.x.zeroize();
        self.peer_element.y.zeroize();
    }
}

fn parse_nonzero_scalar(bytes: &[u8; 32]) -> Result<U256, SaeError> {
    let val = U256::from_be_bytes(bytes);
    if val.ct_lt(P256_Q) == 0 || val.ct_is_zero() == 1 {
        return Err(SaeError::InvalidScalar);
    }
    Ok(val)
}

fn compute_confirm_tag(
    kck: &[u8; 32],
    send_confirm: u16,
    first_scalar: U256,
    first_element: EcPoint,
    second_scalar: U256,
    second_element: EcPoint,
) -> [u8; 32] {
    hmac_sha256_vector(
        kck,
        &[
            &send_confirm.to_le_bytes(),
            &first_scalar.to_be_bytes(),
            &first_element.x_bytes(),
            &first_element.y_bytes(),
            &second_scalar.to_be_bytes(),
            &second_element.x_bytes(),
            &second_element.y_bytes(),
        ],
    )
}

#[cfg(all(test, not(miri)))]
mod tests {
    use super::*;

    #[test]
    #[cfg(not(miri))]
    fn test_sae_p256_key_exchange_matches_and_rejects_bad_password_or_tamper() {
        let ssid = b"TestWPA3Network";
        let sta_mac = [0x02, 0x00, 0x00, 0x00, 0x02, 0x00];
        let ap_mac = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];
        let sta_pwe =
            derive_pwe_h2e(ssid, b"correct-horse-battery", None, &sta_mac, &ap_mac).expect("sta");
        let ap_pwe =
            derive_pwe_h2e(ssid, b"correct-horse-battery", None, &ap_mac, &sta_mac).expect("ap");
        assert_eq!(sta_pwe, ap_pwe);
        assert!(sta_pwe.is_on_curve());

        let mut sta = SaeState::new(sta_pwe);
        let mut ap = SaeState::new(ap_pwe);

        let sta_rand = [0x11u8; 32];
        let sta_mask = [0x22u8; 32];
        let ap_rand = [0x33u8; 32];
        let ap_mask = [0x44u8; 32];

        let sta_commit = sta.build_commit(&sta_rand, &sta_mask).expect("sta commit");
        let ap_commit = ap.build_commit(&ap_rand, &ap_mask).expect("ap commit");

        sta.process_commit(&ap_commit).expect("sta process commit");
        ap.process_commit(&sta_commit).expect("ap process commit");

        let sta_confirm = sta.build_confirm().expect("sta confirm");
        let ap_confirm = ap.build_confirm().expect("ap confirm");

        let sta_pmk = sta.process_confirm(&ap_confirm).expect("sta pmk");
        let ap_pmk = ap.process_confirm(&sta_confirm).expect("ap pmk");
        assert_eq!(sta_pmk, ap_pmk);
        assert_ne!(sta_pmk, [0u8; 32]);

        // Tampered confirm must be rejected.
        let mut bad_confirm = ap_confirm;
        bad_confirm.confirm[0] ^= 0xFF;
        assert_eq!(
            sta.process_confirm(&bad_confirm),
            Err(SaeError::ConfirmMismatch)
        );

        // Wrong password must fail confirm verification.
        let wrong_pwe =
            derive_pwe_h2e(ssid, b"wrong-password", None, &sta_mac, &ap_mac).expect("wrong pwe");
        let mut rogue = SaeState::new(wrong_pwe);
        let rogue_commit = rogue
            .build_commit(&[0x55u8; 32], &[0x66u8; 32])
            .expect("rogue commit");
        let mut ap2 = SaeState::new(ap_pwe);
        let ap2_commit = ap2.build_commit(&ap_rand, &ap_mask).expect("ap2 commit");
        rogue.process_commit(&ap2_commit).expect("rogue process");
        ap2.process_commit(&rogue_commit).expect("ap2 process");
        let rogue_confirm = rogue.build_confirm().expect("rogue confirm");
        assert_eq!(
            ap2.process_confirm(&rogue_confirm),
            Err(SaeError::ConfirmMismatch)
        );
    }

    #[test]
    #[cfg(not(miri))]
    fn test_sae_h2e_pt_and_pwe_hostap_known_answer_vectors() {
        let ssid = b"TestSAE-H2E";
        let pass = b"correct horse battery staple";
        let aa = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];
        let spa = [0x02, 0x00, 0x00, 0x00, 0x02, 0x00];
        let other = [0x02, 0x00, 0x00, 0x00, 0x03, 0x00];

        // 1. Group 19 (P-256), no identifier.
        let pt = derive_pt_h2e(ssid, pass, None).expect("pt p256");
        assert!(pt.is_on_curve());
        assert_eq!(
            pt.x_bytes(),
            [
                0xb0, 0x46, 0x2e, 0xa8, 0x7c, 0x64, 0xf7, 0x2b, 0x57, 0x7f, 0x4d, 0x1a, 0xca, 0x9c,
                0xe8, 0x13, 0x99, 0xdc, 0x15, 0x28, 0x4b, 0xe5, 0x77, 0x9f, 0x9e, 0x48, 0xf7, 0x2d,
                0x11, 0x70, 0x50, 0x97,
            ]
        );
        assert_eq!(
            pt.y_bytes(),
            [
                0x32, 0x4e, 0x43, 0xe8, 0xce, 0x01, 0x80, 0x96, 0x78, 0xd1, 0x0d, 0xf7, 0xae, 0x1a,
                0xe5, 0x49, 0xda, 0x3e, 0xb5, 0x4b, 0x93, 0x48, 0x8b, 0x73, 0xb8, 0x0a, 0x78, 0x21,
                0x12, 0xbf, 0x4a, 0x46,
            ]
        );
        let pwe_a = derive_pwe_h2e(ssid, pass, None, &aa, &spa).expect("pwe a");
        let pwe_b = derive_pwe_h2e(ssid, pass, None, &spa, &aa).expect("pwe b");
        let pwe_other = derive_pwe_h2e(ssid, pass, None, &aa, &other).expect("pwe other");
        assert_eq!(pwe_a, pwe_b);
        assert_ne!(pwe_a, pwe_other, "PWE must bind peer MAC addresses");
        assert_ne!(pwe_a, pt, "PWE must not equal raw PT");
        assert_eq!(
            pwe_a.x_bytes(),
            [
                0x02, 0x03, 0xe8, 0x7b, 0x38, 0x9f, 0x48, 0x6c, 0xed, 0x92, 0xe7, 0x12, 0xc6, 0xe9,
                0xb6, 0xc0, 0x0f, 0xa6, 0xfa, 0xbb, 0x41, 0xda, 0x34, 0xdd, 0xf0, 0x42, 0x0a, 0x87,
                0x3b, 0x82, 0x05, 0x99,
            ]
        );
        assert_eq!(
            pwe_a.y_bytes(),
            [
                0x7f, 0x5e, 0x61, 0x27, 0x12, 0x7f, 0x14, 0x30, 0xe4, 0xdc, 0xf7, 0x44, 0x6a, 0x32,
                0x49, 0x57, 0x06, 0x70, 0x53, 0x77, 0xa9, 0x37, 0x75, 0x89, 0xb6, 0x6e, 0x71, 0x15,
                0x12, 0x2b, 0x4f, 0x31,
            ]
        );

        // 2. Group 19 (P-256), with password identifier "device-42".
        let pt_id = derive_pt_h2e(ssid, pass, Some(b"device-42")).expect("pt id");
        assert_eq!(
            pt_id.x_bytes(),
            [
                0x0e, 0xc6, 0xca, 0xd5, 0x61, 0x78, 0x9a, 0x60, 0x0c, 0xb8, 0x7a, 0x2d, 0xfa, 0xa8,
                0x22, 0x84, 0x37, 0x41, 0x3b, 0x22, 0x24, 0xc6, 0x4d, 0x87, 0xc0, 0xa2, 0xc6, 0xb9,
                0x72, 0xad, 0xee, 0x50,
            ]
        );
        let pwe_id = derive_pwe_h2e(ssid, pass, Some(b"device-42"), &aa, &spa).expect("pwe id");
        assert_eq!(
            pwe_id.x_bytes(),
            [
                0x40, 0x95, 0x49, 0x93, 0x08, 0x83, 0x44, 0xeb, 0x14, 0xe9, 0x07, 0xba, 0x05, 0x51,
                0x7e, 0xce, 0xe5, 0x68, 0x38, 0x56, 0x83, 0xdb, 0x38, 0xf5, 0x5c, 0xe8, 0xf0, 0x21,
                0xdf, 0xec, 0x2d, 0x2b,
            ]
        );
        assert_eq!(
            pwe_id.y_bytes(),
            [
                0x16, 0x6b, 0x34, 0x86, 0xb5, 0xfc, 0x7a, 0x50, 0x5f, 0xfc, 0x5b, 0xf6, 0x1f, 0x0d,
                0x4e, 0xfb, 0x96, 0x17, 0x6e, 0xe7, 0xe8, 0x26, 0x23, 0x0b, 0xe2, 0xa2, 0x02, 0xa8,
                0xbf, 0x99, 0xd3, 0xfa,
            ]
        );

        // 3. Group 20 (P-384), no identifier.
        let pt384 = derive_pt_h2e_p384(ssid, pass, None).expect("pt p384");
        assert!(pt384.is_on_curve());
        assert_eq!(
            pt384.x_bytes(),
            [
                0x00, 0x5c, 0xd3, 0x97, 0xde, 0x9d, 0x90, 0x70, 0xf9, 0xe8, 0xfe, 0x90, 0xd5, 0x4a,
                0x3c, 0xa3, 0x01, 0x04, 0x35, 0x8a, 0x3e, 0x52, 0xf5, 0x9c, 0xa6, 0xeb, 0xfd, 0xc3,
                0x74, 0x78, 0xd8, 0x0a, 0xe1, 0xa0, 0x76, 0xe2, 0xe0, 0x73, 0xe5, 0x91, 0x5f, 0xb8,
                0xfd, 0x24, 0x1a, 0xfa, 0x8e, 0xe9,
            ]
        );
        let pwe384 = derive_pwe_h2e_p384(ssid, pass, None, &aa, &spa).expect("pwe p384");
        assert!(pwe384.is_on_curve());
        assert_eq!(
            pwe384.x_bytes(),
            [
                0xf1, 0x29, 0x1d, 0x46, 0xac, 0x7e, 0xcb, 0x95, 0x7e, 0xf6, 0xc9, 0x28, 0xb5, 0x77,
                0xda, 0x4b, 0x2f, 0x4c, 0x7f, 0xbd, 0xac, 0x41, 0xf3, 0x2c, 0xee, 0xa7, 0xf3, 0x8f,
                0xca, 0xb2, 0xeb, 0xe1, 0x22, 0xf3, 0x14, 0x59, 0xb0, 0xc3, 0x55, 0xf4, 0xac, 0x26,
                0xd1, 0x42, 0xef, 0x3a, 0x21, 0x09,
            ]
        );
        assert_eq!(
            pwe384.y_bytes(),
            [
                0x7f, 0x3a, 0x8c, 0xf4, 0x63, 0xfd, 0xab, 0xbb, 0xec, 0x64, 0xba, 0xdd, 0x58, 0x39,
                0x96, 0x11, 0x1c, 0x45, 0xef, 0xe6, 0x3c, 0x44, 0x1e, 0xa3, 0x70, 0xf1, 0xc9, 0x63,
                0xbe, 0xd0, 0x3c, 0x1b, 0xf3, 0x1e, 0x8a, 0x56, 0xa7, 0xd4, 0xd3, 0x27, 0x7f, 0xa9,
                0x83, 0x75, 0x13, 0xe6, 0x9e, 0xcd,
            ]
        );
    }

    #[test]
    #[cfg(not(miri))]
    fn test_rfc9380_p256_sswu_and_hash_to_curve_vectors() {
        // RFC 9380 Appendix J.1.1: P256_XMD:SHA-256_SSWU_RO_, msg = b"abc"
        let dst = b"QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_RO_";
        let pt = hash_to_curve_p256(b"abc", dst);
        let expected_x: [u8; 32] = [
            0x0b, 0xb8, 0xb8, 0x74, 0x85, 0x55, 0x1a, 0xa4, 0x3e, 0xd5, 0x4f, 0x00, 0x92, 0x30,
            0x45, 0x0b, 0x49, 0x2f, 0xea, 0xd5, 0xf1, 0xcc, 0x91, 0x65, 0x87, 0x75, 0xda, 0xc4,
            0xa3, 0x38, 0x8a, 0x0f,
        ];
        let expected_y: [u8; 32] = [
            0x5c, 0x41, 0xb3, 0xd0, 0x73, 0x1a, 0x27, 0xa7, 0xb1, 0x4b, 0xc0, 0xbf, 0x0c, 0xcd,
            0xed, 0x2d, 0x87, 0x51, 0xf8, 0x34, 0x93, 0x40, 0x4c, 0x84, 0xa8, 0x8e, 0x71, 0xff,
            0xd4, 0x24, 0x21, 0x2e,
        ];
        assert_eq!(pt.x_bytes(), expected_x);
        assert_eq!(pt.y_bytes(), expected_y);
        assert!(pt.is_on_curve());
    }

    #[test]
    #[cfg(not(miri))]
    fn test_rfc9380_p384_sswu_and_hash_to_curve_vectors() {
        // RFC 9380 Appendix J.2.1: P384_XMD:SHA-384_SSWU_RO_, msg = b"abc"
        let dst = b"QUUX-V01-CS02-with-P384_XMD:SHA-384_SSWU_RO_";
        let pt = hash_to_curve_p384(b"abc", dst);
        let expected_x: [u8; 48] = [
            0xe0, 0x2f, 0xc1, 0xa5, 0xf4, 0x4a, 0x75, 0x19, 0x41, 0x9d, 0xd3, 0x14, 0xe2, 0x98,
            0x63, 0xf3, 0x0d, 0xf5, 0x5a, 0x51, 0x4d, 0xa2, 0xd6, 0x55, 0x77, 0x5a, 0x81, 0xd4,
            0x13, 0x00, 0x3c, 0x4d, 0x4e, 0x7f, 0xd5, 0x9a, 0xf0, 0x82, 0x6d, 0xfa, 0xad, 0x42,
            0x00, 0xac, 0x6f, 0x60, 0xab, 0xe1,
        ];
        let expected_y: [u8; 48] = [
            0x01, 0xf6, 0x38, 0xd0, 0x4d, 0x98, 0x67, 0x7d, 0x65, 0xbe, 0xf9, 0x9a, 0xef, 0x1a,
            0x12, 0xa7, 0x0a, 0x4c, 0xbb, 0x92, 0x70, 0xec, 0x55, 0x24, 0x8c, 0x04, 0x53, 0x0d,
            0x8b, 0xc1, 0xf8, 0xf9, 0x0f, 0x8a, 0x6a, 0x85, 0x9a, 0x7c, 0x1f, 0x1d, 0xdc, 0xce,
            0xdf, 0x8f, 0x96, 0xd6, 0x75, 0xf6,
        ];
        assert_eq!(pt.x_bytes(), expected_x);
        assert_eq!(pt.y_bytes(), expected_y);
        assert!(pt.is_on_curve());
    }

    #[test]
    #[cfg(not(miri))]
    fn test_sae_hp_pwe_and_send_confirm_replay_monotonicity() {
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let ap_mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let pwe1 = derive_pwe_hp(&sta_mac, &ap_mac, b"secret-passphrase").expect("hp pwe");
        let pwe2 =
            derive_pwe_hp(&ap_mac, &sta_mac, b"secret-passphrase").expect("hp pwe symmetric");
        assert_eq!(pwe1, pwe2);
        assert!(pwe1.is_on_curve());

        let mut sta = SaeState::new(pwe1);
        let mut ap = SaeState::new(pwe2);
        let c1 = sta.build_commit(&[0x11; 32], &[0x22; 32]).expect("c1");
        let c2 = ap.build_commit(&[0x33; 32], &[0x44; 32]).expect("c2");
        sta.process_commit(&c2).expect("sta process_commit");
        ap.process_commit(&c1).expect("ap process_commit");

        let ap_conf = ap.build_confirm().expect("ap build_confirm");
        assert_eq!(ap_conf.send_confirm, 1);
        let _pmk = sta.process_confirm(&ap_conf).expect("sta process_confirm");
        // Replaying the same send_confirm == 1 must be rejected!
        assert_eq!(
            sta.process_confirm(&ap_conf),
            Err(SaeError::ConfirmMismatch)
        );

        // Re-calling build_commit after Confirmed/Accepted must fail with InvalidState.
        assert_eq!(
            sta.build_commit(&[0x11; 32], &[0x22; 32]),
            Err(SaeError::InvalidState)
        );

        // send_confirm must fail with InvalidState on u16::MAX overflow instead of wrapping.
        sta.send_confirm = u16::MAX;
        assert_eq!(sta.build_confirm(), Err(SaeError::InvalidState));

        // Oversize DST (> 255 bytes) must follow RFC 9380 §5.3.3 instead of truncating len to u8.
        let long_dst = [b'A'; 260];
        let short_dst = [b'A'; 4];
        assert_ne!(
            hash_to_curve_p256(b"msg", &long_dst),
            hash_to_curve_p256(b"msg", &short_dst)
        );
        assert_ne!(
            hash_to_curve_p384(b"msg", &long_dst),
            hash_to_curve_p384(b"msg", &short_dst)
        );
    }
}
