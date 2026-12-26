//! AES-128, CBC, CMAC (OMAC1), Key Wrap, and GMAC implementations.
//!
//! Compliant with FIPS-197, RFC 3602, RFC 4493, RFC 3394, and NIST SP 800-38D.

use super::hash::{ct_eq, zeroize_bytes, zeroize_u32s};

/// Error type for AES operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AesError;

const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

#[inline(always)]
const fn delta_swap(x: u32, shift: u32, mask: u32) -> u32 {
    let t = ((x >> shift) ^ x) & mask;
    x ^ t ^ (t << shift)
}

#[inline(always)]
fn delta_swap_pair(a: &mut u32, b: &mut u32, shift: u32, mask: u32) {
    let t = ((*a >> shift) ^ *b) & mask;
    *b ^= t;
    *a ^= t << shift;
}

/// Bitslices four little-endian column words into 4 packed Row-Byte words.
///
/// Word `k` (`0..4`) holds bitplane `k` in its low nibbles (`0x0F0F_0F0F`) and
/// bitplane `k + 4` in its high nibbles (`0xF0F0_F0F0`), with byte `r` storing
/// row `r` (columns `0..4` in nibble bits `0..4`).
#[inline(always)]
fn bitslice_u32x4_rb(mut q0: u32, mut q1: u32, mut q2: u32, mut q3: u32) -> [u32; 4] {
    delta_swap_pair(&mut q0, &mut q1, 1, 0x5555_5555);
    delta_swap_pair(&mut q2, &mut q3, 1, 0x5555_5555);
    delta_swap_pair(&mut q0, &mut q2, 2, 0x3333_3333);
    delta_swap_pair(&mut q1, &mut q3, 2, 0x3333_3333);
    [q0, q1, q2, q3]
}

/// Bitslices one 16-byte block into 4 packed Row-Byte words.
#[inline(always)]
pub(crate) fn bitslice_16_quads(b: &[u8; 16]) -> [u32; 4] {
    bitslice_u32x4_rb(
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
        u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
    )
}

/// Bitslices one 16-byte block into Row-Byte low nibbles (`0x0F0F_0F0F`).
#[inline(always)]
pub(crate) fn bitslice_16_lo(b: &[u8; 16]) -> [u32; 8] {
    let [q0, q1, q2, q3] = bitslice_16_quads(b);
    [
        q0 & 0x0F0F_0F0F,
        q1 & 0x0F0F_0F0F,
        q2 & 0x0F0F_0F0F,
        q3 & 0x0F0F_0F0F,
        (q0 >> 4) & 0x0F0F_0F0F,
        (q1 >> 4) & 0x0F0F_0F0F,
        (q2 >> 4) & 0x0F0F_0F0F,
        (q3 >> 4) & 0x0F0F_0F0F,
    ]
}

/// Bitslices one 16-byte block directly into lane-1 high nibbles and XORs
/// into `x_hi`, avoiding intermediate low-nibble split/shift ops.
#[inline(always)]
pub(crate) fn bitslice_16_hi_xor(b: &[u8; 16], x_hi: &mut [u32; 8]) {
    let [q0, q1, q2, q3] = bitslice_16_quads(b);
    x_hi[0] ^= (q0 << 4) & 0xF0F0_F0F0;
    x_hi[1] ^= (q1 << 4) & 0xF0F0_F0F0;
    x_hi[2] ^= (q2 << 4) & 0xF0F0_F0F0;
    x_hi[3] ^= (q3 << 4) & 0xF0F0_F0F0;
    x_hi[4] ^= q0 & 0xF0F0_F0F0;
    x_hi[5] ^= q1 & 0xF0F0_F0F0;
    x_hi[6] ^= q2 & 0xF0F0_F0F0;
    x_hi[7] ^= q3 & 0xF0F0_F0F0;
}

/// Unbitslices 4 packed Row-Byte words to a 16-byte block.
#[inline(always)]
pub(crate) fn unbitslice_rb_quads(
    mut q0: u32,
    mut q1: u32,
    mut q2: u32,
    mut q3: u32,
    out: &mut [u8; 16],
) {
    delta_swap_pair(&mut q0, &mut q2, 2, 0x3333_3333);
    delta_swap_pair(&mut q1, &mut q3, 2, 0x3333_3333);
    delta_swap_pair(&mut q0, &mut q1, 1, 0x5555_5555);
    delta_swap_pair(&mut q2, &mut q3, 1, 0x5555_5555);
    out[0..4].copy_from_slice(&q0.to_le_bytes());
    out[4..8].copy_from_slice(&q1.to_le_bytes());
    out[8..12].copy_from_slice(&q2.to_le_bytes());
    out[12..16].copy_from_slice(&q3.to_le_bytes());
}

/// Unbitslices a clean lane-0 state (high nibbles zero) to 16 bytes.
#[inline(always)]
pub(crate) fn unbitslice_16_lo_clean(bp: &[u32; 8], out: &mut [u8; 16]) {
    unbitslice_rb_quads(
        bp[0] | (bp[4] << 4),
        bp[1] | (bp[5] << 4),
        bp[2] | (bp[6] << 4),
        bp[3] | (bp[7] << 4),
        out,
    );
}

/// Unbitslices lane 0 (low nibbles) of a 2-lane Row-Byte state to 16 bytes.
#[inline(always)]
pub(crate) fn unbitslice_16_lo(state: &[u32; 8], out: &mut [u8; 16]) {
    unbitslice_rb_quads(
        (state[0] & 0x0F0F_0F0F) | ((state[4] & 0x0F0F_0F0F) << 4),
        (state[1] & 0x0F0F_0F0F) | ((state[5] & 0x0F0F_0F0F) << 4),
        (state[2] & 0x0F0F_0F0F) | ((state[6] & 0x0F0F_0F0F) << 4),
        (state[3] & 0x0F0F_0F0F) | ((state[7] & 0x0F0F_0F0F) << 4),
        out,
    );
}

/// Unbitslices lane 1 (high nibbles) of a 2-lane Row-Byte state to 16 bytes.
#[inline(always)]
pub(crate) fn unbitslice_16_hi(state: &[u32; 8], out: &mut [u8; 16]) {
    unbitslice_rb_quads(
        ((state[0] >> 4) & 0x0F0F_0F0F) | (state[4] & 0xF0F0_F0F0),
        ((state[1] >> 4) & 0x0F0F_0F0F) | (state[5] & 0xF0F0_F0F0),
        ((state[2] >> 4) & 0x0F0F_0F0F) | (state[6] & 0xF0F0_F0F0),
        ((state[3] >> 4) & 0x0F0F_0F0F) | (state[7] & 0xF0F0_F0F0),
        out,
    );
}

/// Boyar-Peralta top linear transformation (`q[0]` = LSB `x7`, `q[7]` = MSB).
#[inline(always)]
fn bp_top_linear(q: [u32; 8]) -> [u32; 22] {
    let [x7, x6, x5, x4, x3, x2, x1, x0] = q;
    let y14 = x3 ^ x5;
    let y13 = x0 ^ x6;
    let y9 = x0 ^ x3;
    let y8 = x0 ^ x5;
    let t0 = x1 ^ x2;
    let y1 = t0 ^ x7;
    let y4 = y1 ^ x3;
    let y12 = y13 ^ y14;
    let y2 = y1 ^ x0;
    let y5 = y1 ^ x6;
    let y3 = y5 ^ y8;
    let t1 = x4 ^ y12;
    let y15 = t1 ^ x5;
    let y20 = t1 ^ x1;
    let y6 = y15 ^ x7;
    let y10 = y15 ^ t0;
    let y11 = y20 ^ y9;
    let y7 = x7 ^ y11;
    let y17 = y10 ^ y11;
    let y19 = y10 ^ y8;
    let y16 = t0 ^ y11;
    let y21 = y13 ^ y16;
    let y18 = x0 ^ y16;
    [
        x7, y1, y2, y3, y4, y5, y6, y7, y8, y9, y10, y11, y12, y13, y14, y15, y16, y17, y18, y19,
        y20, y21,
    ]
}

/// Boyar-Peralta `GF(2^4)` inverter core.
#[inline(always)]
fn bp_gf16_inv(t21: u32, t22: u32, t23: u32, t24: u32) -> [u32; 9] {
    let t25 = t21 ^ t22;
    let t26 = t21 & t23;
    let t27 = t24 ^ t26;
    let t28 = t25 & t27;
    let t29 = t28 ^ t22;
    let t30 = t23 ^ t24;
    let t31 = t22 ^ t26;
    let t32 = t31 & t30;
    let t33 = t32 ^ t24;
    let t34 = t23 ^ t33;
    let t35 = t27 ^ t33;
    let t36 = t24 & t35;
    let t37 = t36 ^ t34;
    let t38 = t27 ^ t36;
    let t39 = t29 & t38;
    let t40 = t25 ^ t39;
    let t41 = t40 ^ t37;
    let t42 = t29 ^ t33;
    let t43 = t29 ^ t40;
    let t44 = t33 ^ t37;
    let t45 = t42 ^ t41;
    [t29, t33, t37, t40, t41, t42, t43, t44, t45]
}

/// Boyar-Peralta middle non-linear `GF(2^4)^2` inversion layer.
#[inline(always)]
fn bp_mid_nonlinear(y: [u32; 22]) -> [u32; 18] {
    let t2 = y[12] & y[15];
    let t3 = y[3] & y[6];
    let t4 = t3 ^ t2;
    let t5 = y[4] & y[0];
    let t6 = t5 ^ t2;
    let t7 = y[13] & y[16];
    let t8 = y[5] & y[1];
    let t9 = t8 ^ t7;
    let t10 = y[2] & y[7];
    let t11 = t10 ^ t7;
    let t12 = y[9] & y[11];
    let t13 = y[14] & y[17];
    let t14 = t13 ^ t12;
    let t15 = y[8] & y[10];
    let t16 = t15 ^ t12;
    let t17 = t4 ^ y[20];
    let t18 = t6 ^ t16;
    let t19 = t9 ^ t14;
    let t20 = t11 ^ t16;
    let [t29, t33, t37, t40, t41, t42, t43, t44, t45] =
        bp_gf16_inv(t17 ^ t14, t18 ^ y[19], t19 ^ y[21], t20 ^ y[18]);
    [
        t44 & y[15],
        t37 & y[6],
        t33 & y[0],
        t43 & y[16],
        t40 & y[1],
        t29 & y[7],
        t42 & y[11],
        t45 & y[17],
        t41 & y[10],
        t44 & y[12],
        t37 & y[3],
        t33 & y[4],
        t43 & y[13],
        t40 & y[5],
        t29 & y[2],
        t42 & y[9],
        t45 & y[14],
        t41 & y[8],
    ]
}

/// Boyar-Peralta bottom linear layer without the `0x63` affine inversions
/// (`out[0]` = LSB, `out[7]` = MSB; `0x63` is folded into round keys).
#[inline(always)]
fn bp_bot_linear_no_aff(z: [u32; 18]) -> [u32; 8] {
    let t46 = z[15] ^ z[16];
    let t47 = z[10] ^ z[11];
    let t48 = z[5] ^ z[13];
    let t49 = z[9] ^ z[10];
    let t50 = z[2] ^ z[12];
    let t51 = z[2] ^ z[5];
    let t52 = z[7] ^ z[8];
    let t53 = z[0] ^ z[3];
    let t54 = z[6] ^ z[7];
    let t55 = z[16] ^ z[17];
    let t56 = z[12] ^ t48;
    let t57 = t50 ^ t53;
    let t58 = z[4] ^ t46;
    let t59 = z[3] ^ t54;
    let t60 = t46 ^ t57;
    let t61 = z[14] ^ t57;
    let t62 = t52 ^ t58;
    let t63 = t49 ^ t58;
    let t64 = z[4] ^ t59;
    let t65 = t61 ^ t62;
    let t66 = z[1] ^ t63;
    let s0 = t59 ^ t63;
    let s6 = t56 ^ t62;
    let s7 = t48 ^ t60;
    let t67 = t64 ^ t65;
    let s3 = t53 ^ t66;
    let s4 = t51 ^ t66;
    let s5 = t47 ^ t65;
    let s1 = t64 ^ s3;
    let s2 = t55 ^ t67;
    [s7, s6, s5, s4, s3, s2, s1, s0]
}

/// Constant-time Boyar-Peralta S-box without `0x63` affine XOR (32 bytes).
#[inline(always)]
fn sbox_2x_no_aff(q: [u32; 8]) -> [u32; 8] {
    bp_bot_linear_no_aff(bp_mid_nonlinear(bp_top_linear(q)))
}

/// Outlined S-box wrapper for cold AES-256 block encryption.
#[inline(never)]
fn sbox_2x_no_aff_cold(q: [u32; 8]) -> [u32; 8] {
    sbox_2x_no_aff(q)
}

/// Constant-time straight-line Boyar-Peralta bitsliced AES S-box (32 bytes).
#[inline(always)]
fn sbox_2x(q: [u32; 8]) -> [u32; 8] {
    let mut s = sbox_2x_no_aff(q);
    s[0] = !s[0];
    s[1] = !s[1];
    s[5] = !s[5];
    s[6] = !s[6];
    s
}

/// Constant-time bitsliced AES inverse affine transform over 32 bytes.
#[inline(always)]
fn inv_affine_2x(y: [u32; 8]) -> [u32; 8] {
    [
        !(y[2] ^ y[5] ^ y[7]),
        y[3] ^ y[6] ^ y[0],
        !(y[4] ^ y[7] ^ y[1]),
        y[5] ^ y[0] ^ y[2],
        y[6] ^ y[1] ^ y[3],
        y[7] ^ y[2] ^ y[4],
        y[0] ^ y[3] ^ y[5],
        y[1] ^ y[4] ^ y[6],
    ]
}

/// Constant-time bitsliced AES InvS-box via `InvAff(SBox(InvAff(x)))`.
#[inline(never)]
fn inv_sbox_2x(q: [u32; 8]) -> [u32; 8] {
    inv_affine_2x(sbox_2x(inv_affine_2x(q)))
}

/// Row-Byte `ShiftRows` (`SR^1`, `out(r, c) = in(r, (c + r) mod 4)`).
#[inline(always)]
const fn shift_rows_rb(p: u32) -> u32 {
    (p & 0x0000_00FF)
        | ((p & 0x0000_EE00) >> 1)
        | ((p & 0x0000_1100) << 3)
        | ((p & 0x00CC_0000) >> 2)
        | ((p & 0x0033_0000) << 2)
        | ((p & 0x7700_0000) << 1)
        | ((p & 0x8800_0000) >> 3)
}

/// Row-Byte `ShiftRows^2` (`SR^2 = SR^-2`, swaps column pairs in rows 1 and 3).
#[inline(always)]
const fn shift_rows_2_rb(p: u32) -> u32 {
    (p & 0x00FF_00FF) | ((p & 0xCC00_CC00) >> 2) | ((p & 0x3300_3300) << 2)
}

/// Row-Byte `InvShiftRows` (`SR^-1`, `out(r, c) = in(r, (c - r) mod 4)`).
#[inline(always)]
const fn inv_shift_rows_rb(p: u32) -> u32 {
    (p & 0x0000_00FF)
        | ((p & 0x0000_7700) << 1)
        | ((p & 0x0000_8800) >> 3)
        | ((p & 0x00CC_0000) >> 2)
        | ((p & 0x0033_0000) << 2)
        | ((p & 0xEE00_0000) >> 1)
        | ((p & 0x1100_0000) << 3)
}

#[inline(always)]
const fn nib_ror1(p: u32) -> u32 {
    ((p & 0xEEEE_EEEE) >> 1) | ((p & 0x1111_1111) << 3)
}

#[inline(always)]
const fn nib_ror2(p: u32) -> u32 {
    ((p & 0xCCCC_CCCC) >> 2) | ((p & 0x3333_3333) << 2)
}

#[inline(always)]
const fn nib_rol1(p: u32) -> u32 {
    ((p & 0x7777_7777) << 1) | ((p & 0x8888_8888) >> 3)
}

#[inline(always)]
const fn xtime_2x(d: [u32; 8]) -> [u32; 8] {
    let hi = d[7];
    [hi, d[0] ^ hi, d[1], d[2] ^ hi, d[3] ^ hi, d[4], d[5], d[6]]
}

#[inline(always)]
fn mix_columns_rb_0(a: [u32; 8]) -> [u32; 8] {
    let r1 = [
        a[0].rotate_right(8),
        a[1].rotate_right(8),
        a[2].rotate_right(8),
        a[3].rotate_right(8),
        a[4].rotate_right(8),
        a[5].rotate_right(8),
        a[6].rotate_right(8),
        a[7].rotate_right(8),
    ];
    let d = [
        a[0] ^ r1[0],
        a[1] ^ r1[1],
        a[2] ^ r1[2],
        a[3] ^ r1[3],
        a[4] ^ r1[4],
        a[5] ^ r1[5],
        a[6] ^ r1[6],
        a[7] ^ r1[7],
    ];
    let x2 = xtime_2x(d);
    [
        r1[0] ^ d[0].rotate_right(16) ^ x2[0],
        r1[1] ^ d[1].rotate_right(16) ^ x2[1],
        r1[2] ^ d[2].rotate_right(16) ^ x2[2],
        r1[3] ^ d[3].rotate_right(16) ^ x2[3],
        r1[4] ^ d[4].rotate_right(16) ^ x2[4],
        r1[5] ^ d[5].rotate_right(16) ^ x2[5],
        r1[6] ^ d[6].rotate_right(16) ^ x2[6],
        r1[7] ^ d[7].rotate_right(16) ^ x2[7],
    ]
}

#[inline(always)]
fn mix_columns_rb_1(a: [u32; 8]) -> [u32; 8] {
    let r1 = [
        nib_ror1(a[0].rotate_right(8)),
        nib_ror1(a[1].rotate_right(8)),
        nib_ror1(a[2].rotate_right(8)),
        nib_ror1(a[3].rotate_right(8)),
        nib_ror1(a[4].rotate_right(8)),
        nib_ror1(a[5].rotate_right(8)),
        nib_ror1(a[6].rotate_right(8)),
        nib_ror1(a[7].rotate_right(8)),
    ];
    let d = [
        a[0] ^ r1[0],
        a[1] ^ r1[1],
        a[2] ^ r1[2],
        a[3] ^ r1[3],
        a[4] ^ r1[4],
        a[5] ^ r1[5],
        a[6] ^ r1[6],
        a[7] ^ r1[7],
    ];
    let x2 = xtime_2x(d);
    [
        r1[0] ^ nib_ror2(d[0].rotate_right(16)) ^ x2[0],
        r1[1] ^ nib_ror2(d[1].rotate_right(16)) ^ x2[1],
        r1[2] ^ nib_ror2(d[2].rotate_right(16)) ^ x2[2],
        r1[3] ^ nib_ror2(d[3].rotate_right(16)) ^ x2[3],
        r1[4] ^ nib_ror2(d[4].rotate_right(16)) ^ x2[4],
        r1[5] ^ nib_ror2(d[5].rotate_right(16)) ^ x2[5],
        r1[6] ^ nib_ror2(d[6].rotate_right(16)) ^ x2[6],
        r1[7] ^ nib_ror2(d[7].rotate_right(16)) ^ x2[7],
    ]
}

#[inline(always)]
fn mix_columns_rb_2(a: [u32; 8]) -> [u32; 8] {
    let r1 = [
        nib_ror2(a[0].rotate_right(8)),
        nib_ror2(a[1].rotate_right(8)),
        nib_ror2(a[2].rotate_right(8)),
        nib_ror2(a[3].rotate_right(8)),
        nib_ror2(a[4].rotate_right(8)),
        nib_ror2(a[5].rotate_right(8)),
        nib_ror2(a[6].rotate_right(8)),
        nib_ror2(a[7].rotate_right(8)),
    ];
    let d = [
        a[0] ^ r1[0],
        a[1] ^ r1[1],
        a[2] ^ r1[2],
        a[3] ^ r1[3],
        a[4] ^ r1[4],
        a[5] ^ r1[5],
        a[6] ^ r1[6],
        a[7] ^ r1[7],
    ];
    let x2 = xtime_2x(d);
    [
        r1[0] ^ d[0].rotate_right(16) ^ x2[0],
        r1[1] ^ d[1].rotate_right(16) ^ x2[1],
        r1[2] ^ d[2].rotate_right(16) ^ x2[2],
        r1[3] ^ d[3].rotate_right(16) ^ x2[3],
        r1[4] ^ d[4].rotate_right(16) ^ x2[4],
        r1[5] ^ d[5].rotate_right(16) ^ x2[5],
        r1[6] ^ d[6].rotate_right(16) ^ x2[6],
        r1[7] ^ d[7].rotate_right(16) ^ x2[7],
    ]
}

#[inline(always)]
fn mix_columns_rb_3(a: [u32; 8]) -> [u32; 8] {
    let r1 = [
        nib_rol1(a[0].rotate_right(8)),
        nib_rol1(a[1].rotate_right(8)),
        nib_rol1(a[2].rotate_right(8)),
        nib_rol1(a[3].rotate_right(8)),
        nib_rol1(a[4].rotate_right(8)),
        nib_rol1(a[5].rotate_right(8)),
        nib_rol1(a[6].rotate_right(8)),
        nib_rol1(a[7].rotate_right(8)),
    ];
    let d = [
        a[0] ^ r1[0],
        a[1] ^ r1[1],
        a[2] ^ r1[2],
        a[3] ^ r1[3],
        a[4] ^ r1[4],
        a[5] ^ r1[5],
        a[6] ^ r1[6],
        a[7] ^ r1[7],
    ];
    let x2 = xtime_2x(d);
    [
        r1[0] ^ nib_ror2(d[0].rotate_right(16)) ^ x2[0],
        r1[1] ^ nib_ror2(d[1].rotate_right(16)) ^ x2[1],
        r1[2] ^ nib_ror2(d[2].rotate_right(16)) ^ x2[2],
        r1[3] ^ nib_ror2(d[3].rotate_right(16)) ^ x2[3],
        r1[4] ^ nib_ror2(d[4].rotate_right(16)) ^ x2[4],
        r1[5] ^ nib_ror2(d[5].rotate_right(16)) ^ x2[5],
        r1[6] ^ nib_ror2(d[6].rotate_right(16)) ^ x2[6],
        r1[7] ^ nib_ror2(d[7].rotate_right(16)) ^ x2[7],
    ]
}

#[inline(always)]
fn mix_columns_rb(a: [u32; 8], r_mod_4: usize) -> [u32; 8] {
    match r_mod_4 {
        1 => mix_columns_rb_1(a),
        2 => mix_columns_rb_2(a),
        3 => mix_columns_rb_3(a),
        _ => mix_columns_rb_0(a),
    }
}

#[inline(always)]
fn apply_aff_rk_rb(mut rk: [u32; 4]) -> [u32; 4] {
    rk[0] ^= 0x0F0F_0F0F;
    rk[1] ^= 0xFFFF_FFFF;
    rk[2] ^= 0xF0F0_F0F0;
    rk
}

#[inline(always)]
fn shift_rk_rb_sr1(rk: [u32; 4]) -> [u32; 4] {
    apply_aff_rk_rb([
        inv_shift_rows_rb(rk[0]),
        inv_shift_rows_rb(rk[1]),
        inv_shift_rows_rb(rk[2]),
        inv_shift_rows_rb(rk[3]),
    ])
}

#[inline(always)]
fn shift_rk_rb_sr2(rk: [u32; 4]) -> [u32; 4] {
    apply_aff_rk_rb([
        shift_rows_2_rb(rk[0]),
        shift_rows_2_rb(rk[1]),
        shift_rows_2_rb(rk[2]),
        shift_rows_2_rb(rk[3]),
    ])
}

#[inline(always)]
fn shift_rk_rb_sr3(rk: [u32; 4]) -> [u32; 4] {
    apply_aff_rk_rb([
        shift_rows_rb(rk[0]),
        shift_rows_rb(rk[1]),
        shift_rows_rb(rk[2]),
        shift_rows_rb(rk[3]),
    ])
}

/// Folds Fixslicing `SR^{-r}` (for `1 <= r < nr`) and S-box `0x63` affine XOR
/// (for `1 <= r <= nr`) into a packed Row-Byte round key.
#[inline(always)]
fn fixslice_rk_rb(r: usize, nr: usize, rk: [u32; 4]) -> [u32; 4] {
    if r == 0 {
        return rk;
    }
    if r < nr {
        match r & 3 {
            1 => shift_rk_rb_sr1(rk),
            2 => shift_rk_rb_sr2(rk),
            3 => shift_rk_rb_sr3(rk),
            _ => apply_aff_rk_rb(rk),
        }
    } else {
        apply_aff_rk_rb(rk)
    }
}

/// Restores a standard Row-Byte round key from a fixsliced key for cold
/// single-block decryption.
#[inline(never)]
fn unfold_rk_rb(r: usize, nr: usize, mut rk: [u32; 4]) -> [u32; 4] {
    if r == 0 {
        return rk;
    }
    rk[0] ^= 0x0F0F_0F0F;
    rk[1] ^= 0xFFFF_FFFF;
    rk[2] ^= 0xF0F0_F0F0;
    if r < nr {
        match r & 3 {
            1 => {
                for w in &mut rk {
                    *w = shift_rows_rb(*w);
                }
            }
            2 => {
                for w in &mut rk {
                    *w = shift_rows_2_rb(*w);
                }
            }
            3 => {
                for w in &mut rk {
                    *w = inv_shift_rows_rb(*w);
                }
            }
            _ => {}
        }
    }
    rk
}

#[inline(always)]
fn add_round_key_1x(state: &mut [u32; 8], rk: &[u32; 4]) {
    // Lane 0 (low nibbles) and lane 1 (high nibbles) never cross-talk across
    // SubBytes, ShiftRows, or MixColumns, so lane-0 XOR skips nibble masking.
    state[0] ^= rk[0];
    state[1] ^= rk[1];
    state[2] ^= rk[2];
    state[3] ^= rk[3];
    state[4] ^= rk[0] >> 4;
    state[5] ^= rk[1] >> 4;
    state[6] ^= rk[2] >> 4;
    state[7] ^= rk[3] >> 4;
}

#[inline(never)]
fn inv_mix_columns_rb(a: [u32; 8]) -> [u32; 8] {
    let mut e = [
        a[0] ^ a[0].rotate_right(16),
        a[1] ^ a[1].rotate_right(16),
        a[2] ^ a[2].rotate_right(16),
        a[3] ^ a[3].rotate_right(16),
        a[4] ^ a[4].rotate_right(16),
        a[5] ^ a[5].rotate_right(16),
        a[6] ^ a[6].rotate_right(16),
        a[7] ^ a[7].rotate_right(16),
    ];
    let mut e4 = xtime_2x(xtime_2x(e));
    let out = mix_columns_rb(
        [
            a[0] ^ e4[0],
            a[1] ^ e4[1],
            a[2] ^ e4[2],
            a[3] ^ e4[3],
            a[4] ^ e4[4],
            a[5] ^ e4[5],
            a[6] ^ e4[6],
            a[7] ^ e4[7],
        ],
        0,
    );
    zeroize_u32s(&mut e);
    zeroize_u32s(&mut e4);
    out
}

#[inline(always)]
fn xor_state_2x_val(s: [u32; 8], rk: &[u32; 8]) -> [u32; 8] {
    [
        s[0] ^ rk[0],
        s[1] ^ rk[1],
        s[2] ^ rk[2],
        s[3] ^ rk[3],
        s[4] ^ rk[4],
        s[5] ^ rk[5],
        s[6] ^ rk[6],
        s[7] ^ rk[7],
    ]
}

/// Stack-resident 2-lane expanded AES-128 round keys (352 bytes, zeroized on
/// drop) enabling single-XOR `AddRoundKey` across all blocks of a CCM packet.
pub(crate) struct Aes128Key2x {
    rk: [[u32; 8]; 11],
}

impl Drop for Aes128Key2x {
    fn drop(&mut self) {
        zeroize_u32s(self.rk.as_flattened_mut());
    }
}

impl Aes128Key2x {
    /// Runs 10 Fixsliced Row-Byte AES-128 rounds by value inside one kernel.
    #[inline(always)]
    fn encrypt_rounds_val(&self, state: [u32; 8]) -> [u32; 8] {
        let mut s = xor_state_2x_val(state, &self.rk[0]);
        for (idx, rk) in self.rk[1..10].iter().enumerate() {
            let r = idx + 1;
            s = xor_state_2x_val(mix_columns_rb(sbox_2x_no_aff(s), r & 3), rk);
        }
        s = sbox_2x_no_aff(s);
        let k = &self.rk[10];
        [
            shift_rows_2_rb(s[0]) ^ k[0],
            shift_rows_2_rb(s[1]) ^ k[1],
            shift_rows_2_rb(s[2]) ^ k[2],
            shift_rows_2_rb(s[3]) ^ k[3],
            shift_rows_2_rb(s[4]) ^ k[4],
            shift_rows_2_rb(s[5]) ^ k[5],
            shift_rows_2_rb(s[6]) ^ k[6],
            shift_rows_2_rb(s[7]) ^ k[7],
        ]
    }

    #[inline(never)]
    pub(crate) fn encrypt_rounds(&self, state: &mut [u32; 8]) {
        *state = self.encrypt_rounds_val(*state);
    }
}

#[inline]
fn sub_word_le(word: u32) -> u32 {
    let w = delta_swap(delta_swap(word, 14, 0x0000_CCCC), 7, 0x00AA_00AA);
    let q = [
        w,
        w >> 8,
        w >> 16,
        w >> 24,
        w >> 4,
        w >> 12,
        w >> 20,
        w >> 28,
    ];
    let s = sbox_2x(q);
    let packed = (s[0] & 0xF)
        | ((s[4] & 0xF) << 4)
        | ((s[1] & 0xF) << 8)
        | ((s[5] & 0xF) << 12)
        | ((s[2] & 0xF) << 16)
        | ((s[6] & 0xF) << 20)
        | ((s[3] & 0xF) << 24)
        | ((s[7] & 0xF) << 28);
    delta_swap(delta_swap(packed, 7, 0x00AA_00AA), 14, 0x0000_CCCC)
}

#[cfg(test)]
fn sub_word(word: u32) -> u32 {
    sub_word_le(word.swap_bytes()).swap_bytes()
}

/// AES-256 expanded key schedule (14 rounds, fixsliced Row-Byte, 240 bytes).
pub struct Aes256Key {
    round_keys_rb: [[u32; 4]; 15],
}

impl Drop for Aes256Key {
    fn drop(&mut self) {
        zeroize_u32s(self.round_keys_rb.as_flattened_mut());
    }
}

impl Aes256Key {
    /// Expands a 256-bit key into 15 pre-fixsliced Row-Byte round keys.
    #[inline(never)]
    pub fn new(key: &[u8; 32]) -> Self {
        let mut w = [0u32; 60];
        for i in 0..8 {
            w[i] = u32::from_le_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
        }
        for i in 8..60 {
            let mut temp = w[i - 1];
            if i % 8 == 0 {
                temp = temp.rotate_right(8);
                temp = sub_word_le(temp) ^ u32::from(RCON[(i / 8) - 1]);
            } else if i % 8 == 4 {
                temp = sub_word_le(temp);
            }
            w[i] = w[i - 8] ^ temp;
        }
        let mut round_keys_rb = [[0u32; 4]; 15];
        for (r, rk_rb) in round_keys_rb.iter_mut().enumerate() {
            let base = r * 4;
            let mut raw = bitslice_u32x4_rb(w[base], w[base + 1], w[base + 2], w[base + 3]);
            *rk_rb = fixslice_rk_rb(r, 14, raw);
            zeroize_u32s(&mut raw);
        }
        zeroize_u32s(&mut w);
        Self { round_keys_rb }
    }

    /// Encrypts a single 16-byte block using constant-time Fixsliced AES.
    #[inline(never)]
    pub fn encrypt_block(&self, block: &[u8; 16], out: &mut [u8; 16]) {
        let mut state = bitslice_16_lo(block);
        add_round_key_1x(&mut state, &self.round_keys_rb[0]);
        for (idx, rk) in self.round_keys_rb[1..14].iter().enumerate() {
            state = sbox_2x_no_aff_cold(state);
            state = mix_columns_rb(state, (idx + 1) & 3);
            add_round_key_1x(&mut state, rk);
        }
        state = sbox_2x_no_aff_cold(state);
        for plane in &mut state {
            *plane = shift_rows_2_rb(*plane);
        }
        add_round_key_1x(&mut state, &self.round_keys_rb[14]);
        unbitslice_16_lo(&state, out);
        zeroize_u32s(&mut state);
    }
}

/// AES-128 expanded key schedule (10 rounds, fixsliced Row-Byte, 176 bytes).
#[derive(Clone)]
pub struct Aes128Key {
    round_keys_rb: [[u32; 4]; 11],
}

#[cfg(debug_assertions)]
static AES128_KEY_EXPANSIONS: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// Returns the cumulative number of [`Aes128Key::new`] expansions in debug builds.
#[cfg(debug_assertions)]
#[must_use]
pub fn aes128_key_expansion_count() -> usize {
    AES128_KEY_EXPANSIONS.load(core::sync::atomic::Ordering::Relaxed)
}

impl Drop for Aes128Key {
    fn drop(&mut self) {
        zeroize_u32s(self.round_keys_rb.as_flattened_mut());
    }
}

#[inline(always)]
fn aes128_step_rk_rb(rk: &mut [u32; 4], rc: u8) -> [u32; 4] {
    let temp = sub_word_le(rk[3].rotate_right(8)) ^ u32::from(rc);
    rk[0] ^= temp;
    rk[1] ^= rk[0];
    rk[2] ^= rk[1];
    rk[3] ^= rk[2];
    bitslice_u32x4_rb(rk[0], rk[1], rk[2], rk[3])
}

impl Aes128Key {
    /// Expands a 128-bit key into 11 pre-fixsliced Row-Byte round keys.
    #[inline(never)]
    pub fn new(key: &[u8; 16]) -> Self {
        // Test-only telemetry counter; prior value is intentionally discarded.
        #[cfg(debug_assertions)]
        let _ = AES128_KEY_EXPANSIONS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        let mut rk = [
            u32::from_le_bytes([key[0], key[1], key[2], key[3]]),
            u32::from_le_bytes([key[4], key[5], key[6], key[7]]),
            u32::from_le_bytes([key[8], key[9], key[10], key[11]]),
            u32::from_le_bytes([key[12], key[13], key[14], key[15]]),
        ];
        let mut round_keys_rb = [[0u32; 4]; 11];
        round_keys_rb[0] = bitslice_u32x4_rb(rk[0], rk[1], rk[2], rk[3]);
        for q in 0..2 {
            let base = 1 + q * 4;
            round_keys_rb[base] = shift_rk_rb_sr1(aes128_step_rk_rb(&mut rk, RCON[base - 1]));
            round_keys_rb[base + 1] = shift_rk_rb_sr2(aes128_step_rk_rb(&mut rk, RCON[base]));
            round_keys_rb[base + 2] = shift_rk_rb_sr3(aes128_step_rk_rb(&mut rk, RCON[base + 1]));
            round_keys_rb[base + 3] = apply_aff_rk_rb(aes128_step_rk_rb(&mut rk, RCON[base + 2]));
        }
        round_keys_rb[9] = shift_rk_rb_sr1(aes128_step_rk_rb(&mut rk, RCON[8]));
        round_keys_rb[10] = apply_aff_rk_rb(aes128_step_rk_rb(&mut rk, RCON[9]));
        zeroize_u32s(&mut rk);
        Self { round_keys_rb }
    }

    /// Expands packed round keys into 2-lane replicated form once per packet.
    #[inline]
    pub(crate) fn expand_2x(&self) -> Aes128Key2x {
        let mut rk = [[0u32; 8]; 11];
        for (dst, src) in rk.iter_mut().zip(self.round_keys_rb.iter()) {
            let l0 = src[0] & 0x0F0F_0F0F;
            let l1 = src[1] & 0x0F0F_0F0F;
            let l2 = src[2] & 0x0F0F_0F0F;
            let l3 = src[3] & 0x0F0F_0F0F;
            let h0 = src[0] & 0xF0F0_F0F0;
            let h1 = src[1] & 0xF0F0_F0F0;
            let h2 = src[2] & 0xF0F0_F0F0;
            let h3 = src[3] & 0xF0F0_F0F0;
            *dst = [
                l0 | (l0 << 4),
                l1 | (l1 << 4),
                l2 | (l2 << 4),
                l3 | (l3 << 4),
                h0 | (h0 >> 4),
                h1 | (h1 >> 4),
                h2 | (h2 >> 4),
                h3 | (h3 >> 4),
            ];
        }
        Aes128Key2x { rk }
    }

    /// Encrypts a single 16-byte block using constant-time Fixsliced AES.
    #[inline(never)]
    pub fn encrypt_block(&self, block: &[u8; 16], out: &mut [u8; 16]) {
        let mut state = bitslice_16_lo(block);
        add_round_key_1x(&mut state, &self.round_keys_rb[0]);
        for (idx, rk) in self.round_keys_rb[1..10].iter().enumerate() {
            state = sbox_2x_no_aff_cold(state);
            state = mix_columns_rb(state, (idx + 1) & 3);
            add_round_key_1x(&mut state, rk);
        }
        state = sbox_2x_no_aff_cold(state);
        for plane in &mut state {
            *plane = shift_rows_2_rb(*plane);
        }
        add_round_key_1x(&mut state, &self.round_keys_rb[10]);
        unbitslice_16_lo(&state, out);
        zeroize_u32s(&mut state);
    }

    /// Decrypts a single 16-byte block using constant-time bitsliced AES.
    #[inline(never)]
    pub fn decrypt_block(&self, block: &[u8; 16], out: &mut [u8; 16]) {
        let mut state = bitslice_16_lo(block);
        let mut k10 = unfold_rk_rb(10, 10, self.round_keys_rb[10]);
        add_round_key_1x(&mut state, &k10);
        zeroize_u32s(&mut k10);
        for rnd in (1..10).rev() {
            for plane in &mut state {
                *plane = inv_shift_rows_rb(*plane);
            }
            state = inv_sbox_2x(state);
            let mut kr = unfold_rk_rb(rnd, 10, self.round_keys_rb[rnd]);
            add_round_key_1x(&mut state, &kr);
            zeroize_u32s(&mut kr);
            state = inv_mix_columns_rb(state);
        }
        for plane in &mut state {
            *plane = inv_shift_rows_rb(*plane);
        }
        state = inv_sbox_2x(state);
        add_round_key_1x(&mut state, &self.round_keys_rb[0]);
        unbitslice_16_lo(&state, out);
        zeroize_u32s(&mut state);
    }
}

/// In-place AES-128 CBC mode encryption.
///
/// # Errors
///
/// Returns [`AesError`] if `data.len()` is not a multiple of 16 bytes.
pub fn aes_128_cbc_encrypt(key: &[u8; 16], iv: &[u8; 16], data: &mut [u8]) -> Result<(), AesError> {
    if !data.len().is_multiple_of(16) {
        return Err(AesError);
    }
    let cipher = Aes128Key::new(key);
    let mut cur = *iv;
    let mut block = [0u8; 16];
    for chunk in data.as_chunks_mut::<16>().0 {
        for (c, &iv_b) in chunk.iter_mut().zip(cur.iter()) {
            *c ^= iv_b;
        }
        block.copy_from_slice(chunk);
        cipher.encrypt_block(&block, &mut cur);
        chunk.copy_from_slice(&cur);
    }
    zeroize_bytes(&mut cur);
    zeroize_bytes(&mut block);
    Ok(())
}

/// In-place AES-128 CBC mode decryption.
///
/// # Errors
///
/// Returns [`AesError`] if `data.len()` is not a multiple of 16 bytes.
pub fn aes_128_cbc_decrypt(key: &[u8; 16], iv: &[u8; 16], data: &mut [u8]) -> Result<(), AesError> {
    if !data.len().is_multiple_of(16) {
        return Err(AesError);
    }
    let cipher = Aes128Key::new(key);
    let mut cur = *iv;
    let mut block = [0u8; 16];
    let mut out = [0u8; 16];
    for chunk in data.as_chunks_mut::<16>().0 {
        block.copy_from_slice(chunk);
        cipher.decrypt_block(&block, &mut out);
        for (o, &iv_b) in out.iter_mut().zip(cur.iter()) {
            *o ^= iv_b;
        }
        cur = block;
        chunk.copy_from_slice(&out);
    }
    zeroize_bytes(&mut cur);
    zeroize_bytes(&mut block);
    zeroize_bytes(&mut out);
    Ok(())
}

fn shl1(b: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut carry = 0u8;
    for i in (0..16).rev() {
        out[i] = (b[i] << 1) | carry;
        carry = (b[i] >> 7) & 1;
    }
    out[15] ^= 0u8.wrapping_sub(carry) & 0x87;
    out
}

/// RFC 4493 AES-CMAC (OMAC1) computation across multiple slice fragments.
pub fn omac1_aes_128_vector(key: &[u8; 16], slices: &[&[u8]]) -> [u8; 16] {
    let cipher = Aes128Key::new(key);
    let mut l = [0u8; 16];
    cipher.encrypt_block(&[0u8; 16], &mut l);
    let mut k1 = shl1(&l);
    let mut k2 = shl1(&k1);
    let mut x = [0u8; 16];
    let mut buf = [0u8; 16];
    let mut enc_out = [0u8; 16];
    let mut buf_len = 0usize;
    let mut has_data = false;

    for slice in slices {
        for &byte in *slice {
            if buf_len == 16 {
                for j in 0..16 {
                    x[j] ^= buf[j];
                }
                cipher.encrypt_block(&x, &mut enc_out);
                x = enc_out;
                buf_len = 0;
            }
            buf[buf_len] = byte;
            buf_len += 1;
            has_data = true;
        }
    }
    if has_data && buf_len == 16 {
        for j in 0..16 {
            buf[j] ^= k1[j];
        }
    } else {
        buf[buf_len] = 0x80;
        buf[buf_len + 1..].fill(0);
        for j in 0..16 {
            buf[j] ^= k2[j];
        }
    }
    for j in 0..16 {
        x[j] ^= buf[j];
    }
    let mut out = [0u8; 16];
    cipher.encrypt_block(&x, &mut out);
    zeroize_bytes(&mut l);
    zeroize_bytes(&mut k1);
    zeroize_bytes(&mut k2);
    zeroize_bytes(&mut x);
    zeroize_bytes(&mut buf);
    zeroize_bytes(&mut enc_out);
    out
}

/// RFC 4493 AES-CMAC (OMAC1) computation of a byte slice.
pub fn omac1_aes_128(key: &[u8; 16], data: &[u8]) -> [u8; 16] {
    omac1_aes_128_vector(key, &[data])
}

/// RFC 3394 AES Key Wrap algorithm supporting n >= 1 64-bit blocks.
///
/// # Errors
///
/// Returns [`AesError`] if `plain` is empty, not a multiple of 8 bytes, or
/// `cipher_out.len() != plain.len() + 8`.
pub fn aes_wrap(kek: &[u8; 16], plain: &[u8], cipher_out: &mut [u8]) -> Result<(), AesError> {
    if !plain.len().is_multiple_of(8)
        || plain.is_empty()
        || plain.len().checked_add(8) != Some(cipher_out.len())
    {
        return Err(AesError);
    }
    let n = plain.len() / 8;
    let cipher = Aes128Key::new(kek);
    cipher_out[..8].copy_from_slice(&[0xa6; 8]);
    cipher_out[8..].copy_from_slice(plain);
    let mut block = [0u8; 16];
    let mut enc = [0u8; 16];
    for j in 0..6 {
        for i in 1..=n {
            let t = (n * j + i) as u64;
            block[..8].copy_from_slice(&cipher_out[..8]);
            block[8..].copy_from_slice(&cipher_out[i * 8..(i + 1) * 8]);
            cipher.encrypt_block(&block, &mut enc);
            let a = u64::from_be_bytes([
                enc[0], enc[1], enc[2], enc[3], enc[4], enc[5], enc[6], enc[7],
            ]) ^ t;
            cipher_out[..8].copy_from_slice(&a.to_be_bytes());
            cipher_out[i * 8..(i + 1) * 8].copy_from_slice(&enc[8..16]);
        }
    }
    zeroize_bytes(&mut block);
    zeroize_bytes(&mut enc);
    Ok(())
}

/// RFC 3394 AES Key Unwrap algorithm supporting n >= 1 64-bit blocks.
///
/// # Errors
///
/// Returns [`AesError`] if `cipher` length is invalid or the integrity check
/// value fails verification.
pub fn aes_unwrap(kek: &[u8; 16], cipher: &[u8], plain_out: &mut [u8]) -> Result<(), AesError> {
    if !cipher.len().is_multiple_of(8) || cipher.len() < 16 || plain_out.len() != cipher.len() - 8 {
        return Err(AesError);
    }
    let n = (cipher.len() / 8) - 1;
    let key_sched = Aes128Key::new(kek);
    let mut a = [0u8; 8];
    a.copy_from_slice(&cipher[..8]);
    plain_out.copy_from_slice(&cipher[8..]);
    let mut block = [0u8; 16];
    let mut dec = [0u8; 16];
    for j in (0..6).rev() {
        for i in (1..=n).rev() {
            let t = (n * j + i) as u64;
            let a_val = u64::from_be_bytes(a) ^ t;
            block[..8].copy_from_slice(&a_val.to_be_bytes());
            block[8..].copy_from_slice(&plain_out[(i - 1) * 8..i * 8]);
            key_sched.decrypt_block(&block, &mut dec);
            a.copy_from_slice(&dec[..8]);
            plain_out[(i - 1) * 8..i * 8].copy_from_slice(&dec[8..16]);
        }
    }
    let valid = ct_eq(&a, &[0xa6; 8]);
    zeroize_bytes(&mut a);
    zeroize_bytes(&mut block);
    zeroize_bytes(&mut dec);
    if !valid {
        zeroize_bytes(plain_out);
        return Err(AesError);
    }
    Ok(())
}

/// Multiplication in `GF(2^128)` per NIST SP 800-38D.
pub fn gf128_mul(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    let mut z = [0u8; 16];
    let mut v = *y;
    for &xb in x {
        for bit in (0..8).rev() {
            let mask = 0u8.wrapping_sub((xb >> bit) & 1);
            for i in 0..16 {
                z[i] ^= v[i] & mask;
            }
            let r_mask = 0u8.wrapping_sub(v[15] & 1) & 0xe1;
            for i in (1..16).rev() {
                v[i] = (v[i] >> 1) | (v[i - 1] << 7);
            }
            v[0] = (v[0] >> 1) ^ r_mask;
        }
    }
    zeroize_bytes(&mut v);
    z
}

/// NIST SP 800-38D AES-128-GMAC tag calculation.
///
/// # Errors
///
/// Returns [`AesError`] if `iv` is empty or `iv`/`aad` bit lengths overflow
/// `u64`.
pub fn aes_gmac(
    key: &[u8; 16],
    iv: &[u8],
    aad: &[u8],
    tag_out: &mut [u8; 16],
) -> Result<(), AesError> {
    let cipher = Aes128Key::new(key);
    aes_gmac_with(|blk, out| cipher.encrypt_block(blk, out), iv, aad, tag_out)
}

/// NIST SP 800-38D AES-256-GMAC tag calculation.
///
/// # Errors
///
/// Returns [`AesError`] if `iv` is empty or `iv`/`aad` bit lengths overflow
/// `u64`.
pub fn aes_gmac_256(
    key: &[u8; 32],
    iv: &[u8],
    aad: &[u8],
    tag_out: &mut [u8; 16],
) -> Result<(), AesError> {
    let cipher = Aes256Key::new(key);
    aes_gmac_with(|blk, out| cipher.encrypt_block(blk, out), iv, aad, tag_out)
}

fn aes_gmac_with<F>(
    encrypt_block: F,
    iv: &[u8],
    aad: &[u8],
    tag_out: &mut [u8; 16],
) -> Result<(), AesError>
where
    F: Fn(&[u8; 16], &mut [u8; 16]),
{
    if iv.is_empty() {
        return Err(AesError);
    }
    let iv_bits = (iv.len() as u64).checked_mul(8).ok_or(AesError)?;
    let aad_bits = (aad.len() as u64).checked_mul(8).ok_or(AesError)?;
    let mut h = [0u8; 16];
    encrypt_block(&[0u8; 16], &mut h);
    let mut j0 = [0u8; 16];
    if iv.len() == 12 {
        j0[..12].copy_from_slice(iv);
        j0[12..16].copy_from_slice(&1u32.to_be_bytes());
    } else {
        let mut j0_y = [0u8; 16];
        let mut iv_pos = 0;
        let mut chunk = [0u8; 16];
        while iv_pos < iv.len() {
            let take = (iv.len() - iv_pos).min(16);
            chunk.fill(0);
            chunk[..take].copy_from_slice(&iv[iv_pos..iv_pos + take]);
            for i in 0..16 {
                chunk[i] ^= j0_y[i];
            }
            j0_y = gf128_mul(&chunk, &h);
            iv_pos += take;
        }
        let mut iv_len_blk = [0u8; 16];
        iv_len_blk[8..16].copy_from_slice(&iv_bits.to_be_bytes());
        for i in 0..16 {
            iv_len_blk[i] ^= j0_y[i];
        }
        j0 = gf128_mul(&iv_len_blk, &h);
        zeroize_bytes(&mut j0_y);
        zeroize_bytes(&mut chunk);
        zeroize_bytes(&mut iv_len_blk);
    }
    let mut y = [0u8; 16];
    let mut pos = 0;
    let mut chunk = [0u8; 16];
    while pos < aad.len() {
        let take = (aad.len() - pos).min(16);
        chunk.fill(0);
        chunk[..take].copy_from_slice(&aad[pos..pos + take]);
        for i in 0..16 {
            chunk[i] ^= y[i];
        }
        y = gf128_mul(&chunk, &h);
        pos += take;
    }
    let mut len_blk = [0u8; 16];
    len_blk[..8].copy_from_slice(&aad_bits.to_be_bytes());
    for i in 0..16 {
        len_blk[i] ^= y[i];
    }
    y = gf128_mul(&len_blk, &h);
    let mut ej0 = [0u8; 16];
    encrypt_block(&j0, &mut ej0);
    for i in 0..16 {
        tag_out[i] = y[i] ^ ej0[i];
    }
    zeroize_bytes(&mut h);
    zeroize_bytes(&mut j0);
    zeroize_bytes(&mut y);
    zeroize_bytes(&mut chunk);
    zeroize_bytes(&mut len_blk);
    zeroize_bytes(&mut ej0);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aes_128_fips197() {
        let key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let pt = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let cipher = Aes128Key::new(&key);
        let mut ct = [0u8; 16];
        cipher.encrypt_block(&pt, &mut ct);
        assert_eq!(
            ct,
            [
                0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
                0xc5, 0x5a
            ]
        );
        let mut dec = [0u8; 16];
        cipher.decrypt_block(&ct, &mut dec);
        assert_eq!(dec, pt);
    }

    #[test]
    fn test_cbc_rfc3602() {
        let key = [
            0x06, 0xa9, 0x21, 0x40, 0x36, 0xb8, 0xa1, 0x5b, 0x51, 0x2e, 0x03, 0xd5, 0x34, 0x12,
            0x00, 0x06,
        ];
        let iv = [
            0x3d, 0xaf, 0xba, 0x42, 0x9d, 0x9e, 0xb4, 0x30, 0xb4, 0x22, 0xda, 0x80, 0x2c, 0x9f,
            0xac, 0x41,
        ];
        let mut data = *b"Single block msg";
        assert!(aes_128_cbc_encrypt(&key, &iv, &mut data).is_ok());
        assert_eq!(
            data,
            [
                0xe3, 0x53, 0x77, 0x9c, 0x10, 0x79, 0xae, 0xb8, 0x27, 0x08, 0x94, 0x2d, 0xbe, 0x77,
                0x18, 0x1a
            ]
        );
        assert!(aes_128_cbc_decrypt(&key, &iv, &mut data).is_ok());
        assert_eq!(&data, b"Single block msg");
    }

    #[test]
    fn test_cmac_rfc4493() {
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let tag0 = omac1_aes_128(&key, b"");
        assert_eq!(
            tag0,
            [
                0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28, 0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75,
                0x67, 0x46
            ]
        );
        let msg = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        let tag16 = omac1_aes_128(&key, &msg);
        assert_eq!(
            tag16,
            [
                0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44, 0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a,
                0x28, 0x7c
            ]
        );
    }

    #[test]
    fn test_aes_wrap_rfc3394() {
        let kek = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let pt = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let mut ct = [0u8; 24];
        assert!(aes_wrap(&kek, &pt, &mut ct).is_ok());
        assert_eq!(
            ct,
            [
                0x1f, 0xa6, 0x8b, 0x0a, 0x81, 0x12, 0xb4, 0x47, 0xae, 0xf3, 0x4b, 0xd8, 0xfb, 0x5a,
                0x7b, 0x82, 0x9d, 0x3e, 0x86, 0x23, 0x71, 0xd2, 0xcf, 0xe5
            ]
        );
        let mut unwrap_pt = [0u8; 16];
        assert!(aes_unwrap(&kek, &ct, &mut unwrap_pt).is_ok());
        assert_eq!(unwrap_pt, pt);
    }

    #[test]
    fn test_aes_gmac_nist() {
        let key = [0u8; 16];
        let iv = [0u8; 12];
        let mut tag = [0u8; 16];
        assert!(aes_gmac(&key, &iv, b"", &mut tag).is_ok());
        assert_eq!(
            tag,
            [
                0x58, 0xe2, 0xfc, 0xce, 0xfa, 0x7e, 0x30, 0x61, 0x36, 0x7f, 0x1d, 0x57, 0xa4, 0xe7,
                0x45, 0x5a
            ]
        );
        let aad = [
            0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef, 0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad,
            0xbe, 0xef, 0xab, 0xad, 0xda, 0xd2,
        ];
        let mut tag2 = [0u8; 16];
        assert!(aes_gmac(&key, &iv, &aad, &mut tag2).is_ok());
        assert_eq!(
            tag2,
            [
                0x9c, 0x60, 0xdd, 0x25, 0xfc, 0xd1, 0x3a, 0xf7, 0x28, 0x5e, 0x12, 0x94, 0x14, 0x80,
                0x56, 0x03
            ]
        );
    }

    #[test]
    fn test_aes_unwrap_tamper_zeroizes_output_and_cmac_multislice() {
        let kek = [0x11u8; 16];
        let pt = [0x22u8; 16];
        let mut ct = [0u8; 24];
        aes_wrap(&kek, &pt, &mut ct).expect("wrap");
        ct[0] ^= 0x01;
        let mut out = [0xAAu8; 16];
        assert_eq!(aes_unwrap(&kek, &ct, &mut out), Err(AesError));
        assert_eq!(out, [0u8; 16]);

        // Verify lazy-streaming CMAC matches single-slice across boundaries.
        let key = [0x2bu8; 16];
        let msg33 = [0x5au8; 33];
        for len in [0usize, 1, 15, 16, 17, 32, 33] {
            let single = omac1_aes_128(&key, &msg33[..len]);
            let split = len / 2;
            let vectored = omac1_aes_128_vector(&key, &[&msg33[..split], &msg33[split..len]]);
            assert_eq!(single, vectored, "CMAC mismatch at len={len}");
        }
    }

    fn gf256_mul_ref(mut a: u8, mut b: u8) -> u8 {
        let mut p = 0u8;
        for _ in 0..8 {
            if (b & 1) != 0 {
                p ^= a;
            }
            let hi = (a & 0x80) != 0;
            a <<= 1;
            if hi {
                a ^= 0x1b;
            }
            b >>= 1;
        }
        p
    }

    fn fips197_sbox_ref(x: u8) -> u8 {
        let mut inv = 1u8;
        let mut base = x;
        let mut exp = 254u8;
        while exp > 0 {
            if (exp & 1) != 0 {
                inv = gf256_mul_ref(inv, base);
            }
            base = gf256_mul_ref(base, base);
            exp >>= 1;
        }
        if x == 0 {
            inv = 0;
        }
        inv ^ inv.rotate_left(1)
            ^ inv.rotate_left(2)
            ^ inv.rotate_left(3)
            ^ inv.rotate_left(4)
            ^ 0x63
    }

    #[test]
    fn test_aes_bitsliced_sbox_all_256_exact_fips197() {
        assert_eq!(core::mem::size_of::<Aes128Key>(), 176);
        assert_eq!(fips197_sbox_ref(0x00), 0x63);
        assert_eq!(fips197_sbox_ref(0x01), 0x7c);
        assert_eq!(fips197_sbox_ref(0x53), 0xed);
        assert_eq!(fips197_sbox_ref(0xff), 0x16);

        for base in (0..256).step_by(32) {
            let mut b0 = [0u8; 16];
            let mut b1 = [0u8; 16];
            for i in 0..16 {
                b0[i] = (base + i) as u8;
                b1[i] = (base + 16 + i) as u8;
            }
            let p0 = bitslice_16_lo(&b0);
            let p1 = bitslice_16_lo(&b1);
            let mut st = [0u32; 8];
            for k in 0..8 {
                st[k] = p0[k] | (p1[k] << 4);
            }
            let sub = sbox_2x(st);
            let mut s0 = [0u8; 16];
            let mut s1 = [0u8; 16];
            unbitslice_16_lo(&sub, &mut s0);
            unbitslice_16_hi(&sub, &mut s1);
            for i in 0..16 {
                assert_eq!(s0[i], fips197_sbox_ref(b0[i]), "lane0 byte {}", b0[i]);
                assert_eq!(s1[i], fips197_sbox_ref(b1[i]), "lane1 byte {}", b1[i]);
            }
            let inv = inv_sbox_2x(sub);
            let mut r0 = [0u8; 16];
            let mut r1 = [0u8; 16];
            unbitslice_16_lo(&inv, &mut r0);
            unbitslice_16_hi(&inv, &mut r1);
            assert_eq!(r0, b0);
            assert_eq!(r1, b1);
        }
        for base in (0..256).step_by(4) {
            let w = u32::from_be_bytes([
                base as u8,
                (base + 1) as u8,
                (base + 2) as u8,
                (base + 3) as u8,
            ]);
            let expected = u32::from_be_bytes([
                fips197_sbox_ref(base as u8),
                fips197_sbox_ref((base + 1) as u8),
                fips197_sbox_ref((base + 2) as u8),
                fips197_sbox_ref((base + 3) as u8),
            ]);
            assert_eq!(sub_word(w), expected);
        }
    }

    #[test]
    fn test_aes_2x_matches_single_and_aes256_fips197() {
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut next_block = || -> [u8; 16] {
            let mut blk = [0u8; 16];
            for slot in &mut blk {
                seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                *slot = (seed >> 33) as u8;
            }
            blk
        };
        for _ in 0..32 {
            let key = next_block();
            let b0 = next_block();
            let b1 = next_block();
            let aes = Aes128Key::new(&key);
            let mut s0 = [0u8; 16];
            let mut s1 = [0u8; 16];
            aes.encrypt_block(&b0, &mut s0);
            aes.encrypt_block(&b1, &mut s1);
            let mut p0 = [0u8; 16];
            let mut p1 = [0u8; 16];
            let rk2 = aes.expand_2x();
            let lo = bitslice_16_lo(&b0);
            let hi = bitslice_16_lo(&b1);
            let mut st = [0u32; 8];
            for k in 0..8 {
                st[k] = lo[k] | (hi[k] << 4);
            }
            rk2.encrypt_rounds(&mut st);
            unbitslice_16_lo(&st, &mut p0);
            unbitslice_16_hi(&st, &mut p1);
            assert_eq!(p0, s0);
            assert_eq!(p1, s1);
            let mut d0 = [0u8; 16];
            let mut d1 = [0u8; 16];
            aes.decrypt_block(&p0, &mut d0);
            aes.decrypt_block(&p1, &mut d1);
            assert_eq!(d0, b0);
            assert_eq!(d1, b1);
        }

        // FIPS-197 Appendix C.3 AES-256 test vector.
        let mut key256 = [0u8; 32];
        for (i, slot) in key256.iter_mut().enumerate() {
            *slot = i as u8;
        }
        let pt = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let mut ct = [0u8; 16];
        Aes256Key::new(&key256).encrypt_block(&pt, &mut ct);
        assert_eq!(
            ct,
            [
                0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
                0x60, 0x89
            ]
        );
    }
}
