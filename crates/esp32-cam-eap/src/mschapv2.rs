//! Pure-Rust RFC 2759 MS-CHAPv2 and RFC 3079 MPPE key derivation.
#![deny(unsafe_code)]

use alloc::vec::Vec;
use esp32_cam_wpa2::crypto::{ct_eq, sha1_vector};

use crate::{zeroize_bytes, zeroize_u32, zeroize_u64, zeroize_vec, EapError};

// ---------------------------------------------------------------------------
// RFC 1320 MD4
// ---------------------------------------------------------------------------

/// Compute the 16-byte RFC 1320 MD4 digest of `data`.
pub fn md4(data: &[u8]) -> [u8; 16] {
    let mut state: [u32; 4] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len().saturating_add(72));
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_le_bytes());

    let mut x = [0u32; 16];
    for chunk in padded.as_chunks::<64>().0 {
        for (i, word) in x.iter_mut().enumerate() {
            let off = i * 4;
            *word =
                u32::from_le_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }

        let [mut a, mut b, mut c, mut d] = state;

        // Round 1
        const S1: [u32; 4] = [3, 7, 11, 19];
        for i in 0..16 {
            let f = (b & c) | ((!b) & d);
            let k = i;
            let s = S1[i % 4];
            let tmp = a.wrapping_add(f).wrapping_add(x[k]).rotate_left(s);
            a = d;
            d = c;
            c = b;
            b = tmp;
        }

        // Round 2
        const S2: [u32; 4] = [3, 5, 9, 13];
        for i in 0..16 {
            let g = (b & c) | (b & d) | (c & d);
            let k = (i % 4) * 4 + (i / 4);
            let s = S2[i % 4];
            let tmp = a
                .wrapping_add(g)
                .wrapping_add(x[k])
                .wrapping_add(0x5A82_7999)
                .rotate_left(s);
            a = d;
            d = c;
            c = b;
            b = tmp;
        }

        // Round 3
        const K3: [usize; 16] = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
        const S3: [u32; 4] = [3, 9, 11, 15];
        for i in 0..16 {
            let h = b ^ c ^ d;
            let k = K3[i];
            let s = S3[i % 4];
            let tmp = a
                .wrapping_add(h)
                .wrapping_add(x[k])
                .wrapping_add(0x6ED9_EBA1)
                .rotate_left(s);
            a = d;
            d = c;
            c = b;
            b = tmp;
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
    }

    let mut out = [0u8; 16];
    for (i, w) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }

    zeroize_u32(&mut x);
    zeroize_u32(&mut state);
    zeroize_vec(&mut padded);
    out
}

// ---------------------------------------------------------------------------
// FIPS 46-3 DES-ECB (for RFC 2759 DesEncrypt)
// ---------------------------------------------------------------------------

#[rustfmt::skip]
const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17,  9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];

#[rustfmt::skip]
const FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41,  9, 49, 17, 57, 25,
];

#[rustfmt::skip]
const E_EXP: [u8; 48] = [
    32,  1,  2,  3,  4,  5,  4,  5,  6,  7,  8,  9,
     8,  9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32,  1,
];

#[rustfmt::skip]
const P_PERM: [u8; 32] = [
    16,  7, 20, 21, 29, 12, 28, 17,  1, 15, 23, 26,  5, 18, 31, 10,
     2,  8, 24, 14, 32, 27,  3,  9, 19, 13, 30,  6, 22, 11,  4, 25,
];

#[rustfmt::skip]
const PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17,  9,  1, 58, 50, 42, 34, 26, 18,
    10,  2, 59, 51, 43, 35, 27, 19, 11,  3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,  7, 62, 54, 46, 38, 30, 22,
    14,  6, 61, 53, 45, 37, 29, 21, 13,  5, 28, 20, 12,  4,
];

#[rustfmt::skip]
const PC2: [u8; 48] = [
    14, 17, 11, 24,  1,  5,  3, 28, 15,  6, 21, 10,
    23, 19, 12,  4, 26,  8, 16,  7, 27, 20, 13,  2,
    41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];

const SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

#[rustfmt::skip]
const SBOX: [[u8; 64]; 8] = [
    [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7, 0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,
     4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0, 15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
    [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10, 3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,
     0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15, 13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
    [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8, 13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,
     13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7, 1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
    [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15, 13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,
     10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4, 3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
    [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9, 14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,
     4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14, 11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
    [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11, 10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,
     9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6, 4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
    [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1, 13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,
     1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2, 6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
    [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7, 1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,
     7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8, 2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11],
];

fn permute64(val: u64, table: &[u8]) -> u64 {
    let mut out = 0u64;
    for (i, &pos) in table.iter().enumerate() {
        let bit = (val >> (64 - pos)) & 1;
        out |= bit << (table.len() - 1 - i);
    }
    out
}

fn expand_7_to_8_parity(key7: &[u8; 7]) -> [u8; 8] {
    let mut k8 = [0u8; 8];
    k8[0] = key7[0] & 0xFE;
    k8[1] = ((key7[0] << 7) | (key7[1] >> 1)) & 0xFE;
    k8[2] = ((key7[1] << 6) | (key7[2] >> 2)) & 0xFE;
    k8[3] = ((key7[2] << 5) | (key7[3] >> 3)) & 0xFE;
    k8[4] = ((key7[3] << 4) | (key7[4] >> 4)) & 0xFE;
    k8[5] = ((key7[4] << 3) | (key7[5] >> 5)) & 0xFE;
    k8[6] = ((key7[5] << 2) | (key7[6] >> 6)) & 0xFE;
    k8[7] = (key7[6] << 1) & 0xFE;
    for b in &mut k8 {
        // Branchless odd parity bit in LSB.
        *b |= ((b.count_ones() & 1) as u8) ^ 1;
    }
    k8
}

/// Constant-time 64-entry S-box lookup that scans all entries without secret-dependent indexing.
fn ct_sbox_lookup(sbox: &[u8; 64], target: u8) -> u32 {
    let mut val = 0u8;
    for (idx, &entry) in sbox.iter().enumerate() {
        let diff = (idx as u8) ^ target;
        let nonzero = (diff | diff.wrapping_neg()) >> 7;
        let mask = nonzero.wrapping_sub(1);
        val |= entry & mask;
    }
    u32::from(val)
}

/// RFC 2759 `DesEncrypt(Clear, Key, Cypher)` using a 7-byte key expanded with odd parity.
pub fn des_encrypt_block(key7: &[u8; 7], clear: &[u8; 8]) -> [u8; 8] {
    let mut key8 = expand_7_to_8_parity(key7);
    let mut key_words = [u64::from_be_bytes(key8), 0u64];
    key_words[1] = permute64(key_words[0], &PC1);
    let mut cd_halves = [
        ((key_words[1] >> 28) & 0x0FFF_FFFF) as u32,
        (key_words[1] & 0x0FFF_FFFF) as u32,
    ];

    let mut subkeys = [0u64; 16];
    for (round, &shift) in SHIFTS.iter().enumerate() {
        cd_halves[0] = ((cd_halves[0] << shift) | (cd_halves[0] >> (28 - shift))) & 0x0FFF_FFFF;
        cd_halves[1] = ((cd_halves[1] << shift) | (cd_halves[1] >> (28 - shift))) & 0x0FFF_FFFF;
        let cd = (u64::from(cd_halves[0]) << 28) | u64::from(cd_halves[1]);
        // PC2 indexes 1..=56 inside a 56-bit value, so shift cd into top 56 bits of u64.
        subkeys[round] = permute64(cd << 8, &PC2);
    }

    let block = u64::from_be_bytes(*clear);
    let ip = permute64(block, &IP);
    let mut l = (ip >> 32) as u32;
    let mut r = ip as u32;

    for &sk in &subkeys {
        // Expand 32-bit r to 48 bits.
        let mut e = 0u64;
        for (i, &pos) in E_EXP.iter().enumerate() {
            let bit = u64::from((r >> (32 - pos)) & 1);
            e |= bit << (47 - i);
        }
        let xored = e ^ sk;
        let mut s_out = 0u32;
        for (box_idx, sbox) in SBOX.iter().enumerate() {
            let six = ((xored >> (42 - box_idx * 6)) & 0x3F) as u8;
            let row = ((six & 0x20) >> 4) | (six & 0x01);
            let col = (six >> 1) & 0x0F;
            let val = ct_sbox_lookup(sbox, (row << 4) | col);
            s_out |= val << (28 - box_idx * 4);
        }
        let mut f = 0u32;
        for (i, &pos) in P_PERM.iter().enumerate() {
            let bit = (s_out >> (32 - pos)) & 1;
            f |= bit << (31 - i);
        }
        let next_r = l ^ f;
        l = r;
        r = next_r;
    }

    let pre_fp = (u64::from(r) << 32) | u64::from(l);
    let out = permute64(pre_fp, &FP).to_be_bytes();

    zeroize_bytes(&mut key8);
    zeroize_u64(&mut key_words);
    zeroize_u32(&mut cd_halves);
    zeroize_u64(&mut subkeys);
    out
}

// ---------------------------------------------------------------------------
// RFC 2759 MS-CHAPv2 Core Functions
// ---------------------------------------------------------------------------

/// RFC 2759 `NtPasswordHash(Password)`: MD4 over UTF-16LE-encoded ASCII/UTF-8 password.
pub fn nt_password_hash(password: &[u8]) -> [u8; 16] {
    let mut utf16le = Vec::with_capacity(password.len().saturating_mul(2));
    if let Ok(s) = core::str::from_utf8(password) {
        for unit in s.encode_utf16() {
            utf16le.extend_from_slice(&unit.to_le_bytes());
        }
    } else {
        for &b in password {
            utf16le.push(b);
            utf16le.push(0);
        }
    }
    let out = md4(&utf16le);
    zeroize_vec(&mut utf16le);
    out
}

/// RFC 2759 `HashNtPasswordHash(PasswordHash)`.
pub fn nt_password_hash_hash(nt_hash: &[u8; 16]) -> [u8; 16] {
    md4(nt_hash)
}

/// RFC 2759 `ChallengeHash(PeerChallenge, AuthenticatorChallenge, UserName)`.
pub fn challenge_hash(
    peer_challenge: &[u8; 16],
    auth_challenge: &[u8; 16],
    username: &[u8],
) -> [u8; 8] {
    let mut digest = sha1_vector(&[peer_challenge, auth_challenge, username]);
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    zeroize_bytes(&mut digest);
    out
}

/// RFC 2759 `ChallengeResponse(Challenge, PasswordHash)`.
pub fn challenge_response(challenge: &[u8; 8], password_hash: &[u8; 16]) -> [u8; 24] {
    let mut z_hash = [0u8; 21];
    z_hash[..16].copy_from_slice(password_hash);

    let mut k1 = [0u8; 7];
    let mut k2 = [0u8; 7];
    let mut k3 = [0u8; 7];
    k1.copy_from_slice(&z_hash[0..7]);
    k2.copy_from_slice(&z_hash[7..14]);
    k3.copy_from_slice(&z_hash[14..21]);

    let r1 = des_encrypt_block(&k1, challenge);
    let r2 = des_encrypt_block(&k2, challenge);
    let r3 = des_encrypt_block(&k3, challenge);

    let mut out = [0u8; 24];
    out[0..8].copy_from_slice(&r1);
    out[8..16].copy_from_slice(&r2);
    out[16..24].copy_from_slice(&r3);

    zeroize_bytes(&mut z_hash);
    zeroize_bytes(&mut k1);
    zeroize_bytes(&mut k2);
    zeroize_bytes(&mut k3);
    out
}

/// RFC 2759 `GenerateNTResponse`.
pub fn generate_nt_response(
    auth_challenge: &[u8; 16],
    peer_challenge: &[u8; 16],
    username: &[u8],
    password: &[u8],
) -> [u8; 24] {
    let chall = challenge_hash(peer_challenge, auth_challenge, username);
    let mut pw_hash = nt_password_hash(password);
    let out = challenge_response(&chall, &pw_hash);
    zeroize_bytes(&mut pw_hash);
    out
}

/// RFC 2759 `GenerateAuthenticatorResponse` -> `"S=<40 uppercase hex>"`.
pub fn generate_authenticator_response(
    password: &[u8],
    nt_response: &[u8; 24],
    peer_challenge: &[u8; 16],
    auth_challenge: &[u8; 16],
    username: &[u8],
) -> [u8; 42] {
    const MAGIC1: [u8; 39] = *b"Magic server to client signing constant";
    const MAGIC2: [u8; 41] = *b"Pad to make it do more than one iteration";
    const HEX: &[u8; 16] = b"0123456789ABCDEF";

    let mut pw_hash = nt_password_hash(password);
    let mut pw_hash_hash = nt_password_hash_hash(&pw_hash);
    let mut digest1 = sha1_vector(&[&pw_hash_hash, nt_response, &MAGIC1]);
    let chall = challenge_hash(peer_challenge, auth_challenge, username);
    let mut digest2 = sha1_vector(&[&digest1, &chall, &MAGIC2]);

    let mut out = [0u8; 42];
    out[0] = b'S';
    out[1] = b'=';
    for (i, &b) in digest2.iter().enumerate() {
        out[2 + i * 2] = HEX[(b >> 4) as usize];
        out[2 + i * 2 + 1] = HEX[(b & 0x0F) as usize];
    }

    zeroize_bytes(&mut pw_hash);
    zeroize_bytes(&mut pw_hash_hash);
    zeroize_bytes(&mut digest1);
    zeroize_bytes(&mut digest2);
    out
}

/// Constant-time verification of the server's `S=...` authenticator response.
pub fn verify_authenticator_response(
    received: &[u8],
    password: &[u8],
    nt_response: &[u8; 24],
    peer_challenge: &[u8; 16],
    auth_challenge: &[u8; 16],
    username: &[u8],
) -> bool {
    let mut expected = generate_authenticator_response(
        password,
        nt_response,
        peer_challenge,
        auth_challenge,
        username,
    );
    let ok = ct_eq(received, &expected);
    zeroize_bytes(&mut expected);
    ok
}

/// RFC 3079 Section 3.1 `GetMasterKey(PasswordHashHash, NTResponse)`.
pub fn get_master_key(password_hash_hash: &[u8; 16], nt_response: &[u8; 24]) -> [u8; 16] {
    const MAGIC1: [u8; 27] = *b"This is the MPPE Master Key";
    let mut digest = sha1_vector(&[password_hash_hash, nt_response, &MAGIC1]);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    zeroize_bytes(&mut digest);
    out
}

/// RFC 3079 Section 3.3 `GetAsymetricStartKey` (16-byte send/recv MPPE key).
pub fn get_asymetric_start_key(master_key: &[u8; 16], is_send: bool, is_server: bool) -> [u8; 16] {
    const MAGIC2: [u8; 84] =
        *b"On the client side, this is the send key; on the server side, it is the receive key.";
    const MAGIC3: [u8; 84] =
        *b"On the client side, this is the receive key; on the server side, it is the send key.";
    const SHSPAD1: [u8; 40] = [0x00; 40];
    const SHSPAD2: [u8; 40] = [0xF2; 40];

    let magic = if is_send {
        if is_server {
            &MAGIC3
        } else {
            &MAGIC2
        }
    } else if is_server {
        &MAGIC2
    } else {
        &MAGIC3
    };

    let mut digest = sha1_vector(&[master_key, &SHSPAD1, magic, &SHSPAD2]);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    zeroize_bytes(&mut digest);
    out
}

// ---------------------------------------------------------------------------
// EAP-MSCHAPv2 Packet Helpers (draft-kamath-pppext-eap-mschapv2)
// ---------------------------------------------------------------------------

/// EAP-MSCHAPv2 OpCode values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MschapV2OpCode {
    Challenge = 1,
    Response = 2,
    Success = 3,
    Failure = 4,
    ChangePassword = 7,
}

impl TryFrom<u8> for MschapV2OpCode {
    type Error = EapError;

    fn try_from(val: u8) -> Result<Self, Self::Error> {
        match val {
            1 => Ok(Self::Challenge),
            2 => Ok(Self::Response),
            3 => Ok(Self::Success),
            4 => Ok(Self::Failure),
            7 => Ok(Self::ChangePassword),
            _ => Err(EapError::MalformedPacket),
        }
    }
}

/// Parsed EAP-MSCHAPv2 Challenge payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MschapV2Challenge<'a> {
    pub ms_chap_v2_id: u8,
    pub challenge: [u8; 16],
    pub name: &'a [u8],
}

/// Parse an EAP-MSCHAPv2 Challenge (after the EAP type byte `26`).
pub fn parse_mschapv2_challenge(data: &[u8]) -> Result<MschapV2Challenge<'_>, EapError> {
    if data.len() < 4 + 1 + 16 {
        return Err(EapError::MalformedPacket);
    }
    if MschapV2OpCode::try_from(data[0])? != MschapV2OpCode::Challenge {
        return Err(EapError::MalformedPacket);
    }
    let ms_chap_v2_id = data[1];
    let ms_length = u16::from_be_bytes([data[2], data[3]]) as usize;
    if ms_length < 21 || data.len() < ms_length {
        return Err(EapError::MalformedPacket);
    }
    let value_size = data[4] as usize;
    if value_size != 16 || 5 + 16 > ms_length {
        return Err(EapError::MalformedPacket);
    }
    let mut challenge = [0u8; 16];
    challenge.copy_from_slice(&data[5..21]);
    let name = &data[21..ms_length];
    Ok(MschapV2Challenge {
        ms_chap_v2_id,
        challenge,
        name,
    })
}

/// Build an EAP-MSCHAPv2 Response payload (without the outer EAP header).
pub fn build_mschapv2_response(
    ms_chap_v2_id: u8,
    peer_challenge: &[u8; 16],
    nt_response: &[u8; 24],
    username: &[u8],
) -> Result<Vec<u8>, EapError> {
    let ms_length = 54usize
        .checked_add(username.len())
        .ok_or(EapError::MalformedPacket)?;
    let ms_length_u16 = u16::try_from(ms_length).map_err(|_| EapError::MalformedPacket)?;
    let mut out = Vec::with_capacity(ms_length);
    out.push(MschapV2OpCode::Response as u8);
    out.push(ms_chap_v2_id);
    out.extend_from_slice(&ms_length_u16.to_be_bytes());
    out.push(49); // Value-Size
    out.extend_from_slice(peer_challenge);
    out.extend_from_slice(&[0u8; 8]); // Reserved
    out.extend_from_slice(nt_response);
    out.push(0); // Flags
    out.extend_from_slice(username);
    Ok(out)
}

/// Build an EAP-MSCHAPv2 Success Request (server side for loopback tests).
pub fn build_mschapv2_success_request(ms_chap_v2_id: u8, auth_resp: &[u8; 42]) -> Vec<u8> {
    let ms_length = 4 + 42;
    let mut out = Vec::with_capacity(ms_length);
    out.push(MschapV2OpCode::Success as u8);
    out.push(ms_chap_v2_id);
    out.extend_from_slice(&(ms_length as u16).to_be_bytes());
    out.extend_from_slice(auth_resp);
    out
}

/// Build an EAP-MSCHAPv2 Challenge Request (server side for loopback tests).
pub fn build_mschapv2_challenge_request(
    ms_chap_v2_id: u8,
    auth_challenge: &[u8; 16],
    server_name: &[u8],
) -> Result<Vec<u8>, EapError> {
    let ms_length = 21usize
        .checked_add(server_name.len())
        .ok_or(EapError::MalformedPacket)?;
    let ms_length_u16 = u16::try_from(ms_length).map_err(|_| EapError::MalformedPacket)?;
    let mut out = Vec::with_capacity(ms_length);
    out.push(MschapV2OpCode::Challenge as u8);
    out.push(ms_chap_v2_id);
    out.extend_from_slice(&ms_length_u16.to_be_bytes());
    out.push(16);
    out.extend_from_slice(auth_challenge);
    out.extend_from_slice(server_name);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn rfc2759_section_9_2_test_vectors() {
        // RFC 2759 Section 9.2 official MS-CHAPv2 test vector
        let username = b"User";
        let password = b"clientPass";
        let auth_challenge: [u8; 16] = [
            0x5B, 0x5D, 0x7C, 0x7D, 0x7B, 0x3F, 0x2F, 0x3E, 0x3C, 0x2C, 0x60, 0x21, 0x32, 0x26,
            0x26, 0x28,
        ];
        let peer_challenge: [u8; 16] = [
            0x21, 0x40, 0x23, 0x24, 0x25, 0x5E, 0x26, 0x2A, 0x28, 0x29, 0x5F, 0x2B, 0x3A, 0x33,
            0x7C, 0x7E,
        ];

        let chall_hash = challenge_hash(&peer_challenge, &auth_challenge, username);
        assert_eq!(chall_hash, [0xD0, 0x2E, 0x43, 0x86, 0xBC, 0xE9, 0x12, 0x26]);

        let pw_hash = nt_password_hash(password);
        assert_eq!(
            pw_hash,
            [
                0x44, 0xEB, 0xBA, 0x8D, 0x53, 0x12, 0xB8, 0xD6, 0x11, 0x47, 0x44, 0x11, 0xF5, 0x69,
                0x89, 0xAE
            ]
        );

        let pw_hash_hash = nt_password_hash_hash(&pw_hash);
        assert_eq!(
            pw_hash_hash,
            [
                0x41, 0xC0, 0x0C, 0x58, 0x4B, 0xD2, 0xD9, 0x1C, 0x40, 0x17, 0xA2, 0xA1, 0x2F, 0xA5,
                0x9F, 0x3F
            ]
        );

        let nt_resp = generate_nt_response(&auth_challenge, &peer_challenge, username, password);
        assert_eq!(
            nt_resp,
            [
                0x82, 0x30, 0x9E, 0xCD, 0x8D, 0x70, 0x8B, 0x5E, 0xA0, 0x8F, 0xAA, 0x39, 0x81, 0xCD,
                0x83, 0x54, 0x42, 0x33, 0x11, 0x4A, 0x3D, 0x85, 0xD6, 0xDF
            ]
        );

        let auth_resp = generate_authenticator_response(
            password,
            &nt_resp,
            &peer_challenge,
            &auth_challenge,
            username,
        );
        assert_eq!(&auth_resp, b"S=407A5589115FD0D6209F510FE9C04566932CDA56");
        assert!(verify_authenticator_response(
            &auth_resp,
            password,
            &nt_resp,
            &peer_challenge,
            &auth_challenge,
            username
        ));
    }

    #[test]
    fn builders_reject_lengths_exceeding_u16() {
        let huge = vec![b'a'; usize::from(u16::MAX)];
        assert_eq!(
            build_mschapv2_response(1, &[0x11; 16], &[0x22; 24], &huge),
            Err(EapError::MalformedPacket)
        );
        assert_eq!(
            build_mschapv2_challenge_request(1, &[0x11; 16], &huge),
            Err(EapError::MalformedPacket)
        );
    }
}
