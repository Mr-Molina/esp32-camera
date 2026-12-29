//! IEEE 802.11i CCMP-128 wire-parity, AAD masking, PN monotonicity, and
//! ESP32 DPORT AES register map / software fallback verification tests.

use esp32_cam_wpa2::crypto::aes::Aes128Key;
use esp32_cam_wpa2::crypto::ccm::{
    aes_ccm_ae, ccmp_build_aad, ccmp_build_nonce, ccmp_decrypt_mpdu_with_key, ccmp_encrypt_mpdu,
    ccmp_encrypt_mpdu_split_with_key, CcmpMpduError,
};
use esp32_cam_wpa2::hw_accel::{
    aes128_encrypt_block_with_accel, Esp32DportAccel, AES_BASE, AES_ENDIAN_REG, AES_IDLE_REG,
    AES_KEY_0_REG, AES_MODE_REG, AES_START_REG, AES_TEXT_0_REG, DPORT_BASE, DPORT_PERI_CLK_EN_REG,
    DPORT_PERI_EN_AES, DPORT_PERI_EN_SHA, DPORT_PERI_RST_EN_REG, SHA1_BUSY_REG, SHA1_CONTINUE_REG,
    SHA1_LOAD_REG, SHA1_START_REG, SHA256_BUSY_REG, SHA256_CONTINUE_REG, SHA256_LOAD_REG,
    SHA256_START_REG, SHA_BASE, SHA_TEXT_BASE,
};

const MAX_CCMP_PN: u64 = 0x0000_FFFF_FFFF_FFFF;

fn build_qos_hdr(
    fc1: u8,
    dur: u16,
    addr1: [u8; 6],
    addr2: [u8; 6],
    addr3: [u8; 6],
    seq: u16,
    tid: u8,
) -> [u8; 26] {
    let mut hdr = [0u8; 26];
    hdr[0] = 0x88; // Type=Data(2), Subtype=QoS Data(8)
    hdr[1] = fc1;
    hdr[2..4].copy_from_slice(&dur.to_le_bytes());
    hdr[4..10].copy_from_slice(&addr1);
    hdr[10..16].copy_from_slice(&addr2);
    hdr[16..22].copy_from_slice(&addr3);
    hdr[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    hdr[24] = tid & 0x07;
    hdr[25] = 0x00;
    hdr
}

fn build_hw_ccmp_staged_mpdu(
    qos_hdr: &[u8; 26],
    key_id: u8,
    pn: u64,
    plaintext: &[u8],
    out: &mut [u8],
) -> usize {
    let pn_b = pn.to_le_bytes();
    let iv = [
        pn_b[0],
        pn_b[1],
        0x00,
        0x20 | ((key_id & 0x03) << 6),
        pn_b[2],
        pn_b[3],
        pn_b[4],
        pn_b[5],
    ];
    let mic_off = 26 + 8 + plaintext.len();
    let total = mic_off + 8;
    out[0..26].copy_from_slice(qos_hdr);
    out[26..34].copy_from_slice(&iv);
    out[34..mic_off].copy_from_slice(plaintext);
    out[mic_off..total].fill(0);
    total
}

/// Emulates the ESP32 Wi-Fi LMAC inline hardware AES-CCMP TX engine over a
/// staged DMA MPDU (`[26B QoS hdr | 8B CCMP IV | plaintext | 8 zero MIC B]`).
fn emulate_lmac_hw_ccmp_tx(tk: &[u8; 16], hw_mpdu: &[u8], out_wire: &mut [u8]) -> usize {
    assert!(hw_mpdu.len() >= 26 + 8 + 8);
    let hdr = &hw_mpdu[..26];
    let iv = &hw_mpdu[26..34];
    assert_eq!(iv[2], 0, "reserved CCMP IV byte 2 must be 0");
    assert_ne!(iv[3] & 0x20, 0, "ExtIV bit must be set");
    assert_eq!(iv[3] & 0x1F, 0, "reserved CCMP IV bits 4..0 must be 0");
    let plain_len = hw_mpdu.len() - 42;
    let mic_off = 34 + plain_len;
    assert_eq!(
        &hw_mpdu[mic_off..],
        &[0u8; 8],
        "HW CCMP staged MPDU must carry 8 zero MIC placeholder bytes"
    );

    let pn = u64::from(iv[0])
        | (u64::from(iv[1]) << 8)
        | (u64::from(iv[4]) << 16)
        | (u64::from(iv[5]) << 24)
        | (u64::from(iv[6]) << 32)
        | (u64::from(iv[7]) << 40);
    let mut ta = [0u8; 6];
    ta.copy_from_slice(&hdr[10..16]);
    let priority = hdr[24] & 0x0F;
    let nonce = ccmp_build_nonce(&ta, pn, priority);
    let mut aad = [0u8; 30];
    let aad_len = ccmp_build_aad(hdr, &mut aad).expect("valid QoS AAD");

    out_wire[..34].copy_from_slice(&hw_mpdu[..34]);
    let (ct_out, tag_out) = out_wire[34..hw_mpdu.len()].split_at_mut(plain_len);
    aes_ccm_ae(
        tk,
        &nonce,
        8,
        &hw_mpdu[34..mic_off],
        &aad[..aad_len],
        ct_out,
        tag_out,
    )
    .expect("emulated HW CCMP AES-CCM encrypt");
    hw_mpdu.len()
}

#[test]
fn hw_ccmp_emulated_tx_matches_sw_ccmp_bit_exact_all_tids_and_lengths() {
    let tk: [u8; 16] = [
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE,
        0x0F,
    ];
    let aes = Aes128Key::new(&tk);
    let bssid = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let sta_mac = [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
    let dst_mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
    let llc_snap = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00];

    let lengths: &[usize] = if cfg!(miri) {
        &[0, 1, 15, 16, 17, 64, 512]
    } else {
        &[0, 1, 7, 8, 15, 16, 17, 31, 32, 33, 64, 512, 1460, 1500]
    };
    let pns: [u64; 3] = [1, 0x0102_0304_0506, MAX_CCMP_PN];

    let mut plain_buf = [0u8; 1508];
    let mut staged = [0u8; 1600];
    let mut hw_wire = [0u8; 1600];
    let mut sw_wire = [0u8; 1600];
    let mut split_wire = [0u8; 1600];
    let mut dec_out = [0u8; 1520];

    for tid in 0u8..8 {
        let key_id = tid & 0x03;
        let pn = pns[usize::from(tid) % pns.len()];
        let hdr = build_qos_hdr(
            0x41,
            0x0030,
            bssid,
            sta_mac,
            dst_mac,
            u16::from(tid) * 17,
            tid,
        );

        for &body_len in lengths {
            plain_buf[..8].copy_from_slice(&llc_snap);
            for (idx, b) in plain_buf[8..8 + body_len].iter_mut().enumerate() {
                *b = ((idx as u8).wrapping_mul(37)) ^ tid ^ (body_len as u8);
            }
            let pt = &plain_buf[..8 + body_len];

            let staged_len = build_hw_ccmp_staged_mpdu(&hdr, key_id, pn, pt, &mut staged);
            let hw_len = emulate_lmac_hw_ccmp_tx(&tk, &staged[..staged_len], &mut hw_wire);
            let sw_len = ccmp_encrypt_mpdu(&tk, key_id, pn, &hdr, pt, &mut sw_wire)
                .expect("SW ccmp_encrypt_mpdu");
            let split_len = ccmp_encrypt_mpdu_split_with_key(
                &aes,
                key_id,
                pn,
                &hdr,
                &llc_snap,
                &plain_buf[8..8 + body_len],
                &mut split_wire,
            )
            .expect("SW ccmp_encrypt_mpdu_split_with_key");

            assert_eq!(
                hw_len, sw_len,
                "length mismatch for tid={tid} len={body_len}"
            );
            assert_eq!(sw_len, split_len);
            assert_eq!(
                &hw_wire[..hw_len],
                &sw_wire[..sw_len],
                "bit-exact HW vs SW parity failed for tid={tid} len={body_len}"
            );
            assert_eq!(&hw_wire[..hw_len], &split_wire[..split_len]);

            let (dec_len, dec_kid, dec_pn) =
                ccmp_decrypt_mpdu_with_key(&aes, &hw_wire[..hw_len], &mut dec_out)
                    .expect("SW decrypt of HW-emulated MPDU");
            assert_eq!(dec_len, pt.len());
            assert_eq!(dec_kid, key_id);
            assert_eq!(dec_pn, pn);
            assert_eq!(&dec_out[..dec_len], pt);
        }
    }
}

#[test]
fn ccmp_aad_masking_retry_duration_pwrmgt_moredata_wire_parity() {
    let tk = [0x5Au8; 16];
    let aes = Aes128Key::new(&tk);
    let bssid = [0x02, 0x33, 0x44, 0x55, 0x66, 0x77];
    let sta_mac = [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
    let dst_mac = [0x02, 0x88, 0x99, 0xAA, 0xBB, 0xCC];
    let pt = b"\xAA\xAA\x03\x00\x00\x00\x08\x00retry-aad-masking-test-payload";

    // Original TX: FC1 = ToDS(0x01) | Protected(0x40), Duration = 0x0000.
    let hdr_orig = build_qos_hdr(0x41, 0x0000, bssid, sta_mac, dst_mac, 42, 6);
    // Retransmission: Retry(0x08) | PwrMgt(0x10) | MoreData(0x20) + new Duration.
    let hdr_retry = build_qos_hdr(
        0x41 | 0x08 | 0x10 | 0x20,
        0x0123,
        bssid,
        sta_mac,
        dst_mac,
        42,
        6,
    );

    let mut staged_orig = [0u8; 128];
    let mut staged_retry = [0u8; 128];
    let len_orig = build_hw_ccmp_staged_mpdu(&hdr_orig, 0, 77, pt, &mut staged_orig);
    let len_retry = build_hw_ccmp_staged_mpdu(&hdr_retry, 0, 77, pt, &mut staged_retry);

    let mut wire_orig = [0u8; 128];
    let mut wire_retry = [0u8; 128];
    let wlen_orig = emulate_lmac_hw_ccmp_tx(&tk, &staged_orig[..len_orig], &mut wire_orig);
    let wlen_retry = emulate_lmac_hw_ccmp_tx(&tk, &staged_retry[..len_retry], &mut wire_retry);
    assert_eq!(wlen_orig, wlen_retry);

    // Ciphertext and 8-byte MIC (bytes 34..) must remain bit-for-bit identical.
    assert_eq!(
        &wire_orig[34..wlen_orig],
        &wire_retry[34..wlen_retry],
        "Retry/Duration/PwrMgt/MoreData mutations must preserve CCMP ciphertext and MIC"
    );

    let mut dec = [0u8; 64];
    for wire in [&wire_orig[..wlen_orig], &wire_retry[..wlen_retry]] {
        let (n, kid, pn) = ccmp_decrypt_mpdu_with_key(&aes, wire, &mut dec).expect("decrypt");
        assert_eq!(kid, 0);
        assert_eq!(pn, 77);
        assert_eq!(&dec[..n], pt);
    }

    // Mutating authenticated fields (Addr1, Addr2, Addr3, QoS TID, PN, ciphertext, MIC)
    // must fail authentication and zeroize `dec`.
    for tamper_off in [4usize, 10, 16, 24, 26, 35, wlen_orig - 1] {
        let mut tampered = [0u8; 128];
        tampered[..wlen_orig].copy_from_slice(&wire_orig[..wlen_orig]);
        tampered[tamper_off] ^= 0x01;
        dec.fill(0xCC);
        let err = ccmp_decrypt_mpdu_with_key(&aes, &tampered[..wlen_orig], &mut dec);
        assert_eq!(
            err,
            Err(CcmpMpduError::MicMismatch),
            "tamper at offset {tamper_off} must fail MIC verification"
        );
        assert_eq!(
            &dec[..pt.len()],
            &vec![0u8; pt.len()][..],
            "failed MIC verification must zeroize plaintext output buffer"
        );
    }
}

#[test]
fn ccmp_monotonic_pn_uniqueness_and_invalid_bounds_rejected() {
    let tk = [0x33u8; 16];
    let hdr = build_qos_hdr(
        0x41,
        0,
        [0x02, 0x01, 0x02, 0x03, 0x04, 0x05],
        [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC],
        [0x02, 0x09, 0x08, 0x07, 0x06, 0x05],
        1,
        0,
    );
    let pt = b"\xAA\xAA\x03\x00\x00\x00\x08\x00identical-payload";
    let mut out = [0u8; 128];

    assert_eq!(
        ccmp_encrypt_mpdu(&tk, 0, 0, &hdr, pt, &mut out),
        Err(CcmpMpduError::InvalidPacketNumber)
    );
    assert_eq!(
        ccmp_encrypt_mpdu(&tk, 0, MAX_CCMP_PN + 1, &hdr, pt, &mut out),
        Err(CcmpMpduError::InvalidPacketNumber)
    );
    assert_eq!(
        ccmp_encrypt_mpdu(&tk, 4, 1, &hdr, pt, &mut out),
        Err(CcmpMpduError::InvalidKeyId)
    );

    let mut seen: Vec<Vec<u8>> = Vec::new();
    for pn in 1u64..=16 {
        let len = ccmp_encrypt_mpdu(&tk, 0, pn, &hdr, pt, &mut out).expect("encrypt");
        let ct_and_mic = out[34..len].to_vec();
        assert!(
            !seen.contains(&ct_and_mic),
            "monotonic PN={pn} must produce unique ciphertext+MIC"
        );
        seen.push(ct_and_mic);
    }
}

#[test]
fn esp32_dport_aes_register_map_and_sw_fallback_fips197() {
    // Verify PAC-authoritative ESP32 DPORT, AES, and SHA MMIO register addresses.
    assert_eq!(DPORT_BASE, 0x3FF0_0000);
    assert_eq!(DPORT_PERI_CLK_EN_REG, 0x3FF0_001C);
    assert_eq!(DPORT_PERI_RST_EN_REG, 0x3FF0_0020);
    assert_eq!(DPORT_PERI_EN_AES, 1 << 0);
    assert_eq!(DPORT_PERI_EN_SHA, 1 << 1);

    assert_eq!(AES_BASE, 0x3FF0_1000);
    assert_eq!(AES_START_REG, 0x3FF0_1000);
    assert_eq!(AES_IDLE_REG, 0x3FF0_1004);
    assert_eq!(AES_MODE_REG, 0x3FF0_1008);
    assert_eq!(AES_KEY_0_REG, 0x3FF0_1010);
    assert_eq!(AES_TEXT_0_REG, 0x3FF0_1030);
    assert_eq!(AES_ENDIAN_REG, 0x3FF0_1040);

    assert_eq!(SHA_BASE, 0x3FF0_3000);
    assert_eq!(SHA_TEXT_BASE, 0x3FF0_3000);
    assert_eq!(SHA1_START_REG, 0x3FF0_3080);
    assert_eq!(SHA1_CONTINUE_REG, 0x3FF0_3084);
    assert_eq!(SHA1_LOAD_REG, 0x3FF0_3088);
    assert_eq!(SHA1_BUSY_REG, 0x3FF0_308C);
    assert_eq!(SHA256_START_REG, 0x3FF0_3090);
    assert_eq!(SHA256_CONTINUE_REG, 0x3FF0_3094);
    assert_eq!(SHA256_LOAD_REG, 0x3FF0_3098);
    assert_eq!(SHA256_BUSY_REG, 0x3FF0_309C);

    // FIPS 197 Appendix C.1 AES-128 known-answer vector via host SW fallback.
    let key: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
        0x0F,
    ];
    let pt: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
        0xFF,
    ];
    let expected_ct: [u8; 16] = [
        0x69, 0xC4, 0xE0, 0xD8, 0x6A, 0x7B, 0x04, 0x30, 0xD8, 0xCD, 0xB7, 0x80, 0x70, 0xB4, 0xC5,
        0x5A,
    ];
    let accel = Esp32DportAccel::new();
    let mut out = [0u8; 16];
    aes128_encrypt_block_with_accel(&accel, &key, &pt, &mut out);
    assert_eq!(out, expected_ct);
}
