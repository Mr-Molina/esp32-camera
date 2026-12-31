//! Deterministic release-mode baseline performance benchmarks and correctness
//! tests for `esp32-cam-wpa2` AES-128 and CCMP hot paths.

use std::hint::black_box;
use std::time::Instant;

use esp32_cam_wpa2::crypto::aes::Aes128Key;
use esp32_cam_wpa2::crypto::ccm::{
    aes_ccm_ad_with_key, aes_ccm_ae_split_with_key, ccmp_decrypt_mpdu, ccmp_encrypt_frame,
    ccmp_encrypt_mpdu_split, CcmError,
};

fn fill_pattern(buf: &mut [u8], seed: u8) {
    for (idx, byte) in buf.iter_mut().enumerate() {
        *byte = (idx as u8).wrapping_mul(37).wrapping_add(seed);
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn bench_aes128_key_expand_and_block() {
    // FIPS-197 Appendix B test vector.
    let key: [u8; 16] = [
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f,
        0x3c,
    ];
    let pt: [u8; 16] = [
        0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07,
        0x34,
    ];
    let expected_ct: [u8; 16] = [
        0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a, 0x0b,
        0x32,
    ];

    let cipher = Aes128Key::new(&key);
    let mut ct = [0u8; 16];
    cipher.encrypt_block(&pt, &mut ct);
    assert_eq!(ct, expected_ct, "FIPS-197 Appendix B encryption mismatch");

    let mut dec = [0u8; 16];
    cipher.decrypt_block(&ct, &mut dec);
    assert_eq!(
        dec, pt,
        "FIPS-197 Appendix B decryption round-trip mismatch"
    );

    // Warm up key expansion and block cipher paths.
    let mut work_key = key;
    for i in 0..64u8 {
        work_key[0] ^= i;
        let k = Aes128Key::new(black_box(&work_key));
        let mut tmp = [0u8; 16];
        k.encrypt_block(black_box(&pt), &mut tmp);
        black_box(tmp);
    }

    const KEY_ITERS: usize = 5_000;
    work_key = key;
    let start_key = Instant::now();
    for i in 0..KEY_ITERS {
        work_key[15] = (i as u8).wrapping_add(0x3c);
        let expanded = Aes128Key::new(black_box(&work_key));
        black_box(&expanded);
    }
    let key_ns = (start_key.elapsed().as_secs_f64() * 1e9) / (KEY_ITERS as f64);
    println!("METRIC aes128_key_expand_ns={key_ns:.2}");

    const BLOCK_ITERS: usize = 20_000;
    let mut block = pt;
    let mut out = [0u8; 16];
    let start_blk = Instant::now();
    for _ in 0..BLOCK_ITERS {
        cipher.encrypt_block(black_box(&block), &mut out);
        block = black_box(out);
    }
    let blk_ns = (start_blk.elapsed().as_secs_f64() * 1e9) / (BLOCK_ITERS as f64);
    black_box(block);
    println!("METRIC aes128_encrypt_block_ns={blk_ns:.2}");
}

#[test]
#[cfg_attr(miri, ignore)]
fn bench_ccmp_1514b_encrypt_decrypt_with_key() {
    let tk: [u8; 16] = [
        0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce,
        0xcf,
    ];
    let aes = Aes128Key::new(&tk);
    let nonce: [u8; 13] = [
        0x00, 0xd4, 0xd4, 0xda, 0x5b, 0xd4, 0xec, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    ];
    let aad24: [u8; 24] = [
        0x88, 0x41, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0xd4, 0xd4, 0xda, 0x5b, 0xd4, 0xec, 0xde,
        0xad, 0xbe, 0xef, 0xca, 0xfe, 0x00, 0x00, 0x00, 0x00,
    ];

    // 1. Edge lengths correctness + tamper rejection.
    let mut full_pt = [0u8; 1508];
    fill_pattern(&mut full_pt, 0x11);
    let mut ct_buf = [0u8; 1508];
    let mut dec_buf = [0u8; 1508];
    let mut tag = [0u8; 8];

    for &len in &[0usize, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 1508] {
        aes_ccm_ae_split_with_key(
            &aes,
            &nonce,
            8,
            [&full_pt[..len], &[]],
            &aad24,
            &mut ct_buf[..len],
            &mut tag,
        )
        .expect("edge length encrypt");

        dec_buf[..len].fill(0xAA);
        aes_ccm_ad_with_key(
            &aes,
            &nonce,
            8,
            &ct_buf[..len],
            &aad24,
            &tag,
            &mut dec_buf[..len],
        )
        .expect("edge length decrypt");
        assert_eq!(
            &dec_buf[..len],
            &full_pt[..len],
            "edge length {len} round-trip mismatch"
        );

        let mut bad_tag = tag;
        bad_tag[7] ^= 0x01;
        dec_buf[..len].fill(0x55);
        assert_eq!(
            aes_ccm_ad_with_key(
                &aes,
                &nonce,
                8,
                &ct_buf[..len],
                &aad24,
                &bad_tag,
                &mut dec_buf[..len],
            ),
            Err(CcmError::AuthFailed),
            "edge length {len} must reject 1-bit flipped tag"
        );
        assert!(
            dec_buf[..len].iter().all(|&b| b == 0),
            "edge length {len} must zeroize output on auth failure"
        );
    }

    // 2. Split boundary equivalence against contiguous encryption.
    let mut ct_contig = [0u8; 1508];
    let mut tag_contig = [0u8; 8];
    for &(p0_len, p1_len) in &[(0usize, 33usize), (8, 1500), (17, 17), (15, 1)] {
        let total = p0_len + p1_len;
        aes_ccm_ae_split_with_key(
            &aes,
            &nonce,
            8,
            [&full_pt[..p0_len], &full_pt[p0_len..total]],
            &aad24,
            &mut ct_buf[..total],
            &mut tag,
        )
        .expect("split boundary encrypt");
        aes_ccm_ae_split_with_key(
            &aes,
            &nonce,
            8,
            [&full_pt[..total], &[]],
            &aad24,
            &mut ct_contig[..total],
            &mut tag_contig,
        )
        .expect("contiguous boundary encrypt");
        assert_eq!(
            &ct_buf[..total],
            &ct_contig[..total],
            "split [{p0_len}, {p1_len}] ciphertext mismatch"
        );
        assert_eq!(tag, tag_contig, "split [{p0_len}, {p1_len}] tag mismatch");

        dec_buf[..total].fill(0);
        aes_ccm_ad_with_key(
            &aes,
            &nonce,
            8,
            &ct_buf[..total],
            &aad24,
            &tag,
            &mut dec_buf[..total],
        )
        .expect("split boundary decrypt");
        assert_eq!(
            &dec_buf[..total],
            &full_pt[..total],
            "split [{p0_len}, {p1_len}] decrypt mismatch"
        );
    }

    // 3. 1508B split ([8B LLC/SNAP, 1500B payload]) + 24B AAD verification & tamper checks.
    let llc_snap: [u8; 8] = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00];
    let mut payload_1500 = [0u8; 1500];
    fill_pattern(&mut payload_1500, 0x5A);

    aes_ccm_ae_split_with_key(
        &aes,
        &nonce,
        8,
        [&llc_snap, &payload_1500],
        &aad24,
        &mut ct_buf,
        &mut tag,
    )
    .expect("1508B split encrypt");
    aes_ccm_ad_with_key(&aes, &nonce, 8, &ct_buf, &aad24, &tag, &mut dec_buf)
        .expect("1508B split decrypt");
    assert_eq!(&dec_buf[..8], &llc_snap);
    assert_eq!(&dec_buf[8..1508], &payload_1500);

    // Reject 1-bit flipped tag.
    let mut flipped_tag = tag;
    flipped_tag[0] ^= 0x80;
    assert_eq!(
        aes_ccm_ad_with_key(&aes, &nonce, 8, &ct_buf, &aad24, &flipped_tag, &mut dec_buf),
        Err(CcmError::AuthFailed)
    );
    assert!(dec_buf.iter().all(|&b| b == 0));

    // Reject 1-bit flipped ciphertext.
    ct_buf[750] ^= 0x01;
    assert_eq!(
        aes_ccm_ad_with_key(&aes, &nonce, 8, &ct_buf, &aad24, &tag, &mut dec_buf),
        Err(CcmError::AuthFailed)
    );
    assert!(dec_buf.iter().all(|&b| b == 0));
    ct_buf[750] ^= 0x01;

    // 4. Timed benchmarks: 500 pre-expanded encrypt/decrypt + 500 raw-key MPDU encrypt/decrypt.
    const ITERS: usize = 500;

    let mut enc_nonce = nonce;
    let start_enc_key = Instant::now();
    for i in 0..ITERS {
        let pn = (i as u16).wrapping_add(1);
        enc_nonce[11..13].copy_from_slice(&pn.to_be_bytes());
        aes_ccm_ae_split_with_key(
            black_box(&aes),
            black_box(&enc_nonce),
            8,
            [black_box(&llc_snap), black_box(&payload_1500)],
            black_box(&aad24),
            &mut ct_buf,
            &mut tag,
        )
        .expect("timed enc_with_key");
        black_box((ct_buf[0], tag[0]));
    }
    let enc_with_key_ns = (start_enc_key.elapsed().as_secs_f64() * 1e9) / (ITERS as f64);
    println!("METRIC ccmp_1514b_enc_with_key_ns={enc_with_key_ns:.2}");

    // Ensure `ct_buf` and `tag` match `enc_nonce` for decryption timing.
    let start_dec_key = Instant::now();
    for _ in 0..ITERS {
        aes_ccm_ad_with_key(
            black_box(&aes),
            black_box(&enc_nonce),
            8,
            black_box(&ct_buf),
            black_box(&aad24),
            black_box(&tag),
            &mut dec_buf,
        )
        .expect("timed dec_with_key");
        black_box(dec_buf[0]);
    }
    let dec_with_key_ns = (start_dec_key.elapsed().as_secs_f64() * 1e9) / (ITERS as f64);
    assert_eq!(&dec_buf[..8], &llc_snap);
    assert_eq!(&dec_buf[8..1508], &payload_1500);
    println!("METRIC ccmp_1514b_dec_with_key_ns={dec_with_key_ns:.2}");

    // 26-byte 802.11 QoS Data header (produces a 24-byte CCMP AAD).
    let mut qos_hdr = [0u8; 26];
    qos_hdr[0] = 0x88; // QoS Data
    qos_hdr[1] = 0x01; // ToDS
    qos_hdr[4..10].copy_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]); // BSSID
    qos_hdr[10..16].copy_from_slice(&[0xd4, 0xd4, 0xda, 0x5b, 0xd4, 0xec]); // TA
    qos_hdr[16..22].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe]); // DA

    let mut out_mpdu = [0u8; 1600];
    let mut mpdu_len = 0usize;
    let start_enc_raw = Instant::now();
    for i in 0..ITERS {
        let pn = (i as u64) + 1;
        mpdu_len = ccmp_encrypt_mpdu_split(
            black_box(&tk),
            0,
            black_box(pn),
            black_box(&qos_hdr),
            black_box(&llc_snap),
            black_box(&payload_1500),
            &mut out_mpdu,
        )
        .expect("timed ccmp_encrypt_mpdu_split");
        black_box(out_mpdu[mpdu_len - 1]);
    }
    let enc_raw_ns = (start_enc_raw.elapsed().as_secs_f64() * 1e9) / (ITERS as f64);
    assert_eq!(mpdu_len, 26 + 8 + 1508 + 8);
    println!("METRIC ccmp_1514b_enc_raw_ns={enc_raw_ns:.2}");

    let start_dec_raw = Instant::now();
    for _ in 0..ITERS {
        let (pt_len, key_id, pn) = ccmp_decrypt_mpdu(
            black_box(&tk),
            black_box(&out_mpdu[..mpdu_len]),
            &mut dec_buf,
        )
        .expect("timed ccmp_decrypt_mpdu");
        assert_eq!(pt_len, 1508);
        assert_eq!(key_id, 0);
        assert_eq!(pn, ITERS as u64);
        black_box(dec_buf[0]);
    }
    let dec_raw_ns = (start_dec_raw.elapsed().as_secs_f64() * 1e9) / (ITERS as f64);
    assert_eq!(&dec_buf[..8], &llc_snap);
    assert_eq!(&dec_buf[8..1508], &payload_1500);
    println!("METRIC ccmp_1514b_dec_raw_ns={dec_raw_ns:.2}");
}

#[test]
#[cfg_attr(miri, ignore)]
fn bench_ccmp_encrypt_frame_in_place() {
    let tk: [u8; 16] = [
        0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce,
        0xcf,
    ];
    let llc_snap: [u8; 8] = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00];
    let mut template = [0u8; 1600];
    // 26-byte 802.11 QoS Data header + 8-byte LLC/SNAP + 1500-byte payload.
    template[0] = 0x88;
    template[1] = 0x01;
    template[4..10].copy_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    template[10..16].copy_from_slice(&[0xd4, 0xd4, 0xda, 0x5b, 0xd4, 0xec]);
    template[16..22].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe]);
    template[26..34].copy_from_slice(&llc_snap);
    fill_pattern(&mut template[34..1534], 0x33);

    const HDR_LEN: usize = 26;
    const PLAIN_TOTAL: usize = HDR_LEN + 1508;

    // Verify correctness against `ccmp_decrypt_mpdu` across edge payload sizes.
    let mut work = [0u8; 1600];
    let mut dec = [0u8; 1600];
    for &plen in &[0usize, 1, 8, 15, 16, 17, 32, 33, 1508] {
        let len = HDR_LEN + plen;
        work[..len].copy_from_slice(&template[..len]);
        let pn = [0x00, 0x00, 0x00, 0x00, 0x01, 0x23];
        let out_len =
            ccmp_encrypt_frame(&tk, &mut work, len, HDR_LEN, &pn, 0).expect("in-place encrypt");
        assert_eq!(out_len, len + 16);
        let (dec_len, key_id, dec_pn) =
            ccmp_decrypt_mpdu(&tk, &work[..out_len], &mut dec).expect("decrypt in-place frame");
        assert_eq!(dec_len, plen);
        assert_eq!(key_id, 0);
        assert_eq!(dec_pn, 0x0123);
        assert_eq!(&dec[..plen], &template[HDR_LEN..len]);
    }

    const ITERS: usize = 500;
    let start = Instant::now();
    for i in 0..ITERS {
        work[..PLAIN_TOTAL].copy_from_slice(&template[..PLAIN_TOTAL]);
        let ctr = (i as u16).wrapping_add(1);
        let pn = [0, 0, 0, 0, (ctr >> 8) as u8, ctr as u8];
        let out_len = ccmp_encrypt_frame(
            black_box(&tk),
            &mut work,
            PLAIN_TOTAL,
            HDR_LEN,
            black_box(&pn),
            0,
        )
        .expect("timed ccmp_encrypt_frame");
        black_box(work[out_len - 1]);
    }
    let ns = (start.elapsed().as_secs_f64() * 1e9) / (ITERS as f64);
    println!("METRIC ccmp_encrypt_frame_1514b_ns={ns:.2}");
}
