//! Host micro-benchmarks for `esp32-cam-wpa2` crypto primitives (`GAP-21`).

use core::hint::black_box;
use std::time::Instant;

use esp32_cam_wpa2::crypto::aes::Aes128Key;
use esp32_cam_wpa2::crypto::ccm::{ccmp_decrypt_mpdu, ccmp_encrypt_mpdu_split};
use esp32_cam_wpa2::kdf::pbkdf2_hmac_sha1;

fn run_bench<F: FnMut()>(name: &str, iters: u32, mut f: F) {
    for _ in 0..10 {
        f();
    }
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    let elapsed = start.elapsed();
    let ns_per_iter = elapsed.as_nanos() / u128::from(iters);
    println!("{name:<36} {iters:>6} iters | {ns_per_iter:>10} ns/iter");
}

fn main() {
    let key = [0x42u8; 16];
    let expanded = Aes128Key::new(&key);
    let block_in = [0x11u8; 16];
    let mut block_out = [0u8; 16];

    run_bench("aes128_key_expand", 10_000, || {
        let _ = black_box(Aes128Key::new(black_box(&key)));
    });

    run_bench("aes128_encrypt_block", 100_000, || {
        expanded.encrypt_block(black_box(&block_in), black_box(&mut block_out));
    });

    let mut hdr = [0u8; 24];
    hdr[0] = 0x08;
    hdr[1] = 0x41; // ToDS + Protected
    hdr[4..10].copy_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    hdr[10..16].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    hdr[16..22].copy_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let llc_snap = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00];
    let payload = [0x5au8; 1480];
    let mut mpdu_out = [0u8; 1600];
    let mut dec_out = [0u8; 1600];

    let mpdu_len =
        match ccmp_encrypt_mpdu_split(&key, 0, 1, &hdr, &llc_snap, &payload, &mut mpdu_out) {
            Ok(len) => len,
            Err(e) => {
                eprintln!("ccmp_encrypt_mpdu_split failed: {e:?}");
                return;
            }
        };

    let mut pn = 2u64;
    run_bench("ccmp_encrypt_mpdu_split_1480B", 5_000, || {
        pn = pn.wrapping_add(1);
        let _ = black_box(ccmp_encrypt_mpdu_split(
            black_box(&key),
            0,
            pn,
            black_box(&hdr),
            black_box(&llc_snap),
            black_box(&payload),
            black_box(&mut mpdu_out),
        ));
    });

    run_bench("ccmp_decrypt_mpdu_1480B", 5_000, || {
        let _ = black_box(ccmp_decrypt_mpdu(
            black_box(&key),
            black_box(&mpdu_out[..mpdu_len]),
            black_box(&mut dec_out),
        ));
    });

    let mut pmk = [0u8; 32];
    run_bench("pbkdf2_hmac_sha1_4096", 10, || {
        let _ = black_box(pbkdf2_hmac_sha1(
            black_box(b"super-secret-passphrase"),
            black_box(b"TestSSID"),
            4096,
            black_box(&mut pmk),
        ));
    });
}
