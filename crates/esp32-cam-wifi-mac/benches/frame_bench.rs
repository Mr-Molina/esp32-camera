//! Host micro-benchmarks for 802.11 frame encapsulation and decapsulation (`GAP-21`).

use core::hint::black_box;
use std::time::Instant;

use esp32_cam_wifi_mac::frames_80211::{eth_to_80211_data, rx_80211_data_to_eth};
use esp32_cam_wpa2::crypto::ccm::ccmp_encrypt_mpdu_split;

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
    let bssid = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    let sta_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    let tk = [0x42u8; 16];

    let mut eth = [0u8; 1514];
    eth[0..6].copy_from_slice(&bssid);
    eth[6..12].copy_from_slice(&sta_mac);
    eth[12..14].copy_from_slice(&[0x08, 0x00]); // IPv4

    let mut mpdu_out = [0u8; 1600];
    let mut scratch = [0u8; 1600];
    let mut eth_out = [0u8; 1600];

    let mut pn = 1u64;
    run_bench("eth_to_80211_data_open_1514B", 20_000, || {
        let _ = black_box(eth_to_80211_data(
            black_box(&mut mpdu_out),
            black_box(&eth),
            bssid,
            1,
            None,
        ));
    });

    run_bench("eth_to_80211_data_ccmp_1514B", 2_000, || {
        pn = pn.wrapping_add(1);
        let _ = black_box(eth_to_80211_data(
            black_box(&mut mpdu_out),
            black_box(&eth),
            bssid,
            1,
            Some((black_box(&tk), 0, pn)),
        ));
    });

    // Build a genuine FromDS CCMP frame addressed to sta_mac prior to encryption
    // so CCMP AAD (FromDS/Addr1/Addr2) and CCM nonce (Addr2) match RX verification.
    let mut rx_hdr = [0u8; 24];
    rx_hdr[0] = 0x08;
    rx_hdr[1] = 0x42; // Protected=1, FromDS=1
    rx_hdr[4..10].copy_from_slice(&sta_mac);
    rx_hdr[10..16].copy_from_slice(&bssid);
    rx_hdr[16..22].copy_from_slice(&bssid);
    rx_hdr[22..24].copy_from_slice(&(1u16 << 4).to_le_bytes());
    let llc = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, eth[12], eth[13]];
    let rx_mpdu_len =
        match ccmp_encrypt_mpdu_split(&tk, 0, 1, &rx_hdr, &llc, &eth[14..], &mut mpdu_out) {
            Ok(len) => len,
            Err(e) => {
                eprintln!("ccmp_encrypt_mpdu_split failed: {e:?}");
                return;
            }
        };
    if let Err(e) = rx_80211_data_to_eth(
        &mpdu_out[..rx_mpdu_len],
        &mut scratch,
        &mut eth_out,
        Some(&tk),
        None,
        &bssid,
        &sta_mac,
        true,
    ) {
        eprintln!("rx_80211_data_to_eth pre-check failed: {e:?}");
        return;
    }

    run_bench("rx_80211_data_to_eth_ccmp_1514B", 2_000, || {
        let _ = black_box(rx_80211_data_to_eth(
            black_box(&mpdu_out[..rx_mpdu_len]),
            black_box(&mut scratch),
            black_box(&mut eth_out),
            Some(black_box(&tk)),
            None,
            &bssid,
            &sta_mac,
            true,
        ));
    });
}
