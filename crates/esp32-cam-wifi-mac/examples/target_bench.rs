#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

//! Benchmark and footprint harness for `esp32-cam-wifi-mac` (`GAP-21`).
//!
//! Run on host with:
//! `cargo run --release -p esp32-cam-wifi-mac --example target_bench`

use core::hint::black_box;
#[cfg(not(target_os = "none"))]
use core::mem::size_of;
#[cfg(not(target_os = "none"))]
use std::time::Instant;

use esp32_cam_wifi_mac::frames_80211::{eth_to_80211_data, rx_80211_data_to_eth};
#[cfg(not(target_os = "none"))]
use esp32_cam_wifi_mac::smoltcp_phy::Esp32StaWifiDriver;
#[cfg(not(target_os = "none"))]
use esp32_cam_wifi_mac::MockWifiMmioBus;
use esp32_cam_wpa2::crypto::aes::Aes128Key;
use esp32_cam_wpa2::crypto::ccm::{ccmp_decrypt_mpdu, ccmp_encrypt_mpdu_split};
use esp32_cam_wpa2::kdf::pbkdf2_hmac_sha1;

#[cfg(not(target_os = "none"))]
fn measure<F: FnMut()>(label: &str, iters: u32, mut f: F) {
    for _ in 0..8 {
        f();
    }
    let t0 = Instant::now();
    for _ in 0..iters {
        f();
    }
    let dt = t0.elapsed();
    let ns = dt.as_nanos() / u128::from(iters);
    let ops_sec = if dt.as_nanos() > 0 {
        (u128::from(iters) * 1_000_000_000) / dt.as_nanos()
    } else {
        0
    };
    println!("{label:<34} | {ns:>9} ns/op | {ops_sec:>10} ops/s");
}

#[cfg(not(target_os = "none"))]
fn main() {
    println!("=== esp32-cam-wifi-mac-rs Target/Host Benchmark Harness (GAP-21) ===");
    println!(
        "Driver size (MockWifiMmioBus): {} bytes",
        size_of::<Esp32StaWifiDriver<esp32_cam_wifi_mac::Esp32Chip, MockWifiMmioBus>>()
    );

    let key = [0x42u8; 16];
    let expanded = Aes128Key::new(&key);
    let block_in = [0x11u8; 16];
    let mut block_out = [0u8; 16];
    measure("aes128_encrypt_block", 100_000, || {
        expanded.encrypt_block(black_box(&block_in), black_box(&mut block_out));
    });

    let mut hdr = [0u8; 24];
    hdr[0] = 0x08;
    hdr[1] = 0x41;
    let llc = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00];
    let payload = [0x5au8; 1480];
    let mut mpdu = [0u8; 1600];
    let mut plain = [0u8; 1600];

    let mpdu_len = match ccmp_encrypt_mpdu_split(&key, 0, 1, &hdr, &llc, &payload, &mut mpdu) {
        Ok(len) => len,
        Err(e) => {
            eprintln!("ccmp_encrypt_mpdu_split failed: {e:?}");
            return;
        }
    };

    let mut pn = 2u64;
    measure("ccmp_encrypt_1480B", 5_000, || {
        pn = pn.wrapping_add(1);
        let _ = black_box(ccmp_encrypt_mpdu_split(
            black_box(&key),
            0,
            pn,
            black_box(&hdr),
            black_box(&llc),
            black_box(&payload),
            black_box(&mut mpdu),
        ));
    });

    measure("ccmp_decrypt_1480B", 5_000, || {
        let _ = black_box(ccmp_decrypt_mpdu(
            black_box(&key),
            black_box(&mpdu[..mpdu_len]),
            black_box(&mut plain),
        ));
    });

    let mut pmk = [0u8; 32];
    measure("pbkdf2_hmac_sha1_4096", 10, || {
        let _ = black_box(pbkdf2_hmac_sha1(
            black_box(b"super-secret-passphrase"),
            black_box(b"TestSSID"),
            4096,
            black_box(&mut pmk),
        ));
    });

    let bssid = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    let sta_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    let mut eth = [0u8; 1514];
    eth[0..6].copy_from_slice(&bssid);
    eth[6..12].copy_from_slice(&sta_mac);
    eth[12..14].copy_from_slice(&[0x08, 0x00]);
    let mut eth_out = [0u8; 1600];

    measure("eth_to_80211_ccmp_1514B", 2_000, || {
        pn = pn.wrapping_add(1);
        let _ = black_box(eth_to_80211_data(
            black_box(&mut mpdu),
            black_box(&eth),
            bssid,
            1,
            Some((black_box(&key), 0, pn)),
        ));
    });

    let mut rx_hdr = [0u8; 24];
    rx_hdr[0] = 0x08;
    rx_hdr[1] = 0x42; // Protected=1, FromDS=1
    rx_hdr[4..10].copy_from_slice(&sta_mac);
    rx_hdr[10..16].copy_from_slice(&bssid);
    rx_hdr[16..22].copy_from_slice(&bssid);
    rx_hdr[22..24].copy_from_slice(&(1u16 << 4).to_le_bytes());
    let rx_len = match ccmp_encrypt_mpdu_split(&key, 0, 1, &rx_hdr, &llc, &eth[14..], &mut mpdu) {
        Ok(len) => len,
        Err(e) => {
            eprintln!("ccmp_encrypt_mpdu_split (RX) failed: {e:?}");
            return;
        }
    };
    if let Err(e) = rx_80211_data_to_eth(
        &mpdu[..rx_len],
        &mut plain,
        &mut eth_out,
        Some(&key),
        None,
        &bssid,
        &sta_mac,
        true,
    ) {
        eprintln!("rx_80211_data_to_eth pre-check failed: {e:?}");
        return;
    }

    measure("rx_80211_ccmp_to_eth_1514B", 2_000, || {
        let _ = black_box(rx_80211_data_to_eth(
            black_box(&mpdu[..rx_len]),
            black_box(&mut plain),
            black_box(&mut eth_out),
            Some(black_box(&key)),
            None,
            &bssid,
            &sta_mac,
            true,
        ));
    });
}

#[cfg(target_os = "none")]
struct StaticBenchBufs {
    bufs: core::cell::UnsafeCell<([u8; 1600], [u8; 1600], [u8; 1600])>,
}

#[cfg(target_os = "none")]
// SAFETY: Accessed exclusively once inside single-threaded bare-metal `main()`.
unsafe impl Sync for StaticBenchBufs {}

#[cfg(target_os = "none")]
static BENCH_BUFS: StaticBenchBufs = StaticBenchBufs {
    bufs: core::cell::UnsafeCell::new(([0u8; 1600], [0u8; 1600], [0u8; 1600])),
};

#[cfg(target_os = "none")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}

#[cfg(target_os = "none")]
#[no_mangle]
pub extern "C" fn main() -> ! {
    let key = [0x42u8; 16];
    let expanded = Aes128Key::new(&key);
    let block_in = [0x11u8; 16];
    let mut block_out = [0u8; 16];
    expanded.encrypt_block(black_box(&block_in), black_box(&mut block_out));

    // SAFETY: Single-threaded bare-metal entrypoint holds unique access to `BENCH_BUFS`.
    let (mpdu, plain, scratch) = unsafe { &mut *BENCH_BUFS.bufs.get() };

    let mut hdr = [0u8; 24];
    hdr[0] = 0x08;
    hdr[1] = 0x41;
    let llc = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00];
    scratch[..1480].fill(0x5au8);

    if let Ok(mpdu_len) = ccmp_encrypt_mpdu_split(&key, 0, 1, &hdr, &llc, &scratch[..1480], mpdu) {
        let _ = black_box(ccmp_decrypt_mpdu(
            black_box(&key),
            black_box(&mpdu[..mpdu_len]),
            black_box(plain),
        ));
    }

    let mut pmk = [0u8; 32];
    let _ = black_box(pbkdf2_hmac_sha1(
        black_box(b"super-secret-passphrase"),
        black_box(b"TestSSID"),
        4096,
        black_box(&mut pmk),
    ));

    let bssid = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    let sta_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    scratch[..1514].fill(0);
    scratch[0..6].copy_from_slice(&bssid);
    scratch[6..12].copy_from_slice(&sta_mac);
    scratch[12..14].copy_from_slice(&[0x08, 0x00]);
    let _ = black_box(eth_to_80211_data(
        black_box(mpdu),
        black_box(&scratch[..1514]),
        bssid,
        1,
        Some((black_box(&key), 0, 1)),
    ));

    let mut rx_hdr = [0u8; 24];
    rx_hdr[0] = 0x08;
    rx_hdr[1] = 0x42; // Protected=1, FromDS=1
    rx_hdr[4..10].copy_from_slice(&sta_mac);
    rx_hdr[10..16].copy_from_slice(&bssid);
    rx_hdr[16..22].copy_from_slice(&bssid);
    rx_hdr[22..24].copy_from_slice(&(1u16 << 4).to_le_bytes());
    if let Ok(rx_len) = ccmp_encrypt_mpdu_split(&key, 0, 1, &rx_hdr, &llc, &scratch[14..1514], mpdu)
    {
        if let Ok(dec_len) = rx_80211_data_to_eth(
            black_box(&mpdu[..rx_len]),
            black_box(plain),
            black_box(scratch),
            Some(black_box(&key)),
            None,
            &bssid,
            &sta_mac,
            true,
        ) {
            let _ = black_box(dec_len);
        }
    }

    loop {}
}
