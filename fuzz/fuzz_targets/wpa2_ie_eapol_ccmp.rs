//! Fuzz target for `esp32-cam-wpa2` RSN/WPA IE parsing, Key Data KDEs,
//! OWE DH IE, CCMP AAD/decrypt, BIP CMAC MMIE, and EAPOL handshake parsing.

#![no_main]

use esp32_cam_wpa2::crypto::ccm::{ccmp_aad_nonce, ccmp_decrypt_frame};
use esp32_cam_wpa2::handshake::{verify_bip_cmac_mmie, WpaStaStateMachine};
use esp32_cam_wpa2::ie::{
    gen_wpa_ie, parse_key_data_kdes, parse_owe_dh_ie, parse_rsn_ie, parse_wpa_ie,
    parse_wpa_or_rsn_ie, WPA_CIPHER_CCMP, WPA_KEY_MGMT_PSK, WPA_PROTO_RSN,
};
use libfuzzer_sys::fuzz_target;

const MAX_CCMP_OUT: usize = 2048;

fuzz_target!(|data: &[u8]| {
    let rsn = parse_rsn_ie(data);
    let wpa = parse_wpa_ie(data);
    let either = parse_wpa_or_rsn_ie(data);
    if let Ok(parsed) = either {
        assert!(parsed == rsn.unwrap_or(parsed) || parsed == wpa.unwrap_or(parsed));
    }

    if let Ok(kdes) = parse_key_data_kdes(data) {
        if let Some(gtk) = kdes.gtk {
            assert!((16..=32).contains(&gtk.len()));
        }
        if let Some(igtk) = kdes.igtk {
            assert!((16..=32).contains(&igtk.len()));
        }
    }

    if let Ok((_group, pubkey)) = parse_owe_dh_ie(data) {
        assert!(pubkey.len() <= data.len());
    }

    let hdr_len = data.len().min(32);
    let hdr = &data[..hdr_len];
    let payload = &data[hdr_len..data.len().min(hdr_len + MAX_CCMP_OUT + 16)];
    if let Ok((_aad, aad_len, _nonce)) = ccmp_aad_nonce(hdr, payload) {
        assert!(aad_len <= 30);
    }

    let tk = [0x42u8; 16];
    let mut out = vec![0u8; MAX_CCMP_OUT];
    let espnow = data.first().is_some_and(|&b| (b & 1) != 0);
    if let Ok(plain_len) = ccmp_decrypt_frame(&tk, hdr, payload, &mut out, espnow) {
        assert!(plain_len <= out.len());
    }

    let igtk = [0x11u8; 16];
    let fc = if data.len() >= 2 {
        [data[0], data[1]]
    } else {
        [0xC0, 0x00]
    };
    let a1 = [0xAA; 6];
    let a2 = [0xBB; 6];
    let a3 = [0xBB; 6];
    let _ = verify_bip_cmac_mmie(&igtk, fc, a1, a2, a3, payload);

    let own_addr = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
    let pmk = [0x5Au8; 32];
    let snonce = [0xA5u8; 32];
    let mut rsn_buf = [0u8; 64];
    if let Ok(rsn_len) = gen_wpa_ie(
        WPA_PROTO_RSN,
        WPA_CIPHER_CCMP,
        WPA_CIPHER_CCMP,
        WPA_KEY_MGMT_PSK,
        0,
        0,
        &mut rsn_buf,
    ) {
        let mut sm = WpaStaStateMachine::new();
        if sm
            .start_connect_with_pmk(
                own_addr,
                bssid,
                Some(&pmk),
                &rsn_buf[..rsn_len],
                WPA_PROTO_RSN,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_CCMP,
                WPA_KEY_MGMT_PSK,
                0,
                0,
            )
            .is_ok()
        {
            let _ = sm.on_rx_eapol(&bssid, data, &snonce);
        }
    }
});
