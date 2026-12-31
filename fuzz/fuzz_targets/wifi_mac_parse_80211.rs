//! Fuzz target for `esp32-cam-wifi-mac` IEEE 802.11 frame parsing, A-MSDU
//! deaggregation, Espressif LR IE parsing, and data-to-Ethernet decapsulation.

#![no_main]

use esp32_cam_wifi_mac::frames_80211::{
    parse_80211_header, parse_addba_req, parse_addba_resp, parse_assoc_req,
    parse_assoc_resp_owe_dh, parse_assoc_resp_with_ies, parse_auth_frame, parse_auth_resp,
    parse_bar, parse_beacon_or_probe_resp, parse_compressed_block_ack, parse_deauth_or_disassoc,
    parse_delba, parse_reassoc_resp_with_ies, parse_tim_ie, rx_80211_data_to_eth, RxDataOutcome,
};
use esp32_cam_wifi_mac::{deaggregate_amsdu, parse_espressif_lr_ie};
use libfuzzer_sys::fuzz_target;

const MAX_FRAME_OUT: usize = 2048;

fuzz_target!(|data: &[u8]| {
    if let Ok(frame) = parse_80211_header(data) {
        assert!(frame.payload.len() <= data.len());
    }

    let rssi = data.first().copied().unwrap_or(0) as i8;
    if let Ok(beacon) = parse_beacon_or_probe_resp(data, rssi) {
        assert!(beacon.ssid.len() <= data.len());
    }

    let _ = parse_auth_resp(data);
    if let Ok((_alg, _seq, _status, ies)) = parse_auth_frame(data) {
        assert!(ies.len() <= data.len());
    }
    if let Ok((_cap, _status, ies)) = parse_assoc_resp_with_ies(data) {
        assert!(ies.len() <= data.len());
    }
    if let Ok((_cap, _status, ies)) = parse_reassoc_resp_with_ies(data) {
        assert!(ies.len() <= data.len());
    }
    let _ = parse_deauth_or_disassoc(data);
    let _ = parse_addba_req(data);
    let _ = parse_addba_resp(data);
    let _ = parse_compressed_block_ack(data);
    let _ = parse_bar(data);
    let _ = parse_delba(data);

    let aid = if data.len() >= 2 {
        u16::from_le_bytes([data[0], data[1]]) & 0x07FF
    } else {
        1
    };
    let _ = parse_tim_ie(data, aid);
    let _ = parse_assoc_req(data);
    if let Some(dh_ie) = parse_assoc_resp_owe_dh(data) {
        assert!(dh_ie.len() <= data.len());
    }

    let bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
    let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let ptk = [0x42u8; 16];
    let gtk = [0x24u8; 16];
    let mut scratch = vec![0u8; MAX_FRAME_OUT];
    let mut out_eth = vec![0u8; MAX_FRAME_OUT];
    let bss_protected = data.first().is_some_and(|&b| (b & 1) != 0);
    if let Ok(outcome) = rx_80211_data_to_eth(
        data,
        &mut scratch,
        &mut out_eth,
        Some(&ptk),
        Some((1, &gtk)),
        &bssid,
        &sta_mac,
        bss_protected,
    ) {
        match outcome {
            RxDataOutcome::Ethernet { len, .. } | RxDataOutcome::Eapol { len, .. } => {
                assert!(len <= out_eth.len());
            }
        }
    }

    let mut emitted_frames = 0usize;
    let _ = deaggregate_amsdu(data, |eth| {
        assert!(eth.len() <= data.len() + 14);
        emitted_frames = emitted_frames.saturating_add(1);
    });

    let _ = parse_espressif_lr_ie(data);
});
