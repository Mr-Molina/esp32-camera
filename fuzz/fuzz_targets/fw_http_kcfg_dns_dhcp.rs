//! Fuzz target for `klipper-cam-fw` HTTP request/response, KCFG dual-sector
//! provisioning store, captive-portal DNS, and SoftAP DHCPv4 parsers.

#![no_main]

use klipper_cam_fw::{
    extract_http_status_code, handle_captive_dns_query, parse_http_request, DhcpServer,
    HttpResponseView, OtaError, OtaFlashStorage, ProvStore, AP_IP, FLASH_SECTOR_SIZE,
    PROV_RECORD_LEN, PROV_SECTOR_A_OFFSET, PROV_SECTOR_B_OFFSET,
};
use libfuzzer_sys::fuzz_target;

const DNS_OUT_LEN: usize = 512;
const DHCP_OUT_LEN: usize = 576;
const SECTOR_LEN: usize = FLASH_SECTOR_SIZE as usize;

struct DualSectorFlash {
    sector_a: [u8; SECTOR_LEN],
    sector_b: [u8; SECTOR_LEN],
}

impl DualSectorFlash {
    fn from_fuzz(data: &[u8]) -> Self {
        let mut sector_a = [0xFFu8; SECTOR_LEN];
        let mut sector_b = [0xFFu8; SECTOR_LEN];

        let split = data.len().min(PROV_RECORD_LEN);
        let a_len = split.min(sector_a.len());
        sector_a[..a_len].copy_from_slice(&data[..a_len]);
        if data.len() > split {
            let b_src = &data[split..];
            let b_len = b_src.len().min(PROV_RECORD_LEN).min(sector_b.len());
            sector_b[..b_len].copy_from_slice(&b_src[..b_len]);
        }

        Self { sector_a, sector_b }
    }

    fn sector_slice(&self, offset: u32) -> Option<(&[u8; SECTOR_LEN], usize)> {
        if let Some(rel) = offset.checked_sub(PROV_SECTOR_A_OFFSET) {
            if (rel as usize) < SECTOR_LEN {
                return Some((&self.sector_a, rel as usize));
            }
        }
        if let Some(rel) = offset.checked_sub(PROV_SECTOR_B_OFFSET) {
            if (rel as usize) < SECTOR_LEN {
                return Some((&self.sector_b, rel as usize));
            }
        }
        None
    }
}

impl OtaFlashStorage for DualSectorFlash {
    fn read_aligned(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), OtaError> {
        if !offset.is_multiple_of(4) || !buf.len().is_multiple_of(4) {
            return Err(OtaError::FlashWriteError);
        }
        let (sector, rel) = self.sector_slice(offset).ok_or(OtaError::FlashWriteError)?;
        let end = rel
            .checked_add(buf.len())
            .ok_or(OtaError::FlashWriteError)?;
        if end > sector.len() {
            return Err(OtaError::FlashWriteError);
        }
        buf.copy_from_slice(&sector[rel..end]);
        Ok(())
    }

    fn erase_range(&mut self, _from: u32, _to: u32) -> Result<(), OtaError> {
        Err(OtaError::FlashWriteError)
    }

    fn write_aligned(&mut self, _offset: u32, _data: &[u8]) -> Result<(), OtaError> {
        Err(OtaError::FlashWriteError)
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(req) = parse_http_request(data) {
        assert!(req.header_len <= data.len());
        assert!(req.body.len() <= data.len());
    }

    if let Ok(resp) = HttpResponseView::parse(data) {
        assert!(resp.body.len() <= data.len());
    }

    if let Some(code) = extract_http_status_code(data) {
        assert!((100..=599).contains(&code));
    }

    let mut dns_out = [0u8; DNS_OUT_LEN];
    if let Some(written) = handle_captive_dns_query(data, AP_IP, &mut dns_out) {
        assert!(written >= 12 && written <= dns_out.len());
    }

    let mut dhcp = DhcpServer::new();
    let mut dhcp_out = [0u8; DHCP_OUT_LEN];
    if let Some(written) = dhcp.handle_packet(data, &mut dhcp_out) {
        assert!(written >= 240 && written <= dhcp_out.len());
    }

    let mut flash = DualSectorFlash::from_fuzz(data);
    if let Ok(Some(cfg)) = ProvStore::load(&mut flash) {
        assert!(cfg.validate().is_ok());
    }
});
