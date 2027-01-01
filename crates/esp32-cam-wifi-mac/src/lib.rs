//! Pure-Rust ESP32 802.11 STA MAC, LMAC DMA, and smoltcp PHY adapter.

#![no_std]
#![cfg_attr(target_arch = "xtensa", feature(asm_experimental_arch))]

pub mod ampdu_tx;
pub mod amsdu_frag;
pub mod ap_fsm;
pub mod ba_reorder;
pub mod coex;
pub mod controller;
#[cfg(feature = "csi-ftm")]
pub mod csi_ftm;
pub mod dma_ring;
#[cfg(feature = "embassy-net")]
pub mod embassy_driver;
#[cfg(feature = "esp-now")]
pub mod espnow;
pub mod frames_80211;
pub mod hal;
pub mod irq;
pub mod lmac_mmio;
pub mod phy_bridge;
pub mod power_save;
pub mod rate_ctrl;
pub mod regs;
pub mod roam_11kvr;
#[cfg(feature = "smartconfig")]
pub mod smartconfig;
pub mod smoltcp_phy;
pub mod sniffer;
pub mod sta_fsm;
pub mod tx_adapt;

pub use crate::ampdu_tx::ampdu_delimiter_crc8;
pub use crate::ampdu_tx::build_ampdu_delimiter;
pub use crate::ampdu_tx::AmpduTxError;
pub use crate::ampdu_tx::AmpduTxSlot;
pub use crate::ampdu_tx::TxBaSession;
pub use crate::ampdu_tx::AMPDU_MAX_DMA_PAYLOAD;
pub use crate::ampdu_tx::AMPDU_TX_HW_CERTIFIED;

pub use crate::amsdu_frag::build_espressif_lr_ie;
pub use crate::amsdu_frag::deaggregate_amsdu;
pub use crate::amsdu_frag::fragment_mpdu;
pub use crate::amsdu_frag::parse_espressif_lr_ie;
pub use crate::amsdu_frag::AmsduError;
pub use crate::amsdu_frag::DupCache;
pub use crate::amsdu_frag::FragError;
pub use crate::amsdu_frag::FragReassembler;
pub use crate::amsdu_frag::WifiProtocolMode;
pub use crate::amsdu_frag::ESPRESSIF_LR_IE_TYPE;
pub use crate::amsdu_frag::ESPRESSIF_OUI;
pub use crate::amsdu_frag::LR_PHY_RATE_CODES;

pub use crate::ap_fsm::ApConfig;
pub use crate::ap_fsm::ApError;
pub use crate::ap_fsm::ApMacCore;
pub use crate::ap_fsm::ApStats;
pub use crate::ap_fsm::ApTxSink;
pub use crate::ap_fsm::MAX_AP_CLIENTS;

pub use crate::ba_reorder::BaInsertResult;
pub use crate::ba_reorder::CcmpReplayWindow64;
pub use crate::ba_reorder::RxBaSession;
pub use crate::ba_reorder::BA_STALL_TIMEOUT_MS;

pub use crate::hal::ChipLmacHal;
pub use crate::hal::ChipRegOffsets;
pub use crate::hal::Esp32Chip;

pub use crate::coex::CoexArbiter;
pub use crate::coex::CoexOwner;
pub use crate::coex::CoexPreference;
pub use crate::coex::CoexState;

pub use crate::dma_ring::AmpduChainPool;
pub use crate::dma_ring::DmaBacking;
pub use crate::dma_ring::DmaRingError;
pub use crate::dma_ring::DynamicWifiDma;
pub use crate::dma_ring::ExternalWifiDma;
pub use crate::dma_ring::InlineWifiDma;
pub use crate::dma_ring::RxRingStorage;
pub use crate::dma_ring::StaticWifiDma;
pub use crate::dma_ring::TxSlotStorage;
pub use crate::dma_ring::WifiDmaBuffers;
pub use crate::dma_ring::WifiDmaStorage;
pub use crate::dma_ring::WifiRxCtrl;
pub use crate::dma_ring::WifiRxRing;
pub use crate::dma_ring::WifiTxSlot;
pub use crate::dma_ring::DEFAULT_RX_SLOTS;

#[cfg(feature = "embassy-net")]
pub use crate::embassy_driver::EmbassyRxToken;

#[cfg(feature = "esp-now")]
pub use crate::espnow::{
    EspNowError, EspNowManager, EspNowPeer, EspNowRecvCallback, EspNowRxPacket, EspNowSendCallback,
    EspNowSendStatus, EspNowTxCompleteAction, EspNowVersion, EspNowWakeWindow,
    ESPNOW_MAX_DATA_LEN_V1, ESPNOW_MAX_DATA_LEN_V2, ESPNOW_MAX_PEERS,
};

pub use crate::irq::on_wifi_mac_isr;
pub use crate::irq::WifiIrqNotify;
pub use crate::irq::WIFI_IRQ_NOTIFY;

pub use crate::controller::ApNetDevice;
pub use crate::controller::StaNetDevice;
pub use crate::controller::VifTxToken;
pub use crate::controller::WifiController;

#[cfg(feature = "csi-ftm")]
pub use crate::csi_ftm::{
    CsiConfig, CsiFtmError, CsiRxCallback, CsiRxInfo, CsiSubcarrierIter, FtmConfig, FtmMeasurement,
    FtmRole, FtmSession, FtmState, FtmStatus,
};

pub use crate::lmac_mmio::is_ht_burst_spi0_quiesced;
pub use crate::lmac_mmio::HardwareWifiMmioBus;
pub use crate::lmac_mmio::LmacError;
pub use crate::lmac_mmio::LmacHal;
pub use crate::lmac_mmio::LmacIrqEvents;
#[cfg(any(test, not(target_os = "none")))]
pub use crate::lmac_mmio::MockWifiMmioBus;
pub use crate::lmac_mmio::VifId;
pub use crate::lmac_mmio::WifiMmioBus;

pub use crate::phy_bridge::PhyBridgeError;

pub use crate::power_save::ModemSleepScheduler;
pub use crate::power_save::PmState;
pub use crate::power_save::SleepAction;

pub use crate::rate_ctrl::estimate_tx_duration_us;
pub use crate::rate_ctrl::RateController;

pub use crate::roam_11kvr::CountryPolicy;
pub use crate::roam_11kvr::RoamConfig;
pub use crate::roam_11kvr::ScanConfig;
pub use crate::roam_11kvr::ScanType;

#[cfg(feature = "smartconfig")]
pub use crate::smartconfig::{
    crc8_maxim, SmartConfigAckPacket, SmartConfigDecoder, SmartConfigError, SmartConfigProtocol,
    SmartConfigResult, SmartConfigRxFrame,
};

pub use crate::regs::WifiPhyRate;

pub use crate::smoltcp_phy::DiscoveredNetwork;
pub use crate::smoltcp_phy::DriverError;
pub use crate::smoltcp_phy::RoamScanEntry;

pub use crate::smoltcp_phy::Esp32StaWifiDriver;
pub use crate::smoltcp_phy::StaRxToken;
pub use crate::smoltcp_phy::StaTxToken;
pub use crate::smoltcp_phy::MAX_DISCOVERED_NETWORKS;
pub use crate::sniffer::{
    PromiscuousCallback, PromiscuousCtrlFilter, PromiscuousFilter, VendorIeCallback,
    VendorIeFrameMask,
};

pub use crate::sta_fsm::ScanCandidate;
pub use crate::sta_fsm::StaAuthThreshold;
pub use crate::sta_fsm::StaConnectConfig;
pub use crate::sta_fsm::StaError;
pub use crate::sta_fsm::StaMacCore;
pub use crate::sta_fsm::StaState;
pub use crate::sta_fsm::StaTxSink;
