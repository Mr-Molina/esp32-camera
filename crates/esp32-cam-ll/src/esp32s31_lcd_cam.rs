//! ESP32-S31 `LCDCAM` + `AXI_DMA` + `HP_SYS_CLKRST` camera parallel interface
//! (upstream PR #872, `target/esp32s31/ll_cam.c`).
//!
//! Key architectural differences from ESP32-S3 (verified against
//! `esp-idf @ 2ef4b3a` `components/soc/esp32s31/`):
//! - Uses AXI GDMA (`0x2034_8000`, `SOC_GDMA_TRIG_PERIPH_CAM0 = 0`) with
//!   8-byte-aligned [`AxiDmaDesc`] descriptors and full 32-bit `inlink_addr_chn`
//!   in `AXI_DMA_IN_LINK2_CH0_REG`.
//! - Clocks and resets live in `HP_SYS_CLKRST` (`0x2058_7000`).
//! - `LCDCAM_CAM_UPDATE_REG` is bit 4 (`1 << 4`), `LCDCAM_CAM_VSYNC_FILTER_EN`
//!   is bit 23, `LCDCAM_CAM_CONV_ENABLE` is bit 31, and `CAM_VSYNC_INT` is bit 2.
//! - `deinit()` gates `HP_SYS_CLKRST_LCDCAM_CAM_CTRL0_REG` (`CLK_EN = 0`) and
//!   detaches `CAM_CLK` driven low (upstream PR #873).

use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};
use esp32_cam_types::{CameraConvMode, CameraError, CameraPid, PixelFormat};

use crate::dma_ring::{calc_rgb_dma_sizes, DmaSizeConfig, LCD_CAM_DMA_NODE_BUFFER_MAX_SIZE};
use crate::esp32_i2s::{CamPinConfig, GpioMatrixBinding};

/// Physical base address of `AXI_DMA` on ESP32-S31 (`0x2034_8000`).
pub const ESP32S31_AXI_DMA_BASE_ADDR: usize = 0x2034_8000;

/// Physical base address of `LCDCAM` on ESP32-S31 (`0x2039_6000`).
pub const ESP32S31_LCDCAM_BASE_ADDR: usize = 0x2039_6000;

/// Physical base address of `HP_SYS_CLKRST` on ESP32-S31 (`0x2058_7000`).
pub const ESP32S31_HP_SYS_CLKRST_BASE_ADDR: usize = 0x2058_7000;

/// Maximum valid GPIO count on ESP32-S31 (`GPIO_NUM_MAX = 63`, valid `0..=62`).
pub const ESP32S31_GPIO_NUM_MAX: u8 = 63;

/// Required PSRAM / AXI DMA cache alignment on ESP32-S31 (`64` bytes).
pub const ESP32S31_DMA_ALIGN: u8 = 64;

/// AXI GDMA peripheral selector for `CAM0` (`SOC_GDMA_TRIG_PERIPH_CAM0 = 0`).
pub const AXI_DMA_PERI_SEL_CAM0: u8 = 0;

/// ESP32-S31 GPIO matrix signal indices (`esp32s31/include/soc/gpio_sig_map.h`).
pub const ESP32S31_CAM_CLK_PAD_OUT_IDX: u32 = 150;
pub const ESP32S31_CAM_PCLK_PAD_IN_IDX: u32 = 158;
pub const ESP32S31_CAM_H_ENABLE_PAD_IN_IDX: u32 = 159;
pub const ESP32S31_CAM_H_SYNC_PAD_IN_IDX: u32 = 160;
pub const ESP32S31_CAM_V_SYNC_PAD_IN_IDX: u32 = 161;
pub const ESP32S31_CAM_DATA0_IN_PAD_IN_IDX: u32 = 162;
pub const ESP32S31_SIG_GPIO_OUT_IDX: u32 = 256;

/// `LCDCAM_CAM_CTRL_REG` bitfields (`esp32s31/register/soc/lcd_cam_reg.h`).
pub const LCDCAM_CAM_VSYNC_FILTER_THRES_SHIFT: u32 = 1;
pub const LCDCAM_CAM_UPDATE_REG_BIT: u32 = 1 << 4;
pub const LCDCAM_CAM_BYTE_ORDER_BIT: u32 = 1 << 5;

/// `LCDCAM_CAM_CTRL1_REG` bitfields (`esp32s31/register/soc/lcd_cam_reg.h`).
pub const LCDCAM_CAM_VSYNC_FILTER_EN_BIT: u32 = 1 << 23;
pub const LCDCAM_CAM_VH_DE_MODE_EN_BIT: u32 = 1 << 28;
pub const LCDCAM_CAM_START_BIT: u32 = 1 << 29;
pub const LCDCAM_CAM_RESET_BIT: u32 = 1 << 30;
pub const LCDCAM_CAM_AFIFO_RESET_BIT: u32 = 1 << 31;

/// `LCDCAM_CAM_RGB_YUV_REG` bitfields (`esp32s31/register/soc/lcd_cam_reg.h`).
pub const LCDCAM_CAM_CONV_YUV2YUV_MODE_SHIFT: u32 = 22;
pub const LCDCAM_CAM_CONV_MODE_8BITS_ON_BIT: u32 = 1 << 29;
pub const LCDCAM_CAM_CONV_TRANS_MODE_BIT: u32 = 1 << 30;
pub const LCDCAM_CAM_CONV_ENABLE_BIT: u32 = 1 << 31;

/// `LCDCAM_LC_DMA_INT_*_REG` VSYNC interrupt bit (`bit 2`, NOT bit 0!).
pub const LCDCAM_CAM_VSYNC_INT_BIT: u32 = 1 << 2;

/// `HP_SYS_CLKRST` clock/reset control bits (`hp_sys_clkrst_reg.h`).
pub const HP_CLKRST_AXI_PDMA_SYS_CLK_EN: u32 = 1 << 0;
pub const HP_CLKRST_LCDCAM_APB_CLK_EN: u32 = 1 << 0;
pub const HP_CLKRST_LCDCAM_SYS_CLK_EN: u32 = 1 << 2;
pub const HP_CLKRST_CAM_CLK_EN: u32 = 1 << 2;
pub const HP_CLKRST_CAM_CLK_DIV_SHIFT: u32 = 3;

/// `AXI_DMA_IN_*_CH0_REG` control bits (`axi_dma_reg.h`).
pub const AXI_DMA_IN_SUC_EOF_INT_BIT: u32 = 1 << 1;
pub const AXI_DMA_INDSCR_BURST_EN_BIT: u32 = 1 << 9;
pub const AXI_DMA_INLINK_STOP_BIT: u32 = 1 << 1;
pub const AXI_DMA_INLINK_START_BIT: u32 = 1 << 2;

static ESP32S31_LCDCAM_IN_USE: AtomicBool = AtomicBool::new(false);

/// 8-byte aligned AXI GDMA descriptor (`dma_descriptor_align8_t` in PR #872).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AxiDmaDesc {
    pub size_len_flags: u32,
    pub buf_ptr: u32,
    pub next_ptr: u32,
    pub reserved: u32,
}

const _: () = assert!(
    core::mem::align_of::<AxiDmaDesc>() == 8 && core::mem::size_of::<AxiDmaDesc>() == 16,
    "AxiDmaDesc must be 16 bytes with 8-byte alignment"
);

impl AxiDmaDesc {
    /// Creates an 8-byte aligned AXI DMA descriptor with full 32-bit addresses.
    #[inline]
    pub const fn new(
        size: u16,
        length: u16,
        eof: bool,
        owner: bool,
        buf_ptr: u32,
        next_ptr: u32,
    ) -> Self {
        let flags = (size as u32 & 0x0FFF)
            | ((length as u32 & 0x0FFF) << 12)
            | ((eof as u32) << 30)
            | ((owner as u32) << 31);
        Self {
            size_len_flags: flags,
            buf_ptr,
            next_ptr,
            reserved: 0,
        }
    }

    /// Returns the descriptor buffer capacity in bytes (`bits 0..12`).
    #[inline]
    pub const fn size(&self) -> u16 {
        (self.size_len_flags & 0x0FFF) as u16
    }

    /// Returns the descriptor received length in bytes (`bits 12..24`).
    #[inline]
    pub const fn length(&self) -> u16 {
        ((self.size_len_flags >> 12) & 0x0FFF) as u16
    }

    /// Returns `true` if the `suc_eof` flag (`bit 30`) is set.
    #[inline]
    pub const fn eof(&self) -> bool {
        (self.size_len_flags & (1 << 30)) != 0
    }

    /// Returns `true` if owned by DMA (`bit 31`).
    #[inline]
    pub const fn owner(&self) -> bool {
        (self.size_len_flags & (1 << 31)) != 0
    }
}

/// Simulated / shadow MMIO register block for ESP32-S31 `LCDCAM`, `AXI_DMA`,
/// and `HP_SYS_CLKRST`.
#[repr(C, align(4))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Esp32S31LcdCamRegisterBlock {
    pub cam_ctrl: u32,
    pub cam_ctrl1: u32,
    pub cam_rgb_yuv: u32,
    pub lc_dma_int_ena: u32,
    pub lc_dma_int_st: u32,
    pub lc_dma_int_clr: u32,
    pub axi_in_conf0: u32,
    pub axi_in_conf1: u32,
    pub axi_in_int_ena: u32,
    pub axi_in_int_clr: u32,
    pub axi_in_link1: u32,
    pub axi_in_link2: u32,
    pub axi_in_peri_sel: u32,
    pub hp_clkrst_axi_pdma_ctrl0: u32,
    pub hp_clkrst_lcdcam_ctrl0: u32,
    pub hp_clkrst_cam_ctrl0: u32,
}

// DEVIATION R9-1: Volatile shadow register write helper. Approved by user on 2026-12-13.
#[inline]
fn volatile_write_u32(reg: &mut u32, val: u32) {
    let p = ptr::from_mut(reg);
    // JUSTIFICATION: Volatile write to the in-RAM shadow register block.
    // SAFETY: `p` comes from a valid, uniquely borrowed `#[repr(C, align(4))]` `&mut u32`.
    unsafe { ptr::write_volatile(p, val) };
}

// DEVIATION R9-1: Volatile shadow register read helper. Approved by user on 2026-12-13.
#[inline]
fn volatile_read_u32(reg: &u32) -> u32 {
    let p = ptr::from_ref(reg);
    // JUSTIFICATION: Volatile read of the in-RAM shadow register block.
    // SAFETY: `p` comes from a valid shared `#[repr(C, align(4))]` `&u32`.
    unsafe { ptr::read_volatile(p) }
}

#[inline]
fn ensure_s31(cond: bool, err: CameraError) -> Result<(), CameraError> {
    if cond {
        Ok(())
    } else {
        Err(err)
    }
}

fn validate_s31_pins(cfg: &CamPinConfig) -> Result<(), CameraError> {
    let sync_ok = cfg.pin_vsync >= 0
        && (cfg.pin_vsync as u8) < ESP32S31_GPIO_NUM_MAX
        && cfg.pin_pclk >= 0
        && (cfg.pin_pclk as u8) < ESP32S31_GPIO_NUM_MAX
        && cfg.pin_href >= 0
        && (cfg.pin_href as u8) < ESP32S31_GPIO_NUM_MAX
        && cfg.pin_xclk < (ESP32S31_GPIO_NUM_MAX as i8);
    ensure_s31(sync_ok, CameraError::InvalidArg)?;
    for &pin in &cfg.data_pins {
        ensure_s31(
            pin >= 0 && (pin as u8) < ESP32S31_GPIO_NUM_MAX,
            CameraError::InvalidArg,
        )?;
    }
    Ok(())
}

/// ESP32-S31 `LCDCAM` + `AXI_DMA` + `HP_SYS_CLKRST` camera peripheral driver.
#[derive(Debug)]
pub struct Esp32S31LcdCam {
    regs: Esp32S31LcdCamRegisterBlock,
    dma_num: u8,
    psram_mode: bool,
    jpeg_mode: bool,
    swap_data: bool,
    conv_mode: CameraConvMode,
    in_bytes_per_pixel: u8,
    fb_bytes_per_pixel: u8,
    gpio_bindings: [GpioMatrixBinding; 13],
    gpio_binding_count: usize,
    pin_xclk: Option<u8>,
    xclk_pin_detached_low: bool,
    running: bool,
    hw_owned: bool,
}

impl Default for Esp32S31LcdCam {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Esp32S31LcdCam {
    fn drop(&mut self) {
        if self.hw_owned {
            self.hw_owned = false;
            ESP32S31_LCDCAM_IN_USE.store(false, Ordering::Release);
        }
    }
}

impl Esp32S31LcdCam {
    /// Creates an uninitialized [`Esp32S31LcdCam`] controller.
    #[inline]
    pub const fn new() -> Self {
        Self {
            regs: Esp32S31LcdCamRegisterBlock {
                cam_ctrl: 0,
                cam_ctrl1: 0,
                cam_rgb_yuv: 0,
                lc_dma_int_ena: 0,
                lc_dma_int_st: 0,
                lc_dma_int_clr: 0,
                axi_in_conf0: 0,
                axi_in_conf1: 0,
                axi_in_int_ena: 0,
                axi_in_int_clr: 0,
                axi_in_link1: 0,
                axi_in_link2: 0,
                axi_in_peri_sel: 0,
                hp_clkrst_axi_pdma_ctrl0: 0,
                hp_clkrst_lcdcam_ctrl0: 0,
                hp_clkrst_cam_ctrl0: 0,
            },
            dma_num: 0,
            psram_mode: false,
            jpeg_mode: false,
            swap_data: false,
            conv_mode: CameraConvMode::Disable,
            in_bytes_per_pixel: 1,
            fb_bytes_per_pixel: 1,
            gpio_bindings: [GpioMatrixBinding {
                gpio_num: 0,
                signal_idx: 0,
                inverted: false,
            }; 13],
            gpio_binding_count: 0,
            pin_xclk: None,
            xclk_pin_detached_low: false,
            running: false,
            hw_owned: false,
        }
    }

    /// Acquires exclusive ownership of the ESP32-S31 `LCDCAM` peripheral
    /// singleton, returning `Err(CameraError::InvalidState)` if already owned.
    pub fn try_take() -> Result<Self, CameraError> {
        if ESP32S31_LCDCAM_IN_USE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(CameraError::InvalidState);
        }
        let mut cam = Self::new();
        cam.hw_owned = true;
        Ok(cam)
    }

    /// Returns a shared reference to the register block.
    #[inline]
    pub const fn regs(&self) -> &Esp32S31LcdCamRegisterBlock {
        &self.regs
    }

    /// Returns the active AXI GDMA RX channel number (`dma_num`).
    #[inline]
    pub const fn dma_num(&self) -> u8 {
        self.dma_num
    }

    /// Sets the active AXI GDMA RX channel number (`dma_num`).
    #[inline]
    pub fn set_dma_num(&mut self, dma_num: u8) {
        self.dma_num = dma_num;
    }

    /// Returns the configured `XCLK` GPIO pin, if active.
    #[inline]
    pub const fn pin_xclk(&self) -> Option<u8> {
        self.pin_xclk
    }

    /// Returns `true` if `deinit()` detached `XCLK` driven low (PR #873).
    #[inline]
    pub const fn xclk_pin_detached_low(&self) -> bool {
        self.xclk_pin_detached_low
    }

    /// Returns `true` if PSRAM direct-DMA mode is enabled.
    #[inline]
    pub const fn psram_mode(&self) -> bool {
        self.psram_mode
    }

    /// Enables or disables PSRAM direct-DMA mode.
    #[inline]
    pub fn set_psram_mode(&mut self, psram_mode: bool) {
        self.psram_mode = psram_mode;
    }

    /// Returns the required DMA alignment in bytes (`64` on ESP32-S31).
    #[inline]
    pub const fn dma_align(&self) -> u8 {
        ESP32S31_DMA_ALIGN
    }

    /// Returns `true` if capture is currently active.
    #[inline]
    pub const fn is_running(&self) -> bool {
        self.running
    }

    /// Returns the active GPIO matrix bindings.
    #[inline]
    pub fn gpio_bindings(&self) -> &[GpioMatrixBinding] {
        &self.gpio_bindings[..self.gpio_binding_count]
    }

    /// Resets and configures the AXI GDMA RX channel (`ll_cam_dma_reset`).
    pub fn dma_reset(&mut self) {
        volatile_write_u32(&mut self.regs.axi_in_int_clr, u32::MAX);
        volatile_write_u32(&mut self.regs.axi_in_int_ena, 0);
        // `in_burst_size_sel_chn = 2` (bits 4..=5), plus `indscr_burst_en` (bit 9) for SRAM.
        let burst = (2u32 << 4)
            | if !self.psram_mode {
                AXI_DMA_INDSCR_BURST_EN_BIT
            } else {
                0
            };
        volatile_write_u32(&mut self.regs.axi_in_conf0, burst);
        volatile_write_u32(&mut self.regs.axi_in_conf1, 0);
        volatile_write_u32(
            &mut self.regs.axi_in_peri_sel,
            u32::from(AXI_DMA_PERI_SEL_CAM0),
        );
    }

    /// Configures GPIO routing for ESP32-S31 `LCDCAM` (`ll_cam_set_pin`).
    pub fn set_pin(&mut self, cfg: &CamPinConfig) -> Result<(), CameraError> {
        validate_s31_pins(cfg)?;
        self.gpio_bindings[0] = GpioMatrixBinding {
            gpio_num: cfg.pin_pclk as u8,
            signal_idx: ESP32S31_CAM_PCLK_PAD_IN_IDX as u8,
            inverted: false,
        };
        self.gpio_bindings[1] = GpioMatrixBinding {
            gpio_num: cfg.pin_vsync as u8,
            signal_idx: ESP32S31_CAM_V_SYNC_PAD_IN_IDX as u8,
            inverted: cfg.vsync_invert,
        };
        self.gpio_bindings[2] = GpioMatrixBinding {
            gpio_num: cfg.pin_href as u8,
            signal_idx: ESP32S31_CAM_H_ENABLE_PAD_IN_IDX as u8,
            inverted: false,
        };
        self.gpio_bindings[3] = GpioMatrixBinding {
            gpio_num: cfg.pin_href as u8,
            signal_idx: ESP32S31_CAM_H_SYNC_PAD_IN_IDX as u8,
            inverted: false,
        };
        for (d, &pin) in cfg.data_pins.iter().enumerate() {
            self.gpio_bindings[4 + d] = GpioMatrixBinding {
                gpio_num: pin as u8,
                signal_idx: (ESP32S31_CAM_DATA0_IN_PAD_IN_IDX as u8) + (d as u8),
                inverted: false,
            };
        }
        if cfg.pin_xclk >= 0 {
            self.gpio_bindings[12] = GpioMatrixBinding {
                gpio_num: cfg.pin_xclk as u8,
                signal_idx: ESP32S31_CAM_CLK_PAD_OUT_IDX as u8,
                inverted: false,
            };
            self.gpio_binding_count = 13;
            self.pin_xclk = Some(cfg.pin_xclk as u8);
        } else {
            self.gpio_binding_count = 12;
            self.pin_xclk = None;
        }
        self.xclk_pin_detached_low = false;

        // DEVIATION R8-8: Target/chip #[cfg] dispatches live ESP32-S31 GPIO routing MMIO. Approved by user on 2026-12-13.
        #[cfg(all(target_arch = "riscv32", feature = "esp32s31"))]
        hw::apply_gpio_bindings(
            &self.gpio_bindings[..self.gpio_binding_count],
            self.pin_xclk,
        );
        Ok(())
    }

    /// Configures `HP_SYS_CLKRST`, `LCDCAM`, color converter, and `AXI_DMA`.
    pub fn config(
        &mut self,
        xclk_freq_hz: u32,
        pixel_format: PixelFormat,
        conv_mode: CameraConvMode,
    ) -> Result<(), CameraError> {
        ensure_s31(xclk_freq_hz > 0, CameraError::InvalidArg)?;
        let raw_div = 160_000_000u32 / xclk_freq_hz;
        ensure_s31((1..=0xFF).contains(&raw_div), CameraError::InvalidArg)?;

        volatile_write_u32(
            &mut self.regs.hp_clkrst_axi_pdma_ctrl0,
            HP_CLKRST_AXI_PDMA_SYS_CLK_EN,
        );
        volatile_write_u32(
            &mut self.regs.hp_clkrst_lcdcam_ctrl0,
            HP_CLKRST_LCDCAM_APB_CLK_EN | HP_CLKRST_LCDCAM_SYS_CLK_EN,
        );
        volatile_write_u32(
            &mut self.regs.hp_clkrst_cam_ctrl0,
            HP_CLKRST_CAM_CLK_EN | (raw_div << HP_CLKRST_CAM_CLK_DIV_SHIFT),
        );

        let swap = if self.swap_data {
            LCDCAM_CAM_BYTE_ORDER_BIT
        } else {
            0
        };
        let ctrl = (4u32 << LCDCAM_CAM_VSYNC_FILTER_THRES_SHIFT) | LCDCAM_CAM_UPDATE_REG_BIT | swap;
        volatile_write_u32(&mut self.regs.cam_ctrl, ctrl);

        let ctrl1 = ((LCD_CAM_DMA_NODE_BUFFER_MAX_SIZE as u32 - 1) & 0xFFFF)
            | LCDCAM_CAM_VSYNC_FILTER_EN_BIT
            | LCDCAM_CAM_VH_DE_MODE_EN_BIT;
        volatile_write_u32(&mut self.regs.cam_ctrl1, ctrl1);

        let rgb_yuv = encode_s31_conv_mode(pixel_format, conv_mode)?;
        volatile_write_u32(&mut self.regs.cam_rgb_yuv, rgb_yuv);
        self.conv_mode = conv_mode;
        self.dma_reset();

        // DEVIATION R8-8: Target/chip #[cfg] dispatches live ESP32-S31 MMIO config. Approved by user on 2026-12-13.
        #[cfg(all(target_arch = "riscv32", feature = "esp32s31"))]
        {
            if !self.hw_owned {
                if ESP32S31_LCDCAM_IN_USE
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    return Err(CameraError::InvalidState);
                }
                self.hw_owned = true;
            }
            hw::sync_config(&self.regs, self.dma_num)?;
        }
        Ok(())
    }

    /// Configures byte-per-pixel ratios on ESP32-S31.
    pub fn set_sample_mode(
        &mut self,
        pix_format: PixelFormat,
        sensor_pid: u16,
    ) -> Result<(u8, u8), CameraError> {
        ensure_s31(sensor_pid != u16::MAX, CameraError::InvalidArg)?;
        match pix_format {
            PixelFormat::Grayscale => {
                let is_y8 = matches!(
                    sensor_pid,
                    p if p == CameraPid::OV3660.as_u16()
                        || p == CameraPid::OV3640.as_u16()
                        || p == CameraPid::OV5640.as_u16()
                        || p == CameraPid::NT99141.as_u16()
                        || p == CameraPid::SC031GS.as_u16()
                        || p == CameraPid::BF20A6.as_u16()
                        || p == CameraPid::GC0308.as_u16()
                        || p == CameraPid::HM0360.as_u16()
                );
                self.in_bytes_per_pixel = if is_y8 { 1 } else { 2 };
                self.fb_bytes_per_pixel = 1;
                self.jpeg_mode = false;
            }
            PixelFormat::Yuv422 | PixelFormat::Rgb565 => {
                self.in_bytes_per_pixel = 2;
                self.fb_bytes_per_pixel = 2;
                self.jpeg_mode = false;
            }
            PixelFormat::Jpeg => {
                self.in_bytes_per_pixel = 1;
                self.fb_bytes_per_pixel = 1;
                self.jpeg_mode = true;
            }
            _ => return Err(CameraError::NotSupported),
        }
        ensure_s31(self.in_bytes_per_pixel > 0, CameraError::InvalidState)?;
        Ok((self.in_bytes_per_pixel, self.fb_bytes_per_pixel))
    }

    /// Computes DMA buffer geometry on ESP32-S31.
    pub fn dma_sizes(
        &self,
        width: u16,
        height: u16,
        recv_size: usize,
        dma_buffer_size_max: usize,
    ) -> Result<DmaSizeConfig, CameraError> {
        ensure_s31(width > 0 && height > 0, CameraError::InvalidArg)?;
        ensure_s31(dma_buffer_size_max >= 64, CameraError::InvalidArg)?;
        if self.jpeg_mode {
            let dma_half_buffer_size = 1024;
            let (dma_buffer_size, dma_half_buffer_cnt) = if self.psram_mode {
                let cnt = recv_size / dma_half_buffer_size;
                ensure_s31(cnt > 0, CameraError::InvalidArg)?;
                (cnt * dma_half_buffer_size, cnt)
            } else {
                (16 * 1024, 16)
            };
            Ok(DmaSizeConfig {
                dma_bytes_per_item: 1,
                dma_buffer_size,
                dma_half_buffer_size,
                dma_half_buffer_cnt,
                dma_node_buffer_size: dma_half_buffer_size,
                dma_node_cnt: dma_buffer_size / dma_half_buffer_size,
                lines_per_node: 1,
                nodes_per_line: 1,
                lines_per_half_buffer: 1,
                image_size: recv_size,
            })
        } else {
            calc_rgb_dma_sizes(
                width,
                height,
                self.in_bytes_per_pixel,
                1,
                dma_buffer_size_max,
            )
        }
    }

    /// Enables or disables `LCDCAM` VSYNC interrupt (`bit 2` on ESP32-S31).
    pub fn vsync_intr_enable(&mut self, en: bool) {
        volatile_write_u32(&mut self.regs.lc_dma_int_clr, LCDCAM_CAM_VSYNC_INT_BIT);
        let ena = if en { LCDCAM_CAM_VSYNC_INT_BIT } else { 0 };
        volatile_write_u32(&mut self.regs.lc_dma_int_ena, ena);
    }

    /// Starts `LCDCAM` + `AXI_DMA` capture using a full 32-bit, 8-byte aligned
    /// descriptor address (`ll_cam_start` in PR #872).
    pub fn start(&mut self, dma_cfg: &DmaSizeConfig, first_desc_addr: u32) -> bool {
        if dma_cfg.dma_half_buffer_size == 0 || first_desc_addr == 0 || (first_desc_addr & 0x7) != 0
        {
            return false;
        }
        if self.jpeg_mode || !self.psram_mode {
            volatile_write_u32(&mut self.regs.axi_in_int_clr, AXI_DMA_IN_SUC_EOF_INT_BIT);
            volatile_write_u32(&mut self.regs.axi_in_int_ena, AXI_DMA_IN_SUC_EOF_INT_BIT);
        }
        let rec_len = ((dma_cfg.dma_half_buffer_size - 1) as u32) & 0xFFFF;
        // Full 32-bit AXI descriptor pointer (NO 0x000F_FFFF mask!).
        volatile_write_u32(&mut self.regs.axi_in_link2, first_desc_addr);
        volatile_write_u32(&mut self.regs.axi_in_link1, AXI_DMA_INLINK_START_BIT);
        let ctrl = volatile_read_u32(&self.regs.cam_ctrl) | LCDCAM_CAM_UPDATE_REG_BIT;
        volatile_write_u32(&mut self.regs.cam_ctrl, ctrl);
        volatile_write_u32(
            &mut self.regs.cam_ctrl1,
            rec_len
                | LCDCAM_CAM_VSYNC_FILTER_EN_BIT
                | LCDCAM_CAM_VH_DE_MODE_EN_BIT
                | LCDCAM_CAM_START_BIT,
        );
        // DEVIATION R8-8: Target/chip #[cfg] dispatches live ESP32-S31 AXI DMA start. Approved by user on 2026-12-13.
        #[cfg(all(target_arch = "riscv32", feature = "esp32s31"))]
        hw::sync_start(&self.regs, self.dma_num, self.jpeg_mode || !self.psram_mode);
        self.running = true;
        true
    }

    /// Stops `LCDCAM` + `AXI_DMA` capture (`ll_cam_stop` in PR #872).
    pub fn stop(&mut self) -> bool {
        if self.jpeg_mode || !self.psram_mode {
            volatile_write_u32(&mut self.regs.axi_in_int_ena, 0);
            volatile_write_u32(&mut self.regs.axi_in_int_clr, AXI_DMA_IN_SUC_EOF_INT_BIT);
        }
        volatile_write_u32(&mut self.regs.axi_in_link1, AXI_DMA_INLINK_STOP_BIT);
        let ctrl1 = volatile_read_u32(&self.regs.cam_ctrl1) & !LCDCAM_CAM_START_BIT;
        volatile_write_u32(&mut self.regs.cam_ctrl1, ctrl1);
        // DEVIATION R8-8: Target/chip #[cfg] dispatches live ESP32-S31 AXI DMA stop. Approved by user on 2026-12-13.
        #[cfg(all(target_arch = "riscv32", feature = "esp32s31"))]
        hw::sync_stop(&self.regs, self.dma_num, self.jpeg_mode || !self.psram_mode);
        self.running = false;
        true
    }

    /// Deinitializes `LCDCAM`, gates `HP_SYS_CLKRST` camera clock, and detaches
    /// `XCLK` pin low (upstream PR #872 + PR #873).
    pub fn deinit(&mut self) -> Result<(), CameraError> {
        // R7-7: `stop()` always returns `true` and clears `running` unconditionally during teardown.
        let _ = self.stop();
        volatile_write_u32(&mut self.regs.cam_ctrl1, 0);
        let cam_clk = volatile_read_u32(&self.regs.hp_clkrst_cam_ctrl0) & !HP_CLKRST_CAM_CLK_EN;
        volatile_write_u32(&mut self.regs.hp_clkrst_cam_ctrl0, cam_clk);
        let prev_xclk = self.pin_xclk.take();
        if prev_xclk.is_some() {
            self.xclk_pin_detached_low = true;
        }
        // DEVIATION R8-8: Target/chip #[cfg] dispatches live ESP32-S31 deinit & detach. Approved by user on 2026-12-13.
        #[cfg(all(target_arch = "riscv32", feature = "esp32s31"))]
        hw::sync_deinit(&self.regs, prev_xclk);
        if self.hw_owned {
            self.hw_owned = false;
            ESP32S31_LCDCAM_IN_USE.store(false, Ordering::Release);
        }
        ensure_s31(!self.running, CameraError::InvalidState)?;
        ensure_s31(self.pin_xclk.is_none(), CameraError::InvalidState)?;
        Ok(())
    }

    /// Copies or decimates a 1-byte-per-item DMA buffer slice.
    pub fn memcpy(&self, dst: &mut [u8], src: &[u8]) -> usize {
        if self.in_bytes_per_pixel == 2 && self.fb_bytes_per_pixel == 1 {
            let mut out = 0usize;
            for (pair, slot) in src.as_chunks::<2>().0.iter().zip(dst.iter_mut()) {
                *slot = pair[0];
                out += 1;
            }
            out
        } else {
            let n = src.len().min(dst.len());
            dst[..n].copy_from_slice(&src[..n]);
            n
        }
    }
}

fn encode_s31_conv_mode(
    pixel_format: PixelFormat,
    conv_mode: CameraConvMode,
) -> Result<u32, CameraError> {
    ensure_s31(
        !matches!(pixel_format, PixelFormat::Raw) || conv_mode == CameraConvMode::Disable,
        CameraError::InvalidFormat,
    )?;
    match conv_mode {
        CameraConvMode::Disable => Ok(0),
        CameraConvMode::Yuv422ToYuv420 => {
            ensure_s31(
                pixel_format == PixelFormat::Yuv422,
                CameraError::InvalidFormat,
            )?;
            Ok((1 << LCDCAM_CAM_CONV_YUV2YUV_MODE_SHIFT)
                | LCDCAM_CAM_CONV_MODE_8BITS_ON_BIT
                | LCDCAM_CAM_CONV_TRANS_MODE_BIT
                | LCDCAM_CAM_CONV_ENABLE_BIT)
        }
        CameraConvMode::Yuv422ToRgb565 => {
            ensure_s31(
                pixel_format == PixelFormat::Yuv422,
                CameraError::InvalidFormat,
            )?;
            Ok((3 << LCDCAM_CAM_CONV_YUV2YUV_MODE_SHIFT)
                | LCDCAM_CAM_CONV_MODE_8BITS_ON_BIT
                | LCDCAM_CAM_CONV_ENABLE_BIT)
        }
        _ => Err(CameraError::NotSupported),
    }
}

// DEVIATION R8-8: Target/chip #[cfg] isolates live ESP32-S31 RISC-V MMIO module. Approved by user on 2026-12-13.
#[cfg(all(target_arch = "riscv32", feature = "esp32s31"))]
pub mod hw {
    use core::ptr;
    use esp32_cam_types::CameraError;

    use super::{
        Esp32S31LcdCamRegisterBlock, AXI_DMA_IN_SUC_EOF_INT_BIT, ESP32S31_CAM_CLK_PAD_OUT_IDX,
        ESP32S31_GPIO_NUM_MAX, ESP32S31_SIG_GPIO_OUT_IDX, HP_CLKRST_CAM_CLK_DIV_SHIFT,
        HP_CLKRST_CAM_CLK_EN,
    };
    use crate::esp32_i2s::GpioMatrixBinding;
    use crate::xclk::{XclkHardware, MAX_XCLK_FREQ_HZ, MIN_XCLK_FREQ_HZ};

    // Verified against esp-idf@2ef4b3a components/soc/esp32s31/register/soc/*_reg.h
    // and registered in AUTHORITATIVE_MMIO_REGISTERS_ESP32S31.
    const AXI_DMA_IN_INT_ENA_CH0_REG: usize = 0x2034_8008;
    const AXI_DMA_IN_INT_CLR_CH0_REG: usize = 0x2034_800C;
    const AXI_DMA_IN_CONF0_CH0_REG: usize = 0x2034_8010;
    const AXI_DMA_IN_CONF1_CH0_REG: usize = 0x2034_8014;
    const AXI_DMA_IN_LINK1_CH0_REG: usize = 0x2034_8020;
    const AXI_DMA_IN_LINK2_CH0_REG: usize = 0x2034_8024;
    const AXI_DMA_IN_PERI_SEL_CH0_REG: usize = 0x2034_8044;
    const LCDCAM_CAM_CTRL_REG: usize = 0x2039_6004;
    const LCDCAM_CAM_CTRL1_REG: usize = 0x2039_6008;
    const LCDCAM_CAM_RGB_YUV_REG: usize = 0x2039_600C;
    const LCDCAM_LC_DMA_INT_ENA_REG: usize = 0x2039_6064;
    const LCDCAM_LC_DMA_INT_CLR_REG: usize = 0x2039_6070;
    const GPIO_OUT_W1TC_REG: usize = 0x2058_300C;
    const GPIO_OUT1_W1TC_REG: usize = 0x2058_3018;
    const GPIO_OUT2_W1TC_REG: usize = 0x2058_3024;
    const GPIO_ENABLE_W1TS_REG: usize = 0x2058_3038;
    const GPIO_ENABLE1_W1TS_REG: usize = 0x2058_3044;
    const GPIO_ENABLE2_W1TS_REG: usize = 0x2058_3050;
    const GPIO_FUNC0_IN_SEL_CFG_REG: usize = 0x2058_32F4;
    const GPIO_FUNC0_OUT_SEL_CFG_REG: usize = 0x2058_3AF4;
    const HP_SYS_CLKRST_AXI_PDMA_CTRL0_REG: usize = 0x2058_7078;
    const HP_SYS_CLKRST_LCDCAM_CTRL0_REG: usize = 0x2058_714C;
    const HP_SYS_CLKRST_LCDCAM_CAM_CTRL0_REG: usize = 0x2058_7158;

    const AXI_DMA_CH_STRIDE: usize = 0x68;

    // DEVIATION R9-1: Target-only MMIO volatile read helper. Approved by user on 2026-12-13.
    // DEVIATION R9-2: Raw MMIO pointer confined to verified ESP32-S31 register helper. Approved by user on 2026-12-13.
    #[inline]
    fn mmio_read(addr: usize) -> u32 {
        // JUSTIFICATION: Direct ESP32-S31 peripheral MMIO register read.
        // SAFETY: `addr` is a 4-byte-aligned register audited in AUTHORITATIVE_MMIO_REGISTERS_ESP32S31.
        unsafe { ptr::read_volatile(addr as *const u32) }
    }

    // DEVIATION R9-1: Target-only MMIO volatile write helper. Approved by user on 2026-12-13.
    // DEVIATION R9-2: Raw MMIO pointer confined to verified ESP32-S31 register helper. Approved by user on 2026-12-13.
    #[inline]
    fn mmio_write(addr: usize, val: u32) {
        // JUSTIFICATION: Direct ESP32-S31 peripheral MMIO register write.
        // SAFETY: `addr` is a 4-byte-aligned register audited in AUTHORITATIVE_MMIO_REGISTERS_ESP32S31.
        unsafe { ptr::write_volatile(addr as *mut u32, val) };
    }

    fn enable_gpio_out(pin: u8) {
        if pin < 32 {
            mmio_write(GPIO_ENABLE_W1TS_REG, 1u32 << pin);
        } else if pin < 64 {
            mmio_write(GPIO_ENABLE1_W1TS_REG, 1u32 << (pin - 32));
        } else {
            mmio_write(GPIO_ENABLE2_W1TS_REG, 1u32 << (pin - 64));
        }
    }

    fn detach_gpio_low(pin: u8) {
        let out_sel = GPIO_FUNC0_OUT_SEL_CFG_REG + usize::from(pin) * 4;
        mmio_write(out_sel, ESP32S31_SIG_GPIO_OUT_IDX);
        enable_gpio_out(pin);
        if pin < 32 {
            mmio_write(GPIO_OUT_W1TC_REG, 1u32 << pin);
        } else if pin < 64 {
            mmio_write(GPIO_OUT1_W1TC_REG, 1u32 << (pin - 32));
        } else {
            mmio_write(GPIO_OUT2_W1TC_REG, 1u32 << (pin - 64));
        }
    }

    pub(super) fn apply_gpio_bindings(bindings: &[GpioMatrixBinding], pin_xclk: Option<u8>) {
        for binding in bindings {
            if Some(binding.gpio_num) == pin_xclk
                && u32::from(binding.signal_idx) == ESP32S31_CAM_CLK_PAD_OUT_IDX
            {
                let out_sel = GPIO_FUNC0_OUT_SEL_CFG_REG + usize::from(binding.gpio_num) * 4;
                mmio_write(out_sel, ESP32S31_CAM_CLK_PAD_OUT_IDX);
                enable_gpio_out(binding.gpio_num);
            } else {
                let in_sel = GPIO_FUNC0_IN_SEL_CFG_REG + usize::from(binding.signal_idx) * 4;
                // Verified against `esp32s31/register/soc/gpio_reg.h`:
                // `GPIO_FUNC0_IN_SEL_S = 0`, `GPIO_FUNC0_IN_INV_SEL_S = 8`, `GPIO_SIG0_IN_SEL_S = 9`.
                let val = u32::from(binding.gpio_num & 0x7F)
                    | (u32::from(binding.inverted) << 8)
                    | (1u32 << 9);
                mmio_write(in_sel, val);
            }
        }
    }

    pub(super) fn sync_config(
        regs: &Esp32S31LcdCamRegisterBlock,
        dma_num: u8,
    ) -> Result<(), CameraError> {
        if dma_num > 2 {
            return Err(CameraError::InvalidArg);
        }
        mmio_write(
            HP_SYS_CLKRST_AXI_PDMA_CTRL0_REG,
            regs.hp_clkrst_axi_pdma_ctrl0,
        );
        mmio_write(HP_SYS_CLKRST_LCDCAM_CTRL0_REG, regs.hp_clkrst_lcdcam_ctrl0);
        mmio_write(HP_SYS_CLKRST_LCDCAM_CAM_CTRL0_REG, regs.hp_clkrst_cam_ctrl0);
        mmio_write(LCDCAM_CAM_CTRL_REG, regs.cam_ctrl);
        mmio_write(LCDCAM_CAM_CTRL1_REG, regs.cam_ctrl1);
        mmio_write(LCDCAM_CAM_RGB_YUV_REG, regs.cam_rgb_yuv);
        let off = usize::from(dma_num) * AXI_DMA_CH_STRIDE;
        mmio_write(AXI_DMA_IN_INT_CLR_CH0_REG + off, u32::MAX);
        mmio_write(AXI_DMA_IN_INT_ENA_CH0_REG + off, 0);
        mmio_write(AXI_DMA_IN_CONF0_CH0_REG + off, regs.axi_in_conf0);
        mmio_write(AXI_DMA_IN_CONF1_CH0_REG + off, regs.axi_in_conf1);
        mmio_write(AXI_DMA_IN_PERI_SEL_CH0_REG + off, regs.axi_in_peri_sel);
        Ok(())
    }

    pub(super) fn sync_start(regs: &Esp32S31LcdCamRegisterBlock, dma_num: u8, enable_eof: bool) {
        let off = usize::from(dma_num.min(2)) * AXI_DMA_CH_STRIDE;
        if enable_eof {
            mmio_write(AXI_DMA_IN_INT_CLR_CH0_REG + off, AXI_DMA_IN_SUC_EOF_INT_BIT);
            mmio_write(AXI_DMA_IN_INT_ENA_CH0_REG + off, AXI_DMA_IN_SUC_EOF_INT_BIT);
        }
        mmio_write(AXI_DMA_IN_LINK2_CH0_REG + off, regs.axi_in_link2);
        mmio_write(AXI_DMA_IN_LINK1_CH0_REG + off, regs.axi_in_link1);
        mmio_write(LCDCAM_CAM_CTRL_REG, regs.cam_ctrl);
        mmio_write(LCDCAM_CAM_CTRL1_REG, regs.cam_ctrl1);
    }

    pub(super) fn sync_stop(regs: &Esp32S31LcdCamRegisterBlock, dma_num: u8, disable_eof: bool) {
        let off = usize::from(dma_num.min(2)) * AXI_DMA_CH_STRIDE;
        if disable_eof {
            mmio_write(AXI_DMA_IN_INT_ENA_CH0_REG + off, 0);
            mmio_write(AXI_DMA_IN_INT_CLR_CH0_REG + off, AXI_DMA_IN_SUC_EOF_INT_BIT);
        }
        mmio_write(AXI_DMA_IN_LINK1_CH0_REG + off, regs.axi_in_link1);
        mmio_write(LCDCAM_CAM_CTRL1_REG, regs.cam_ctrl1);
    }

    pub(super) fn sync_deinit(regs: &Esp32S31LcdCamRegisterBlock, prev_xclk: Option<u8>) {
        mmio_write(LCDCAM_LC_DMA_INT_ENA_REG, 0);
        mmio_write(LCDCAM_LC_DMA_INT_CLR_REG, u32::MAX);
        mmio_write(LCDCAM_CAM_CTRL1_REG, 0);
        mmio_write(HP_SYS_CLKRST_LCDCAM_CAM_CTRL0_REG, regs.hp_clkrst_cam_ctrl0);
        if let Some(pin) = prev_xclk {
            if pin < ESP32S31_GPIO_NUM_MAX {
                detach_gpio_low(pin);
            }
        }
    }

    /// Live ESP32-S31 `HP_SYS_CLKRST` + `CAM_CLK_PAD_OUT` driver implementing [`XclkHardware`].
    #[derive(Debug, Clone, Copy, Default)]
    pub struct Esp32S31XclkHardware;

    impl XclkHardware for Esp32S31XclkHardware {
        fn enable_out_clock(
            &mut self,
            pin: u8,
            freq_hz: u32,
            _timer: u8,
            _channel: u8,
        ) -> Result<(), CameraError> {
            if pin >= ESP32S31_GPIO_NUM_MAX {
                return Err(CameraError::InvalidArg);
            }
            if !(MIN_XCLK_FREQ_HZ..=MAX_XCLK_FREQ_HZ).contains(&freq_hz) {
                return Err(CameraError::InvalidArg);
            }
            let div_num = (160_000_000u32 / freq_hz).clamp(1, 0xFF);
            mmio_write(
                HP_SYS_CLKRST_LCDCAM_CAM_CTRL0_REG,
                HP_CLKRST_CAM_CLK_EN | (div_num << HP_CLKRST_CAM_CLK_DIV_SHIFT),
            );
            let out_sel = GPIO_FUNC0_OUT_SEL_CFG_REG + usize::from(pin) * 4;
            mmio_write(out_sel, ESP32S31_CAM_CLK_PAD_OUT_IDX);
            enable_gpio_out(pin);
            Ok(())
        }

        fn disable_out_clock(&mut self, pin: u8, _channel: u8) -> Result<(), CameraError> {
            if pin >= ESP32S31_GPIO_NUM_MAX {
                return Err(CameraError::InvalidArg);
            }
            let cur = mmio_read(HP_SYS_CLKRST_LCDCAM_CAM_CTRL0_REG) & !HP_CLKRST_CAM_CLK_EN;
            mmio_write(HP_SYS_CLKRST_LCDCAM_CAM_CTRL0_REG, cur);
            detach_gpio_low(pin);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dma_ring::DEFAULT_CAMERA_DMA_BUFFER_SIZE_MAX;

    #[test]
    fn test_s31_axi_descriptor_8byte_alignment_and_32bit_link_addr() {
        assert_eq!(core::mem::align_of::<AxiDmaDesc>(), 8);
        assert_eq!(core::mem::size_of::<AxiDmaDesc>(), 16);

        let desc = AxiDmaDesc::new(4092, 2048, true, false, 0x4800_1000, 0x4800_2008);
        assert_eq!(desc.size(), 4092);
        assert_eq!(desc.length(), 2048);
        assert!(desc.eof());
        assert!(!desc.owner());
        assert_eq!(desc.buf_ptr, 0x4800_1000);
        assert_eq!(desc.next_ptr, 0x4800_2008);

        let mut s31 = Esp32S31LcdCam::new();
        assert_eq!(
            s31.config(
                20_000_000,
                PixelFormat::Yuv422,
                CameraConvMode::Yuv422ToRgb565
            ),
            Ok(())
        );
        let dma_cfg = s31
            .dma_sizes(320, 240, 320 * 240 * 2, DEFAULT_CAMERA_DMA_BUFFER_SIZE_MAX)
            .expect("s31 dma sizes");

        // 4-byte aligned (not 8-byte aligned) AXI descriptor must be rejected.
        assert!(!s31.start(&dma_cfg, 0x4800_1234));
        // Full 32-bit 8-byte aligned AXI address must be preserved without 20-bit masking.
        assert!(s31.start(&dma_cfg, 0x4800_1238));
        assert_eq!(s31.regs().axi_in_link2, 0x4800_1238);
        assert_eq!(s31.regs().axi_in_conf0, (2 << 4) | (1 << 9));
        assert_eq!(s31.regs().axi_in_int_ena, 1 << 1);
        assert_eq!(s31.regs().axi_in_int_clr, 1 << 1);
        assert_ne!(s31.regs().cam_ctrl & LCDCAM_CAM_UPDATE_REG_BIT, 0);
        assert_ne!(s31.regs().cam_ctrl1 & LCDCAM_CAM_START_BIT, 0);
        assert_eq!(s31.regs().axi_in_peri_sel, u32::from(AXI_DMA_PERI_SEL_CAM0));
        assert!(s31.stop());
        assert_eq!(s31.regs().axi_in_int_ena, 0);
        assert_eq!(s31.regs().axi_in_int_clr, 1 << 1);
    }

    #[test]
    fn test_s31_psram_jpeg_dma_sizes_node_invariant() {
        let mut s31 = Esp32S31LcdCam::new();
        s31.set_psram_mode(true);
        assert_eq!(
            s31.set_sample_mode(PixelFormat::Jpeg, CameraPid::OV2640.as_u16()),
            Ok((1, 1))
        );
        let cfg = s31
            .dma_sizes(320, 240, 2500, DEFAULT_CAMERA_DMA_BUFFER_SIZE_MAX)
            .expect("valid s31 psram jpeg dma sizes");
        assert_eq!(cfg.dma_half_buffer_cnt, 2);
        assert_eq!(cfg.dma_node_cnt, 2);
        assert_eq!(cfg.dma_buffer_size, 2048);
        assert_eq!(
            cfg.dma_node_cnt * cfg.dma_node_buffer_size,
            cfg.dma_buffer_size
        );
        assert_eq!(cfg.image_size, 2500);
    }

    #[test]
    fn test_s31_pr873_deinit_gates_hp_sys_clkrst_and_detaches_xclk() {
        let mut s31 = Esp32S31LcdCam::new();
        let pins = CamPinConfig {
            pin_vsync: 59,
            pin_href: 60,
            pin_pclk: 13,
            pin_xclk: 50,
            data_pins: [51, 52, 53, 54, 55, 56, 57, 58],
            vsync_invert: true,
        };
        assert_eq!(s31.set_pin(&pins), Ok(()));
        assert_eq!(s31.pin_xclk(), Some(50));
        assert!(!s31.xclk_pin_detached_low());
        assert_eq!(
            s31.gpio_bindings()[0].signal_idx,
            ESP32S31_CAM_PCLK_PAD_IN_IDX as u8
        );
        assert_eq!(
            s31.gpio_bindings()[12].signal_idx,
            ESP32S31_CAM_CLK_PAD_OUT_IDX as u8
        );

        assert_eq!(
            s31.config(20_000_000, PixelFormat::Jpeg, CameraConvMode::Disable),
            Ok(())
        );
        assert_ne!(s31.regs().hp_clkrst_cam_ctrl0 & HP_CLKRST_CAM_CLK_EN, 0);

        s31.vsync_intr_enable(true);
        assert_eq!(s31.regs().lc_dma_int_ena, LCDCAM_CAM_VSYNC_INT_BIT);

        let dma_cfg = s31
            .dma_sizes(320, 240, 320 * 240, DEFAULT_CAMERA_DMA_BUFFER_SIZE_MAX)
            .expect("s31 dma sizes");
        assert!(s31.start(&dma_cfg, 0x4800_2000));
        assert!(s31.is_running());

        assert_eq!(s31.deinit(), Ok(()));
        assert!(!s31.is_running());
        assert_eq!(s31.regs().hp_clkrst_cam_ctrl0 & HP_CLKRST_CAM_CLK_EN, 0);
        assert_eq!(s31.regs().cam_ctrl1, 0);
        assert!(s31.xclk_pin_detached_low());
        assert_eq!(s31.pin_xclk(), None);
    }

    #[test]
    fn test_s31_singleton_take_rejects_second_and_releases_on_drop() {
        let first = Esp32S31LcdCam::try_take().expect("first S31 take succeeds");
        assert!(matches!(
            Esp32S31LcdCam::try_take(),
            Err(CameraError::InvalidState)
        ));
        drop(first);
        let mut second = Esp32S31LcdCam::try_take().expect("S31 take succeeds after drop");
        assert_eq!(second.deinit(), Ok(()));
        let third = Esp32S31LcdCam::try_take().expect("S31 take succeeds after deinit");
        drop(third);
    }
}
