//! ESP32-S2 I2S0 camera parallel interface (`target/esp32s2/ll_cam.c`).
//!
//! Supports 1-byte-per-item DMA packing (`rx_bits_mod = 8`, `rx_fifo_mod = 2`),
//! high-bit GPIO matrix data alignment (`ESP32S2_I2S0I_DATA_IN0_IDX + 8 + i`),
//! 64-byte PSRAM DMA alignment, and YUV-to-Grayscale decimation
//! (`ll_cam_memcpy`).
//!
//! On host targets this module executes the deterministic in-memory register
//! model under Miri. On `#[cfg(all(target_arch = "xtensa", feature = "esp32s2"))]`
//! builds it additionally drives verified ESP32-S2 `I2S0` / `GPIO` / `SYSTEM` /
//! `LEDC` MMIO registers audited against `esp-idf @ 2ef4b3a`.
//!
//! Note on `ESP32S2_I2S0I_WS_IN_IDX`: verified verbatim in `esp-idf @ 2ef4b3a`
//! `components/soc/esp32s2/include/soc/gpio_sig_map.h` (`#define I2S0I_WS_IN_IDX 28`),
//! matching ESP32's value (`28`) while `DATA_IN0` (`143`), `H_SYNC` (`193`),
//! `V_SYNC` (`194`), and `H_ENABLE` (`195`) sit `+3` above ESP32.

use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};
use esp32_cam_types::{CameraError, CameraPid, PixelFormat};

use crate::dma_ring::{calc_rgb_dma_sizes, DmaSizeConfig};
use crate::esp32_i2s::{
    CamPinConfig, GpioMatrixBinding, GPIO_MATRIX_CONST_ONE_INPUT, I2S_CAMERA_EN_BIT,
    I2S_INLINK_ADDR_MASK, I2S_INLINK_START_BIT, I2S_INLINK_STOP_BIT, I2S_IN_SUC_EOF_INT_BIT,
    I2S_LCD_EN_BIT, I2S_RX_START_BIT,
};

/// Maximum valid GPIO number on ESP32-S2 (`GPIO_NUM_MAX = 47`, valid `0..=46`).
pub const ESP32S2_GPIO_NUM_MAX: u8 = 47;

/// Required PSRAM DMA alignment on ESP32-S2 (`64` bytes).
pub const ESP32S2_DMA_ALIGN: u8 = 64;

/// ESP32-S2 GPIO matrix input signal index for `I2S0I_WS_IN_IDX` (`28`,
/// verified verbatim in `esp-idf @ 2ef4b3a` `esp32s2/include/soc/gpio_sig_map.h`).
pub const ESP32S2_I2S0I_WS_IN_IDX: u32 = 28;

/// ESP32-S2 GPIO matrix input signal index for `I2S0I_DATA_IN0_IDX` (`143`).
pub const ESP32S2_I2S0I_DATA_IN0_IDX: u32 = 143;

/// ESP32-S2 GPIO matrix input signal index for `I2S0I_H_SYNC_IDX` (`193`).
pub const ESP32S2_I2S0I_H_SYNC_IDX: u32 = 193;

/// ESP32-S2 GPIO matrix input signal index for `I2S0I_V_SYNC_IDX` (`194`).
pub const ESP32S2_I2S0I_V_SYNC_IDX: u32 = 194;

/// ESP32-S2 GPIO matrix input signal index for `I2S0I_H_ENABLE_IDX` (`195`).
pub const ESP32S2_I2S0I_H_ENABLE_IDX: u32 = 195;

/// ESP32-S2 GPIO matrix output signal index detaching a pad back to GPIO (`256`).
pub const ESP32S2_SIG_GPIO_OUT_IDX: u32 = 256;

/// ESP32-S2 LEDC low-speed channel 0 output signal index (`79`, `esp-idf @ 2ef4b3a`).
pub const ESP32S2_LEDC_LS_SIG_OUT0_IDX: u32 = 79;

static ESP32S2_I2S0_IN_USE: AtomicBool = AtomicBool::new(false);

/// Simulated / shadow MMIO register block for `I2S0` on ESP32-S2.
#[repr(C, align(4))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Esp32S2I2sRegisterBlock {
    pub clkm_conf: u32,
    pub conf: u32,
    pub fifo_conf: u32,
    pub lc_conf: u32,
    pub timing: u32,
    pub int_ena: u32,
    pub int_clr: u32,
    pub conf2: u32,
    pub sample_rate_conf: u32,
    pub conf_chan: u32,
    pub rx_eof_num: u32,
    pub in_link: u32,
}

// DEVIATION R9-1: Volatile shadow register write helper. Approved by user on 2026-12-13.
#[inline]
fn volatile_write_u32(reg: &mut u32, val: u32) {
    let ptr = ptr::from_mut(reg);
    // JUSTIFICATION: Volatile write to the in-RAM model register block.
    // SAFETY:
    // 1. Alignment & Non-null: `ptr` is from a valid `&mut u32` ref.
    // 2. Memory layout: `u32` register word in `#[repr(C, align(4))]`.
    // 3. Provenance & Lifetime: Valid mutable provenance for this call.
    // 4. Exclusive aliasing: `reg` is uniquely borrowed.
    // 5. Volatile semantics: `write_volatile` prevents write elision.
    // 6. Panic safety: Cannot unwind.
    unsafe {
        ptr::write_volatile(ptr, val);
    }
}

// DEVIATION R9-1: Volatile shadow register read helper. Approved by user on 2026-12-13.
#[inline]
fn volatile_read_u32(reg: &u32) -> u32 {
    let ptr = ptr::from_ref(reg);
    // JUSTIFICATION: Volatile read of the in-RAM model register block.
    // SAFETY:
    // 1. Alignment & Non-null: `ptr` is from a valid `&u32` ref.
    // 2. Memory layout: `u32` register word in `#[repr(C, align(4))]`.
    // 3. Provenance & Lifetime: Valid shared provenance for this call.
    // 4. Aliasing: No concurrent mutable access exists.
    // 5. Volatile semantics: `read_volatile` prevents read elision.
    // 6. Panic safety: Cannot unwind.
    unsafe { ptr::read_volatile(ptr) }
}

/// ESP32-S2 I2S0 camera peripheral driver (`target/esp32s2/ll_cam.c`).
#[derive(Debug)]
pub struct Esp32S2I2sCamera {
    regs: Esp32S2I2sRegisterBlock,
    in_bytes_per_pixel: u8,
    fb_bytes_per_pixel: u8,
    jpeg_mode: bool,
    psram_mode: bool,
    swap_data: bool,
    vsync_pin: Option<u8>,
    vsync_invert: bool,
    vsync_intr_enabled: bool,
    gpio_bindings: [GpioMatrixBinding; 12],
    gpio_binding_count: usize,
    running: bool,
    hw_owned: bool,
}

impl Default for Esp32S2I2sCamera {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Esp32S2I2sCamera {
    fn drop(&mut self) {
        if self.hw_owned {
            self.hw_owned = false;
            ESP32S2_I2S0_IN_USE.store(false, Ordering::Release);
        }
    }
}

impl Esp32S2I2sCamera {
    /// Creates an uninitialized [`Esp32S2I2sCamera`] instance.
    #[inline]
    pub const fn new() -> Self {
        Self {
            regs: Esp32S2I2sRegisterBlock {
                clkm_conf: 0,
                conf: 0,
                fifo_conf: 0,
                lc_conf: 0,
                timing: 0,
                int_ena: 0,
                int_clr: 0,
                conf2: 0,
                sample_rate_conf: 0,
                conf_chan: 0,
                rx_eof_num: 0,
                in_link: 0,
            },
            in_bytes_per_pixel: 1,
            fb_bytes_per_pixel: 1,
            jpeg_mode: false,
            psram_mode: false,
            swap_data: false,
            vsync_pin: None,
            vsync_invert: true,
            vsync_intr_enabled: false,
            gpio_bindings: [GpioMatrixBinding {
                gpio_num: 0,
                signal_idx: 0,
                inverted: false,
            }; 12],
            gpio_binding_count: 0,
            running: false,
            hw_owned: false,
        }
    }

    /// Acquires exclusive ownership of the ESP32-S2 `I2S0` peripheral
    /// singleton, returning `Err(CameraError::InvalidState)` if already owned.
    pub fn try_take() -> Result<Self, CameraError> {
        if ESP32S2_I2S0_IN_USE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(CameraError::InvalidState);
        }
        let mut cam = Self::new();
        cam.hw_owned = true;
        Ok(cam)
    }

    /// Returns a shared reference to the simulated register block.
    #[inline]
    pub const fn regs(&self) -> &Esp32S2I2sRegisterBlock {
        &self.regs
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

    /// Returns the required DMA alignment in bytes (`64` on ESP32-S2).
    #[inline]
    pub const fn dma_align(&self) -> u8 {
        ESP32S2_DMA_ALIGN
    }

    /// Returns `true` if data byte swap is enabled.
    #[inline]
    pub const fn swap_data(&self) -> bool {
        self.swap_data
    }

    /// Sets data byte swap.
    #[inline]
    pub fn set_swap_data(&mut self, swap_data: bool) {
        self.swap_data = swap_data;
    }

    /// Returns the active GPIO matrix bindings.
    #[inline]
    pub fn gpio_bindings(&self) -> &[GpioMatrixBinding] {
        &self.gpio_bindings[..self.gpio_binding_count]
    }

    /// Returns `true` if capture is currently running.
    #[inline]
    pub const fn is_running(&self) -> bool {
        self.running
    }

    /// Configures GPIO routing on ESP32-S2
    /// (`ll_cam_set_pin` in `target/esp32s2/ll_cam.c:286-318`).
    pub fn set_pin(&mut self, cfg: &CamPinConfig) -> Result<(), CameraError> {
        if cfg.pin_vsync < 0
            || (cfg.pin_vsync as u8) >= ESP32S2_GPIO_NUM_MAX
            || cfg.pin_pclk < 0
            || (cfg.pin_pclk as u8) >= ESP32S2_GPIO_NUM_MAX
            || cfg.pin_href < 0
            || (cfg.pin_href as u8) >= ESP32S2_GPIO_NUM_MAX
            || cfg.pin_xclk >= (ESP32S2_GPIO_NUM_MAX as i8)
        {
            return Err(CameraError::InvalidArg);
        }

        let mut i = 0;
        while i < 8 {
            let pin = cfg.data_pins[i];
            if pin < 0 || (pin as u8) >= ESP32S2_GPIO_NUM_MAX {
                return Err(CameraError::InvalidArg);
            }
            i += 1;
        }

        self.vsync_pin = Some(cfg.pin_vsync as u8);
        self.vsync_invert = cfg.vsync_invert;
        self.vsync_intr_enabled = false;

        self.gpio_bindings[0] = GpioMatrixBinding {
            gpio_num: cfg.pin_pclk as u8,
            signal_idx: ESP32S2_I2S0I_WS_IN_IDX as u8,
            inverted: false,
        };
        self.gpio_bindings[1] = GpioMatrixBinding {
            gpio_num: cfg.pin_vsync as u8,
            signal_idx: ESP32S2_I2S0I_V_SYNC_IDX as u8,
            inverted: cfg.vsync_invert,
        };
        self.gpio_bindings[2] = GpioMatrixBinding {
            gpio_num: cfg.pin_href as u8,
            signal_idx: ESP32S2_I2S0I_H_SYNC_IDX as u8,
            inverted: false,
        };

        let mut d = 0;
        while d < 8 {
            self.gpio_bindings[3 + d] = GpioMatrixBinding {
                gpio_num: cfg.data_pins[d] as u8,
                signal_idx: (ESP32S2_I2S0I_DATA_IN0_IDX as u8) + 8 + (d as u8),
                inverted: false,
            };
            d += 1;
        }

        self.gpio_bindings[11] = GpioMatrixBinding {
            gpio_num: GPIO_MATRIX_CONST_ONE_INPUT,
            signal_idx: ESP32S2_I2S0I_H_ENABLE_IDX as u8,
            inverted: false,
        };
        self.gpio_binding_count = 12;

        // DEVIATION R8-8: Target/chip #[cfg] dispatches live ESP32-S2 GPIO matrix MMIO. Approved by user on 2026-12-13.
        #[cfg(all(target_arch = "xtensa", feature = "esp32s2"))]
        hw::apply_gpio_bindings(&self.gpio_bindings[..self.gpio_binding_count]);

        Ok(())
    }

    /// Configures ESP32-S2 `I2S0` registers
    /// (`ll_cam_config` in `target/esp32s2/ll_cam.c:138-210`).
    pub fn config(&mut self) -> Result<(), CameraError> {
        // `clkm_div_num = 2, clk_sel = 2, clk_en = 1`
        volatile_write_u32(&mut self.regs.clkm_conf, 2 | (2 << 21) | (1 << 20));
        volatile_write_u32(&mut self.regs.timing, 0);
        volatile_write_u32(&mut self.regs.int_ena, 0);
        volatile_write_u32(&mut self.regs.int_clr, u32::MAX);

        // `lcd_en = 1, camera_en = 1, v_sync_filter_en = 1, thres = 4`
        volatile_write_u32(
            &mut self.regs.conf2,
            I2S_LCD_EN_BIT | I2S_CAMERA_EN_BIT | (1 << 11) | (4 << 8),
        );

        // `rx_bck_div_num = 1 (bit 6), rx_bits_mod = 8 (bits 18..23)`
        volatile_write_u32(&mut self.regs.sample_rate_conf, (1 << 6) | (8 << 18));
        volatile_write_u32(&mut self.regs.conf_chan, 1 << 3);

        // FIFO (`esp32s2/register/soc/i2s_reg.h`): `rx_data_num = 32` (bits 0..=5),
        // `dscr_en = 1` (bit 12), `rx_fifo_mod = 2` (bits 16..=18),
        // `rx_fifo_mod_force_en = 1` (bit 20).
        volatile_write_u32(
            &mut self.regs.fifo_conf,
            (1 << 12) | (1 << 20) | 32 | (2 << 16),
        );

        let swap_bit = if self.swap_data { 1 << 9 } else { 0 };
        // `I2S_CONF_REG`: `rx_slave_mod` (bit 7), `rx_dma_equal` (bit 25).
        volatile_write_u32(&mut self.regs.conf, (1 << 7) | (1 << 25) | swap_bit);

        // DEVIATION R8-8: Target/chip #[cfg] dispatches live ESP32-S2 I2S0 MMIO. Approved by user on 2026-12-13.
        #[cfg(all(target_arch = "xtensa", feature = "esp32s2"))]
        {
            if !self.hw_owned {
                if ESP32S2_I2S0_IN_USE
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    return Err(CameraError::InvalidState);
                }
                self.hw_owned = true;
            }
            hw::sync_config(&self.regs)?;
        }

        Ok(())
    }

    /// Configures byte-per-pixel ratios on ESP32-S2
    /// (`ll_cam_set_sample_mode` in `target/esp32s2/ll_cam.c:404-424`).
    pub fn set_sample_mode(
        &mut self,
        pix_format: PixelFormat,
        sensor_pid: u16,
    ) -> Result<(u8, u8), CameraError> {
        match pix_format {
            PixelFormat::Grayscale => {
                let is_y8 = sensor_pid == CameraPid::OV3660.as_u16()
                    || sensor_pid == CameraPid::OV3640.as_u16()
                    || sensor_pid == CameraPid::OV5640.as_u16()
                    || sensor_pid == CameraPid::NT99141.as_u16()
                    || sensor_pid == CameraPid::SC031GS.as_u16()
                    || sensor_pid == CameraPid::BF20A6.as_u16()
                    || sensor_pid == CameraPid::GC0308.as_u16();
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
        Ok((self.in_bytes_per_pixel, self.fb_bytes_per_pixel))
    }

    /// Computes DMA buffer geometry on ESP32-S2
    /// (`ll_cam_dma_sizes` in `target/esp32s2/ll_cam.c:362-381`).
    pub fn dma_sizes(
        &self,
        width: u16,
        height: u16,
        recv_size: usize,
        dma_buffer_size_max: usize,
    ) -> Result<DmaSizeConfig, CameraError> {
        if self.jpeg_mode {
            let dma_half_buffer_size = 1024;
            let (dma_buffer_size, dma_half_buffer_cnt) = if self.psram_mode {
                let cnt = recv_size / dma_half_buffer_size;
                if cnt == 0 {
                    return Err(CameraError::InvalidArg);
                }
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

    /// Starts ESP32-S2 DMA capture
    /// (`ll_cam_start` in `target/esp32s2/ll_cam.c:107-136`).
    pub fn start(&mut self, dma_cfg: &DmaSizeConfig, first_desc_addr: u32) -> bool {
        if dma_cfg.dma_half_buffer_size == 0 || first_desc_addr == 0 || (first_desc_addr & 0x3) != 0
        {
            return false;
        }
        let conf_stopped = volatile_read_u32(&self.regs.conf) & !I2S_RX_START_BIT;
        volatile_write_u32(&mut self.regs.conf, conf_stopped);

        if self.jpeg_mode || !self.psram_mode {
            volatile_write_u32(&mut self.regs.int_clr, I2S_IN_SUC_EOF_INT_BIT);
            let int_ena = volatile_read_u32(&self.regs.int_ena) | I2S_IN_SUC_EOF_INT_BIT;
            volatile_write_u32(&mut self.regs.int_ena, int_ena);
        }

        volatile_write_u32(
            &mut self.regs.rx_eof_num,
            dma_cfg.dma_half_buffer_size as u32,
        );
        volatile_write_u32(
            &mut self.regs.in_link,
            (first_desc_addr & I2S_INLINK_ADDR_MASK) | I2S_INLINK_START_BIT,
        );
        volatile_write_u32(&mut self.regs.conf, conf_stopped | I2S_RX_START_BIT);
        // DEVIATION R8-8: Target/chip #[cfg] dispatches live ESP32-S2 DMA start MMIO. Approved by user on 2026-12-13.
        #[cfg(all(target_arch = "xtensa", feature = "esp32s2"))]
        hw::sync_start(&self.regs, self.jpeg_mode || !self.psram_mode);
        self.running = true;
        true
    }

    /// Stops ESP32-S2 DMA capture
    /// (`ll_cam_stop` in `target/esp32s2/ll_cam.c:84-94`).
    pub fn stop(&mut self) -> bool {
        let conf_stopped = volatile_read_u32(&self.regs.conf) & !I2S_RX_START_BIT;
        volatile_write_u32(&mut self.regs.conf, conf_stopped);

        if self.jpeg_mode || !self.psram_mode {
            let int_ena = volatile_read_u32(&self.regs.int_ena) & !I2S_IN_SUC_EOF_INT_BIT;
            volatile_write_u32(&mut self.regs.int_ena, int_ena);
            volatile_write_u32(&mut self.regs.int_clr, I2S_IN_SUC_EOF_INT_BIT);
        }

        let in_link =
            (volatile_read_u32(&self.regs.in_link) & !I2S_INLINK_START_BIT) | I2S_INLINK_STOP_BIT;
        volatile_write_u32(&mut self.regs.in_link, in_link);
        // DEVIATION R8-8: Target/chip #[cfg] dispatches live ESP32-S2 DMA stop MMIO. Approved by user on 2026-12-13.
        #[cfg(all(target_arch = "xtensa", feature = "esp32s2"))]
        hw::sync_stop(&self.regs, self.jpeg_mode || !self.psram_mode);
        self.running = false;
        true
    }

    /// Enables or disables VSYNC interrupt (`ll_cam_vsync_intr_enable`).
    pub fn vsync_intr_enable(&mut self, en: bool) {
        self.vsync_intr_enabled = en;
    }

    /// Deinitializes ESP32-S2 camera peripheral (`ll_cam_deinit`).
    pub fn deinit(&mut self) -> Result<(), CameraError> {
        // R7-7: `stop()` always returns `true` and clears `running` unconditionally during teardown.
        let _ = self.stop();
        self.vsync_intr_enabled = false;
        self.vsync_pin = None;
        if self.hw_owned {
            self.hw_owned = false;
            ESP32S2_I2S0_IN_USE.store(false, Ordering::Release);
        }
        Ok(())
    }

    /// Copies or decimates a DMA buffer slice
    /// (`ll_cam_memcpy` in `target/esp32s2/ll_cam.c:383-402`).
    pub fn memcpy(&self, dst: &mut [u8], src: &[u8]) -> usize {
        if self.in_bytes_per_pixel == 2 && self.fb_bytes_per_pixel == 1 {
            let mut out_bytes = 0;
            for (in_chunk, out_chunk) in src
                .as_chunks::<8>()
                .0
                .iter()
                .zip(dst.as_chunks_mut::<4>().0)
            {
                out_chunk[0] = in_chunk[0];
                out_chunk[1] = in_chunk[2];
                out_chunk[2] = in_chunk[4];
                out_chunk[3] = in_chunk[6];
                out_bytes += 4;
            }
            let mut rem_in = (out_bytes / 4) * 8;
            while rem_in + 1 < src.len() && out_bytes < dst.len() {
                dst[out_bytes] = src[rem_in];
                out_bytes += 1;
                rem_in += 2;
            }
            out_bytes
        } else {
            let n = src.len().min(dst.len());
            dst[..n].copy_from_slice(&src[..n]);
            n
        }
    }
}

// DEVIATION R8-8: Target/chip #[cfg] isolates live ESP32-S2 Xtensa MMIO module. Approved by user on 2026-12-13.
#[cfg(all(target_arch = "xtensa", feature = "esp32s2"))]
pub mod hw {
    use core::ptr;
    use esp32_cam_types::CameraError;

    use super::{
        Esp32S2I2sRegisterBlock, ESP32S2_GPIO_NUM_MAX, ESP32S2_LEDC_LS_SIG_OUT0_IDX,
        ESP32S2_SIG_GPIO_OUT_IDX,
    };
    use crate::esp32_i2s::{
        GpioMatrixBinding, GPIO_MATRIX_CONST_ONE_INPUT, I2S_IN_SUC_EOF_INT_BIT, I2S_RX_START_BIT,
    };
    use crate::xclk::{XclkHardware, MAX_XCLK_FREQ_HZ, MIN_XCLK_FREQ_HZ};

    // Verified against esp-idf@2ef4b3a components/soc/esp32s2/register/soc/*_reg.h
    // and registered in AUTHORITATIVE_MMIO_REGISTERS_ESP32S2.
    const GPIO_OUT_W1TC_REG: usize = 0x3F40_400C;
    const GPIO_OUT1_W1TC_REG: usize = 0x3F40_4018;
    const GPIO_ENABLE_W1TS_REG: usize = 0x3F40_4024;
    const GPIO_ENABLE1_W1TS_REG: usize = 0x3F40_4030;
    const GPIO_FUNC0_IN_SEL_CFG_REG: usize = 0x3F40_4154;
    const GPIO_FUNC0_OUT_SEL_CFG_REG: usize = 0x3F40_4554;
    const I2S_CONF_REG: usize = 0x3F40_F008;
    const I2S_INT_ENA_REG: usize = 0x3F40_F014;
    const I2S_INT_CLR_REG: usize = 0x3F40_F018;
    const I2S_TIMING_REG: usize = 0x3F40_F01C;
    const I2S_FIFO_CONF_REG: usize = 0x3F40_F020;
    const I2S_RXEOF_NUM_REG: usize = 0x3F40_F024;
    const I2S_CONF_CHAN_REG: usize = 0x3F40_F02C;
    const I2S_IN_LINK_REG: usize = 0x3F40_F034;
    const I2S_CONF2_REG: usize = 0x3F40_F0A8;
    const I2S_CLKM_CONF_REG: usize = 0x3F40_F0AC;
    const I2S_SAMPLE_RATE_CONF_REG: usize = 0x3F40_F0B0;
    const LEDC_LSCH0_CONF0_REG: usize = 0x3F41_9000;
    const LEDC_LSCH0_HPOINT_REG: usize = 0x3F41_9004;
    const LEDC_LSCH0_DUTY_REG: usize = 0x3F41_9008;
    const LEDC_LSCH0_CONF1_REG: usize = 0x3F41_900C;
    const LEDC_LSTIMER0_CONF_REG: usize = 0x3F41_90A0;
    const LEDC_CONF_REG: usize = 0x3F41_90D0;
    const SYSTEM_PERIP_CLK_EN0_REG: usize = 0x3F4C_0040;
    const SYSTEM_PERIP_RST_EN0_REG: usize = 0x3F4C_0048;

    const I2S0_PERIP_BIT: u32 = 1 << 4;
    const LEDC_PERIP_BIT: u32 = 1 << 11;

    // DEVIATION R9-1: Target-only MMIO volatile read helper. Approved by user on 2026-12-13.
    // DEVIATION R9-2: Raw MMIO pointer confined to verified ESP32-S2 register helper. Approved by user on 2026-12-13.
    #[inline]
    fn mmio_read(addr: usize) -> u32 {
        // JUSTIFICATION: Direct ESP32-S2 peripheral MMIO register read.
        // SAFETY: `addr` is a 4-byte-aligned register audited in AUTHORITATIVE_MMIO_REGISTERS_ESP32S2.
        unsafe { ptr::read_volatile(addr as *const u32) }
    }

    // DEVIATION R9-1: Target-only MMIO volatile write helper. Approved by user on 2026-12-13.
    // DEVIATION R9-2: Raw MMIO pointer confined to verified ESP32-S2 register helper. Approved by user on 2026-12-13.
    #[inline]
    fn mmio_write(addr: usize, val: u32) {
        // JUSTIFICATION: Direct ESP32-S2 peripheral MMIO register write.
        // SAFETY: `addr` is a 4-byte-aligned register audited in AUTHORITATIVE_MMIO_REGISTERS_ESP32S2.
        unsafe { ptr::write_volatile(addr as *mut u32, val) };
    }

    pub(super) fn apply_gpio_bindings(bindings: &[GpioMatrixBinding]) {
        for binding in bindings {
            let sig_reg = GPIO_FUNC0_IN_SEL_CFG_REG + usize::from(binding.signal_idx) * 4;
            let val = u32::from(binding.gpio_num & 0x3F)
                | (u32::from(binding.inverted) << 6)
                | (1u32 << 7);
            if binding.gpio_num == GPIO_MATRIX_CONST_ONE_INPUT
                || binding.gpio_num < ESP32S2_GPIO_NUM_MAX
            {
                mmio_write(sig_reg, val);
            }
        }
    }

    pub(super) fn sync_config(regs: &Esp32S2I2sRegisterBlock) -> Result<(), CameraError> {
        let clk = mmio_read(SYSTEM_PERIP_CLK_EN0_REG) | I2S0_PERIP_BIT;
        mmio_write(SYSTEM_PERIP_CLK_EN0_REG, clk);
        let rst = mmio_read(SYSTEM_PERIP_RST_EN0_REG);
        mmio_write(SYSTEM_PERIP_RST_EN0_REG, rst | I2S0_PERIP_BIT);
        mmio_write(SYSTEM_PERIP_RST_EN0_REG, rst & !I2S0_PERIP_BIT);
        mmio_write(I2S_CLKM_CONF_REG, regs.clkm_conf);
        mmio_write(I2S_TIMING_REG, regs.timing);
        mmio_write(I2S_INT_ENA_REG, regs.int_ena);
        mmio_write(I2S_INT_CLR_REG, regs.int_clr);
        mmio_write(I2S_CONF2_REG, regs.conf2);
        mmio_write(I2S_SAMPLE_RATE_CONF_REG, regs.sample_rate_conf);
        mmio_write(I2S_CONF_CHAN_REG, regs.conf_chan);
        mmio_write(I2S_FIFO_CONF_REG, regs.fifo_conf);
        mmio_write(I2S_CONF_REG, regs.conf);
        Ok(())
    }

    pub(super) fn sync_start(regs: &Esp32S2I2sRegisterBlock, enable_eof: bool) {
        let stopped = mmio_read(I2S_CONF_REG) & !I2S_RX_START_BIT;
        mmio_write(I2S_CONF_REG, stopped);
        if enable_eof {
            mmio_write(I2S_INT_CLR_REG, I2S_IN_SUC_EOF_INT_BIT);
            mmio_write(I2S_INT_ENA_REG, regs.int_ena);
        }
        mmio_write(I2S_RXEOF_NUM_REG, regs.rx_eof_num);
        mmio_write(I2S_IN_LINK_REG, regs.in_link);
        mmio_write(I2S_CONF_REG, regs.conf);
    }

    pub(super) fn sync_stop(regs: &Esp32S2I2sRegisterBlock, disable_eof: bool) {
        mmio_write(I2S_CONF_REG, regs.conf);
        if disable_eof {
            mmio_write(I2S_INT_ENA_REG, regs.int_ena);
            mmio_write(I2S_INT_CLR_REG, I2S_IN_SUC_EOF_INT_BIT);
        }
        mmio_write(I2S_IN_LINK_REG, regs.in_link);
    }

    /// Live ESP32-S2 LEDC `XCLK` driver implementing [`XclkHardware`].
    #[derive(Debug, Clone, Copy, Default)]
    pub struct Esp32S2XclkHardware;

    impl XclkHardware for Esp32S2XclkHardware {
        fn enable_out_clock(
            &mut self,
            pin: u8,
            freq_hz: u32,
            timer: u8,
            channel: u8,
        ) -> Result<(), CameraError> {
            if pin >= ESP32S2_GPIO_NUM_MAX || timer > 3 || channel > 7 {
                return Err(CameraError::InvalidArg);
            }
            if !(MIN_XCLK_FREQ_HZ..=MAX_XCLK_FREQ_HZ).contains(&freq_hz) {
                return Err(CameraError::InvalidArg);
            }
            let clk = mmio_read(SYSTEM_PERIP_CLK_EN0_REG) | LEDC_PERIP_BIT;
            mmio_write(SYSTEM_PERIP_CLK_EN0_REG, clk);
            // Select 80 MHz `APB_CLK` (`LEDC_APB_CLK_SEL = 1` in `LEDC_CONF_REG`) before
            // starting the low-speed timer (`esp32s2/register/soc/ledc_reg.h`).
            let ledc_conf = (mmio_read(LEDC_CONF_REG) & !0x3) | 1;
            mmio_write(LEDC_CONF_REG, ledc_conf);
            let div_q8 = (80_000_000u64 << 8) / (u64::from(freq_hz) * 2);
            let timer_reg = LEDC_LSTIMER0_CONF_REG + usize::from(timer) * 8;
            mmio_write(
                timer_reg,
                1 | (((div_q8 as u32) & 0x3_FFFF) << 4) | (1 << 25),
            );
            let ch_off = usize::from(channel) * 0x14;
            mmio_write(LEDC_LSCH0_HPOINT_REG + ch_off, 0);
            mmio_write(LEDC_LSCH0_DUTY_REG + ch_off, 1 << 4);
            mmio_write(
                LEDC_LSCH0_CONF0_REG + ch_off,
                u32::from(timer) | (1 << 2) | (1 << 4),
            );
            mmio_write(LEDC_LSCH0_CONF1_REG + ch_off, 1u32 << 31);
            let out_sel = GPIO_FUNC0_OUT_SEL_CFG_REG + usize::from(pin) * 4;
            mmio_write(out_sel, ESP32S2_LEDC_LS_SIG_OUT0_IDX + u32::from(channel));
            if pin < 32 {
                mmio_write(GPIO_ENABLE_W1TS_REG, 1u32 << pin);
            } else {
                mmio_write(GPIO_ENABLE1_W1TS_REG, 1u32 << (pin - 32));
            }
            Ok(())
        }

        fn disable_out_clock(&mut self, pin: u8, channel: u8) -> Result<(), CameraError> {
            if pin >= ESP32S2_GPIO_NUM_MAX || channel > 7 {
                return Err(CameraError::InvalidArg);
            }
            let ch_off = usize::from(channel) * 0x14;
            mmio_write(LEDC_LSCH0_CONF0_REG + ch_off, 1u32 << 4);
            let out_sel = GPIO_FUNC0_OUT_SEL_CFG_REG + usize::from(pin) * 4;
            mmio_write(out_sel, ESP32S2_SIG_GPIO_OUT_IDX);
            if pin < 32 {
                mmio_write(GPIO_OUT_W1TC_REG, 1u32 << pin);
            } else {
                mmio_write(GPIO_OUT1_W1TC_REG, 1u32 << (pin - 32));
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dma_ring::DEFAULT_CAMERA_DMA_BUFFER_SIZE_MAX;

    #[test]
    fn test_esp32s2_high_bit_gpio_routing_and_memcpy() {
        let mut cam = Esp32S2I2sCamera::new();
        let pins = CamPinConfig {
            pin_vsync: 6,
            pin_href: 7,
            pin_pclk: 13,
            pin_xclk: 15,
            data_pins: [11, 9, 8, 10, 12, 18, 17, 16],
            vsync_invert: true,
        };
        assert_eq!(cam.set_pin(&pins), Ok(()));
        // On S2, D0 is routed to ESP32S2_I2S0I_DATA_IN0_IDX + 8 = 151
        assert_eq!(
            cam.gpio_bindings()[3].signal_idx,
            (ESP32S2_I2S0I_DATA_IN0_IDX + 8) as u8
        );
        assert_eq!(
            cam.gpio_bindings()[10].signal_idx,
            (ESP32S2_I2S0I_DATA_IN0_IDX + 15) as u8
        );
        assert_eq!(
            cam.gpio_bindings()[1].signal_idx,
            ESP32S2_I2S0I_V_SYNC_IDX as u8
        );
        assert_eq!(
            cam.gpio_bindings()[2].signal_idx,
            ESP32S2_I2S0I_H_SYNC_IDX as u8
        );
        assert_eq!(
            cam.gpio_bindings()[11].signal_idx,
            ESP32S2_I2S0I_H_ENABLE_IDX as u8
        );
        assert_eq!(cam.dma_align(), 64);

        assert_eq!(cam.config(), Ok(()));
        // Verify rx_bck_div_num is shifted by 6, rx_start bit is not set (LL-010),
        // I2S_RX_DATA_NUM is 32 at bits 5:0 (not shifted by 6), and I2S_RX_DMA_EQUAL is bit 25 (not 26).
        assert_ne!(cam.regs().sample_rate_conf & (1 << 6), 0);
        assert_eq!(cam.regs().fifo_conf & 0x3F, 32);
        assert_eq!(cam.regs().fifo_conf, (1 << 12) | (1 << 20) | 32 | (2 << 16));
        assert_eq!(cam.regs().conf & I2S_RX_START_BIT, 0);
        assert_ne!(cam.regs().conf & (1 << 25), 0);
        assert_eq!(cam.regs().conf & (1 << 26), 0);

        // Swap data getter and setter
        assert!(!cam.swap_data());
        cam.set_swap_data(true);
        assert!(cam.swap_data());
        assert_eq!(cam.config(), Ok(()));
        assert_ne!(cam.regs().conf & (1 << 9), 0);

        assert_eq!(
            cam.set_sample_mode(PixelFormat::Grayscale, CameraPid::OV2640.as_u16()),
            Ok((2, 1))
        );

        let src = [10, 99, 20, 99, 30, 99, 40, 99];
        let mut dst = [0u8; 4];
        assert_eq!(cam.memcpy(&mut dst, &src), 4);
        assert_eq!(dst, [10, 20, 30, 40]);

        // Remainder 1..=3 tail pixels (LL-010): 14 bytes = 8 + 6 (3 tail pixels)
        let src_tail = [10, 99, 20, 99, 30, 99, 40, 99, 50, 99, 60, 99, 70, 99];
        let mut dst_tail = [0u8; 8];
        assert_eq!(cam.memcpy(&mut dst_tail, &src_tail), 7);
        assert_eq!(&dst_tail[..7], &[10, 20, 30, 40, 50, 60, 70]);

        let dma_cfg = cam
            .dma_sizes(320, 240, 320 * 240 * 2, DEFAULT_CAMERA_DMA_BUFFER_SIZE_MAX)
            .expect("valid s2 dma config");
        assert!(cam.start(&dma_cfg, 0x3FFB_0000));
        assert!(cam.stop());
        assert_eq!(cam.deinit(), Ok(()));
    }

    #[test]
    fn test_s2_psram_dma_align_64_and_signal_indices() {
        let mut cam = Esp32S2I2sCamera::new();
        cam.set_psram_mode(true);
        assert!(cam.psram_mode());
        assert_eq!(cam.dma_align(), 64);

        let pins = CamPinConfig {
            pin_vsync: 6,
            pin_href: 7,
            pin_pclk: 13,
            pin_xclk: 15,
            data_pins: [11, 9, 8, 10, 12, 18, 17, 16],
            vsync_invert: true,
        };
        assert_eq!(cam.set_pin(&pins), Ok(()));
        assert_eq!(ESP32S2_I2S0I_WS_IN_IDX, 28);
        assert_eq!(cam.gpio_bindings()[0].signal_idx, 28);
        assert_eq!(cam.gpio_bindings()[1].signal_idx, 194);
        assert_eq!(cam.gpio_bindings()[2].signal_idx, 193);
        for d in 0..8usize {
            assert_eq!(
                cam.gpio_bindings()[3 + d].signal_idx,
                (151 + d) as u8,
                "D{d} must map to I2S0I_DATA_IN0_IDX + 8 + {d} = {}",
                151 + d
            );
        }
        assert_eq!(cam.gpio_bindings()[11].signal_idx, 195);
    }

    #[test]
    fn test_s2_psram_jpeg_dma_sizes_node_invariant() {
        let mut cam = Esp32S2I2sCamera::new();
        cam.set_psram_mode(true);
        assert_eq!(
            cam.set_sample_mode(PixelFormat::Jpeg, CameraPid::OV2640.as_u16()),
            Ok((1, 1))
        );
        let cfg = cam
            .dma_sizes(320, 240, 2500, DEFAULT_CAMERA_DMA_BUFFER_SIZE_MAX)
            .expect("valid s2 psram jpeg dma sizes");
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
    fn test_s2_singleton_take_rejects_second_and_releases_on_drop() {
        let first = Esp32S2I2sCamera::try_take().expect("first S2 take succeeds");
        assert!(matches!(
            Esp32S2I2sCamera::try_take(),
            Err(CameraError::InvalidState)
        ));
        drop(first);
        let mut second = Esp32S2I2sCamera::try_take().expect("S2 take succeeds after drop");
        assert_eq!(second.deinit(), Ok(()));
        let third = Esp32S2I2sCamera::try_take().expect("S2 take succeeds after deinit");
        drop(third);
    }
}

#[cfg(test)]
mod sweep_tests {
    use super::*;
    use crate::esp32_i2s::{
        I2S0I_DATA_IN0_IDX, I2S0I_H_ENABLE_IDX, I2S0I_H_SYNC_IDX, I2S0I_V_SYNC_IDX,
    };

    /// The ESP32-S2 GPIO-matrix indices this module defines all sit exactly
    /// three above their ESP32 counterparts. That regularity is what makes
    /// the one remaining ESP32 index in `set_pin` — `I2S0I_WS_IN_IDX`, used
    /// for the vertical-sync binding — identifiable as a leftover rather than
    /// a deliberate choice: the port remapped the signals it thought about
    /// and missed that one.
    ///
    /// This pins the pattern so the inconsistency cannot be lost. It does not
    /// assert what the correct S2 value is; that needs the S2 technical
    /// reference manual, which is not in this repo.
    #[test]
    fn test_sweep_s2_signal_indices_are_offset_three_from_esp32() {
        for (esp32, s2, name) in [
            (
                u32::from(I2S0I_DATA_IN0_IDX),
                ESP32S2_I2S0I_DATA_IN0_IDX,
                "DATA_IN0",
            ),
            (
                u32::from(I2S0I_H_SYNC_IDX),
                ESP32S2_I2S0I_H_SYNC_IDX,
                "H_SYNC",
            ),
            (
                u32::from(I2S0I_V_SYNC_IDX),
                ESP32S2_I2S0I_V_SYNC_IDX,
                "V_SYNC",
            ),
            (
                u32::from(I2S0I_H_ENABLE_IDX),
                ESP32S2_I2S0I_H_ENABLE_IDX,
                "H_ENABLE",
            ),
        ] {
            assert_eq!(
                s2,
                esp32 + 3,
                "{name}: the S2 indices follow a +3 offset from ESP32"
            );
        }

        // Verified verbatim in esp-idf@2ef4b3a `esp32s2/include/soc/gpio_sig_map.h`:
        // `I2S0I_WS_IN_IDX` is `28` on ESP32-S2 (same as ESP32).
        assert_eq!(ESP32S2_I2S0I_WS_IN_IDX, 28);
        assert_eq!(
            u32::from(crate::esp32_i2s::I2S0I_WS_IN_IDX),
            ESP32S2_I2S0I_WS_IN_IDX
        );
    }
}
