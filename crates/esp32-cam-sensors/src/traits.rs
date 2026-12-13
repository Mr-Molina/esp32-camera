//! Unified hardware-agnostic sensor driver trait and register table primitives.

use esp32_cam_sccb::SccbBus;
use esp32_cam_types::{
    CameraError, CameraModel, CameraStatus, FrameSize, GainCeiling, PixelFormat, SensorId,
};

/// 8-bit register address and 8-bit value pair for sensor initialization
/// tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Reg8 {
    pub reg: u8,
    pub val: u8,
}

impl Reg8 {
    /// Creates a new [`Reg8`] entry.
    #[inline]
    pub const fn new(reg: u8, val: u8) -> Self {
        Self { reg, val }
    }
}

/// 16-bit register address and 8-bit value pair for 16-bit sensor
/// initialization tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Reg16 {
    pub reg: u16,
    pub val: u8,
}

impl Reg16 {
    /// Creates a new [`Reg16`] entry.
    #[inline]
    pub const fn new(reg: u16, val: u8) -> Self {
        Self { reg, val }
    }
}

const MAX_TABLE_SEQ_CHUNK: usize = 64;

/// Writes a slice of 8-bit register entries sequentially, coalescing
/// contiguous ascending register runs into [`SccbBus::write_reg8_seq`].
///
/// Bank-select register `0xFF` (used by sensors such as OV2640) is never
/// coalesced into an adjacent multi-byte burst.
///
/// # Errors
///
/// Returns any [`CameraError`] reported by the underlying [`SccbBus`].
pub fn write_regs8<B: SccbBus>(
    bus: &mut B,
    slv_addr: u8,
    regs: &[Reg8],
) -> Result<(), CameraError> {
    let mut idx = 0;
    while idx < regs.len() {
        let first = regs[idx];
        let mut buf = [0u8; MAX_TABLE_SEQ_CHUNK];
        buf[0] = first.val;
        let mut run_len = 1usize;
        while idx + run_len < regs.len() && run_len < MAX_TABLE_SEQ_CHUNK {
            let prev_reg = regs[idx + run_len - 1].reg;
            let cand = regs[idx + run_len];
            if prev_reg.checked_add(1) == Some(cand.reg) && cand.reg != 0xFF {
                buf[run_len] = cand.val;
                run_len += 1;
            } else {
                break;
            }
        }
        if run_len == 1 {
            bus.write_reg8(slv_addr, first.reg, first.val)?;
        } else {
            bus.write_reg8_seq(slv_addr, first.reg, &buf[..run_len])?;
        }
        idx += run_len;
    }
    Ok(())
}

/// Writes a slice of 16-bit register entries sequentially, coalescing
/// contiguous ascending register runs into [`SccbBus::write_reg16_seq`].
///
/// # Errors
///
/// Returns any [`CameraError`] reported by the underlying [`SccbBus`].
pub fn write_regs16<B: SccbBus>(
    bus: &mut B,
    slv_addr: u8,
    regs: &[Reg16],
) -> Result<(), CameraError> {
    let mut idx = 0;
    while idx < regs.len() {
        let first = regs[idx];
        let mut buf = [0u8; MAX_TABLE_SEQ_CHUNK];
        buf[0] = first.val;
        let mut run_len = 1usize;
        while idx + run_len < regs.len() && run_len < MAX_TABLE_SEQ_CHUNK {
            let prev_reg = regs[idx + run_len - 1].reg;
            let cand = regs[idx + run_len];
            if prev_reg.checked_add(1) == Some(cand.reg) {
                buf[run_len] = cand.val;
                run_len += 1;
            } else {
                break;
            }
        }
        if run_len == 1 {
            bus.write_reg16(slv_addr, first.reg, first.val)?;
        } else {
            bus.write_reg16_seq(slv_addr, first.reg, &buf[..run_len])?;
        }
        idx += run_len;
    }
    Ok(())
}

/// Register value that marks a millisecond delay rather than a write, in the
/// `Reg16` tables of drivers whose registers are 16-bit addressed.
///
/// Safe as an in-band marker only because no driver using it addresses
/// register 0xFFFF. The 8-bit-addressed drivers have no equivalent and must
/// not grow one — see SENS-18.
pub const REG_DLY: u16 = 0xFFFF;

/// Reads a 16-bit-addressed register under `mask`, widening to two or three
/// bytes as the mask requires (SENS-23).
///
/// Shared by the OV3640, OV3660, OV5640, HM1055 and HM0360 drivers, which
/// each carried a byte-identical copy. `mask > 0xFF` reads a 16-bit value,
/// `mask > 0xFFFF` reads a further byte from `reg + 2` and packs it in.
///
/// # Errors
///
/// [`CameraError::InvalidArg`] if `reg` is outside `0..=0xFFFF` or `mask` is
/// negative, else any error from the bus.
pub fn read_masked_reg16<B: SccbBus>(
    bus: &mut B,
    slv_addr: u8,
    reg: i32,
    mask: i32,
) -> Result<i32, CameraError> {
    Ok(read_wide_reg16(bus, slv_addr, reg, mask)? & mask)
}

/// Reads the current value `read_masked_reg16` and `write_masked_reg16` work
/// from, before masking.
fn read_wide_reg16<B: SccbBus>(
    bus: &mut B,
    slv_addr: u8,
    reg: i32,
    mask: i32,
) -> Result<i32, CameraError> {
    if !(0..=0xFFFF).contains(&reg) || mask < 0 {
        return Err(CameraError::InvalidArg);
    }
    let addr = reg as u16;
    if mask > 0xFF {
        let hi = i32::from(bus.read_reg16_val16(slv_addr, addr)?);
        if mask > 0xFFFF {
            let lo = i32::from(bus.read_reg16(slv_addr, addr.wrapping_add(2))?);
            Ok((hi << 8) | lo)
        } else {
            Ok(hi)
        }
    } else {
        Ok(i32::from(bus.read_reg16(slv_addr, addr)?))
    }
}

/// Read-modify-writes a 16-bit-addressed register under `mask`, widening as
/// the mask requires (SENS-23).
///
/// The counterpart to [`read_masked_reg16`], and shared by the same drivers.
///
/// # Errors
///
/// [`CameraError::InvalidArg`] if `reg` is outside `0..=0xFFFF` or `mask` is
/// negative, else any error from the bus.
pub fn write_masked_reg16<B: SccbBus>(
    bus: &mut B,
    slv_addr: u8,
    reg: i32,
    mask: i32,
    value: i32,
) -> Result<(), CameraError> {
    let current = read_wide_reg16(bus, slv_addr, reg, mask)?;
    let addr = reg as u16;
    let next = (current & !mask) | (value & mask);
    if mask > 0xFFFF {
        bus.write_reg16_val16(slv_addr, addr, ((next >> 8) & 0xFFFF) as u16)?;
        bus.write_reg16(slv_addr, addr.wrapping_add(2), (next & 0xFF) as u8)
    } else if mask > 0xFF {
        bus.write_reg16_val16(slv_addr, addr, (next & 0xFFFF) as u16)
    } else {
        bus.write_reg16(slv_addr, addr, (next & 0xFF) as u8)
    }
}

/// Writes every entry of a 16-bit-addressed register table in order, treating
/// an entry whose register is [`REG_DLY`] as a millisecond delay (SENS-23).
///
/// There is no end-of-table marker: the slice carries its own length. See
/// SENS-18 for why a tail sentinel was removed.
///
/// # Errors
///
/// Any error reported by the bus.
pub fn write_table16<B: SccbBus>(
    bus: &mut B,
    slv_addr: u8,
    regs: &[Reg16],
) -> Result<(), CameraError> {
    for entry in regs {
        if entry.reg == REG_DLY {
            bus.delay_ms(u32::from(entry.val));
        } else {
            bus.write_reg16(slv_addr, entry.reg, entry.val)?;
        }
    }
    Ok(())
}

/// Sets or clears `mask` in a 16-bit-addressed register (SENS-23).
///
/// # Errors
///
/// Any error reported by the bus.
pub fn write_reg_bits16<B: SccbBus>(
    bus: &mut B,
    slv_addr: u8,
    reg: u16,
    mask: u8,
    enable: bool,
) -> Result<(), CameraError> {
    bus.write_reg16_mask(slv_addr, reg, if enable { mask } else { 0 }, mask)
}

/// Reports whether every bit of `mask` is set in a 16-bit-addressed register
/// (SENS-23).
///
/// # Errors
///
/// Any error reported by the bus.
pub fn check_reg_mask16<B: SccbBus>(
    bus: &mut B,
    slv_addr: u8,
    reg: u16,
    mask: u8,
) -> Result<bool, CameraError> {
    Ok((bus.read_reg16(slv_addr, reg)? & mask) == mask)
}

/// Checks that a signed control level lies in `lo..=hi`, returning it
/// unchanged, or [`CameraError::InvalidArg`] if it does not (SENS-14).
///
/// Drivers write these levels into a register with `(level & 0xFF) as u8`.
/// Without a bound, that silently truncates: a level of 300 reaches the
/// sensor as 0x2C, an arbitrary setting the caller never asked for and is
/// never told about, because the firmware discards errors from `/control`
/// setters. Rejecting the value is the honest answer.
///
/// # Note on encoding
///
/// This validates the *range* only. Whether a given sensor reads that
/// register as two's complement (so -2 is 0xFE) or as an index into a
/// vendor lookup table has not been checked against the upstream C driver
/// for every part, and differs between them. Where a driver already
/// declares a narrower range, that range is kept.
pub fn level_in(level: i32, lo: i32, hi: i32) -> Result<i32, CameraError> {
    if level < lo || level > hi {
        return Err(CameraError::InvalidArg);
    }
    Ok(level)
}

/// Modifies selected bits in an 8-bit register using bit offset and bitmask.
pub fn set_reg_bits8<B: SccbBus>(
    bus: &mut B,
    slv_addr: u8,
    reg: u8,
    offset: u8,
    mask: u8,
    value: u8,
) -> Result<(), CameraError> {
    if mask == 0 || offset >= 8 || ((mask as u16) << offset) > 0xFF {
        return Err(CameraError::InvalidArg);
    }
    let c_value = bus.read_reg8(slv_addr, reg)?;
    let shifted_mask = mask << offset;
    let new_value = (c_value & !shifted_mask) | ((value & mask) << offset);
    if new_value == c_value {
        return Ok(());
    }
    bus.write_reg8(slv_addr, reg, new_value)
}

/// Modifies selected bits in a 16-bit register using bit offset and bitmask.
pub fn set_reg_bits16<B: SccbBus>(
    bus: &mut B,
    slv_addr: u8,
    reg: u16,
    offset: u8,
    mask: u8,
    value: u8,
) -> Result<(), CameraError> {
    if mask == 0 || offset >= 8 || ((mask as u16) << offset) > 0xFF {
        return Err(CameraError::InvalidArg);
    }
    let c_value = bus.read_reg16(slv_addr, reg)?;
    let shifted_mask = mask << offset;
    let new_value = (c_value & !shifted_mask) | ((value & mask) << offset);
    if new_value == c_value {
        return Ok(());
    }
    bus.write_reg16(slv_addr, reg, new_value)
}

/// Unified hardware-agnostic sensor driver trait replacing C `sensor_t`
/// function pointers.
///
/// Required core lifecycle methods (`model`, `id`, `status`, `status_mut`,
/// `reset`, `set_pixformat`, `set_framesize`) must be implemented by every
/// driver. Optional sensor-specific controls default to returning
/// `Err(CameraError::NotSupported)`.
#[allow(clippy::too_many_arguments)]
pub trait CameraSensor<B: SccbBus> {
    /// Returns the [`CameraModel`] enum discriminant for this sensor.
    fn model(&self) -> CameraModel;

    /// Returns a shared reference to the sensor's [`SensorId`].
    fn id(&self) -> &SensorId;

    /// Returns a shared reference to the sensor's current [`CameraStatus`].
    fn status(&self) -> &CameraStatus;

    /// Returns a mutable reference to the sensor's current [`CameraStatus`].
    fn status_mut(&mut self) -> &mut CameraStatus;

    /// Resets the sensor hardware and applies initial register configuration
    /// (`sensor_t::reset`).
    fn reset(&mut self, bus: &mut B) -> Result<(), CameraError>;

    /// Reads current sensor registers into [`CameraStatus`]
    /// (`sensor_t::init_status`).
    fn init_status(&mut self, _bus: &mut B) -> Result<(), CameraError> {
        Ok(())
    }

    /// Configures the sensor output pixel format (`sensor_t::set_pixformat`).
    fn set_pixformat(&mut self, bus: &mut B, pixformat: PixelFormat) -> Result<(), CameraError>;

    /// Configures the sensor output frame resolution (`sensor_t::set_framesize`).
    fn set_framesize(&mut self, bus: &mut B, framesize: FrameSize) -> Result<(), CameraError>;

    /// Sets image contrast level (`sensor_t::set_contrast`).
    fn set_contrast(&mut self, _bus: &mut B, _level: i32) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Sets image brightness level (`sensor_t::set_brightness`).
    fn set_brightness(&mut self, _bus: &mut B, _level: i32) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Sets color saturation level (`sensor_t::set_saturation`).
    fn set_saturation(&mut self, _bus: &mut B, _level: i32) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Sets edge sharpness level (`sensor_t::set_sharpness`).
    fn set_sharpness(&mut self, _bus: &mut B, _level: i32) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Sets denoise strength (`sensor_t::set_denoise`).
    fn set_denoise(&mut self, _bus: &mut B, _level: i32) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Sets AGC gain ceiling (`sensor_t::set_gainceiling`).
    fn set_gainceiling(
        &mut self,
        _bus: &mut B,
        _gainceiling: GainCeiling,
    ) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Sets JPEG compression quality (`0..=63`, lower is higher quality;
    /// `sensor_t::set_quality`).
    fn set_quality(&mut self, _bus: &mut B, _quality: i32) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Enables or disables the internal test colorbar pattern
    /// (`sensor_t::set_colorbar`).
    fn set_colorbar(&mut self, _bus: &mut B, _enable: bool) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Enables or disables automatic white balance (`sensor_t::set_whitebal`).
    fn set_whitebal(&mut self, _bus: &mut B, _enable: bool) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Enables or disables automatic gain control (`sensor_t::set_gain_ctrl`).
    fn set_gain_ctrl(&mut self, _bus: &mut B, _enable: bool) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Enables or disables automatic exposure control
    /// (`sensor_t::set_exposure_ctrl`).
    fn set_exposure_ctrl(&mut self, _bus: &mut B, _enable: bool) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Enables or disables horizontal image mirror (`sensor_t::set_hmirror`).
    fn set_hmirror(&mut self, _bus: &mut B, _enable: bool) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Enables or disables vertical image flip (`sensor_t::set_vflip`).
    fn set_vflip(&mut self, _bus: &mut B, _enable: bool) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Enables or disables DSP night-mode / AEC2 (`sensor_t::set_aec2`).
    fn set_aec2(&mut self, _bus: &mut B, _enable: bool) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Enables or disables manual/advanced AWB gain (`sensor_t::set_awb_gain`).
    fn set_awb_gain(&mut self, _bus: &mut B, _enable: bool) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Sets manual AGC gain (`sensor_t::set_agc_gain`).
    fn set_agc_gain(&mut self, _bus: &mut B, _gain: i32) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Sets manual AEC exposure value (`sensor_t::set_aec_value`).
    fn set_aec_value(&mut self, _bus: &mut B, _gain: i32) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Sets special color effect mode (`sensor_t::set_special_effect`).
    fn set_special_effect(&mut self, _bus: &mut B, _effect: i32) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Sets white balance preset mode (`sensor_t::set_wb_mode`).
    fn set_wb_mode(&mut self, _bus: &mut B, _mode: i32) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Sets auto-exposure target level (`sensor_t::set_ae_level`).
    fn set_ae_level(&mut self, _bus: &mut B, _level: i32) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Enables or disables downsize/DCW (`sensor_t::set_dcw`).
    fn set_dcw(&mut self, _bus: &mut B, _enable: bool) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Enables or disables black pixel cancellation (`sensor_t::set_bpc`).
    fn set_bpc(&mut self, _bus: &mut B, _enable: bool) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Enables or disables white pixel cancellation (`sensor_t::set_wpc`).
    fn set_wpc(&mut self, _bus: &mut B, _enable: bool) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Enables or disables raw gamma correction (`sensor_t::set_raw_gma`).
    fn set_raw_gma(&mut self, _bus: &mut B, _enable: bool) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Enables or disables lens shading correction (`sensor_t::set_lenc`).
    fn set_lenc(&mut self, _bus: &mut B, _enable: bool) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Reads a sensor register with mask (`sensor_t::get_reg`).
    fn get_reg(&mut self, _bus: &mut B, _reg: i32, _mask: i32) -> Result<i32, CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Writes a sensor register with mask (`sensor_t::set_reg`).
    fn set_reg(
        &mut self,
        _bus: &mut B,
        _reg: i32,
        _mask: i32,
        _value: i32,
    ) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Configures raw sensor window and scaling (`sensor_t::set_res_raw`).
    fn set_res_raw(
        &mut self,
        _bus: &mut B,
        _start_x: i32,
        _start_y: i32,
        _end_x: i32,
        _end_y: i32,
        _offset_x: i32,
        _offset_y: i32,
        _total_x: i32,
        _total_y: i32,
        _output_x: i32,
        _output_y: i32,
        _scale: bool,
        _binning: bool,
    ) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Configures sensor internal PLL dividers (`sensor_t::set_pll`).
    fn set_pll(
        &mut self,
        _bus: &mut B,
        _bypass: i32,
        _mul: i32,
        _sys: i32,
        _root: i32,
        _pre: i32,
        _seld5: i32,
        _pclken: i32,
        _pclk: i32,
    ) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Records the external clock frequency the host is driving into XCLK,
    /// in MHz (`sensor_t::set_xclk`).
    ///
    /// SENS-13: this is the one setter that legitimately does not reach the
    /// bus. XCLK is generated by the host SoC, not by the sensor, so a driver
    /// that implements this only stores the value for its own timing
    /// arithmetic — PLL and framesize code reads it back. Calling it does
    /// **not** change the clock; the caller must program the real clock
    /// source (on ESP32, LEDC or the APLL) itself and then tell the driver
    /// what it chose.
    ///
    /// Drivers that do not need the value leave this returning
    /// [`CameraError::NotSupported`].
    fn set_xclk(&mut self, _bus: &mut B, _timer: i32, _xclk: i32) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Reports whether this sensor supports autofocus (`sensor_t::af_is_supported`).
    fn af_is_supported(&self) -> bool {
        false
    }

    /// Initializes the sensor autofocus engine (`sensor_t::af_init`).
    fn af_init(
        &mut self,
        _bus: &mut B,
        _config: &esp32_cam_types::AfConfig,
    ) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Sets autofocus mode (`sensor_t::af_set_mode`).
    fn af_set_mode(
        &mut self,
        _bus: &mut B,
        _mode: esp32_cam_types::AfMode,
    ) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Triggers single-shot autofocus (`sensor_t::af_trigger`).
    fn af_trigger(&mut self, _bus: &mut B) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Reads current autofocus status (`sensor_t::af_get_status`).
    fn af_get_status(&mut self, _bus: &mut B) -> Result<esp32_cam_types::AfStatus, CameraError> {
        Err(CameraError::NotSupported)
    }

    /// Sets manual lens focus position (`sensor_t::af_set_manual_position`).
    fn af_set_manual_position(&mut self, _bus: &mut B, _position: u16) -> Result<(), CameraError> {
        Err(CameraError::NotSupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use esp32_cam_sccb::MockSccbBus;
    use esp32_cam_types::{CameraPid, CameraSccbAddr};

    struct DummySensor {
        id: SensorId,
        status: CameraStatus,
    }

    impl<B: SccbBus> CameraSensor<B> for DummySensor {
        fn model(&self) -> CameraModel {
            CameraModel::Ov2640
        }

        fn id(&self) -> &SensorId {
            &self.id
        }

        fn status(&self) -> &CameraStatus {
            &self.status
        }

        fn status_mut(&mut self) -> &mut CameraStatus {
            &mut self.status
        }

        fn reset(&mut self, bus: &mut B) -> Result<(), CameraError> {
            write_regs8(bus, CameraSccbAddr::OV2640, &[Reg8::new(0x12, 0x80)])
        }

        fn set_pixformat(
            &mut self,
            _bus: &mut B,
            _pixformat: PixelFormat,
        ) -> Result<(), CameraError> {
            Ok(())
        }

        fn set_framesize(&mut self, _bus: &mut B, framesize: FrameSize) -> Result<(), CameraError> {
            self.status.framesize = framesize;
            Ok(())
        }
    }

    fn run_sensor_checks<B: SccbBus, S: CameraSensor<B>>(sensor: &mut S, bus: &mut B) {
        assert_eq!(sensor.model(), CameraModel::Ov2640);
        assert_eq!(sensor.id().pid, 0x26);
        assert_eq!(sensor.reset(bus), Ok(()));
        assert_eq!(sensor.init_status(bus), Ok(()));
        assert_eq!(sensor.set_pixformat(bus, PixelFormat::Jpeg), Ok(()));
        assert_eq!(sensor.set_framesize(bus, FrameSize::Hd), Ok(()));
        assert_eq!(sensor.status().framesize, FrameSize::Hd);
        sensor.status_mut().quality = 10;
        assert_eq!(sensor.status().quality, 10);
        assert_eq!(sensor.set_sharpness(bus, 1), Err(CameraError::NotSupported));
    }

    #[test]
    fn test_camera_sensor_trait_defaults() {
        let mut bus: MockSccbBus<32> = MockSccbBus::new();
        let mut sensor = DummySensor {
            id: SensorId {
                midh: 0x7F,
                midl: 0xA2,
                pid: CameraPid::OV2640.as_u16(),
                ver: 0x01,
            },
            status: CameraStatus::default(),
        };

        run_sensor_checks(&mut sensor, &mut bus);
        assert_eq!(bus.reg8(CameraSccbAddr::OV2640, 0x12), 0x80);
    }

    #[test]
    fn test_set_reg_bits_offset_bounds() {
        let mut bus: MockSccbBus<32> = MockSccbBus::new();
        assert_eq!(
            set_reg_bits8(&mut bus, 0x30, 0x10, 8, 0x01, 0x01),
            Err(CameraError::InvalidArg)
        );
        assert_eq!(
            set_reg_bits16(&mut bus, 0x3C, 0x3000, 8, 0x01, 0x01),
            Err(CameraError::InvalidArg)
        );
    }

    #[test]
    fn test_set_reg_bits8_mask_overflow_rejection() {
        let mut bus: MockSccbBus<32> = MockSccbBus::new();
        // offset 1 with mask 0x80 => (0x80 << 1) = 0x100 > 0xFF, must reject
        assert_eq!(
            set_reg_bits8(&mut bus, 0x30, 0x10, 1, 0x80, 0x80),
            Err(CameraError::InvalidArg)
        );
        // offset 7 with mask 0x02 => (0x02 << 7) = 0x100 > 0xFF, must reject
        assert_eq!(
            set_reg_bits8(&mut bus, 0x30, 0x10, 7, 0x02, 0x02),
            Err(CameraError::InvalidArg)
        );
        // no-op write check when new_value == c_value
        bus.preset_reg8(0x30, 0x10, 0b1010_1010);
        assert_eq!(set_reg_bits8(&mut bus, 0x30, 0x10, 1, 0x07, 0b101), Ok(()));
    }
}
