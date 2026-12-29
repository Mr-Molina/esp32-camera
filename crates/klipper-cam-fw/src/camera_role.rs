//! Runtime-selectable camera operating roles (`BalancedHd`, `HighFpsStream`,
//! `TimelapseStill`) and non-blocking post-request snapshot wait state machine.

#![forbid(unsafe_code)]

use esp32_cam_types::{CameraError, FrameSize};

/// Minimum allowed JPEG quantization scale on Port 80 `/control` (`QS = 2`).
pub const MIN_JPEG_QUALITY: i32 = 2;

/// Maximum allowed JPEG quantization scale on Port 80 `/control` (`QS = 63`).
pub const MAX_JPEG_QUALITY: i32 = 63;

/// Maximum manual `OV2640` exposure row count (`0..=1200`).
pub const MAX_MANUAL_AEC_VALUE: i32 = 1200;

/// Maximum manual `OV2640` analog gain table index (`0..=30`).
pub const MAX_MANUAL_AGC_GAIN: i32 = 30;

/// Maximum `OV2640` white-balance preset mode (`0..=4`).
pub const MAX_WB_MODE: i32 = 4;

/// Maximum non-blocking wait in milliseconds for a fresh post-request frame
/// in [`CameraRole::TimelapseStill`] (`400 ms`, ~5 `UXGA` frame periods).
pub const SNAPSHOT_FRESH_WAIT_MAX_MS: u64 = 400;

/// Number of zero-copy PSRAM JPEG frame slots in `ZeroCopyFramePool`
/// (`1` Core 1 write + `1` Port 81 pin + `1` Port 80 pin + `1` latest ready).
pub const PSRAM_JPEG_POOL_SLOTS: usize = 4;

/// Byte capacity of each PSRAM JPEG frame slot in `ZeroCopyFramePool` and
/// Core 1 `I2S0` DMA (`384 KiB`, keeping `4 x 384 KiB = 1,536 KiB` identical
/// to Wave 11's `3 x 512 KiB` while cleanly fitting `1280x720` and `1600x1200`
/// hardware JPEGs).
pub const PSRAM_JPEG_SLOT_BYTES: usize = 384 * 1024;

/// Fixed non-frame PSRAM allocation budget for Port 80 and Port 81 TCP buffers
/// (`1,080 KiB`).
pub const PSRAM_NON_FRAME_FIXED_BYTES: usize = 1_080 * 1024;

/// Minimum mapped external PSRAM bytes required at boot (`2,616 KiB` across
/// `4 x 384 KiB` frame slots plus TCP buffers, leaving `>= 1,283,272 B` free
/// on `4 MiB` `ESP32-WROVER`).
pub const REQUIRED_PSRAM_BYTES: usize =
    PSRAM_JPEG_POOL_SLOTS * PSRAM_JPEG_SLOT_BYTES + PSRAM_NON_FRAME_FIXED_BYTES;

const MAX_ROLE_FORM_BYTES: usize = 32;

#[inline]
fn ensure_role(condition: bool, error: CameraError) -> Result<(), CameraError> {
    if condition {
        Ok(())
    } else {
        Err(error)
    }
}

/// Indicates whether pending sensor control updates require an extra settle
/// frame before pinning a timelapse snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ControlSyncState {
    /// Sensor registers already match `CameraControlState`.
    Clean,
    /// Pending control updates require at least two frame completions.
    Dirty,
}

/// Persistent, live-switchable operating role for a camera module.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CameraRole {
    /// Default `1280x720` (`QS = 12`) stream and zero-block cached snapshot.
    #[default]
    BalancedHd = 0,
    /// `640x480` `2x2`-bin `SVGA` (`QS = 14`) high-FPS live stream (`18-24 FPS`).
    HighFpsStream = 1,
    /// `1600x1200` (`QS = 3`) layer-change still camera with Port 81 disabled.
    TimelapseStill = 2,
}

impl CameraRole {
    /// Decodes a `KCFG` wire discriminant (`0..=2`) into a [`CameraRole`].
    ///
    /// # Errors
    ///
    /// Returns [`CameraError::InvalidArg`] when `val > 2`.
    pub fn from_u8(val: u8) -> Result<Self, CameraError> {
        ensure_role(val <= 2, CameraError::InvalidArg)?;
        let role = match val {
            0 => Self::BalancedHd,
            1 => Self::HighFpsStream,
            _ => Self::TimelapseStill,
        };
        ensure_role(role.as_u8() == val, CameraError::InvalidState)?;
        Ok(role)
    }

    /// Decodes a `/control?var=role&val=<val>` integer (`0..=2`).
    ///
    /// # Errors
    ///
    /// Returns [`CameraError::InvalidArg`] when `val` lies outside `0..=2`.
    pub fn from_control_val(val: isize) -> Result<Self, CameraError> {
        ensure_role(val >= 0, CameraError::InvalidArg)?;
        ensure_role(val <= 2, CameraError::InvalidArg)?;
        let raw = u8::try_from(val).map_err(|_| CameraError::InvalidArg)?;
        let role = Self::from_u8(raw)?;
        ensure_role(isize::from(role.as_u8()) == val, CameraError::InvalidState)?;
        Ok(role)
    }

    /// Decodes a `POST /setup` `role` field (`"0".."2"` or canonical label).
    ///
    /// # Errors
    ///
    /// Returns [`CameraError::InvalidArg`] for empty, non-ASCII, control-byte,
    /// or unrecognized inputs.
    pub fn from_form_bytes(raw: &[u8]) -> Result<Self, CameraError> {
        ensure_role(!raw.is_empty(), CameraError::InvalidArg)?;
        ensure_role(raw.len() <= MAX_ROLE_FORM_BYTES, CameraError::InvalidArg)?;
        ensure_role(raw.is_ascii(), CameraError::InvalidArg)?;
        ensure_role(!raw.contains(&0), CameraError::InvalidArg)?;
        ensure_role(!raw.contains(&b' '), CameraError::InvalidArg)?;
        ensure_role(
            !raw.contains(&b'\r') && !raw.contains(&b'\n'),
            CameraError::InvalidArg,
        )?;
        let role = match raw {
            b"0" | b"balanced_hd" => Self::BalancedHd,
            b"1" | b"high_fps_stream" => Self::HighFpsStream,
            b"2" | b"timelapse_still" => Self::TimelapseStill,
            _ => return Err(CameraError::InvalidArg),
        };
        ensure_role(role.as_u8() <= 2, CameraError::InvalidState)?;
        Ok(role)
    }

    /// Decodes an optional `POST /setup` `role` parameter, treating `None` or
    /// empty `Some(b"")` as omitted (`Ok(None)`).
    ///
    /// # Errors
    ///
    /// Returns [`CameraError::InvalidArg`] if a non-empty value is invalid.
    pub fn from_optional_form_bytes(raw: Option<&[u8]>) -> Result<Option<Self>, CameraError> {
        let Some(bytes) = raw else {
            return Ok(None);
        };
        if bytes.is_empty() {
            return Ok(None);
        }
        ensure_role(bytes.len() <= MAX_ROLE_FORM_BYTES, CameraError::InvalidArg)?;
        ensure_role(bytes.is_ascii(), CameraError::InvalidArg)?;
        ensure_role(!bytes.contains(&0), CameraError::InvalidArg)?;
        ensure_role(
            !bytes.contains(&b'\r') && !bytes.contains(&b'\n'),
            CameraError::InvalidArg,
        )?;
        let parsed = Self::from_form_bytes(bytes)?;
        ensure_role(parsed.as_u8() <= 2, CameraError::InvalidState)?;
        Ok(Some(parsed))
    }

    /// Returns the `u8` wire discriminant (`0..=2`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns the canonical `snake_case` role label for JSON telemetry.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::BalancedHd => "balanced_hd",
            Self::HighFpsStream => "high_fps_stream",
            Self::TimelapseStill => "timelapse_still",
        }
    }

    /// Returns `true` when Port 81 MJPEG streaming is active in this role.
    #[must_use]
    pub const fn is_stream_enabled(self) -> bool {
        !matches!(self, Self::TimelapseStill)
    }

    /// Returns `true` when `GET /snapshot` must wait for a fresh post-request
    /// frame instead of serving the cached slot immediately.
    #[must_use]
    pub const fn requires_fresh_snapshot(self) -> bool {
        matches!(self, Self::TimelapseStill)
    }

    /// Returns the preset [`FrameSize`] loaded when switching into this role.
    #[must_use]
    pub const fn preset_framesize(self) -> FrameSize {
        match self {
            Self::BalancedHd => FrameSize::Hd,
            Self::HighFpsStream => FrameSize::Vga,
            Self::TimelapseStill => FrameSize::Uxga,
        }
    }

    /// Returns the preset `OV2640` `QS` quantization scale for this role.
    #[must_use]
    pub const fn preset_quality(self) -> i32 {
        match self {
            Self::BalancedHd => 12,
            Self::HighFpsStream => 14,
            Self::TimelapseStill => 3,
        }
    }
}

/// Validates a Port 80 `/control` JPEG `quality` value (`2..=63`).
///
/// # Errors
///
/// Returns [`CameraError::InvalidArg`] when `val` lies outside `2..=63`.
pub fn validate_jpeg_quality(val: isize) -> Result<i32, CameraError> {
    ensure_role(val >= MIN_JPEG_QUALITY as isize, CameraError::InvalidArg)?;
    ensure_role(val <= MAX_JPEG_QUALITY as isize, CameraError::InvalidArg)?;
    let out = i32::try_from(val).map_err(|_| CameraError::InvalidArg)?;
    ensure_role(
        (MIN_JPEG_QUALITY..=MAX_JPEG_QUALITY).contains(&out),
        CameraError::InvalidState,
    )?;
    Ok(out)
}

/// Validates a manual `OV2640` `aec_value` row count (`0..=1200`).
///
/// # Errors
///
/// Returns [`CameraError::InvalidArg`] when `val` lies outside `0..=1200`.
pub fn validate_manual_aec_value(val: isize) -> Result<i32, CameraError> {
    ensure_role(val >= 0, CameraError::InvalidArg)?;
    ensure_role(
        val <= MAX_MANUAL_AEC_VALUE as isize,
        CameraError::InvalidArg,
    )?;
    let raw = u16::try_from(val).map_err(|_| CameraError::InvalidArg)?;
    let out = i32::from(raw);
    ensure_role(
        (0..=MAX_MANUAL_AEC_VALUE).contains(&out),
        CameraError::InvalidState,
    )?;
    Ok(out)
}

/// Validates a manual `OV2640` `agc_gain` index (`0..=30`).
///
/// # Errors
///
/// Returns [`CameraError::InvalidArg`] when `val` lies outside `0..=30`.
pub fn validate_manual_agc_gain(val: isize) -> Result<i32, CameraError> {
    ensure_role(val >= 0, CameraError::InvalidArg)?;
    ensure_role(val <= MAX_MANUAL_AGC_GAIN as isize, CameraError::InvalidArg)?;
    let raw = u8::try_from(val).map_err(|_| CameraError::InvalidArg)?;
    let out = i32::from(raw);
    ensure_role(
        (0..=MAX_MANUAL_AGC_GAIN).contains(&out),
        CameraError::InvalidState,
    )?;
    Ok(out)
}

/// Validates an `OV2640` `wb_mode` preset (`0..=4`).
///
/// # Errors
///
/// Returns [`CameraError::InvalidArg`] when `val` lies outside `0..=4`.
pub fn validate_wb_mode(val: isize) -> Result<i32, CameraError> {
    ensure_role(val >= 0, CameraError::InvalidArg)?;
    ensure_role(val <= MAX_WB_MODE as isize, CameraError::InvalidArg)?;
    let raw = u8::try_from(val).map_err(|_| CameraError::InvalidArg)?;
    let out = i32::from(raw);
    ensure_role((0..=MAX_WB_MODE).contains(&out), CameraError::InvalidState)?;
    Ok(out)
}

/// Non-blocking Port 80 wait state for a fresh post-request timelapse frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreshSnapshotWait {
    min_frame_seq: Option<u64>,
    deadline_ms: u64,
}

impl FreshSnapshotWait {
    /// Arms a non-blocking wait starting from `current_seq` at `now_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`CameraError::InvalidArg`] if `now_ms` would overflow `u64`
    /// when adding [`SNAPSHOT_FRESH_WAIT_MAX_MS`].
    pub fn arm(current_seq: u64, sync: ControlSyncState, now_ms: u64) -> Result<Self, CameraError> {
        ensure_role(
            now_ms <= u64::MAX - SNAPSHOT_FRESH_WAIT_MAX_MS,
            CameraError::InvalidArg,
        )?;
        let step: u64 = match sync {
            ControlSyncState::Clean => 1,
            ControlSyncState::Dirty => 2,
        };
        let min_frame_seq = current_seq.checked_add(step);
        let deadline_ms = now_ms + SNAPSHOT_FRESH_WAIT_MAX_MS;
        ensure_role(deadline_ms > now_ms, CameraError::InvalidState)?;
        ensure_role(
            deadline_ms - now_ms == SNAPSHOT_FRESH_WAIT_MAX_MS,
            CameraError::InvalidState,
        )?;
        Ok(Self {
            min_frame_seq,
            deadline_ms,
        })
    }

    /// Returns `Ok(true)` once a fresh frame sequence arrives or `deadline_ms`
    /// elapses.
    ///
    /// # Errors
    ///
    /// Returns [`CameraError::InvalidState`] for an un-armed wait struct or
    /// [`CameraError::InvalidArg`] if `now_ms` regressed prior to arm time.
    pub fn is_satisfied(&self, current_seq: u64, now_ms: u64) -> Result<bool, CameraError> {
        ensure_role(
            self.deadline_ms >= SNAPSHOT_FRESH_WAIT_MAX_MS,
            CameraError::InvalidState,
        )?;
        let armed_ms = self.deadline_ms - SNAPSHOT_FRESH_WAIT_MAX_MS;
        ensure_role(now_ms >= armed_ms, CameraError::InvalidArg)?;
        if let Some(min_seq) = self.min_frame_seq {
            ensure_role(min_seq > 0, CameraError::InvalidState)?;
        }
        let seq_ready = match self.min_frame_seq {
            Some(min_seq) => current_seq >= min_seq,
            None => false,
        };
        Ok(seq_ready || now_ms >= self.deadline_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_camera_role_presets_and_wire_conversions() {
        assert_eq!(CameraRole::from_u8(0), Ok(CameraRole::BalancedHd));
        assert_eq!(CameraRole::from_u8(1), Ok(CameraRole::HighFpsStream));
        assert_eq!(CameraRole::from_u8(2), Ok(CameraRole::TimelapseStill));
        assert_eq!(CameraRole::from_u8(3), Err(CameraError::InvalidArg));
        assert_eq!(CameraRole::from_u8(u8::MAX), Err(CameraError::InvalidArg));

        assert_eq!(CameraRole::from_control_val(0), Ok(CameraRole::BalancedHd));
        assert_eq!(
            CameraRole::from_control_val(1),
            Ok(CameraRole::HighFpsStream)
        );
        assert_eq!(
            CameraRole::from_control_val(2),
            Ok(CameraRole::TimelapseStill)
        );
        assert_eq!(
            CameraRole::from_control_val(-1),
            Err(CameraError::InvalidArg)
        );
        assert_eq!(
            CameraRole::from_control_val(3),
            Err(CameraError::InvalidArg)
        );

        assert_eq!(
            CameraRole::from_form_bytes(b"0"),
            Ok(CameraRole::BalancedHd)
        );
        assert_eq!(
            CameraRole::from_form_bytes(b"balanced_hd"),
            Ok(CameraRole::BalancedHd)
        );
        assert_eq!(
            CameraRole::from_form_bytes(b"1"),
            Ok(CameraRole::HighFpsStream)
        );
        assert_eq!(
            CameraRole::from_form_bytes(b"high_fps_stream"),
            Ok(CameraRole::HighFpsStream)
        );
        assert_eq!(
            CameraRole::from_form_bytes(b"2"),
            Ok(CameraRole::TimelapseStill)
        );
        assert_eq!(
            CameraRole::from_form_bytes(b"timelapse_still"),
            Ok(CameraRole::TimelapseStill)
        );
        assert_eq!(
            CameraRole::from_form_bytes(b""),
            Err(CameraError::InvalidArg)
        );
        assert_eq!(
            CameraRole::from_form_bytes(b"bogus"),
            Err(CameraError::InvalidArg)
        );
        assert_eq!(CameraRole::from_optional_form_bytes(None), Ok(None));
        assert_eq!(CameraRole::from_optional_form_bytes(Some(b"")), Ok(None));
        assert_eq!(
            CameraRole::from_optional_form_bytes(Some(b"2")),
            Ok(Some(CameraRole::TimelapseStill))
        );

        assert_eq!(CameraRole::BalancedHd.as_u8(), 0);
        assert_eq!(CameraRole::BalancedHd.label(), "balanced_hd");
        assert_eq!(CameraRole::BalancedHd.preset_framesize(), FrameSize::Hd);
        assert_eq!(CameraRole::BalancedHd.preset_quality(), 12);
        assert!(CameraRole::BalancedHd.is_stream_enabled());
        assert!(!CameraRole::BalancedHd.requires_fresh_snapshot());

        assert_eq!(CameraRole::HighFpsStream.as_u8(), 1);
        assert_eq!(CameraRole::HighFpsStream.label(), "high_fps_stream");
        assert_eq!(CameraRole::HighFpsStream.preset_framesize(), FrameSize::Vga);
        assert_eq!(CameraRole::HighFpsStream.preset_quality(), 14);
        assert!(CameraRole::HighFpsStream.is_stream_enabled());
        assert!(!CameraRole::HighFpsStream.requires_fresh_snapshot());

        assert_eq!(CameraRole::TimelapseStill.as_u8(), 2);
        assert_eq!(CameraRole::TimelapseStill.label(), "timelapse_still");
        assert_eq!(
            CameraRole::TimelapseStill.preset_framesize(),
            FrameSize::Uxga
        );
        assert_eq!(CameraRole::TimelapseStill.preset_quality(), 3);
        assert!(!CameraRole::TimelapseStill.is_stream_enabled());
        assert!(CameraRole::TimelapseStill.requires_fresh_snapshot());

        assert_eq!(validate_jpeg_quality(1), Err(CameraError::InvalidArg));
        assert_eq!(validate_jpeg_quality(2), Ok(2));
        assert_eq!(validate_jpeg_quality(63), Ok(63));
        assert_eq!(validate_jpeg_quality(64), Err(CameraError::InvalidArg));

        assert_eq!(validate_manual_aec_value(-1), Err(CameraError::InvalidArg));
        assert_eq!(validate_manual_aec_value(0), Ok(0));
        assert_eq!(validate_manual_aec_value(1200), Ok(1200));
        assert_eq!(
            validate_manual_aec_value(1201),
            Err(CameraError::InvalidArg)
        );

        assert_eq!(validate_manual_agc_gain(-1), Err(CameraError::InvalidArg));
        assert_eq!(validate_manual_agc_gain(30), Ok(30));
        assert_eq!(validate_manual_agc_gain(31), Err(CameraError::InvalidArg));

        assert_eq!(validate_wb_mode(-1), Err(CameraError::InvalidArg));
        assert_eq!(validate_wb_mode(4), Ok(4));
        assert_eq!(validate_wb_mode(5), Err(CameraError::InvalidArg));
    }

    #[test]
    fn test_fresh_snapshot_wait_progression_dirty_settle_and_u64_max_saturation() {
        let clean = FreshSnapshotWait::arm(10, ControlSyncState::Clean, 1_000)
            .expect("arm clean wait must succeed");
        assert_eq!(clean.is_satisfied(10, 1_050), Ok(false));
        assert_eq!(clean.is_satisfied(11, 1_080), Ok(true));

        let dirty = FreshSnapshotWait::arm(10, ControlSyncState::Dirty, 1_000)
            .expect("arm dirty wait must succeed");
        assert_eq!(dirty.is_satisfied(11, 1_080), Ok(false));
        assert_eq!(dirty.is_satisfied(12, 1_160), Ok(true));

        // Sensor stall unblocks deterministically at +400 ms deadline.
        assert_eq!(dirty.is_satisfied(10, 1_399), Ok(false));
        assert_eq!(dirty.is_satisfied(10, 1_400), Ok(true));

        // Near u64::MAX must never wrap to 0 or accept the stale u64::MAX frame early.
        let near_max = FreshSnapshotWait::arm(u64::MAX, ControlSyncState::Clean, 5_000)
            .expect("arm near u64::MAX must succeed");
        assert_eq!(near_max.is_satisfied(u64::MAX, 5_100), Ok(false));
        assert_eq!(near_max.is_satisfied(u64::MAX - 1, 5_100), Ok(false));
        assert_eq!(near_max.is_satisfied(u64::MAX, 5_400), Ok(true));
    }
}
