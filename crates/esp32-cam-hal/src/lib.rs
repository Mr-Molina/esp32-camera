//! Safe `#![no_std]` type-state camera HAL, board pinout profiles, and RAII
//! [`FramePool`].

#![no_std]
#![forbid(unsafe_code)]

pub use esp32_cam_ll::{CameraLlBackend, SocCameraBackend};
pub use esp32_cam_types::{
    CameraConvMode, CameraError, CameraFbLocation, CameraGrabMode, CameraModel, CameraPid,
    CameraStatus, FbLocation, FrameSize, GrabMode, PixelFormat,
};

pub mod board_pins;
pub mod driver;
// DEVIATION R8-8: alloc / target_arch feature gating isolates heap and Xtensa hardware code paths. Approved by user on 2026-12-13.
#[cfg(feature = "alloc")]
pub mod dynamic_pool;
pub mod frame_pool;
pub mod settings_store;

pub use board_pins::{
    AiThinkerPins, BoardPins, CameraPins, Esp32S3GoouuuPins, Esp32S3WroomPins, Esp32S3XiaoPins,
    EspEyePins, TargetChip, WroverKitPins,
};
pub use driver::{
    eoi_probe_window, verify_jpeg_eoi, verify_jpeg_soi, ActiveState, AfConfig, AfMode, AfStatus,
    CameraAutofocus, CameraConfig, CameraDriver, HalCameraSensor, HalOv2640Sensor, Initialized,
    MonotonicClock, Streaming, Uninitialized, CAM_SOI_PROBE_BYTES, JPEG_EOI_MARKER,
    JPEG_SOI_MARKER,
};
// DEVIATION R8-8: alloc / target_arch feature gating isolates heap and Xtensa hardware code paths. Approved by user on 2026-12-13.
#[cfg(feature = "alloc")]
pub use dynamic_pool::{
    DynamicFramePool, FrameAllocator, GlobalFrameAllocator, DYNAMIC_FRAME_ALIGN, MAX_DYNAMIC_SLOTS,
    MAX_DYNAMIC_SLOT_BYTES,
};
pub use frame_pool::{
    AlignedBuf, FrameGuard, FrameMetadata, FramePool, MAX_GDMA_RESETS, SLOT_FREE, SLOT_LEASED,
    SLOT_READY,
};
pub use settings_store::{
    CameraSettingsStore, InMemorySettingsStore, SavedCameraSettings, MAX_NAMESPACE_BYTES,
    SAVED_CAMERA_SETTINGS_BYTES,
};
