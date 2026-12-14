//! Error types and safety-critical assertion helpers for `esp32-cam-wifi-mesh`.

/// Errors returned by `esp32-cam-wifi-mesh` operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeshError {
    /// Output buffer is smaller than the required wire length.
    BufferTooSmall,
    /// Input slice length does not match expected IE or header size.
    InvalidLength,
    /// Vendor IE element ID, OUI, or type did not match Mesh IE.
    InvalidVendorIe,
    /// Mesh layer exceeds `MAX_MESH_LAYER` (25) or `max_layer`.
    InvalidLayer,
    /// Mesh capacity or association count is invalid.
    InvalidCapacity,
    /// RSSI value is outside the valid 802.11 range (`-127..=0` dBm).
    InvalidRssi,
    /// MAC address is zero or multicast when a unicast node address is required.
    InvalidMacAddress,
    /// Neighbor candidate table is full (`MAX_NEIGHBORS`).
    NeighborTableFull,
    /// Descendant routing table is full (`MAX_DESCENDANTS`).
    DescendantTableFull,
    /// Candidate parent would form a routing loop.
    LoopDetected,
    /// No valid parent candidate is available for attachment or repair.
    NoParentAvailable,
    /// Node is not currently connected to a parent or root.
    NotConnected,
    /// Frame direction byte is invalid.
    InvalidDirection,
    /// Frame payload exceeds `MAX_MESH_PAYLOAD`.
    PayloadTooLarge,
    /// Frame TTL reached zero and cannot be forwarded.
    TtlExpired,
}

/// Returns `Ok(())` when `condition` is true, or `Err(error)` otherwise.
pub(crate) fn ensure(condition: bool, error: MeshError) -> Result<(), MeshError> {
    if condition {
        Ok(())
    } else {
        Err(error)
    }
}
