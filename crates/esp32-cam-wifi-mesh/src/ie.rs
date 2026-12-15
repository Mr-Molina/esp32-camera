//! Espressif Mesh Vendor IE (`OUI 18:FE:34`) encoding and decoding.

use crate::error::ensure;
use crate::error::MeshError;
use crate::topology::MAX_MESH_LAYER;

/// IEEE 802.11 Vendor Specific Information Element ID.
pub const MESH_IE_ELEMENT_ID: u8 = 0xDD;

/// Espressif Systems OUI (`18:FE:34`).
pub const MESH_OUI: [u8; 3] = [0x18, 0xFE, 0x34];

/// Espressif Mesh IE type identifier.
pub const MESH_IE_TYPE: u8 = 0x05;

/// Total wire length of an encoded Espressif Mesh Vendor IE in bytes.
pub const MESH_IE_LEN: usize = 26;

/// Wire payload length field stored at byte index 1 (`MESH_IE_LEN - 2`).
const MESH_IE_PAYLOAD_LEN: u8 = 24;

/// Current Espressif Mesh IE protocol version.
const MESH_IE_VERSION: u8 = 1;

/// Flag bit indicating the advertising node is the mesh root.
const FLAG_IS_ROOT: u8 = 0x01;

/// Flag bit indicating the advertising node has an active upstream router link.
const FLAG_ROUTER_CONNECTED: u8 = 0x02;

/// Parsed Espressif Mesh Vendor Information Element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeshIe {
    /// Protocol version.
    pub version: u8,
    /// True if the advertising node is the mesh root.
    pub is_root: bool,
    /// True if the root has an active upstream router connection.
    pub router_connected: bool,
    /// Current tree layer (`1` for root, `2..=max_layer` for descendants).
    pub layer: u8,
    /// Maximum allowed tree depth (`1..=25`).
    pub max_layer: u8,
    /// Number of currently associated child stations.
    pub assoc_ap_count: u8,
    /// Maximum child stations supported by this node.
    pub capacity: u8,
    /// 6-byte Mesh network identifier.
    pub mesh_id: [u8; 6],
    /// MAC address of the current tree root.
    pub root_addr: [u8; 6],
    /// Root's RSSI to the upstream router in dBm (`-127..=0`).
    pub root_rssi: i8,
}

impl MeshIe {
    /// Validates all field invariants of this `MeshIe`.
    ///
    /// # Errors
    /// Returns `MeshError` if version, layer, capacity, or RSSI is invalid.
    pub fn validate(&self) -> Result<(), MeshError> {
        ensure(self.version == MESH_IE_VERSION, MeshError::InvalidVendorIe)?;
        ensure(
            self.max_layer >= 1 && self.max_layer <= MAX_MESH_LAYER,
            MeshError::InvalidLayer,
        )?;
        ensure(
            self.layer >= 1 && self.layer <= self.max_layer,
            MeshError::InvalidLayer,
        )?;
        ensure(self.is_root == (self.layer == 1), MeshError::InvalidLayer)?;
        ensure(
            self.assoc_ap_count <= self.capacity,
            MeshError::InvalidCapacity,
        )?;
        ensure(
            self.root_rssi >= -127 && self.root_rssi <= 0,
            MeshError::InvalidRssi,
        )?;
        Ok(())
    }

    /// Encodes this `MeshIe` into `out`, returning `MESH_IE_LEN` bytes written.
    ///
    /// # Errors
    /// Returns `MeshError` if `out` is too small or fields fail validation.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, MeshError> {
        ensure(out.len() >= MESH_IE_LEN, MeshError::BufferTooSmall)?;
        self.validate()?;

        let mut flags: u8 = 0;
        if self.is_root {
            flags |= FLAG_IS_ROOT;
        }
        if self.router_connected {
            flags |= FLAG_ROUTER_CONNECTED;
        }

        out[0] = MESH_IE_ELEMENT_ID;
        out[1] = MESH_IE_PAYLOAD_LEN;
        out[2..5].copy_from_slice(&MESH_OUI);
        out[5] = MESH_IE_TYPE;
        out[6] = self.version;
        out[7] = flags;
        out[8] = self.layer;
        out[9] = self.max_layer;
        out[10] = self.assoc_ap_count;
        out[11] = self.capacity;
        out[12..18].copy_from_slice(&self.mesh_id);
        out[18..24].copy_from_slice(&self.root_addr);
        out[24] = self.root_rssi.cast_unsigned();
        out[25] = 0;

        Ok(MESH_IE_LEN)
    }

    /// Decodes an Espressif Mesh Vendor IE from `buf`.
    ///
    /// # Errors
    /// Returns `MeshError` if `buf` is malformed or fails field validation.
    pub fn decode(buf: &[u8]) -> Result<Self, MeshError> {
        ensure(buf.len() >= MESH_IE_LEN, MeshError::InvalidLength)?;
        ensure(buf[0] == MESH_IE_ELEMENT_ID, MeshError::InvalidVendorIe)?;
        ensure(buf[1] == MESH_IE_PAYLOAD_LEN, MeshError::InvalidLength)?;
        ensure(buf[2..5] == MESH_OUI, MeshError::InvalidVendorIe)?;
        ensure(buf[5] == MESH_IE_TYPE, MeshError::InvalidVendorIe)?;

        let mut mesh_id = [0u8; 6];
        mesh_id.copy_from_slice(&buf[12..18]);
        let mut root_addr = [0u8; 6];
        root_addr.copy_from_slice(&buf[18..24]);

        let flags = buf[7];
        let ie = Self {
            version: buf[6],
            is_root: (flags & FLAG_IS_ROOT) != 0,
            router_connected: (flags & FLAG_ROUTER_CONNECTED) != 0,
            layer: buf[8],
            max_layer: buf[9],
            assoc_ap_count: buf[10],
            capacity: buf[11],
            mesh_id,
            root_addr,
            root_rssi: buf[24].cast_signed(),
        };
        ie.validate()?;
        Ok(ie)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mesh_ie_validate_enforces_is_root_layer_consistency() {
        let base = MeshIe {
            version: MESH_IE_VERSION,
            is_root: true,
            router_connected: true,
            layer: 1,
            max_layer: 6,
            assoc_ap_count: 0,
            capacity: 4,
            mesh_id: [1; 6],
            root_addr: [2; 6],
            root_rssi: -50,
        };
        assert!(base.validate().is_ok());

        let root_wrong_layer = MeshIe { layer: 2, ..base };
        assert_eq!(root_wrong_layer.validate(), Err(MeshError::InvalidLayer));

        let non_root_layer_one = MeshIe {
            is_root: false,
            layer: 1,
            ..base
        };
        assert_eq!(non_root_layer_one.validate(), Err(MeshError::InvalidLayer));
    }
}
