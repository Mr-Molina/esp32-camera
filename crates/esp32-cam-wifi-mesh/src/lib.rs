#![no_std]
//! Pure-Rust `no_std` ESP-WIFI-MESH tree routing stack over AP+STA.

mod error;
mod ie;
mod router;
mod topology;

pub use error::MeshError;
pub use ie::MeshIe;
pub use ie::MESH_IE_ELEMENT_ID;
pub use ie::MESH_IE_LEN;
pub use ie::MESH_IE_TYPE;
pub use ie::MESH_OUI;
pub use router::DropReason;
pub use router::MeshDirection;
pub use router::MeshFrame;
pub use router::MeshFrameHeader;
pub use router::MeshRouter;
pub use router::RouteAction;
pub use router::MAX_MESH_PAYLOAD;
pub use router::MESH_FRAME_HDR_LEN;
pub use topology::MeshRole;
pub use topology::MeshTopology;
pub use topology::NeighborCandidate;
pub use topology::NodeState;
pub use topology::MAX_DESCENDANTS;
pub use topology::MAX_MESH_LAYER;
pub use topology::MAX_NEIGHBORS;
