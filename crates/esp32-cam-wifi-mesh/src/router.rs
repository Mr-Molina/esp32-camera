//! Mesh frame (`P2P`, `ToDS`, `FromDS`) and tree forwarding logic.

use crate::error::ensure;
use crate::error::MeshError;
use crate::topology::MeshRole;
use crate::topology::MeshTopology;
use crate::topology::NodeState;

/// Maximum payload size carried by a `MeshFrame` in bytes.
pub const MAX_MESH_PAYLOAD: usize = 1500;

/// Wire header length of an encoded `MeshFrameHeader` in bytes.
pub const MESH_FRAME_HDR_LEN: usize = 28;

/// Mesh frame forwarding direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeshDirection {
    /// Peer-to-peer frame routed within the mesh tree.
    P2P,
    /// Upstream frame destined for the external distribution system (via root).
    ToDS,
    /// Downstream frame originating from the external distribution system.
    FromDS,
}

impl MeshDirection {
    fn from_u8(val: u8) -> Result<Self, MeshError> {
        ensure(val <= 2, MeshError::InvalidDirection)?;
        ensure(val != 0xFF, MeshError::InvalidDirection)?;
        match val {
            0 => Ok(Self::P2P),
            1 => Ok(Self::ToDS),
            2 => Ok(Self::FromDS),
            _ => Err(MeshError::InvalidDirection),
        }
    }

    const fn as_u8(self) -> u8 {
        match self {
            Self::P2P => 0,
            Self::ToDS => 1,
            Self::FromDS => 2,
        }
    }
}

/// Fixed-size mesh frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeshFrameHeader {
    /// Forwarding direction (`P2P`, `ToDS`, `FromDS`).
    pub direction: MeshDirection,
    /// Immediate link-layer source MAC address.
    pub src_mac: [u8; 6],
    /// Immediate link-layer destination MAC address.
    pub dst_mac: [u8; 6],
    /// Original mesh source MAC address.
    pub mesh_src: [u8; 6],
    /// Final mesh or external destination MAC address.
    pub mesh_dst: [u8; 6],
    /// Remaining hop count (`> 0` for valid forwarding).
    pub ttl: u8,
    /// Sequence number for duplicate/order tracking.
    pub seq: u16,
}

impl MeshFrameHeader {
    /// Encodes the header into `out`, returning `MESH_FRAME_HDR_LEN`.
    ///
    /// # Errors
    /// Returns `MeshError` if `out` is too small or `ttl` is zero.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, MeshError> {
        ensure(out.len() >= MESH_FRAME_HDR_LEN, MeshError::BufferTooSmall)?;
        ensure(self.ttl > 0, MeshError::TtlExpired)?;

        out[0] = self.direction.as_u8();
        out[1] = self.ttl;
        out[2..4].copy_from_slice(&self.seq.to_be_bytes());
        out[4..10].copy_from_slice(&self.src_mac);
        out[10..16].copy_from_slice(&self.dst_mac);
        out[16..22].copy_from_slice(&self.mesh_src);
        out[22..28].copy_from_slice(&self.mesh_dst);
        Ok(MESH_FRAME_HDR_LEN)
    }

    /// Decodes a `MeshFrameHeader` from `buf`.
    ///
    /// # Errors
    /// Returns `MeshError` if `buf` is short, direction is bad, or `ttl` is zero.
    pub fn decode(buf: &[u8]) -> Result<Self, MeshError> {
        ensure(buf.len() >= MESH_FRAME_HDR_LEN, MeshError::InvalidLength)?;
        let direction = MeshDirection::from_u8(buf[0])?;
        let ttl = buf[1];
        ensure(ttl > 0, MeshError::TtlExpired)?;

        let seq = u16::from_be_bytes([buf[2], buf[3]]);
        let mut src_mac = [0u8; 6];
        let mut dst_mac = [0u8; 6];
        let mut mesh_src = [0u8; 6];
        let mut mesh_dst = [0u8; 6];
        src_mac.copy_from_slice(&buf[4..10]);
        dst_mac.copy_from_slice(&buf[10..16]);
        mesh_src.copy_from_slice(&buf[16..22]);
        mesh_dst.copy_from_slice(&buf[22..28]);

        Ok(Self {
            direction,
            src_mac,
            dst_mac,
            mesh_src,
            mesh_dst,
            ttl,
            seq,
        })
    }
}

/// Fixed-capacity `no_std` mesh data frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeshFrame {
    /// Frame routing header.
    pub header: MeshFrameHeader,
    payload: [u8; MAX_MESH_PAYLOAD],
    payload_len: usize,
}

impl MeshFrame {
    /// Creates a new `MeshFrame` by copying `data` into the fixed payload buffer.
    ///
    /// # Errors
    /// Returns `MeshError` if `data` exceeds `MAX_MESH_PAYLOAD` or `ttl` is zero.
    pub fn new(header: MeshFrameHeader, data: &[u8]) -> Result<Self, MeshError> {
        ensure(data.len() <= MAX_MESH_PAYLOAD, MeshError::PayloadTooLarge)?;
        ensure(header.ttl > 0, MeshError::TtlExpired)?;

        let mut payload = [0u8; MAX_MESH_PAYLOAD];
        payload[..data.len()].copy_from_slice(data);
        Ok(Self {
            header,
            payload,
            payload_len: data.len(),
        })
    }

    /// Returns the valid payload slice.
    ///
    /// # Errors
    /// Returns `MeshError` if stored length or TTL invariants are violated.
    pub fn payload(&self) -> Result<&[u8], MeshError> {
        ensure(
            self.payload_len <= MAX_MESH_PAYLOAD,
            MeshError::PayloadTooLarge,
        )?;
        ensure(self.header.ttl > 0, MeshError::TtlExpired)?;
        Ok(&self.payload[..self.payload_len])
    }
}

/// Reason a frame was dropped instead of forwarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// No route to destination in descendant table or parent link.
    NoRoute,
    /// Node is disconnected from the mesh tree.
    NotConnected,
    /// Frame TTL reached zero.
    TtlExpired,
}

/// Forwarding decision produced by `MeshRouter::route_frame`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteAction {
    /// Deliver payload to this node's local network stack.
    DeliverLocal,
    /// Forward frame upstream to the attached parent MAC.
    ForwardToParent {
        /// Next-hop parent BSSID.
        next_hop: [u8; 6],
    },
    /// Forward frame downstream to a child station MAC.
    ForwardToChild {
        /// Next-hop child STA MAC.
        next_hop: [u8; 6],
    },
    /// Root node bridges frame to the external router / DS.
    ForwardToExternalDs,
    /// Drop frame with the given reason.
    Drop(DropReason),
}

/// Stateless mesh frame router operating over a `MeshTopology`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MeshRouter;

impl MeshRouter {
    /// Creates a new `MeshRouter`.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Computes the forwarding action and updates link hops and TTL.
    ///
    /// # Errors
    /// Returns `MeshError` if payload length or routing table lookup fails.
    pub fn route_frame(
        &self,
        topology: &MeshTopology,
        frame: &mut MeshFrame,
    ) -> Result<RouteAction, MeshError> {
        ensure(
            frame.payload_len <= MAX_MESH_PAYLOAD,
            MeshError::PayloadTooLarge,
        )?;
        if topology.state() != NodeState::Connected {
            return Ok(RouteAction::Drop(DropReason::NotConnected));
        }
        if frame.header.ttl == 0 {
            return Ok(RouteAction::Drop(DropReason::TtlExpired));
        }

        ensure(frame.header.ttl >= 1, MeshError::TtlExpired)?;
        match frame.header.direction {
            MeshDirection::P2P => Self::route_p2p(topology, frame),
            MeshDirection::ToDS => Self::route_to_ds(topology, frame),
            MeshDirection::FromDS => Self::route_from_ds(topology, frame),
        }
    }

    fn route_p2p(topology: &MeshTopology, frame: &mut MeshFrame) -> Result<RouteAction, MeshError> {
        ensure(
            frame.header.direction == MeshDirection::P2P,
            MeshError::InvalidDirection,
        )?;
        ensure(frame.header.ttl >= 1, MeshError::TtlExpired)?;

        let self_mac = topology.self_mac();
        if frame.header.mesh_dst == self_mac {
            return Ok(RouteAction::DeliverLocal);
        }

        if let Some(child_hop) = topology.lookup_next_hop(frame.header.mesh_dst)? {
            if frame.header.ttl <= 1 {
                return Ok(RouteAction::Drop(DropReason::TtlExpired));
            }
            if frame.header.src_mac == child_hop {
                return Ok(RouteAction::Drop(DropReason::NoRoute));
            }
            frame.header.ttl -= 1;
            frame.header.src_mac = self_mac;
            frame.header.dst_mac = child_hop;
            return Ok(RouteAction::ForwardToChild {
                next_hop: child_hop,
            });
        }

        if let Some(parent_hop) = topology.parent_mac() {
            if frame.header.ttl <= 1 {
                return Ok(RouteAction::Drop(DropReason::TtlExpired));
            }
            if frame.header.src_mac == parent_hop {
                return Ok(RouteAction::Drop(DropReason::NoRoute));
            }
            frame.header.ttl -= 1;
            frame.header.src_mac = self_mac;
            frame.header.dst_mac = parent_hop;
            return Ok(RouteAction::ForwardToParent {
                next_hop: parent_hop,
            });
        }

        Ok(RouteAction::Drop(DropReason::NoRoute))
    }

    fn route_to_ds(
        topology: &MeshTopology,
        frame: &mut MeshFrame,
    ) -> Result<RouteAction, MeshError> {
        ensure(
            frame.header.direction == MeshDirection::ToDS,
            MeshError::InvalidDirection,
        )?;
        ensure(frame.header.ttl >= 1, MeshError::TtlExpired)?;

        if topology.role() == MeshRole::Root {
            return Ok(RouteAction::ForwardToExternalDs);
        }

        if let Some(parent_hop) = topology.parent_mac() {
            if frame.header.ttl <= 1 {
                return Ok(RouteAction::Drop(DropReason::TtlExpired));
            }
            frame.header.ttl -= 1;
            frame.header.src_mac = topology.self_mac();
            frame.header.dst_mac = parent_hop;
            return Ok(RouteAction::ForwardToParent {
                next_hop: parent_hop,
            });
        }

        Ok(RouteAction::Drop(DropReason::NoRoute))
    }

    fn route_from_ds(
        topology: &MeshTopology,
        frame: &mut MeshFrame,
    ) -> Result<RouteAction, MeshError> {
        ensure(
            frame.header.direction == MeshDirection::FromDS,
            MeshError::InvalidDirection,
        )?;
        ensure(frame.header.ttl >= 1, MeshError::TtlExpired)?;

        let self_mac = topology.self_mac();
        if frame.header.mesh_dst == self_mac {
            return Ok(RouteAction::DeliverLocal);
        }

        if let Some(child_hop) = topology.lookup_next_hop(frame.header.mesh_dst)? {
            if frame.header.ttl <= 1 {
                return Ok(RouteAction::Drop(DropReason::TtlExpired));
            }
            frame.header.ttl -= 1;
            frame.header.src_mac = self_mac;
            frame.header.dst_mac = child_hop;
            return Ok(RouteAction::ForwardToChild {
                next_hop: child_hop,
            });
        }

        Ok(RouteAction::Drop(DropReason::NoRoute))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::NeighborCandidate;

    #[test]
    fn ttl_one_drops_instead_of_producing_unencodable_frame() {
        let root_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let node_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
        let child_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];
        let mesh_id = [0x11; 6];

        let mut topo = MeshTopology::new(node_mac, mesh_id, 6, 4).expect("valid topology");
        topo.upsert_neighbor(NeighborCandidate {
            bssid: root_mac,
            mesh_id,
            layer: 1,
            max_layer: 6,
            rssi: -45,
            router_rssi: -50,
            root_addr: root_mac,
            assoc_ap_count: 0,
            capacity: 4,
        })
        .expect("neighbor");
        let _ = topo.elect_root_or_attach().expect("attach");
        topo.add_descendant(child_mac, child_mac)
            .expect("descendant");

        let router = MeshRouter::new();
        for (direction, mesh_dst) in [
            (MeshDirection::P2P, child_mac),
            (MeshDirection::P2P, root_mac),
            (MeshDirection::ToDS, root_mac),
            (MeshDirection::FromDS, child_mac),
        ] {
            let hdr = MeshFrameHeader {
                direction,
                src_mac: root_mac,
                dst_mac: node_mac,
                mesh_src: root_mac,
                mesh_dst,
                ttl: 1,
                seq: 1,
            };
            let mut frame = MeshFrame::new(hdr, b"hi").expect("frame");
            let action = router.route_frame(&topo, &mut frame).expect("route");
            assert_eq!(action, RouteAction::Drop(DropReason::TtlExpired));
            assert_eq!(frame.header.ttl, 1);
            let mut encoded = [0u8; MESH_FRAME_HDR_LEN];
            assert!(frame.header.encode(&mut encoded).is_ok());
            assert_eq!(frame.payload().expect("payload"), b"hi");
        }
    }
}
