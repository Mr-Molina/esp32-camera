//! Mesh tree topology, root election, loop avoidance, and self-healing.

use crate::error::ensure;
use crate::error::MeshError;
use crate::ie::MeshIe;

/// Maximum allowed ESP-WIFI-MESH tree depth.
pub const MAX_MESH_LAYER: u8 = 25;

/// Maximum neighbor candidates tracked by a node.
pub const MAX_NEIGHBORS: usize = 16;

/// Maximum descendant MAC entries in the routing table.
pub const MAX_DESCENDANTS: usize = 32;

/// Role of a node in the mesh tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeshRole {
    /// Node is unattached.
    Idle,
    /// Node is the tree root connected to the upstream router.
    Root,
    /// Intermediate node with a parent and potential child stations.
    Node,
    /// Leaf node at `max_layer` or zero child capacity.
    Leaf,
}

/// Connection lifecycle state of a mesh node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeState {
    /// No active parent or root role.
    Disconnected,
    /// Searching for a replacement parent after disconnect.
    Scanning,
    /// Attached to the mesh tree.
    Connected,
}

/// Candidate parent discovered from beacon/probe Mesh Vendor IEs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NeighborCandidate {
    /// Neighbor AP BSSID.
    pub bssid: [u8; 6],
    /// Neighbor Mesh ID.
    pub mesh_id: [u8; 6],
    /// Neighbor tree layer (`1..=max_layer`).
    pub layer: u8,
    /// Neighbor maximum tree layer (`1..=25`).
    pub max_layer: u8,
    /// Link RSSI from this node to the neighbor in dBm (`-127..=0`).
    pub rssi: i8,
    /// Neighbor tree root's RSSI to the upstream router in dBm (`-127..=0`).
    pub router_rssi: i8,
    /// MAC address of the neighbor's tree root.
    pub root_addr: [u8; 6],
    /// Neighbor's current associated child count.
    pub assoc_ap_count: u8,
    /// Neighbor's maximum child capacity.
    pub capacity: u8,
}

/// Entry in the fixed-size descendant MAC routing table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DescendantEntry {
    mac: [u8; 6],
    next_hop: [u8; 6],
}

/// Pure-Rust `no_std` mesh topology and routing table state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeshTopology {
    self_mac: [u8; 6],
    mesh_id: [u8; 6],
    max_layer: u8,
    capacity: u8,
    role: MeshRole,
    state: NodeState,
    layer: u8,
    parent_mac: Option<[u8; 6]>,
    root_addr: Option<[u8; 6]>,
    router_rssi: Option<i8>,
    parent_router_rssi: Option<i8>,
    neighbors: [Option<NeighborCandidate>; MAX_NEIGHBORS],
    descendants: [Option<DescendantEntry>; MAX_DESCENDANTS],
}

fn is_valid_unicast_mac(mac: [u8; 6]) -> bool {
    let is_zero = mac == [0u8; 6];
    let is_multicast = (mac[0] & 0x01) != 0;
    !is_zero && !is_multicast
}

fn is_valid_rssi(rssi: i8) -> bool {
    (-127..=0).contains(&rssi)
}

fn candidate_outranks(lhs: &NeighborCandidate, rhs: &NeighborCandidate) -> bool {
    if lhs.layer != rhs.layer {
        return lhs.layer < rhs.layer;
    }
    if lhs.rssi != rhs.rssi {
        return lhs.rssi > rhs.rssi;
    }
    lhs.bssid < rhs.bssid
}

impl MeshTopology {
    /// Creates a new disconnected mesh topology state for `self_mac`.
    ///
    /// # Errors
    /// Returns `MeshError` if `self_mac` or `max_layer` is invalid.
    pub fn new(
        self_mac: [u8; 6],
        mesh_id: [u8; 6],
        max_layer: u8,
        capacity: u8,
    ) -> Result<Self, MeshError> {
        ensure(is_valid_unicast_mac(self_mac), MeshError::InvalidMacAddress)?;
        ensure(
            (1..=MAX_MESH_LAYER).contains(&max_layer),
            MeshError::InvalidLayer,
        )?;
        Ok(Self {
            self_mac,
            mesh_id,
            max_layer,
            capacity,
            role: MeshRole::Idle,
            state: NodeState::Disconnected,
            layer: 0,
            parent_mac: None,
            root_addr: None,
            router_rssi: None,
            parent_router_rssi: None,
            neighbors: [None; MAX_NEIGHBORS],
            descendants: [None; MAX_DESCENDANTS],
        })
    }

    /// Returns this node's MAC address.
    #[must_use]
    pub const fn self_mac(&self) -> [u8; 6] {
        self.self_mac
    }

    /// Returns this node's current mesh role.
    #[must_use]
    pub const fn role(&self) -> MeshRole {
        self.role
    }

    /// Returns this node's connection state.
    #[must_use]
    pub const fn state(&self) -> NodeState {
        self.state
    }

    /// Returns this node's current tree layer (`0` if unattached, `1` if root).
    #[must_use]
    pub const fn layer(&self) -> u8 {
        self.layer
    }

    /// Returns the currently attached parent BSSID, if any.
    #[must_use]
    pub const fn parent_mac(&self) -> Option<[u8; 6]> {
        self.parent_mac
    }

    /// Returns the current tree root MAC address, if known.
    #[must_use]
    pub const fn root_addr(&self) -> Option<[u8; 6]> {
        self.root_addr
    }

    /// Updates this node's directly measured RSSI to the upstream router.
    ///
    /// # Errors
    /// Returns `MeshError` if `rssi` is outside `-127..=0` dBm.
    pub fn set_router_rssi(&mut self, rssi: Option<i8>) -> Result<(), MeshError> {
        ensure(
            is_valid_unicast_mac(self.self_mac),
            MeshError::InvalidMacAddress,
        )?;
        if let Some(val) = rssi {
            ensure(is_valid_rssi(val), MeshError::InvalidRssi)?;
        } else {
            ensure(self.max_layer <= MAX_MESH_LAYER, MeshError::InvalidLayer)?;
        }
        self.router_rssi = rssi;
        Ok(())
    }

    /// Inserts or updates a neighbor candidate in the fixed neighbor table.
    ///
    /// # Errors
    /// Returns `MeshError` if fields are invalid or the neighbor table is full.
    pub fn upsert_neighbor(&mut self, candidate: NeighborCandidate) -> Result<(), MeshError> {
        ensure(
            is_valid_unicast_mac(candidate.bssid),
            MeshError::InvalidMacAddress,
        )?;
        ensure(
            is_valid_unicast_mac(candidate.root_addr),
            MeshError::InvalidMacAddress,
        )?;
        ensure(
            candidate.layer >= 1 && candidate.layer <= MAX_MESH_LAYER,
            MeshError::InvalidLayer,
        )?;
        ensure(
            (1..=MAX_MESH_LAYER).contains(&candidate.max_layer),
            MeshError::InvalidLayer,
        )?;
        ensure(
            is_valid_rssi(candidate.rssi) && is_valid_rssi(candidate.router_rssi),
            MeshError::InvalidRssi,
        )?;

        let mut free_idx: Option<usize> = None;
        for (idx, slot) in self.neighbors.iter_mut().enumerate() {
            if let Some(existing) = *slot {
                if existing.bssid == candidate.bssid {
                    *slot = Some(candidate);
                    return Ok(());
                }
            } else if free_idx.is_none() {
                free_idx = Some(idx);
            }
        }

        if let Some(slot) = free_idx {
            self.neighbors[slot] = Some(candidate);
            Ok(())
        } else {
            Err(MeshError::NeighborTableFull)
        }
    }

    /// Removes a neighbor candidate by BSSID, returning true if it was present.
    ///
    /// # Errors
    /// Returns `MeshError` if `bssid` is not a valid unicast MAC.
    pub fn remove_neighbor(&mut self, bssid: [u8; 6]) -> Result<bool, MeshError> {
        ensure(is_valid_unicast_mac(bssid), MeshError::InvalidMacAddress)?;
        ensure(self.max_layer <= MAX_MESH_LAYER, MeshError::InvalidLayer)?;

        for slot in &mut self.neighbors {
            if let Some(existing) = *slot {
                if existing.bssid == bssid {
                    *slot = None;
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Adds or updates a descendant MAC -> next-hop child MAC route.
    ///
    /// # Errors
    /// Returns `MeshError` if MACs are invalid, loop is detected, or table is full.
    pub fn add_descendant(&mut self, mac: [u8; 6], next_hop: [u8; 6]) -> Result<(), MeshError> {
        ensure(is_valid_unicast_mac(mac), MeshError::InvalidMacAddress)?;
        ensure(is_valid_unicast_mac(next_hop), MeshError::InvalidMacAddress)?;
        ensure(mac != self.self_mac, MeshError::LoopDetected)?;

        let mut free_idx: Option<usize> = None;
        for (idx, slot) in self.descendants.iter_mut().enumerate() {
            if let Some(entry) = *slot {
                if entry.mac == mac {
                    *slot = Some(DescendantEntry { mac, next_hop });
                    return Ok(());
                }
            } else if free_idx.is_none() {
                free_idx = Some(idx);
            }
        }

        if let Some(slot) = free_idx {
            self.descendants[slot] = Some(DescendantEntry { mac, next_hop });
            Ok(())
        } else {
            Err(MeshError::DescendantTableFull)
        }
    }

    /// Removes a descendant MAC entry, returning true if it was present.
    ///
    /// # Errors
    /// Returns `MeshError` if `mac` is not a valid unicast MAC.
    pub fn remove_descendant(&mut self, mac: [u8; 6]) -> Result<bool, MeshError> {
        ensure(is_valid_unicast_mac(mac), MeshError::InvalidMacAddress)?;
        ensure(self.max_layer <= MAX_MESH_LAYER, MeshError::InvalidLayer)?;

        for slot in &mut self.descendants {
            if let Some(entry) = *slot {
                if entry.mac == mac {
                    *slot = None;
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Looks up the next-hop child MAC for a descendant destination MAC.
    ///
    /// # Errors
    /// Returns `MeshError` if `dst_mac` is not a valid unicast MAC.
    pub fn lookup_next_hop(&self, dst_mac: [u8; 6]) -> Result<Option<[u8; 6]>, MeshError> {
        ensure(is_valid_unicast_mac(dst_mac), MeshError::InvalidMacAddress)?;
        ensure(self.max_layer <= MAX_MESH_LAYER, MeshError::InvalidLayer)?;

        for entry in self.descendants.iter().flatten() {
            if entry.mac == dst_mac {
                return Ok(Some(entry.next_hop));
            }
        }
        Ok(None)
    }

    /// Checks whether `candidate` would form a loop or violate bounds.
    ///
    /// # Errors
    /// Returns `MeshError` if candidate MAC or layer bounds are invalid.
    pub fn is_loop_candidate(&self, candidate: &NeighborCandidate) -> Result<bool, MeshError> {
        ensure(
            is_valid_unicast_mac(candidate.bssid),
            MeshError::InvalidMacAddress,
        )?;
        ensure(
            candidate.max_layer >= 1 && candidate.max_layer <= MAX_MESH_LAYER,
            MeshError::InvalidLayer,
        )?;

        if candidate.bssid == self.self_mac {
            return Ok(true);
        }
        if candidate.root_addr == self.self_mac {
            return Ok(true);
        }
        let next_hop = self.lookup_next_hop(candidate.bssid)?;
        Ok(next_hop.is_some())
    }

    fn is_eligible_parent(&self, candidate: &NeighborCandidate) -> Result<bool, MeshError> {
        ensure(self.max_layer <= MAX_MESH_LAYER, MeshError::InvalidLayer)?;
        ensure(
            is_valid_unicast_mac(candidate.bssid),
            MeshError::InvalidMacAddress,
        )?;

        if candidate.mesh_id != self.mesh_id {
            return Ok(false);
        }
        if candidate.layer >= self.max_layer || candidate.layer >= candidate.max_layer {
            return Ok(false);
        }
        if candidate.assoc_ap_count >= candidate.capacity {
            return Ok(false);
        }
        let loops = self.is_loop_candidate(candidate)?;
        Ok(!loops)
    }

    fn should_become_root(
        &self,
        best_neighbor: Option<&NeighborCandidate>,
    ) -> Result<bool, MeshError> {
        ensure(
            is_valid_unicast_mac(self.self_mac),
            MeshError::InvalidMacAddress,
        )?;
        ensure(self.max_layer >= 1, MeshError::InvalidLayer)?;

        let Some(own_rssi) = self.router_rssi else {
            return Ok(false);
        };
        let Some(neighbor) = best_neighbor else {
            return Ok(true);
        };
        if own_rssi > neighbor.router_rssi {
            return Ok(true);
        }
        if own_rssi == neighbor.router_rssi && self.self_mac < neighbor.root_addr {
            return Ok(true);
        }
        Ok(false)
    }

    /// Elects root by router RSSI or attaches to the best valid parent.
    ///
    /// # Errors
    /// Returns `MeshError` if no valid parent is available and node cannot be root.
    pub fn elect_root_or_attach(&mut self) -> Result<MeshRole, MeshError> {
        ensure(
            is_valid_unicast_mac(self.self_mac),
            MeshError::InvalidMacAddress,
        )?;
        ensure(self.max_layer <= MAX_MESH_LAYER, MeshError::InvalidLayer)?;

        let mut best: Option<NeighborCandidate> = None;
        for idx in 0..MAX_NEIGHBORS {
            let Some(cand) = self.neighbors[idx] else {
                continue;
            };
            if !self.is_eligible_parent(&cand)? {
                continue;
            }
            if let Some(current_best) = best {
                if candidate_outranks(&cand, &current_best) {
                    best = Some(cand);
                }
            } else {
                best = Some(cand);
            }
        }

        if self.should_become_root(best.as_ref())? {
            self.role = MeshRole::Root;
            self.state = NodeState::Connected;
            self.layer = 1;
            self.parent_mac = None;
            self.root_addr = Some(self.self_mac);
            self.parent_router_rssi = None;
            return Ok(self.role);
        }

        let Some(parent) = best else {
            self.role = MeshRole::Idle;
            self.state = NodeState::Disconnected;
            self.layer = 0;
            self.parent_mac = None;
            self.root_addr = None;
            self.parent_router_rssi = None;
            return Err(MeshError::NoParentAvailable);
        };

        let next_layer = parent.layer.saturating_add(1);
        ensure(next_layer <= self.max_layer, MeshError::InvalidLayer)?;
        self.layer = next_layer;
        self.parent_mac = Some(parent.bssid);
        self.root_addr = Some(parent.root_addr);
        self.parent_router_rssi = Some(parent.router_rssi);
        self.state = NodeState::Connected;
        self.role = if next_layer == self.max_layer || self.capacity == 0 {
            MeshRole::Leaf
        } else {
            MeshRole::Node
        };
        Ok(self.role)
    }

    /// Handles parent link loss and self-heals via remaining neighbors.
    ///
    /// # Errors
    /// Returns `MeshError` if not connected or no replacement parent is available.
    pub fn handle_parent_disconnect(&mut self) -> Result<MeshRole, MeshError> {
        ensure(self.state == NodeState::Connected, MeshError::NotConnected)?;
        let old_parent = self.parent_mac;
        ensure(old_parent.is_some(), MeshError::NotConnected)?;

        if let Some(parent_bssid) = old_parent {
            let _removed = self.remove_neighbor(parent_bssid)?;
        }

        self.parent_mac = None;
        self.root_addr = None;
        self.parent_router_rssi = None;
        self.layer = 0;
        self.role = MeshRole::Idle;
        self.state = NodeState::Scanning;
        self.elect_root_or_attach()
    }

    /// Builds a `MeshIe` reflecting this node's current topology state.
    ///
    /// # Errors
    /// Returns `MeshError` if disconnected or `assoc_ap_count` exceeds capacity.
    pub fn build_ie(&self, assoc_ap_count: u8) -> Result<MeshIe, MeshError> {
        ensure(self.state == NodeState::Connected, MeshError::NotConnected)?;
        ensure(assoc_ap_count <= self.capacity, MeshError::InvalidCapacity)?;
        let root_addr = self.root_addr.ok_or(MeshError::NotConnected)?;
        let root_rssi = self.router_rssi.or(self.parent_router_rssi).unwrap_or(-60);

        let ie = MeshIe {
            version: 1,
            is_root: self.role == MeshRole::Root,
            router_connected: self.router_rssi.is_some(),
            layer: self.layer,
            max_layer: self.max_layer,
            assoc_ap_count,
            capacity: self.capacity,
            mesh_id: self.mesh_id,
            root_addr,
            root_rssi,
        };
        ie.validate()?;
        Ok(ie)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_candidate(bssid: [u8; 6], root_addr: [u8; 6], router_rssi: i8) -> NeighborCandidate {
        NeighborCandidate {
            bssid,
            mesh_id: [0x42; 6],
            layer: 1,
            max_layer: 6,
            rssi: -50,
            router_rssi,
            root_addr,
            assoc_ap_count: 0,
            capacity: 4,
        }
    }

    #[test]
    fn upsert_neighbor_validates_max_layer_and_root_addr() {
        let self_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let mut topo = MeshTopology::new(self_mac, [0x42; 6], 6, 4).expect("valid");

        let mut bad_layer = sample_candidate([0x02, 0, 0, 0, 0, 2], [0x02, 0, 0, 0, 0, 2], -45);
        bad_layer.max_layer = 0;
        assert_eq!(
            topo.upsert_neighbor(bad_layer),
            Err(MeshError::InvalidLayer)
        );
        bad_layer.max_layer = MAX_MESH_LAYER + 1;
        assert_eq!(
            topo.upsert_neighbor(bad_layer),
            Err(MeshError::InvalidLayer)
        );

        let bad_root = sample_candidate([0x02, 0, 0, 0, 0, 2], [0u8; 6], -45);
        assert_eq!(
            topo.upsert_neighbor(bad_root),
            Err(MeshError::InvalidMacAddress)
        );
    }

    #[test]
    fn root_rejects_descendant_advertising_self_as_root() {
        let root_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let mut topo = MeshTopology::new(root_mac, [0x42; 6], 6, 4).expect("valid");
        topo.set_router_rssi(Some(-40)).expect("rssi");
        assert_eq!(topo.elect_root_or_attach().expect("root"), MeshRole::Root);

        let desc = sample_candidate([0x02, 0, 0, 0, 0, 9], root_mac, -40);
        assert!(topo.is_loop_candidate(&desc).expect("check"));
    }

    #[test]
    fn build_ie_propagates_parent_router_rssi() {
        let root_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let child_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
        let mut topo = MeshTopology::new(child_mac, [0x42; 6], 6, 4).expect("valid");
        topo.upsert_neighbor(sample_candidate(root_mac, root_mac, -37))
            .expect("neighbor");
        assert_eq!(topo.elect_root_or_attach().expect("attach"), MeshRole::Node);

        let ie = topo.build_ie(0).expect("ie");
        assert_eq!(ie.root_rssi, -37);
    }
}
