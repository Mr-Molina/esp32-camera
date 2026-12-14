use esp32_cam_wifi_mesh::{
    DropReason, MeshDirection, MeshError, MeshFrame, MeshFrameHeader, MeshIe, MeshRole, MeshRouter,
    MeshTopology, NeighborCandidate, NodeState, RouteAction, MAX_MESH_LAYER, MESH_FRAME_HDR_LEN,
    MESH_IE_ELEMENT_ID, MESH_IE_LEN, MESH_IE_TYPE, MESH_OUI,
};

const MESH_ID: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x00];
const ROOT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const PARENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const BACKUP_PARENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];
const LEAF_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x04];
const EXT_DST_MAC: [u8; 6] = [0x02, 0x99, 0x88, 0x77, 0x66, 0x55];

fn make_candidate(
    bssid: [u8; 6],
    layer: u8,
    max_layer: u8,
    rssi: i8,
    router_rssi: i8,
    root_addr: [u8; 6],
) -> NeighborCandidate {
    NeighborCandidate {
        bssid,
        mesh_id: MESH_ID,
        layer,
        max_layer,
        rssi,
        router_rssi,
        root_addr,
        assoc_ap_count: 1,
        capacity: 6,
    }
}

#[test]
fn mesh_ie_encode_decode_roundtrip() {
    let ie = MeshIe {
        version: 1,
        is_root: true,
        router_connected: true,
        layer: 1,
        max_layer: MAX_MESH_LAYER,
        assoc_ap_count: 2,
        capacity: 6,
        mesh_id: MESH_ID,
        root_addr: ROOT_MAC,
        root_rssi: -42,
    };

    let mut buf = [0u8; MESH_IE_LEN];
    let written = ie.encode(&mut buf).expect("encode should succeed");
    assert_eq!(written, MESH_IE_LEN);
    assert_eq!(buf[0], MESH_IE_ELEMENT_ID);
    assert_eq!(&buf[2..5], &MESH_OUI);
    assert_eq!(buf[5], MESH_IE_TYPE);

    let decoded = MeshIe::decode(&buf).expect("decode should succeed");
    assert_eq!(decoded, ie);
}

#[test]
fn root_election_prefers_strongest_router_rssi() {
    let mut node_a = MeshTopology::new(ROOT_MAC, MESH_ID, MAX_MESH_LAYER, 6).expect("valid");
    node_a.set_router_rssi(Some(-40)).expect("valid rssi");
    node_a
        .upsert_neighbor(make_candidate(
            PARENT_MAC,
            1,
            MAX_MESH_LAYER,
            -55,
            -62,
            PARENT_MAC,
        ))
        .expect("upsert");
    assert_eq!(
        node_a.elect_root_or_attach().expect("elect"),
        MeshRole::Root
    );
    assert_eq!(node_a.layer(), 1);

    let mut node_b = MeshTopology::new(PARENT_MAC, MESH_ID, MAX_MESH_LAYER, 6).expect("valid");
    node_b.set_router_rssi(Some(-62)).expect("valid rssi");
    node_b
        .upsert_neighbor(make_candidate(
            ROOT_MAC,
            1,
            MAX_MESH_LAYER,
            -55,
            -40,
            ROOT_MAC,
        ))
        .expect("upsert");
    assert_eq!(
        node_b.elect_root_or_attach().expect("attach"),
        MeshRole::Node
    );
    assert_eq!(node_b.layer(), 2);
    assert_eq!(node_b.parent_mac(), Some(ROOT_MAC));
}

#[test]
fn tree_layer_cap_and_loop_avoidance_are_enforced() {
    assert_eq!(
        MeshTopology::new(LEAF_MAC, MESH_ID, MAX_MESH_LAYER + 1, 4),
        Err(MeshError::InvalidLayer)
    );

    let mut parent = MeshTopology::new(PARENT_MAC, MESH_ID, MAX_MESH_LAYER, 6).expect("valid");
    parent
        .upsert_neighbor(make_candidate(
            ROOT_MAC,
            1,
            MAX_MESH_LAYER,
            -50,
            -40,
            ROOT_MAC,
        ))
        .expect("upsert root");
    assert_eq!(
        parent.elect_root_or_attach().expect("attach"),
        MeshRole::Node
    );
    parent
        .add_descendant(LEAF_MAC, LEAF_MAC)
        .expect("register leaf descendant");

    // Candidate that is already our descendant must be flagged as a loop.
    let loop_cand = make_candidate(LEAF_MAC, 1, MAX_MESH_LAYER, -35, -40, ROOT_MAC);
    assert_eq!(parent.is_loop_candidate(&loop_cand), Ok(true));

    // Candidate at max_layer cannot accept children.
    let mut leaf = MeshTopology::new(LEAF_MAC, MESH_ID, MAX_MESH_LAYER, 0).expect("valid");
    leaf.upsert_neighbor(make_candidate(
        PARENT_MAC,
        MAX_MESH_LAYER,
        MAX_MESH_LAYER,
        -45,
        -40,
        ROOT_MAC,
    ))
    .expect("upsert");
    assert_eq!(
        leaf.elect_root_or_attach(),
        Err(MeshError::NoParentAvailable)
    );
}

#[test]
fn three_node_root_parent_leaf_routing_and_self_healing_repair() {
    // Build 3-node tree: Root (layer 1) -> Parent (layer 2) -> Leaf (layer 3)
    // Plus a BackupParent (layer 2) attached to Root for route repair.
    let mut root = MeshTopology::new(ROOT_MAC, MESH_ID, MAX_MESH_LAYER, 6).expect("root");
    root.set_router_rssi(Some(-38)).expect("rssi");
    assert_eq!(root.elect_root_or_attach().expect("root"), MeshRole::Root);
    root.add_descendant(PARENT_MAC, PARENT_MAC).expect("child");
    root.add_descendant(LEAF_MAC, PARENT_MAC)
        .expect("grandchild via parent");

    let mut parent = MeshTopology::new(PARENT_MAC, MESH_ID, MAX_MESH_LAYER, 6).expect("parent");
    parent
        .upsert_neighbor(make_candidate(
            ROOT_MAC,
            1,
            MAX_MESH_LAYER,
            -48,
            -38,
            ROOT_MAC,
        ))
        .expect("upsert root");
    assert_eq!(
        parent.elect_root_or_attach().expect("attach"),
        MeshRole::Node
    );
    parent
        .add_descendant(LEAF_MAC, LEAF_MAC)
        .expect("leaf child");

    let mut leaf = MeshTopology::new(LEAF_MAC, MESH_ID, MAX_MESH_LAYER, 0).expect("leaf");
    leaf.upsert_neighbor(make_candidate(
        PARENT_MAC,
        2,
        MAX_MESH_LAYER,
        -52,
        -38,
        ROOT_MAC,
    ))
    .expect("upsert primary parent");
    leaf.upsert_neighbor(make_candidate(
        BACKUP_PARENT_MAC,
        2,
        MAX_MESH_LAYER,
        -64,
        -38,
        ROOT_MAC,
    ))
    .expect("upsert backup parent");
    assert_eq!(leaf.elect_root_or_attach().expect("attach"), MeshRole::Leaf);
    assert_eq!(leaf.parent_mac(), Some(PARENT_MAC));
    assert_eq!(leaf.layer(), 3);

    // 1. Leaf sends ToDS frame -> Parent -> Root -> External DS.
    let router = MeshRouter::new();
    let mut to_ds = MeshFrame::new(
        MeshFrameHeader {
            direction: MeshDirection::ToDS,
            src_mac: LEAF_MAC,
            dst_mac: PARENT_MAC,
            mesh_src: LEAF_MAC,
            mesh_dst: EXT_DST_MAC,
            ttl: 8,
            seq: 1,
        },
        b"hello-ds",
    )
    .expect("frame");
    assert_eq!(
        router.route_frame(&leaf, &mut to_ds).expect("leaf route"),
        RouteAction::ForwardToParent {
            next_hop: PARENT_MAC
        }
    );
    assert_eq!(
        router
            .route_frame(&parent, &mut to_ds)
            .expect("parent route"),
        RouteAction::ForwardToParent { next_hop: ROOT_MAC }
    );
    assert_eq!(
        router.route_frame(&root, &mut to_ds).expect("root route"),
        RouteAction::ForwardToExternalDs
    );

    // 2. Root sends FromDS frame -> Parent -> Leaf.
    let mut from_ds = MeshFrame::new(
        MeshFrameHeader {
            direction: MeshDirection::FromDS,
            src_mac: EXT_DST_MAC,
            dst_mac: ROOT_MAC,
            mesh_src: EXT_DST_MAC,
            mesh_dst: LEAF_MAC,
            ttl: 8,
            seq: 2,
        },
        b"reply-ds",
    )
    .expect("frame");
    assert_eq!(
        router.route_frame(&root, &mut from_ds).expect("root route"),
        RouteAction::ForwardToChild {
            next_hop: PARENT_MAC
        }
    );
    assert_eq!(
        router
            .route_frame(&parent, &mut from_ds)
            .expect("parent route"),
        RouteAction::ForwardToChild { next_hop: LEAF_MAC }
    );
    assert_eq!(
        router.route_frame(&leaf, &mut from_ds).expect("leaf route"),
        RouteAction::DeliverLocal
    );

    // 3. Parent disconnects -> Leaf self-heals onto BackupParent and repairs route.
    let repaired_role = leaf
        .handle_parent_disconnect()
        .expect("self-healing should attach to backup parent");
    assert_eq!(repaired_role, MeshRole::Leaf);
    assert_eq!(leaf.state(), NodeState::Connected);
    assert_eq!(leaf.parent_mac(), Some(BACKUP_PARENT_MAC));
    assert_eq!(leaf.layer(), 3);

    // 4. Subsequent P2P frame from Leaf routes via BackupParent, and Root updates descendant hop.
    root.add_descendant(LEAF_MAC, BACKUP_PARENT_MAC)
        .expect("update descendant hop after repair");
    let mut p2p = MeshFrame::new(
        MeshFrameHeader {
            direction: MeshDirection::P2P,
            src_mac: LEAF_MAC,
            dst_mac: BACKUP_PARENT_MAC,
            mesh_src: LEAF_MAC,
            mesh_dst: ROOT_MAC,
            ttl: 4,
            seq: 3,
        },
        b"ping-root",
    )
    .expect("frame");
    assert_eq!(
        router.route_frame(&leaf, &mut p2p).expect("leaf p2p"),
        RouteAction::ForwardToParent {
            next_hop: BACKUP_PARENT_MAC
        }
    );

    // Header wire roundtrip check.
    let mut hdr_buf = [0u8; MESH_FRAME_HDR_LEN];
    let hdr_len = p2p.header.encode(&mut hdr_buf).expect("encode hdr");
    assert_eq!(hdr_len, MESH_FRAME_HDR_LEN);
    assert_eq!(
        MeshFrameHeader::decode(&hdr_buf).expect("decode hdr"),
        p2p.header
    );

    // Verify TTL=0 drop behavior.
    p2p.header.ttl = 0;
    assert_eq!(
        router.route_frame(&leaf, &mut p2p).expect("ttl 0 drop"),
        RouteAction::Drop(DropReason::TtlExpired)
    );
}
