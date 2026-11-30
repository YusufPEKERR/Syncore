use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use blob_edge::spawn_blob_edge_server;
use common_win::blind_auth::{BlindAuthAuthority, BlindToken, ClientBlindingState};
use crypto_pq::{HopRoutingInfo, SphinxHopSpec, SphinxNodeKeypair};
use mailbox_ram::spawn_mailbox_server;
use mix_router::{DownstreamPeer, MixRouterRouting, spawn_mix_router};
use transport_client::{NodeEndpoint, QuicTransportClient, TransportError, TransportLayer};
use wire_rkyv::{RatchetMessageWire, WireMessage, decode_wire_message};

const TEST_POW_BITS: u8 = 8;

fn loopback_any() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

fn mint_token(authority: &BlindAuthAuthority) -> Result<BlindToken, common_win::NodeError> {
    let (state, req) = ClientBlindingState::prepare_request(TEST_POW_BITS)?;
    let resp = authority.issue(&req)?;
    state.finalize_token(&resp)
}

#[tokio::test]
async fn three_hop_quic_mixnet_delivers_and_ram_mailbox_resets_on_restart() {
    let issuer = Arc::new(BlindAuthAuthority::generate(TEST_POW_BITS).unwrap());
    let guard_auth = Arc::new(issuer.clone_verifier());
    let mailbox_auth = Arc::new(issuer.clone_verifier());

    // 1. Boot RAM-only Mailbox node.
    let mailbox = spawn_mailbox_server(loopback_any(), Arc::clone(&mailbox_auth)).unwrap();
    let mailbox_ep = NodeEndpoint {
        addr: mailbox.addr,
        cert_fingerprint: mailbox.cert_fingerprint,
    };

    // 2. Boot 3-hop Mixnet: Exit -> Middle -> Guard over real QUIC.
    let exit_id = [0x03; 32];
    let middle_id = [0x02; 32];

    let exit_node = spawn_mix_router(
        loopback_any(),
        SphinxNodeKeypair::generate().unwrap(),
        MixRouterRouting {
            peers: HashMap::new(),
            exit_mailbox: Some(DownstreamPeer {
                addr: mailbox.addr,
                cert_fingerprint: mailbox.cert_fingerprint,
            }),
            guard_auth: None,
        },
    )
    .unwrap();

    let mut middle_peers = HashMap::new();
    middle_peers.insert(
        exit_id,
        DownstreamPeer {
            addr: exit_node.addr,
            cert_fingerprint: exit_node.cert_fingerprint,
        },
    );
    let middle_node = spawn_mix_router(
        loopback_any(),
        SphinxNodeKeypair::generate().unwrap(),
        MixRouterRouting {
            peers: middle_peers,
            exit_mailbox: None,
            guard_auth: None,
        },
    )
    .unwrap();

    let mut guard_peers = HashMap::new();
    guard_peers.insert(
        middle_id,
        DownstreamPeer {
            addr: middle_node.addr,
            cert_fingerprint: middle_node.cert_fingerprint,
        },
    );
    let guard_node = spawn_mix_router(
        loopback_any(),
        SphinxNodeKeypair::generate().unwrap(),
        MixRouterRouting {
            peers: guard_peers,
            exit_mailbox: None,
            guard_auth: Some(Arc::clone(&guard_auth)),
        },
    )
    .unwrap();

    let guard_ep = NodeEndpoint {
        addr: guard_node.addr,
        cert_fingerprint: guard_node.cert_fingerprint,
    };

    // 3. Send a WireMessage through Guard -> Middle -> Exit -> Mailbox-RAM.
    let queue_id = [0x42; 32];
    let route = [
        SphinxHopSpec {
            node_pubkey: guard_node.sphinx_pubkey,
            routing: HopRoutingInfo {
                next_hop_id: middle_id,
                delay_ms: 5,
                is_exit: false,
            },
        },
        SphinxHopSpec {
            node_pubkey: middle_node.sphinx_pubkey,
            routing: HopRoutingInfo {
                next_hop_id: exit_id,
                delay_ms: 5,
                is_exit: false,
            },
        },
        SphinxHopSpec {
            node_pubkey: exit_node.sphinx_pubkey,
            routing: HopRoutingInfo {
                next_hop_id: queue_id,
                delay_ms: 0,
                is_exit: true,
            },
        },
    ];

    let client = QuicTransportClient::new().unwrap();
    let msg = WireMessage::Ratchet(RatchetMessageWire {
        dh_public: [0xAA; 32],
        prev_chain_len: 0,
        message_num: 1,
        pq_kem_ciphertext: None,
        next_pq_kem_pk: None,
        nonce: [0xBB; 24],
        ciphertext: b"encrypted-e2ee-payload-over-3-hop-quic".to_vec(),
    });

    let send_token = mint_token(&issuer).unwrap();
    client
        .send_via_mixnet(guard_ep, &route, send_token, &msg)
        .await
        .unwrap();

    // Replaying the exact same BlindToken at the Guard MUST be rejected.
    assert!(matches!(
        client
            .send_via_mixnet(guard_ep, &route, send_token, &msg)
            .await,
        Err(TransportError::RemoteRejected)
    ));

    // 4. Recipient pulls from RAM mailbox by blind QueueId and ACKs.
    let pull_token = mint_token(&issuer).unwrap();
    let pulled = client
        .pull_mailbox(mailbox_ep, queue_id, pull_token)
        .await
        .unwrap();
    assert_eq!(pulled.len(), 1);
    let decoded = decode_wire_message(&pulled[0].payload).unwrap();
    assert_eq!(decoded, msg);

    client
        .ack_mailbox(mailbox_ep, queue_id, pulled[0].message_id)
        .await
        .unwrap();

    let after_ack = client
        .pull_mailbox(mailbox_ep, queue_id, mint_token(&issuer).unwrap())
        .await
        .unwrap();
    assert!(after_ack.is_empty());

    // 5. Deposit another message without ACK, restart mailbox-ram, verify RAM wiped clean!
    client
        .send_via_mixnet(guard_ep, &route, mint_token(&issuer).unwrap(), &msg)
        .await
        .unwrap();
    let before_restart = client
        .pull_mailbox(mailbox_ep, queue_id, mint_token(&issuer).unwrap())
        .await
        .unwrap();
    assert_eq!(before_restart.len(), 1);

    let prev_addr = mailbox.addr;
    mailbox.shutdown().await;

    // Fresh server instance on the same port starts with zero RAM state (zero disk).
    let restarted_mailbox =
        spawn_mailbox_server(prev_addr, Arc::new(issuer.clone_verifier())).unwrap();
    let restarted_ep = NodeEndpoint {
        addr: restarted_mailbox.addr,
        cert_fingerprint: restarted_mailbox.cert_fingerprint,
    };
    let after_restart = client
        .pull_mailbox(restarted_ep, queue_id, mint_token(&issuer).unwrap())
        .await
        .unwrap();
    assert!(after_restart.is_empty());

    guard_node.shutdown().await;
    middle_node.shutdown().await;
    exit_node.shutdown().await;
    restarted_mailbox.shutdown().await;
}

#[tokio::test]
async fn delete_queue_mathematically_blocks_future_deposits() {
    let issuer = Arc::new(BlindAuthAuthority::generate(TEST_POW_BITS).unwrap());
    let mailbox = spawn_mailbox_server(loopback_any(), Arc::new(issuer.clone_verifier())).unwrap();
    let mailbox_ep = NodeEndpoint {
        addr: mailbox.addr,
        cert_fingerprint: mailbox.cert_fingerprint,
    };

    let exit_node = spawn_mix_router(
        loopback_any(),
        SphinxNodeKeypair::generate().unwrap(),
        MixRouterRouting {
            peers: HashMap::new(),
            exit_mailbox: Some(DownstreamPeer {
                addr: mailbox.addr,
                cert_fingerprint: mailbox.cert_fingerprint,
            }),
            guard_auth: None,
        },
    )
    .unwrap();
    let mid_id = [0x12; 32];
    let exit_id = [0x13; 32];
    let mut mid_peers = HashMap::new();
    mid_peers.insert(
        exit_id,
        DownstreamPeer {
            addr: exit_node.addr,
            cert_fingerprint: exit_node.cert_fingerprint,
        },
    );
    let mid_node = spawn_mix_router(
        loopback_any(),
        SphinxNodeKeypair::generate().unwrap(),
        MixRouterRouting {
            peers: mid_peers,
            exit_mailbox: None,
            guard_auth: None,
        },
    )
    .unwrap();
    let mut guard_peers = HashMap::new();
    guard_peers.insert(
        mid_id,
        DownstreamPeer {
            addr: mid_node.addr,
            cert_fingerprint: mid_node.cert_fingerprint,
        },
    );
    let guard_node = spawn_mix_router(
        loopback_any(),
        SphinxNodeKeypair::generate().unwrap(),
        MixRouterRouting {
            peers: guard_peers,
            exit_mailbox: None,
            guard_auth: Some(Arc::new(issuer.clone_verifier())),
        },
    )
    .unwrap();

    let client = QuicTransportClient::new().unwrap();
    let blocked_queue = [0x99; 32];
    client
        .delete_mailbox_queue(mailbox_ep, blocked_queue, mint_token(&issuer).unwrap())
        .await
        .unwrap();

    let route = [
        SphinxHopSpec {
            node_pubkey: guard_node.sphinx_pubkey,
            routing: HopRoutingInfo {
                next_hop_id: mid_id,
                delay_ms: 0,
                is_exit: false,
            },
        },
        SphinxHopSpec {
            node_pubkey: mid_node.sphinx_pubkey,
            routing: HopRoutingInfo {
                next_hop_id: exit_id,
                delay_ms: 0,
                is_exit: false,
            },
        },
        SphinxHopSpec {
            node_pubkey: exit_node.sphinx_pubkey,
            routing: HopRoutingInfo {
                next_hop_id: blocked_queue,
                delay_ms: 0,
                is_exit: true,
            },
        },
    ];
    let guard_ep = NodeEndpoint {
        addr: guard_node.addr,
        cert_fingerprint: guard_node.cert_fingerprint,
    };
    let dummy = WireMessage::CoverDummy { nonce: [7u8; 24] };
    assert!(matches!(
        client
            .send_via_mixnet(guard_ep, &route, mint_token(&issuer).unwrap(), &dummy)
            .await,
        Err(TransportError::RemoteRejected)
    ));

    guard_node.shutdown().await;
    mid_node.shutdown().await;
    exit_node.shutdown().await;
    mailbox.shutdown().await;
}

#[tokio::test]
async fn blob_edge_encrypted_chunk_roundtrip_over_quic() {
    let issuer = Arc::new(BlindAuthAuthority::generate(TEST_POW_BITS).unwrap());
    let blob_node =
        spawn_blob_edge_server(loopback_any(), Arc::new(issuer.clone_verifier())).unwrap();
    let blob_ep = NodeEndpoint {
        addr: blob_node.addr,
        cert_fingerprint: blob_node.cert_fingerprint,
    };

    let client = QuicTransportClient::new().unwrap();
    // 1 MiB encrypted media chunk test (well within 4 MiB BLOB_CHUNK_SIZE).
    let payload = vec![0x5A; 1024 * 1024];
    let blob_ref = client
        .upload_encrypted_blob(blob_ep, mint_token(&issuer).unwrap(), &payload)
        .await
        .unwrap();

    let downloaded = client
        .download_encrypted_blob(blob_ep, &blob_ref)
        .await
        .unwrap();
    assert_eq!(downloaded, payload);

    blob_node.shutdown().await;
}
