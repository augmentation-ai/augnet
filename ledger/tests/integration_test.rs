use augnet_ledger::block::{LedgerTx, MAINNET_ENABLED, TESTNET_CHAIN_ID};
use augnet_ledger::escrow::{open_threshold_escrow, seal_threshold_escrow};
use augnet_ledger::federation::FederatedNode;
use augnet_ledger::htlc::{sha256_hashlock, ExternalSwapRail, HtlcContract, HtlcStatus};
use augnet_ledger::merkle::{build_proof, verify_proof};
use augnet_ledger::pq_sig::{DualKeypair, DualPublicKey, DualSignature};
use augnet_ledger::receipts::{
    AbuseRevocationSlash, ProofOfComputeReceipt, ProofOfRelayReceipt, PublisherBondDeposit,
    RoyaltySplit, SettlementRail, SignedTransfer,
};
use augnet_ledger::stealth::{derive_one_time_output, PedersenCommitment, StealthKeypair};
use curve25519_dalek::scalar::Scalar;
use rand_core::{OsRng, RngCore};

fn rand32() -> [u8; 32] {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    b
}

#[test]
fn end_to_end_federated_dual_rail_stealth_royalty_htlc_and_abuse_slash() {
    assert_eq!(TESTNET_CHAIN_ID, "augnet-testnet-v1");
    const {
        assert!(!MAINNET_ENABLED);
    }

    // Validators & abuse revocation authority (Ed25519 + PQ WOTS+ dual keys).
    let mut val_alpha = DualKeypair::generate();
    let mut val_beta = DualKeypair::generate();
    let mut abuse_auth = DualKeypair::generate();
    let validators = vec![val_alpha.public_key(), val_beta.public_key()];
    let authorities = vec![abuse_auth.public_key()];

    // 3 self-hosted federated ledger nodes.
    let mut node_alpha = FederatedNode::new("node-alpha", validators.clone(), authorities.clone());
    let mut node_beta = FederatedNode::new("node-beta", validators.clone(), authorities.clone());
    let mut node_gamma = FederatedNode::new("node-gamma", validators, authorities);
    node_alpha.add_peer("node-beta");
    node_beta.add_peer("node-gamma");

    // Agent A (payer) and Bad Publisher with cryptographically bound DualKeypair account IDs!
    let mut agent_a_kp = DualKeypair::generate();
    let agent_a_acct = agent_a_kp.public_key().account_id();
    let mut bad_pub_kp = DualKeypair::generate();
    let bad_pub_acct = bad_pub_kp.public_key().account_id();

    let relay_stealth = StealthKeypair::generate();
    let creator_stealth = StealthKeypair::generate();
    let upstream_stealth = StealthKeypair::generate();
    let relay_fee_stealth = StealthKeypair::generate();
    let btc_counterparty_stealth = StealthKeypair::generate();

    // Block 1: Dual-rail funding + signed Publisher Bond deposit.
    let signed_bond = PublisherBondDeposit::sign_new(
        "bond-pub-bad-01".into(),
        "badservice.vpqn".into(),
        25_000,
        SettlementRail::TestnetCredits,
        &mut bad_pub_kp,
    )
    .expect("sign bond");

    let b1 = node_alpha
        .ledger
        .mine_block(
            "node-alpha",
            &mut val_alpha,
            1_796_645_000,
            vec![
                LedgerTx::MintFiatUsageCredits {
                    account_id: agent_a_acct.clone(),
                    voucher_ref: "fiat-voucher-stripe-test-001".into(),
                    amount_microcredits: 50_000,
                },
                LedgerTx::TestnetFaucet {
                    account_id: agent_a_acct.clone(),
                    amount_microcredits: 100_000,
                },
                LedgerTx::TestnetFaucet {
                    account_id: bad_pub_acct.clone(),
                    amount_microcredits: 30_000,
                },
                LedgerTx::DepositPublisherBond(signed_bond),
            ],
        )
        .expect("mine block 1");

    // Gossip Block 1 to node-beta.
    node_beta
        .receive_gossip_block(b1.clone())
        .expect("beta accepts block 1");

    // Block 2: Signed Proof-of-Relay (on Fiat Usage Credits rail) + Signed Proof-of-Compute with
    // ATOMIC 3-way Provenance Royalty Split (70% creator / 25% upstream DAG / 5% relay fee) + SignedTransfer!
    let relay_one_time = derive_one_time_output(&relay_stealth.public_address()).unwrap();
    let por_nullifier = rand32();
    let empty_sig = DualSignature {
        ed25519_sig: vec![],
        pq_leaf_index: 0,
        pq_wots_sig: vec![],
        pq_auth_path: vec![],
    };
    let por = ProofOfRelayReceipt::sign_new(
        ProofOfRelayReceipt {
            circuit_id_hash: rand32(),
            relay_id: "relay-hop-1".into(),
            relay_stealth: relay_one_time.clone(),
            cells_relayed: 128,
            bytes_relayed: 128 * 4096,
            epoch: 1,
            amount_microcredits: 4_000,
            commitment: PedersenCommitment::commit(4_000, Scalar::random(&mut OsRng)),
            rail: SettlementRail::FiatUsageCredits,
            nullifier: por_nullifier,
            payer_id: agent_a_acct.clone(),
            payer_pub: DualPublicKey {
                ed25519_pub: [0; 32],
                pq_merkle_root: [0; 32],
            },
            payer_sig: empty_sig.clone(),
        },
        &mut agent_a_kp,
    )
    .expect("sign PoR");

    let creator_out = derive_one_time_output(&creator_stealth.public_address()).unwrap();
    let upstream_out = derive_one_time_output(&upstream_stealth.public_address()).unwrap();
    let relay_fee_out = derive_one_time_output(&relay_fee_stealth.public_address()).unwrap();

    let poc = ProofOfComputeReceipt::sign_new(
        ProofOfComputeReceipt {
            service_vpqn_addr: "creator-hub.vpqn".into(),
            tool_name: "buy_license".into(),
            request_hash: rand32(),
            response_hash: rand32(),
            compute_units: 10,
            amount_microcredits: 10_000,
            commitment: PedersenCommitment::commit(10_000, Scalar::random(&mut OsRng)),
            rail: SettlementRail::TestnetCredits,
            royalty_splits: vec![
                RoyaltySplit {
                    recipient_id: "primary-creator".into(),
                    recipient_stealth: creator_out.clone(),
                    role: "primary_creator".into(),
                    bps: 7000,
                    provenance_hash: Some("blake3:art-derivative-v1".into()),
                },
                RoyaltySplit {
                    recipient_id: "upstream-dag-owner".into(),
                    recipient_stealth: upstream_out.clone(),
                    role: "upstream_provenance".into(),
                    bps: 2500,
                    provenance_hash: Some("blake3:original-base-model".into()),
                },
                RoyaltySplit {
                    recipient_id: "relay-pool".into(),
                    recipient_stealth: relay_fee_out.clone(),
                    role: "relay_fee".into(),
                    bps: 500,
                    provenance_hash: None,
                },
            ],
            nullifier: rand32(),
            payer_id: agent_a_acct.clone(),
            payer_pub: DualPublicKey {
                ed25519_pub: [0; 32],
                pq_merkle_root: [0; 32],
            },
            payer_sig: empty_sig.clone(),
        },
        &mut agent_a_kp,
    )
    .expect("sign PoC");

    let xfer = SignedTransfer::sign_new(
        "tip-jar".into(),
        500,
        SettlementRail::TestnetCredits,
        1,
        rand32(),
        &mut agent_a_kp,
    )
    .expect("sign transfer");

    let b2 = node_beta
        .ledger
        .mine_block(
            "node-beta",
            &mut val_beta,
            1_796_645_060,
            vec![
                LedgerTx::SettleProofOfRelay(por.clone()),
                LedgerTx::SettleProofOfCompute(poc.clone()),
                LedgerTx::Transfer(xfer),
            ],
        )
        .expect("mine block 2");

    // Verify Merkle inclusion proof for the PoC receipt inside Block 2!
    let leaves: Vec<[u8; 32]> = b2.txs.iter().map(|t| t.leaf_hash()).collect();
    let proof = build_proof(&leaves, 1).unwrap();
    assert!(verify_proof(&b2.header.merkle_root, leaves[1], &proof));

    // Double-spend / replay of the same PoR nullifier MUST fail closed!
    assert!(node_beta
        .ledger
        .mine_block(
            "node-beta",
            &mut val_beta,
            1_796_645_061,
            vec![LedgerTx::SettleProofOfRelay(por)]
        )
        .is_err());

    // Block 3: Signed HTLC Atomic Swap lock + AbuseRevocationSlash with 2-of-3 Threshold LE Escrow!
    let swap_preimage = rand32();
    let swap_hashlock = sha256_hashlock(&swap_preimage);
    let btc_recv_out = derive_one_time_output(&btc_counterparty_stealth.public_address()).unwrap();

    let htlc_contract = HtlcContract::sign_new(
        HtlcContract {
            swap_id: "htlc-btc-signet-001".into(),
            hash_lock_sha256: swap_hashlock,
            sender_id: agent_a_acct.clone(),
            sender_pub: DualPublicKey {
                ed25519_pub: [0; 32],
                pq_merkle_root: [0; 32],
            },
            sender_sig: empty_sig.clone(),
            receiver_id: "ln-market-maker".into(),
            receiver_stealth: btc_recv_out.clone(),
            amount_microcredits: 20_000,
            rail: SettlementRail::TestnetCredits,
            external_rail: ExternalSwapRail::BitcoinLightningTestnet {
                payment_hash_sha256: swap_hashlock,
                satoshis: 500,
                network: "signet".into(),
            },
            timelock_height: 10,
            status: HtlcStatus::Locked,
        },
        &mut agent_a_kp,
    )
    .expect("sign HTLC lock");

    let trustees = vec![
        "cybertip-ca".into(),
        "ncmec-us".into(),
        "counsel-escrow".into(),
    ];
    let audit_meta = b"{\"bond_id\":\"bond-pub-bad-01\",\"attestation_ref\":\"lawful-case-77\"}";
    let (escrow_rec, out_of_band_shares) =
        seal_threshold_escrow("rep-csam-001", "badservice.vpqn", audit_meta, 2, &trustees).unwrap();

    let slash = AbuseRevocationSlash::sign_new(
        AbuseRevocationSlash {
            bond_id: "bond-pub-bad-01".into(),
            revoked_vpqn_addr: "badservice.vpqn".into(),
            reason_code: "CSAM_ZERO_TOLERANCE".into(),
            revoked_at_unix: 1_796_645_120,
            escrow_report_ref: Some("rep-csam-001".into()),
            authority_pub: DualPublicKey {
                ed25519_pub: [0; 32],
                pq_merkle_root: [0; 32],
            },
            authority_sig: empty_sig,
        },
        &mut abuse_auth,
    )
    .expect("sign abuse slash");

    let slash_tx = LedgerTx::SlashAbusiveBond {
        slash,
        escrow: Some(escrow_rec.clone()),
    };

    // Assert serialized LedgerTx contains ZERO Shamir share `y` bytes!
    let tx_bytes = serde_json::to_vec(&slash_tx).expect("serialize slash tx");
    let tx_str = String::from_utf8_lossy(&tx_bytes);
    assert!(!tx_str.contains("\"shares\""));
    for s in &out_of_band_shares {
        let y_json = serde_json::to_string(&s.y).unwrap();
        assert!(
            !tx_str.contains(&y_json),
            "serialized LedgerTx leaked Shamir share y bytes!"
        );
    }

    let _b3 = node_beta
        .ledger
        .mine_block(
            "node-beta",
            &mut val_beta,
            1_796_645_120,
            vec![LedgerTx::HtlcLock(htlc_contract), slash_tx],
        )
        .expect("mine block 3");

    // Block 4: Lightning counterparty reveals SHA-256 preimage to claim the HTLC atomically!
    let _b4 = node_beta
        .ledger
        .mine_block(
            "node-beta",
            &mut val_beta,
            1_796_645_180,
            vec![LedgerTx::HtlcClaim {
                swap_id: "htlc-btc-signet-001".into(),
                preimage: swap_preimage,
            }],
        )
        .expect("mine block 4");

    // Federated peer sync: node-gamma and node-alpha converge cleanly to height 4!
    assert!(node_gamma.sync_from(&node_beta).expect("gamma sync"));
    assert!(node_alpha.sync_from(&node_gamma).expect("alpha sync"));
    assert_eq!(node_alpha.ledger.height(), 4);
    assert_eq!(node_gamma.ledger.height(), 4);
    assert_eq!(node_alpha.ledger.tip_hash(), node_gamma.ledger.tip_hash());
    node_gamma
        .ledger
        .verify_full_chain()
        .expect("full chain verification");

    // Verify exact Dual-Rail & Atomic Royalty Split accounting!
    let st = &node_gamma.ledger.state;
    assert_eq!(
        st.balance(&agent_a_acct, SettlementRail::FiatUsageCredits),
        46_000
    );
    assert_eq!(
        st.balance("relay-hop-1", SettlementRail::FiatUsageCredits),
        4_000
    );
    // 100_000 - 10_000 PoC - 500 transfer - 20_000 HTLC = 69_500
    assert_eq!(
        st.balance(&agent_a_acct, SettlementRail::TestnetCredits),
        69_500
    );
    assert_eq!(st.balance("tip-jar", SettlementRail::TestnetCredits), 500);
    assert_eq!(
        st.balance("primary-creator", SettlementRail::TestnetCredits),
        7_000
    );
    assert_eq!(
        st.balance("upstream-dag-owner", SettlementRail::TestnetCredits),
        2_500
    );
    assert_eq!(
        st.balance("relay-pool", SettlementRail::TestnetCredits),
        500
    );
    assert_eq!(
        st.balance("ln-market-maker", SettlementRail::TestnetCredits),
        20_000
    );
    assert!(st.bonds.get("bond-pub-bad-01").unwrap().slashed);
    assert_eq!(st.slashed_pool_microcredits, 25_000);

    // Verify every stealth recipient recovers ONLY their own unlinkable output via view key!
    assert!(relay_stealth
        .scan_and_recover_spend_key(&relay_one_time)
        .is_some());
    assert!(creator_stealth
        .scan_and_recover_spend_key(&creator_out)
        .is_some());
    assert!(upstream_stealth
        .scan_and_recover_spend_key(&upstream_out)
        .is_some());
    assert!(btc_counterparty_stealth
        .scan_and_recover_spend_key(&btc_recv_out)
        .is_some());
    assert!(creator_stealth
        .scan_and_recover_spend_key(&upstream_out)
        .is_none());

    // Verify Threshold Law-Enforcement Escrow:
    // 1. Serialized LedgerState contains ZERO Shamir share `y` bytes.
    let state_json = serde_json::to_string(st).expect("serialize ledger state");
    assert!(!state_json.contains("\"shares\""));
    for s in &out_of_band_shares {
        let y_json = serde_json::to_string(&s.y).unwrap();
        assert!(
            !state_json.contains(&y_json),
            "serialized LedgerState leaked Shamir share y bytes!"
        );
    }
    // 2. Public record alone (0 shares) or 1 trustee share fails; 2-of-3 external shares recover exact audit metadata!
    let stored_esc = &st.escrow_records[0];
    assert!(open_threshold_escrow(stored_esc, &[]).is_err());
    assert!(open_threshold_escrow(stored_esc, &out_of_band_shares[0..1]).is_err());
    let opened = open_threshold_escrow(
        stored_esc,
        &[out_of_band_shares[0].clone(), out_of_band_shares[2].clone()],
    )
    .unwrap();
    assert_eq!(opened, audit_meta);

    // Tamper detection: modifying a single byte in a historical block MUST break full-chain verification & peer sync!
    let mut tampered_peer = FederatedNode::new(
        "evil-peer",
        node_beta.ledger.trusted_validators.clone(),
        node_beta.ledger.state.trusted_abuse_authorities.clone(),
    );
    tampered_peer.ledger = node_beta.ledger.clone();
    tampered_peer.ledger.blocks[1].header.timestamp_unix += 1;
    assert!(tampered_peer.ledger.verify_full_chain().is_err());
    let mut fresh_node = FederatedNode::new(
        "fresh",
        node_beta.ledger.trusted_validators.clone(),
        node_beta.ledger.state.trusted_abuse_authorities.clone(),
    );
    assert!(fresh_node.sync_from(&tampered_peer).is_err());
}
