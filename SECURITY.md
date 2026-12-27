# Security Policy (`v0.1.0-alpha`)

## Pre-External-Audit Notice

AugNet `v0.1.0-alpha` is an early open-source (Apache-2.0) engineering preview. All cryptographic primitives, Go packages, and Rust ledger modules have passed internal adversarial review and race-detector test suites, **but have not yet undergone an independent external cryptographic audit**.

- **Do not rely on `v0.1.0-alpha` for life-critical anonymity or real-value financial settlement.**
- The Rust settlement ledger enforces `MAINNET_ENABLED = false` (`chain_id = "augnet-testnet-v1"`).
- AugNet provides **multi-hop post-quantum onion routing and metadata minimization**; like all low-latency overlay networks, it does not claim immunity to global passive traffic-correlation adversaries.

## Core Security Invariants Verified in `v0.1.0-alpha`

1. **Mandatory Post-Quantum TLS & Pinning (`go/pq`):** `PQRequire` rejects classical-only `X25519` handshakes; `ClientConfig` fails closed on empty, malformed, or mismatched 64-hex SHA-256 certificate pins.
2. **Length-Prefixed Domain-Separated Preimages:** All signing and MAC preimages use explicit versioned domain tags and `u32-BE` length-prefixed framing (`receipts.rs`, `htlc.rs`, `escrow.rs`, `revocation.go`, `cookie.go`, `swarm`, `world`) to prevent cross-field boundary collisions.
3. **Out-of-Band Threshold Escrow (`ledger/src/escrow.rs`):** Public `ThresholdEscrowRecord` structs strictly omit Shamir shares (`#[serde(deny_unknown_fields)]`), validate distinct `1 <= x <= total_trustees` and distinct non-empty `trustee_id`, and are committed inside `LedgerState::compute_state_root()`.
4. **Index-Bound PoUW Merkle Proofs (`go/swarm`):** `VerifyMerkleProofBound` binds every proof to `expectedIndex`, `totalLeaves`, exact tree height, sibling side bits, and odd-leaf self-duplication, and `AssetManifest.Verify` enforces exact `SliceCount` consistency.
5. **Authenticated UDP Session Lifecycle & Anti-Duplication Portals (`go/world`):** `udpMsgClose` requires AEAD authentication + replay check; `ClientHello` rejects colliding `SessionID`s and caps active sessions; `AdmitCharacterFromPortal` enforces 32-byte `callerPub == tok.PlayerPub`, duplicate character refusal before lock consumption, `NaN`/`Inf` rejection, and canonical coordinate hashing.
6. **Zero-Tolerance Abuse & Egress Isolation (`go/safety`, `go/apps/proxy`):** Hosted public relays reject binary/media streams; signed CRLs fail closed; local `.vpqn` proxy enforces loopback-only binding, strict CSP, and `403` clearnet blocking.

## Reporting a Vulnerability

Please report suspected security issues privately via GitHub Security Advisories on `https://github.com/augmentation-ai/augnet` before public disclosure. Include a minimal reproduction or failing test case where possible.
