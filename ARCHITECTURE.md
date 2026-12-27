# AugNet Architecture & 6-Layer Defense-in-Depth Roadmap

This document specifies the system architecture of **AugNet** (`github.com/augmentation-ai/augnet`), clearly distinguishing what is **implemented and tested in `v0.1.0-alpha`** from what is **planned prior to any public/mainnet rollout**.

---

## Core Design Principles

1. **Clean Separation from Private Device Meshes:** AugNet is a decentralized post-quantum overlay internet (`*.vpqn` services, MCPs, feeds, swarms, game shards, and PoUW testnet ledger). Private device-to-device WireGuard networking lives separately in [`augmentation-ai/VPQN`](https://github.com/augmentation-ai/VPQN).
2. **Zero Client-OS Trust:** AugNet assumes peers on the open network may run custom, hardened, or adversarial operating systems. Protocol safety never relies on trusting a remote client's OS: every invariant is enforced cryptographically via verifiable proofs, quorums, Merkle commitments, and local host-side isolation -- while keeping AugNet clean and portable for legitimate custom-OS integration.
3. **Honest Security & Testnet Discipline:** AugNet provides **multi-hop post-quantum onion routing and metadata minimization** (not immunity to global passive traffic correlation). The ledger enforces `MAINNET_ENABLED = false` in compiled code until full multi-layer isolation and an independent external security audit are completed.
4. **Day-1 Zero-Tolerance Safety Without Private Peeking:** Hosted public relays and public directories enforce strict typed scopes, publisher attestations, deterministic hash-check hooks, fail-closed signed CRLs, and out-of-band threshold compliance escrow -- while private, allowlisted, and self-hosted meshes remain fast, general-purpose, and end-to-end encrypted.

---

## The 6-Layer Security & Product Architecture

| Layer | Capability | `v0.1.0-alpha` Status | Pre-Mainnet Target |
|---|---|---|---|
| **Layer 1** | Zero-port PQ onion transport (`X25519MLKEM768` + 4096B cells) & strict clearnet/LAN egress air-gap | **Implemented** (`go/pq`, `go/cell`, `go/onion`, `go/apps/proxy`) | Per-app network namespace (`IPAddressDeny=any`) |
| **Layer 2** | Throwaway Firecracker MicroVM / WASI capability sandboxing (seccomp, zero default host access) | **Planned** (interface boundaries defined) | Mandatory isolation for every remote MCP & PoC job |
| **Layer 3** | Deterministic prompt-injection airlock & biometric-gated tool/wallet firewall | **Partial** (`EXTERNAL_VPQN_UNTRUSTED_DATA`, signed manifests, CSP) | Biometric hardware confirmation on local shell/vault/spend actions |
| **Layer 4** | BLAKE3 content-addressed Swarm, quorum PoUW verification & Day-1 safety CRLs | **Implemented** (`go/swarm`, `go/safety`) | Multi-observer quorum PoUW slashing & distributed CRL gossip |
| **Layer 5** | Hardware-isolated spend keys (`augvault.dbf`), per-session micro-spend caps & confidential ledger | **Testnet Implemented** (`ledger/`, `mainnet_enabled = false`) | `augvault.dbf` spend-key boundary + independent external audit |
| **Layer 6** | Neutral pluggable search indexers (`vpqn-index`), origin-shielded game relay & Launchpad UX | **Core Primitives Ready** (`go/world`, `go/apps/signedfeed`) | `vpqn-index` protocol, rendezvous UDP game relays & Launchpad GUI |

---

### Layer 1: Zero-Port Post-Quantum Onion Transport & Egress Air-Gap
- **Self-Certifying Addressing (`go/addr`):** Every service address (`<base32>.vpqn`) is derived deterministically from its Ed25519 signing public key and Hybrid X25519 + ML-KEM-768 encapsulation key, eliminating central DNS/CA single points of failure.
- **3-Hop Post-Quantum Onion Circuits (`go/onion`, `go/cell`):** Every link enforces TLS 1.3 with `X25519MLKEM768` and mandatory 64-hex SHA-256 certificate pinning (`pq.ClientConfig` fails closed on empty or malformed pins). Inside the tunnel, fixed 4096-byte CSPRNG-padded cells carry layered per-hop Hybrid KEM-768 encryption.
- **Zero Inbound Ports (`go/service`):** Publishers dial **outbound** to rendezvous relays; clients meet them at the rendezvous point without either party opening inbound firewall ports.
- **Strict Egress Air-Gap (`go/apps/proxy`):** The local loopback-only `.vpqn` proxy refuses non-loopback bind addresses, enforces strict `Content-Security-Policy` headers, and returns `403 Forbidden` for any non-`.vpqn` clearnet URL so untrusted pages cannot leak host IP or LAN state.

---

### Layer 2: Throwaway MicroVM / WASI Sandboxing (Zero Client-OS Trust)
- Because AugNet enables users and agents to host websites, expose MCP tools, exchange code/data, and execute Proof-of-Useful-Work jobs across mutually untrusted peers, **no remote payload may ever execute directly on the host OS**.
- **Target Execution Model:**
  - Every user-hosted MCP tool call or remote PoC/PoUW compute job runs inside an ephemeral **Firecracker MicroVM** or **WASI capability-restricted sandbox** with strict `seccomp-bpf` filters, read-only rootfs, zero default host filesystem/LAN access, and hard CPU/memory/wall-clock ceilings.
  - Because remote peers may run modified client operating systems, every network result is validated cryptographically (signed receipts, BLAKE3 Merkle commitments, quorum verification) rather than trusting client-side attestations.

---

### Layer 3: Deterministic Prompt-Injection Airlock & Biometric Tool/Wallet Firewall
- **Untrusted Data Airlock (`go/service`, `go/apps/agentmsg`, `go/apps/proxy`):** All content fetched from remote `*.vpqn` services is schema-verified against the publisher's signed `ServiceManifest` and wrapped with explicit `EXTERNAL_VPQN_UNTRUSTED_DATA` provenance framing.
- **Biometric Tool & Wallet Firewall (Roadmap):** Untrusted `.vpqn` content may never autonomously invoke local shell commands, read private vault records, or authorize credit/crypto transfers. High-privilege actions cross a separate local biometric/user-confirmed gate backed by `augvault.dbf`.

---

### Layer 4: BLAKE3 Swarm Distribution, Quorum PoUW & Day-1 Safety CRLs
- **Content-Addressed Swarm (`go/swarm`):** Lawful open-source, game-asset, and dataset bundles are chunked with pure-Go BLAKE3-256 (or SHA-256) Merkle trees and signed as an `AssetManifest` with strict `SliceCount` consistency and atomic 10,000 bps creator/seeder provenance royalty splits.
- **Verifiable Storage Proofs (`go/swarm/pouw.go`):** Two-level `O(log N)` Merkle Proof-of-Storage (`VerifyMerkleProofBound`) binds every challenge response to exact `LeafIndex`, `totalLeaves`, exact tree height, and odd-leaf self-duplication rules so partial-storage cheating fails closed.
- **Day-1 Zero-Tolerance Safety Layer (`go/safety`):**
  - Hosted public relays enforce `ProfileMCP` / `ProfileTypedAPI` / `ProfileTextCode` and reject raw or magic-byte-disguised binary/media ingress.
  - Public directory publishing requires signed `PublisherAttestation` plus a revocable bond; private, allowlisted, and self-hosted meshes skip public-directory friction.
  - Deterministic hash-check hooks (`MediaSafetyChecker`) emit PQ-sealed lawful compliance reports (`SealedLEReport`) for NCMEC / Cybertip.ca / RCMP without plaintext exposure or public doxxing.
  - Signed `AbuseRevocationCert` CRLs (`vpqn-abuse-revocation-v2`, `u32-BE` length-prefixed, closed reason enum) immediately cut off revoked keys across relays, directories, swarms, and clients.

---

### Layer 5: Confidential Micro-Settlement Testnet Ledger & Spend-Key Isolation
- **Strict Testnet Guard (`ledger/`):** `MAINNET_ENABLED = false` and `TESTNET_CHAIN_ID = "augnet-testnet-v1"` are compiled invariants verified on every block.
- **Cryptographic Integrity:**
  - Dual Ed25519 + stateful BLAKE3 WOTS+ Merkle signatures (`DualPublicKey::account_id()` binds every debiting transaction to the signing keypair).
  - Ristretto255 unlinkable one-time stealth outputs and Pedersen value commitments.
  - Checked `u64` overflow arithmetic (`LedgerError::Overflow`) and full deterministic `compute_state_root()` (`vpqn-state-root-v3`) committing balances, `spent_nullifiers`, `bonds`, `htlcs`, `slashed_pool_microcredits`, and `escrow_records`.
  - Out-of-band `t-of-n` Shamir threshold compliance escrow (`ThresholdEscrowRecord` with `#[serde(deny_unknown_fields)]` -- **zero shares are ever published on-ledger**).
  - Atomic SHA-256 HTLC swaps (testnet credits <-> Bitcoin/Lightning testnet or prepaid fiat usage credit vouchers) and federated peering with signed seed lists, PEX, anti-leech contribution checks, and voluntary authorized `SnapshotPinBackend` mirroring.
- **Hardware-Isolated Spend Keys (Roadmap):** Before any future non-testnet rail, spend keys reside exclusively in hardware-backed `augvault.dbf` with per-session micro-spend caps and explicit human confirmation.

---

### Layer 6: Pluggable Search (`vpqn-index`), Origin-Shielded Game Hosting & Launchpad UX

#### 6A. Neutral Open Pluggable Search Indexers (`vpqn-index`)
- AugNet defines a neutral, open indexer and ranking protocol so communities and users can publish custom federated search indexes, MCP/site directories, and open/personal media catalogs over `*.vpqn`.
- Clients subscribe to whichever signed indexers they choose -- zero centralized censorship bottleneck.
- **Strict Neutrality & Safe Harbor:** Augmentation AI never builds, ships, or promotes DRM-bypass tools or copyright-infringing scrapers; all official directories enforce lawful licensing manifests and Day-1 safety CRLs.

#### 6B. Origin-Shielded Rendezvous Game Hosting
- Community multiplayer game servers (including AugNet's planned flagship live game world node) never expose their real host IP address to players:
  1. **Zero Inbound Ports + Namespace Egress Lock:** The game server runs with zero open inbound ports and strict `IPAddressDeny=any` host egress policy, dialing **outbound only** through AugNet PQ tunnels.
  2. **Split Control & Real-Time Media Planes:**
     - **Control & Discovery Plane:** 3-hop PQ onion circuits (`*.vpqn`) for lobby discovery, character portal lock verification, and signed world-pack provenance manifests.
     - **Rendezvous Edge Relay UDP Plane:** Low-latency 1-RTT Hybrid X25519 + ML-KEM-768 + Ed25519 + AES-256-GCM UDP (`go/world/udp_transport.go`) where **both client and game server dial outbound** to an ephemeral PoUW rendezvous edge relay -- shielding host IP/location and absorbing volumetric DDoS with fast relay failover, while preserving Day-1 CRL enforcement.

#### 6C. Launchpad UX & Phased Rollout
- **Phase 1 -- Native Launchpad Clients First:** Desktop, Android, and standalone open-source (Apache-2.0) AugNet clients ship a Steam / Stremio / Browser hybrid Launchpad GUI where top starred projects, multiplayer game worlds, MCP servers, music/media channels, and community sites appear on the home shelf via user-chosen pluggable indexers.
- **Phase 2 -- Read-Only Clearnet Gateways:** Once live community nodes and projects mature, optional public read-only clearnet gateways provide web-shareable previews with 1-click handoff into the native AugNet client.
