# AugNet (`v0.1.0-alpha`)

[![AugNet v0.1.0-alpha Apache-2.0](https://img.shields.io/badge/AugNet-v0.1.0--alpha%20Apache--2.0-1967ac.svg)](https://github.com/augmentation-ai/augnet/blob/main/LICENSE)
[![Testnet Only Pre-Audit](https://img.shields.io/badge/Status-Testnet%20Only%20Pre--Audit-1967ac.svg)](https://github.com/augmentation-ai/augnet/blob/main/SECURITY.md)
[![Verification Briefs](https://img.shields.io/badge/Verification-Briefs-1967ac.svg)](https://augmentationai.com/security/#verification)

[Quick Start](#quick-start-100-offline-verification) | [Architecture](ARCHITECTURE.md) | [Security & Pre-Audit Limits](SECURITY.md) | [License](LICENSE)

**AugNet** is the open-source (Apache-2.0-licensed), post-quantum decentralized internet layer from [Augmentation AI](https://augmentationai.com): multi-hop post-quantum onion routing, self-certifying `*.vpqn` service addresses, zero-port service exposure, signed MCP and web discovery, end-to-end encrypted apps, BLAKE3 content-addressed swarm distribution, federated multiplayer world shards, and a confidential Proof-of-Relay / Proof-of-Useful-Work (PoUW) testnet settlement ledger.

> **Status (`v0.1.0-alpha` -- Pre-External-Audit Testnet Preview):**
> - Cryptography and protocol code have undergone internal adversarial review, **not** yet an independent third-party cryptographic audit.
> - AugNet provides **multi-hop post-quantum onion routing and metadata minimization** -- no overlay network is invulnerable to global passive traffic correlation.
> - The Rust settlement ledger runs strictly in **testnet mode (`chain_id = "augnet-testnet-v1"`, `mainnet_enabled = false`)** -- there is no mainnet launch, no public token sale, and no ICO.
> - Licensed under the **Apache License 2.0** ([LICENSE](./LICENSE)).

---

## Two-Repo Boundary & Product Family

Augmentation AI maintains clean separation between its private device mesh and its decentralized internet layer:

| Repository / Product | Role |
|---|---|
| **[`augmentation-ai/augnet`](https://github.com/augmentation-ai/augnet)** *(this repo)* | Decentralized post-quantum internet: `*.vpqn` onion sites & MCPs, pluggable search indexers, BLAKE3 swarm file-sharing, federated world shards, encrypted apps, and PoUW testnet ledger. |
| **[`augmentation-ai/VPQN`](https://github.com/augmentation-ai/VPQN)** | Standalone Post-Quantum WireGuard private device mesh (separate repo; zero WireGuard mesh code lives here). |
| **[`augmentation-ai/augmem`](https://github.com/augmentation-ai/augmem)** | Long-term persistent memory and agent skills. |
| **`augvault`** | Companion encrypted local vault and biometric-gated credential/spend boundary. |

---

## What Works Today (`v0.1.0-alpha`)

### 1. Pure-Go Standard Library Core (`go/`, Go 1.25+, zero external dependencies)

> **Post-Quantum Scope Clarification (`v0.1.0-alpha`):** The Go core (`go/pq`) implements hybrid `X25519 + ML-KEM-768` (FIPS 203) transport and per-hop onion key encapsulation. The Rust ledger crate (`ledger/`) implements dual `Ed25519 + BLAKE3-WOTS+-Merkle` post-quantum signatures and `Ristretto255 + Pedersen` stealth commitments; it does not bundle an `ML-KEM-768` transport implementation in Rust.
- **Post-Quantum Transport (`go/pq`):** TLS 1.3 enforcing `X25519MLKEM768` (`PQRequire`) with mandatory 64-hex SHA-256 certificate pinning (fail-closed on empty/malformed pins) plus Hybrid X25519 + ML-KEM-768 (FIPS 203) per-hop key encapsulation.
- **Self-Certifying Addresses (`go/addr`):** Ed25519 + Hybrid KEM public keys bound cryptographically to `<base32>.vpqn` addresses and signed, rollback-protected alias records.
- **3-Hop Post-Quantum Onion Circuits (`go/cell`, `go/onion`):** Fixed 4096-byte CSPRNG-padded cells, layered per-hop encryption, pinned `handleExtendPQ`, bounded timeouts, per-circuit Proof-of-Relay counters, and zero-port outbound rendezvous introduction.
- **Zero-Port Services & Signed MCP Discovery (`go/service`):** `augnet expose` / `augnet visit` with signed `ServiceManifest`, origin-bound ephemeral `BotCookie`, and `EXTERNAL_VPQN_UNTRUSTED_DATA` prompt-injection framing.
- **Day-1 Zero-Tolerance Safety Layer (`go/safety`):** Hosted public relays scoped strictly to typed Agent-RPC / MCP / text-API profiles (blocking raw/disguised binary and media ingress), verified publisher attestation + revocable bond for hosted public directories (keeping private/allowlist/self-hosted meshes fast and general-purpose), deterministic hash-check hooks with PQ-sealed lawful compliance reporting (NCMEC / Cybertip.ca / RCMP), and fail-closed length-prefixed signed CRLs (`vpqn-abuse-revocation-v2`).
- **Native Reference Applications (`go/apps/`):**
  - `humanchat` -- E2EE direct and group messaging over `*.vpqn` with per-session ratcheting and attachment pointers.
  - `agentmsg` -- Typed, signed bot-to-bot and human-to-bot task delegation with sandboxed untrusted-data framing.
  - `signedfeed` -- Cryptographically signed creator posts and follower pull/verify feeds.
  - `storefront` -- Self-hosted creator/tool storefronts with signed licensing and provenance splits.
  - `proxy` -- Local loopback-only `.vpqn` browser proxy enforcing strict CSP and returning `403 Forbidden` on all clearnet requests (zero clearnet/LAN leakage).
- **Content-Addressed P2P Swarm (`go/swarm`):** Pure-Go BLAKE3-256 + SHA-256 Merkle chunking, `SliceCount`-verified lawful `AssetManifest` with 10,000 bps provenance royalty splits, two-level `O(log N)` index-bound Merkle Proof-of-Storage (`VerifyMerkleProofBound`), CRL enforcement, and multi-peer PQ-TLS chunk assembly with tamper quarantine.
- **Federated World Shards (`go/world`):** 1-RTT Hybrid X25519 + ML-KEM-768 + Ed25519 + AES-256-GCM UDP transport with 64-packet sliding replay window, AEAD-authenticated session close, `SessionID` collision defense, bounded active session caps, and anti-duplication cross-shard portal locks with canonical coordinate commitments.

### 2. Rust Confidential Micro-Settlement Testnet Ledger (`ledger/`, `augnet-ledger`)
- Strictly **`mainnet_enabled = false`** (`chain_id = "augnet-testnet-v1"`).
- **Dual Post-Quantum Signatures:** Ed25519 + stateful BLAKE3 WOTS+ Merkle signatures (`DualPublicKey::account_id()` cryptographic account binding on every debiting transaction).
- **Confidential Accounting:** Ristretto255 one-time stealth outputs and Pedersen value commitments.
- **Dual Settlement Rails:** Prepaid `FiatUsageCredits` + `TestnetCredits`, Proof-of-Relay / Proof-of-Compute receipts, exact 10,000 bps atomic provenance royalty splits, checked overflow arithmetic, full deterministic `state_root` (committing balances, spent nullifiers, bonds, HTLCs, slashed pool, and escrow records), and atomic testnet HTLC swaps.
- **Out-of-Band Threshold Compliance Escrow:** `t-of-n` Shamir secret sharing over GF(256) where **zero Shamir shares ever touch the public ledger** (`#[serde(deny_unknown_fields)]`), with strict distinct `(trustee_id, x)` validation and length-prefixed `vpqn-le-escrow-mac-v2`.
- **Federated Peering:** Signed seed-peer bootstrap lists, peer exchange (PEX), anti-leech minimum contribution ratio checks, and voluntary authorized `SnapshotPinBackend` mirroring.

---

## Quick Start (100% Offline Verification)

### Prerequisites
- **Go 1.25.0+** (zero third-party Go modules required)
- **Rust 1.85+ / Cargo** (for `ledger/`)

### Run All Go Tests (`-race`) & Build `augnet` CLI
```bash
cd go
go vet ./...
go test -race -count=1 ./...
go build -o ../bin/augnet ./cmd/augnet
../bin/augnet keygen
```

### Run All Rust Ledger Tests & Inspect Testnet Info
```bash
cd ledger
cargo test --offline
cargo run --offline -- info
```

Expected `augnet-ledger info` output:
```json
{"binary":"augnet-ledger","chain_id":"augnet-testnet-v1","mainnet_enabled":false,"sig_suite":"Ed25519+BLAKE3-WOTS+-Merkle","stealth":"Ristretto255+Pedersen","rails":["FiatUsageCredits","TestnetCredits","HTLC-BitcoinLightningTestnet"]}
```

---

## 6-Layer Security & Rollout Architecture

See **[ARCHITECTURE.md](./ARCHITECTURE.md)** and **[SECURITY.md](./SECURITY.md)** for the full multi-layer defense-in-depth blueprint before any future mainnet consideration:
1. **Zero-port PQ onion transport + strict clearnet/LAN egress air-gap** *(implemented in `v0.1.0-alpha`)*.
2. **Throwaway Firecracker MicroVM / WASI capability sandboxes & Zero Client-OS Trust** *(roadmap)*.
3. **Deterministic prompt-injection airlock + biometric-gated tool/wallet firewall** *(airlock framing implemented; biometric hardware gate roadmap)*.
4. **BLAKE3 content-addressed Swarm, quorum PoUW & Day-1 zero-tolerance safety CRLs** *(core implemented in `v0.1.0-alpha`)*.
5. **Hardware-isolated spend keys (`augvault.dbf`), per-session micro-spend caps & external cryptographic audit** *(strictly `mainnet_enabled = false` until audited)*.
6. **Neutral pluggable search indexers (`vpqn-index`), origin-shielded rendezvous UDP game hosting, and Phase 1 native Launchpad GUI -> Phase 2 public read-only clearnet gateways** *(roadmap)*.

---

## Repository Layout

```text
.
|-- LICENSE                  # Apache License 2.0
|-- README.md                # Overview & quick-start
|-- ARCHITECTURE.md          # 6-layer security, search, game relay & Launchpad design
|-- SECURITY.md              # Threat model, safety CRLs & vulnerability disclosure
|-- go/                      # Pure-Go 1.25 stdlib module (15 packages, zero external deps)
|   |-- pq/                  # PQ TLS 1.3 (X25519MLKEM768) + Hybrid KEM-768
|   |-- addr/                # Self-certifying *.vpqn identities & signed aliases
|   |-- cell/                # 4096B CSPRNG-padded fixed cells
|   |-- onion/               # 3-hop PQ onion circuits, relays & rendezvous
|   |-- safety/              # Public service profiles, attestations, hash hooks & CRLs
|   |-- service/             # Zero-port expose/visit, signed manifests & BotCookie
|   |-- apps/                # humanchat, agentmsg, signedfeed, storefront, proxy
|   |-- swarm/               # Pure-Go BLAKE3 Merkle chunking, PoUW & multi-peer fetch
|   |-- world/               # 1-RTT PQ UDP shards, anti-duplication portals & provenance
|   |-- e2e/                 # 3-hop MCP end-to-end integration tests
|   `-- cmd/augnet/          # CLI entrypoint (keygen, alias, relay, expose, visit, proxy)
|-- ledger/                  # Rust augnet-ledger testnet crate (mainnet_enabled = false)
`-- skills/augnet/SKILL.md   # Agent skill guide for AugNet
```

## License & Contributions

- **License ([LICENSE](./LICENSE)):** AugNet is open source under the **Apache License 2.0** (`Copyright 2026 Augmentation AI`). You may freely use, inspect, modify, self-host, distribute, and build applications on AugNet under the terms of `LICENSE`.
- **Contributions:** Community issues and pull requests are welcome under the same Apache License 2.0.

## Offline Bundle Verification Note

If you receive the clean-room Apache-2.0 source archive (`augnet-cleanroom-v0.1.0-alpha-apache-2.0.tar.gz`), verify its checksum and extract:

```bash
sha256sum --strict -c SHA256SUMS
tar -xzf augnet-cleanroom-v0.1.0-alpha-apache-2.0.tar.gz
```
