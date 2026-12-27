# Changelog

All notable changes to AugNet are documented here.

## [v0.1.0-alpha] - 2026-12-27

Initial clean-room Apache-2.0 public testnet preview (`Pre-External-Audit`, `MAINNET_ENABLED = false`).

### Added
- Pure-Go core (`go/`, 15 packages): hybrid `X25519 + ML-KEM-768` (FIPS 203) transport and per-hop onion KEM, mandatory 64-hex SHA-256 certificate pinning with constant-time comparison and validity/EKU checks, self-certifying `*.vpqn` addresses, 4096-byte fixed cells, 3-hop onion circuits, zero-port expose/visit, safety CRLs, BLAKE3 Merkle swarm, federated world shards, reference apps (`humanchat`, `agentmsg`, `signedfeed`, `storefront`, `proxy`), and CLI (`keygen`, `alias`, `relay`, `expose`, `visit`, `proxy`, `version`).
- Rust testnet ledger (`ledger/`, `augnet-ledger`): `MAINNET_ENABLED = false`, `chain_id = "augnet-testnet-v1"`, dual `Ed25519 + BLAKE3-WOTS+-Merkle` signatures, `Ristretto255 + Pedersen` stealth commitments, out-of-band threshold escrow, HTLC atomic swaps, and federated seeding.
- Release hygiene: `CONTRIBUTING.md`, `CHANGELOG.md`, `NOTICE`, `.github/workflows/ci.yml`, and `skills/augnet/SKILL.md` frontmatter.
