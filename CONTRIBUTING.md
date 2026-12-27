# Contributing to AugNet

Thank you for contributing to AugNet (`v0.1.0-alpha`, Apache-2.0).

## License & Developer Certificate of Origin (DCO)

All contributions are licensed under the [Apache License 2.0](./LICENSE).
Please include a DCO sign-off on commits:

```text
Signed-off-by: Your Name <you@example.com>
```

## Security & Testnet Rules

1. Keep `MAINNET_ENABLED = false` in compiled code until an independent external cryptographic audit completes.
2. Describe cryptographic and routing properties accurately (`Testnet Only`, `Pre-External-Audit`).
3. Never commit secrets, private hostnames, private IP addresses, or internal infrastructure paths.
4. Keep `augmentation-ai/augnet` cleanly separated from `augmentation-ai/VPQN`.

## Required Verification Before Opening a PR

```bash
cd go
go vet ./...
go test -race -count=1 ./...
CGO_ENABLED=0 go build ./...

cd ../ledger
cargo fmt --check
cargo clippy --locked --offline --all-targets -- -D warnings
cargo test --locked --offline
```
