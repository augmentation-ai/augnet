# AugNet Governance

AugNet is maintained by **Augmentation AI** (`admin@augmentationai.com`).

## Decision & Review Model

- Every change is submitted via pull request and reviewed by a maintainer independent of the author.
- Changes to post-quantum transport (`go/pq`), onion routing (`go/onion`), safety/compliance
  (`go/safety`), or settlement ledger rules (`ledger/`) require a second independent review.
- `MAINNET_ENABLED = false` remains enforced in compiled code until an independent external
  cryptographic audit is completed.
- Contributions must pass Go and Rust CI checks, satisfy [CLA.md](CLA.md), and include a DCO
  `Signed-off-by:` trailer per [CONTRIBUTING.md](CONTRIBUTING.md).

## Security & Branding

- Security vulnerabilities are reported privately per [SECURITY.md](SECURITY.md).
- Branding and marks are governed by [TRADEMARKS.md](TRADEMARKS.md).
