# AugNet: testnet-only, MAINNET_ENABLED=false, pre-external-audit

Python 3.9+ launcher for [augnet v0.1.0-alpha](https://github.com/augmentation-ai/augnet/releases/tag/v0.1.0-alpha).
No third-party runtime dependencies. Run `augnet --wrapper-version` offline.
Native commands fetch the matching desktop archive and SHA256SUMS on
each invocation. The CLI requires the separately staged desktop release assets. No mainnet support.

Run `augnet --install-dir DIR` to install native binaries once. Use a fresh
directory. To avoid network access, prepend `--local-dir TRUSTED_DIR`
to the options. Supply the verified archives and checksum list together.
Local mode trusts that list, so authenticate it separately. A checksum
does not authenticate the publisher. Use `--` before native arguments
that would otherwise be interpreted by the launcher.
