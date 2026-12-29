## AugNet v0.1.0-alpha installer preview

**Apache-2.0, testnet-only, MAINNET_ENABLED=false, pre-external-audit**.
Desktop archives are staged. Build from source until the five archives and SHA256SUMS appear together on the official release. The wrapper installs the Go CLI only. The archives also contain the separate Rust testnet ledger.
PyPI, npm and Homebrew instructions below are for review until published.
Use only verified project packages. The launchers require Python 3.9+
with no third-party runtime dependencies. npm also requires Node 18+.

From a reviewed checkout containing these installers, install once into
a fresh user directory, without administrator privileges.

```bash
PREFIX="$HOME/.local/augnet-0.1.0a1/bin" bash scripts/install.sh
export PATH="$HOME/.local/augnet-0.1.0a1/bin:$PATH"
augnet version
```

Windows x64 requires the Python launcher. Run in PowerShell.

```powershell
.\scripts\install.ps1
& "$env:LOCALAPPDATA\augnet\bin\augnet.exe" version
```

Offline, put SHA256SUMS and the matching archives from a trusted source
together. Use `bash scripts/install.sh --local-dir ./downloads` or
`.\scripts\install.ps1 -LocalDir .\downloads`. The online path uses
HTTPS. Local mode verifies a supplied list and trusts
its origin. An archive and its checksums from the same untrusted party
cannot establish authenticity. Mismatch, duplicate entries or unsafe
members abort the install. Existing binaries are preserved. Remove only
the dedicated installation directory to uninstall.

For package review in a new virtual environment, build from this checkout.

```bash
python -m pip install ./python
augnet --wrapper-version
augnet --local-dir ./downloads version
node packaging/npm/augnet/bin/augnet.js --wrapper-version
```

Future distribution names are `augnet==0.1.0a1`, npm `augnet@0.1.0-alpha.1`,
and `packaging/homebrew/augnet.rb` for a reviewed tap. The formula requires
the matching PyPI source archive. Wrappers fetch and check the archive
each time, except for `--wrapper-version` or offline use.

### Build locally

Use Go matching go/go.mod and stable Rust with Cargo.

```bash
(cd go && go build -trimpath -o ../augnet ./cmd/augnet)
./augnet version
cargo build --locked --release --manifest-path ledger/Cargo.toml
./ledger/target/release/augnet-ledger info
```

Confirm MAINNET_ENABLED=false and mainnet_enabled false. The release
workflow produces a review artifact only. Maintainers must verify each
platform and approve publication separately.
