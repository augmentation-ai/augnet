class Augnet < Formula
  desc "AugNet testnet-only CLI, MAINNET_ENABLED=false, pre-external-audit"
  homepage "https://github.com/augmentation-ai/augnet"
  url "https://files.pythonhosted.org/packages/source/a/augnet/augnet-0.1.0a1.tar.gz"
  version "0.1.0a1"
  sha256 "ec84f8c61e775d008a521b3a9f940f5ae47ed218849b8f9d3b31365e04d094f0"
  license "Apache-2.0"

  depends_on "python@3.13"

  def install
    libexec.install "src/augnet/cli.py"
    python = Formula["python@3.13"].opt_bin/"python3.13"
    (bin/"augnet").write <<~EOS
      #!/bin/bash
      exec "#{python}" -IB "#{libexec}/cli.py" "$@"
    EOS
  end

  test do
    assert_match "0.1.0a1", shell_output("#{bin}/augnet --wrapper-version")
  end
end
