# Homebrew formula for sipgrep 3.
#
# To publish it, copy this file to Formula/sipgrep.rb of a tap repository
# named homebrew-tap (for example github.com/sipcapture/homebrew-tap); then
#
#   brew install sipcapture/tap/sipgrep
#
# For a new release update url and sha256 (the sha256 of the GitHub source
# tarball of the tag: curl -sL <url> | shasum -a 256).
class Sipgrep < Formula
  desc "Capture, display and troubleshoot SIP signaling (sngrep and sipgrep in one)"
  homepage "https://github.com/sipcapture/sipgrep"
  url "https://github.com/sipcapture/sipgrep/archive/refs/tags/3.0.3.tar.gz"
  sha256 "a366a940f3788161213c725b3bc0d1b72c77e17253553c18d048ca9877cb4398"
  license "GPL-3.0-or-later"
  head "https://github.com/sipcapture/sipgrep.git", branch: "master"

  depends_on "go" => :build

  def install
    ldflags = "-s -w -X github.com/sipcapture/sipgrep/internal/version.Commit=brew"
    system "go", "build", *std_go_args(ldflags:), "./cmd/sipgrep"
    etc.install "config/sipgreprc"
    # man page and completions exist from 3.0.2 on
    man1.install "docs/sipgrep.1" if File.exist?("docs/sipgrep.1")
    if File.exist?("completions/sipgrep.bash")
      bash_completion.install "completions/sipgrep.bash" => "sipgrep"
      zsh_completion.install "completions/_sipgrep"
      fish_completion.install "completions/sipgrep.fish"
    end
  end

  def caveats
    <<~EOS
      Live capture reads /dev/bpf*, which needs root:
        sudo sipgrep
      Reading capture files (-I) and HEP (-L) needs no privileges.
    EOS
  end

  test do
    assert_match "sipgrep", shell_output("#{bin}/sipgrep -V")
    assert_match "usage: sipgrep cli", shell_output("#{bin}/sipgrep cli -h")
  end
end
