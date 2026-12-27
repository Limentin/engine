#!/usr/bin/env python3
"""Writes the formula for Homebrew, with the checksums of the archives of a version.

  packaging/macos/formula.py <version> <folder with the archives> > limentin.rb
"""

import hashlib
import sys
from pathlib import Path
from string import Template

FORMULA = Template('''\
# Made by packaging/macos/formula.py in Limentin/engine.
class Limentin < Formula
  desc "Gateway for HTTP, TCP and UDP, with a config API and a console"
  homepage "https://github.com/Limentin"
  version "$version"

  on_arm do
    url "$place/limentin-$version-macos-arm64.tar.gz"
    sha256 "$arm64"
  end
  on_intel do
    url "$place/limentin-$version-macos-amd64.tar.gz"
    sha256 "$amd64"
  end

  depends_on :macos

  def install
    bin.install "bin/limentin"
    share.install Dir["share/*"]
    config = share/"limentin/limentin.toml"
    inreplace config do |text|
      text.gsub! "/run/limentin", "#{var}/run/limentin"
      text.gsub! "/var/log/limentin", "#{var}/log/limentin"
      text.gsub! "/usr/share/limentin", "#{HOMEBREW_PREFIX}/share/limentin"
    end
    (etc/"limentin").install config => "limentin.toml" unless (etc/"limentin/limentin.toml").exist?
  end

  def post_install
    %w[run lib log].each { |folder| (var/folder/"limentin").mkpath }
  end

  service do
    run [opt_bin/"limentin", "run", etc/"limentin/limentin.toml"]
    keep_alive true
    log_path var/"log/limentin/gateway.log"
    error_log_path var/"log/limentin/gateway.log"
  end

  test do
    (testpath/"limentin.toml").write <<~TOML
      [admin]
      socket = "#{testpath}/admin.sock"
    TOML
    assert_match "the config is good", shell_output("#{bin}/limentin check limentin.toml")
  end
end
''')


def main() -> None:
  version, folder = sys.argv[1], Path(sys.argv[2])

  def checksum(processor: str) -> str:
    archive = folder / f"limentin-{version}-macos-{processor}.tar.gz"
    return hashlib.sha256(archive.read_bytes()).hexdigest()

  place = f"https://github.com/Limentin/engine/releases/download/v{version}"
  sums = {processor: checksum(processor) for processor in ("arm64", "amd64")}
  sys.stdout.write(FORMULA.substitute(version=version, place=place, **sums))


if __name__ == "__main__":
  main()
