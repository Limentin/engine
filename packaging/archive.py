#!/usr/bin/env python3
"""Writes a folder as a `.tar.gz` that only depends on what is in it.

  packaging/archive.py <folder> <file.tar.gz> <seconds since 1970>
"""

import gzip
import sys
import tarfile
from pathlib import Path


def main() -> None:
  folder, file, when = Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3])

  def same_for_all(entry: tarfile.TarInfo) -> tarfile.TarInfo:
    entry.uid = entry.gid = 0
    entry.uname = entry.gname = ""
    entry.mtime = when
    entry.mode = 0o755 if entry.isdir() or entry.mode & 0o100 else 0o644
    return entry

  with (
    file.open("wb") as raw,
    gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=when) as packed,
    tarfile.open(fileobj=packed, mode="w", format=tarfile.PAX_FORMAT) as archive,
  ):
    # `add` goes through the folders in the order of the names.
    archive.add(folder, arcname=folder.name, filter=same_for_all)


if __name__ == "__main__":
  main()
