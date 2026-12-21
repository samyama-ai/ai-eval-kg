"""Accept downloaded `.part` files only when every one matches its pinned SHA-256.

`make fetch` downloads each pinned file to `<name>.part` and calls this. It
checks *all* of them against `data/SHA256SUMS` before renaming *any*, so a
failure leaves only `.part` files behind and never one new file next to an old
one. A name with no entry, or with two, is an error: a missing entry must not
read as "nothing to check".

Pure Python (hashlib), so it runs where `sha256sum` does not, such as stock macOS.

    python -m aieval.checksums data/SHA256SUMS data/raw d3fend.csv d3fend-full-mappings.json
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path


class ChecksumError(Exception):
    """A pinned download is missing from the sums file or does not match it."""


def read_sums(path: Path | str) -> dict[str, list[str]]:
    """`name -> [digest, ...]` from a `sha256sum`-format file.

    Blank lines and `#` comments are skipped. A name listed twice keeps both
    digests, so the caller can refuse the ambiguity instead of picking one.
    """
    sums: dict[str, list[str]] = {}
    for n, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2:
            raise ChecksumError(f"{path}:{n}: expected '<sha256>  <name>', got {line!r}")
        digest, name = parts
        name = name.lstrip("*")  # sha256sum's binary-mode marker
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest.lower()):
            raise ChecksumError(f"{path}:{n}: {digest!r} is not a SHA-256 digest")
        sums.setdefault(name, []).append(digest.lower())
    return sums


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def accept(sums_file: Path | str, raw_dir: Path | str, names: list[str]) -> None:
    """Check every `<name>.part` in `raw_dir`, then rename them all to `<name>`.

    Raises `ChecksumError` naming every problem found; nothing is renamed then.
    """
    sums = read_sums(sums_file)
    raw = Path(raw_dir)
    problems = []
    for name in names:
        part = raw / f"{name}.part"
        digests = sums.get(name, [])
        if len(digests) != 1:
            problems.append(f"{name}: {len(digests)} entries in {sums_file}, expected exactly 1")
        elif not part.is_file():
            problems.append(f"{name}: {part} was not downloaded")
        elif (got := sha256(part)) != digests[0]:
            problems.append(f"{name}: sha256 {got} does not match {digests[0]} in {sums_file} "
                            f"(a partial download, or a version the sums are not for)")
    if problems:
        raise ChecksumError("; ".join(problems) + f". Only the .part files were left in {raw}.")
    for name in names:
        (raw / f"{name}.part").replace(raw / name)


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        accept(argv[0], argv[1], argv[2:])
    except ChecksumError as e:
        print(f"checksum check failed: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
