"""`make fetch` accepts the pinned D3FEND downloads only when both match (aieval/checksums.py)."""

import hashlib
from pathlib import Path

import pytest

from aieval import checksums
from aieval.checksums import ChecksumError

REPO = Path(__file__).resolve().parent.parent
NAMES = ["d3fend.csv", "d3fend-full-mappings.json"]


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def raw(tmp_path):
    """Two good `.part` downloads, an old copy of each already in place, and their sums."""
    d = tmp_path / "raw"
    d.mkdir()
    files = {"d3fend.csv": b"ID,new\n", "d3fend-full-mappings.json": b'{"new": 1}'}
    for name, data in files.items():
        (d / f"{name}.part").write_bytes(data)
        (d / name).write_bytes(b"old")
    sums = tmp_path / "SHA256SUMS"
    sums.write_text("# a comment\n\n" + "".join(f"{digest(v)}  {k}\n" for k, v in files.items()))
    return d, sums


def test_both_match_so_both_are_renamed(raw):
    d, sums = raw
    checksums.accept(sums, d, NAMES)
    assert (d / "d3fend.csv").read_bytes() == b"ID,new\n"
    assert (d / "d3fend-full-mappings.json").read_bytes() == b'{"new": 1}'
    assert not list(d.glob("*.part"))


def test_a_name_missing_from_the_sums_file_fails_instead_of_passing(raw):
    """The review's case: a missing entry must not read as nothing to check."""
    d, sums = raw
    sums.write_text("\n".join(l for l in sums.read_text().splitlines() if "mappings" not in l))
    with pytest.raises(ChecksumError, match="d3fend-full-mappings.json: 0 entries"):
        checksums.accept(sums, d, NAMES)
    assert (d / "d3fend.csv").read_bytes() == b"old"


def test_one_bad_file_renames_neither(raw):
    """A good CSV is not moved into place beside an old mappings file."""
    d, sums = raw
    (d / "d3fend-full-mappings.json.part").write_bytes(b'{"cut off')
    with pytest.raises(ChecksumError, match="does not match.*Only the .part files"):
        checksums.accept(sums, d, NAMES)
    assert (d / "d3fend.csv").read_bytes() == b"old"
    assert (d / "d3fend.csv.part").exists()


def test_a_name_listed_twice_is_refused(raw):
    d, sums = raw
    first = sums.read_text().splitlines()[2]
    sums.write_text(sums.read_text() + first + "\n")
    with pytest.raises(ChecksumError, match="2 entries"):
        checksums.accept(sums, d, NAMES)


def test_a_download_that_never_arrived_is_refused(raw):
    d, sums = raw
    (d / "d3fend.csv.part").unlink()
    with pytest.raises(ChecksumError, match="was not downloaded"):
        checksums.accept(sums, d, NAMES)


@pytest.mark.parametrize("line", ["not-a-digest  d3fend.csv", "ab" * 32])
def test_a_malformed_sums_line_is_refused(tmp_path, line):
    sums = tmp_path / "SHA256SUMS"
    sums.write_text(line + "\n")
    with pytest.raises(ChecksumError):
        checksums.read_sums(sums)


def test_the_command_line_exits_non_zero_on_failure(raw, capsys):
    d, sums = raw
    (d / "d3fend.csv.part").write_bytes(b"tampered")
    assert checksums.main([str(sums), str(d), *NAMES]) == 1
    assert "checksum check failed" in capsys.readouterr().err


def test_the_checked_in_sums_pin_both_d3fend_files_once():
    sums = checksums.read_sums(REPO / "data" / "SHA256SUMS")
    assert {name: len(d) for name, d in sums.items()} == {name: 1 for name in NAMES}
