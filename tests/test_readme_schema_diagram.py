"""The README's schema diagram is the schema, not a picture of an earlier one."""

import re
from pathlib import Path

from aieval.evalgraph import schema

README = Path(__file__).resolve().parents[1] / "README.md"


def _diagram_edges() -> dict[str, tuple[str, str]]:
    text = README.read_text(encoding="utf-8")
    block = re.search(r"```mermaid\n(.*?)```", text, re.DOTALL)
    assert block, "README.md has no mermaid schema diagram"
    edges = {}
    for line in block.group(1).splitlines():
        m = re.fullmatch(r"\s*(\w+) -->\|(\w+)\| (\w+)\s*", line)
        if m:
            src, rel, dst = m.groups()
            assert rel not in edges, f"{rel} drawn twice"
            edges[rel] = (src, dst)
    return edges


def test_the_diagram_draws_every_edge_and_only_those():
    assert _diagram_edges() == dict(schema.EDGES)


def test_the_diagram_covers_every_label():
    drawn = {label for pair in _diagram_edges().values() for label in pair}
    assert drawn == set(schema.LABELS)
