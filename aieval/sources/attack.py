"""Build a `SourceGraph` from the MITRE ATT&CK Enterprise STIX 2.1 bundle.

ATT&CK is loaded for one reason D3FEND alone cannot serve: **the denominator**.
D3FEND's mappings only contain techniques that *have* a mapping, so a suite built
from D3FEND alone can never say what fraction of the attack surface it covers, and
can never ask a question whose honest answer is "D3FEND has no countermeasure for
this". Both of those need the full technique universe.

Node ids are the same scheme `d3fend.py` uses (`attack:tech:T1055.011`), so the two
sources federate by construction rather than by a merge pass — the same
`(label, key, value)` identity the cross-KG dedup ADR uses.

Revoked and deprecated techniques are loaded but flagged, never silently dropped:
a probe generator must be able to *exclude* them deliberately, and a coverage
figure that quietly counts them is wrong in a way nobody can see.
"""

from __future__ import annotations

import json
from pathlib import Path

from ..sourcegraph import InMemoryGraph
from .d3fend import (
    HAS_PARENT,
    IN_TACTIC,
    OFFENSIVE_TACTIC,
    OFFENSIVE_TECHNIQUE,
    off_tactic_id,
    off_tech_id,
)

ATTACK_SOURCE = "mitre-attack"


def attack_id_of(obj: dict) -> str | None:
    """The `Txxxx[.yyy]` id, which lives in the external references, not the STIX id."""
    for ref in obj.get("external_references", ()):
        if ref.get("source_name") == ATTACK_SOURCE and ref.get("external_id"):
            return str(ref["external_id"]).strip().upper()
    return None


def parent_id_of(attack_id: str) -> str | None:
    """`T1055.011` -> `T1055`. Sub-technique parenthood is encoded in the id itself."""
    if "." not in attack_id:
        return None
    return attack_id.split(".", 1)[0]


def load_tactics(objects: list[dict], graph: InMemoryGraph) -> int:
    count = 0
    for obj in objects:
        if obj.get("type") != "x-mitre-tactic":
            continue
        shortname = (obj.get("x_mitre_shortname") or "").strip()
        if not shortname:
            continue
        graph.add_node(
            off_tactic_id(shortname),
            OFFENSIVE_TACTIC,
            name=obj.get("name") or shortname,
            shortname=shortname,
            source=ATTACK_SOURCE,
        )
        count += 1
    return count


def load_techniques(objects: list[dict], graph: InMemoryGraph) -> int:
    """Add every attack-pattern. Returns the number added."""
    added = 0
    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue
        attack_id = attack_id_of(obj)
        if not attack_id:
            continue
        graph.add_node(
            off_tech_id(attack_id),
            OFFENSIVE_TECHNIQUE,
            attack_id=attack_id,
            name=obj.get("name"),
            is_subtechnique=bool(obj.get("x_mitre_is_subtechnique")) or "." in attack_id,
            revoked=bool(obj.get("revoked")),
            deprecated=bool(obj.get("x_mitre_deprecated")),
            platforms=tuple(obj.get("x_mitre_platforms") or ()),
            framework="enterprise",
            in_attack=True,
            source=ATTACK_SOURCE,
        )
        added += 1

        for phase in obj.get("kill_chain_phases", ()):
            if phase.get("kill_chain_name") != ATTACK_SOURCE:
                continue
            shortname = (phase.get("phase_name") or "").strip()
            if not shortname:
                continue
            graph.add_node(off_tactic_id(shortname), OFFENSIVE_TACTIC, shortname=shortname)
            graph.add_edge(off_tech_id(attack_id), IN_TACTIC, off_tactic_id(shortname))

        parent = parent_id_of(attack_id)
        if parent:
            graph.add_node(off_tech_id(parent), OFFENSIVE_TECHNIQUE, attack_id=parent)
            graph.add_edge(off_tech_id(attack_id), HAS_PARENT, off_tech_id(parent))
    return added


def live_techniques(graph: InMemoryGraph) -> list:
    """Techniques ATT&CK still publishes: in the bundle, not revoked, not deprecated.

    This is the coverage denominator. `in_attack` matters because the graph also
    holds technique stubs that D3FEND referenced but ATT&CK Enterprise does not
    contain (ICS and SPARTA ids, and ids retired since D3FEND last mapped them).
    """
    return [
        n
        for n in graph.nodes(OFFENSIVE_TECHNIQUE)
        if n.get("in_attack")
        and not n.get("revoked", False)
        and not n.get("deprecated", False)
    ]


def build(raw_dir: Path | str = "data/raw", graph: InMemoryGraph | None = None) -> InMemoryGraph:
    raw = Path(raw_dir)
    bundle = raw / "enterprise-attack.json"
    if not bundle.exists():
        raise FileNotFoundError(
            f"missing ATT&CK bundle: {bundle.name} in {raw}. Run `make fetch`."
        )
    graph = graph if graph is not None else InMemoryGraph()
    with open(bundle, encoding="utf-8") as handle:
        objects = json.load(handle).get("objects", [])
    load_tactics(objects, graph)
    load_techniques(objects, graph)
    return graph
