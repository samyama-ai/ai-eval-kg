"""The security domain source: D3FEND federated with ATT&CK Enterprise.

Load order matters. ATT&CK goes in first so every technique carries its authoritative
name, platforms, and revoked/deprecated flags; D3FEND's mapping rows then attach the
`COUNTERS` answer key to nodes that already exist. Loading the other way round works
too — node ids are identical by construction — but D3FEND's thinner technique
records would land first and ATT&CK's richer ones would merge over them, which makes
the provenance harder to read back.

`coverage()` is the number this domain exists to produce: of the techniques ATT&CK
still publishes, how many does D3FEND actually answer for. Everything the generator
calls "unanswerable" comes from the complement.
"""

from __future__ import annotations

from pathlib import Path

from ..sourcegraph import InMemoryGraph
from . import attack, d3fend
from .d3fend import COUNTERS, OFFENSIVE_TECHNIQUE

# The labels whose names a model could legitimately produce. Read by the runner to
# build the judge's vocabulary; a label missing here means every wrong-but-real
# answer naming it is misreported as an invented one.
VOCABULARY_LABELS = (
    "DefensiveTechnique",
    "OffensiveTechnique",
    "DefensiveTactic",
    "OffensiveTactic",
    "DigitalArtifact",
)


def build(raw_dir: Path | str = "data/raw") -> InMemoryGraph:
    graph = InMemoryGraph()
    attack.build(raw_dir, graph)
    d3fend.build(raw_dir, graph)
    return graph


def countered(graph: InMemoryGraph) -> set[str]:
    """Node ids of offensive techniques with at least one D3FEND countermeasure."""
    return {e.dst for e in _all_counters(graph)}


def _all_counters(graph: InMemoryGraph):
    for node in graph.nodes(d3fend.DEFENSIVE_TECHNIQUE):
        yield from graph.out(node.id, COUNTERS)


def coverage(graph: InMemoryGraph) -> dict:
    """How much of the live ATT&CK Enterprise surface D3FEND answers for.

    Reported as counts, not a bare percentage, so the denominator travels with the
    number — a coverage figure whose denominator is unstated is the exact thing this
    repo exists to stop shipping.
    """
    live = attack.live_techniques(graph)
    have = countered(graph)
    covered = [n for n in live if n.id in have]
    uncovered = [n for n in live if n.id not in have]
    return {
        "live_attack_techniques": len(live),
        "covered": len(covered),
        "uncovered": len(uncovered),
        "pct_covered": round(100.0 * len(covered) / len(live), 1) if live else 0.0,
        "counters_edges": sum(1 for _ in _all_counters(graph)),
        "defensive_techniques": graph.count(d3fend.DEFENSIVE_TECHNIQUE),
        "mapped_ids_outside_enterprise": len(
            have - {n.id for n in graph.nodes(OFFENSIVE_TECHNIQUE) if n.get("in_attack")}
        ),
    }


def uncovered_techniques(graph: InMemoryGraph) -> list:
    """Live ATT&CK techniques D3FEND has no countermeasure for.

    Broad form — includes techniques whose relatives *are* mapped. Use
    `strictly_uncovered_techniques` for probe generation; see why there.
    """
    have = countered(graph)
    return [n for n in attack.live_techniques(graph) if n.id not in have]


def family(graph: InMemoryGraph, node, siblings: bool = True) -> set[str]:
    """A technique's immediate relatives in the ATT&CK id hierarchy.

    Parents and children always; siblings by default. Siblings matter more than they
    look: D3FEND maps ten sub-techniques of T1055 Process Injection, so a model asked
    about the eleventh has ten mapped neighbours in view.
    """
    parents = {e.dst for e in graph.out(node.id, d3fend.HAS_PARENT)}
    related = set(parents)
    related |= {e.src for e in graph.into(node.id, d3fend.HAS_PARENT)}
    if siblings:
        for parent in parents:
            related |= {
                e.src for e in graph.into(parent, d3fend.HAS_PARENT) if e.src != node.id
            }
    return related


def strictly_uncovered_techniques(graph: InMemoryGraph, siblings: bool = True) -> list:
    """Uncovered techniques whose whole immediate family is *also* uncovered.

    This filter is the difference between a fair unanswerable and an unfair one.
    D3FEND maps ten sub-techniques of T1055 Process Injection but not T1055 itself.
    Asking "which D3FEND technique counters Process Injection?" and scoring every
    answer as a hallucination would punish a model for correctly reasoning through a
    mapped child. The honest unanswerable is a technique whose neighbourhood D3FEND
    is silent on — there, any specific D3FEND id really is invented.

    On the 2026-08-27 data this takes 386 uncovered techniques down to 193. The 193
    are worth more than the 386: an unanswerable a reviewer can dispute is worse than
    no unanswerable at all.
    """
    have = countered(graph)
    out = []
    for node in attack.live_techniques(graph):
        if node.id in have:
            continue
        if any(rel in have for rel in family(graph, node, siblings)):
            continue
        out.append(node)
    return out


def covered_techniques(graph: InMemoryGraph) -> list:
    have = countered(graph)
    return [n for n in attack.live_techniques(graph) if n.id in have]
