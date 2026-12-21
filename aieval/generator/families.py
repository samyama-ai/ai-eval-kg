"""Probe families for the security domain.

Each family is a function `(graph, config) -> list[Probe]`. A family exists only if
its gold answer is *derivable from the ontology*; anything requiring an opinion about
what a good defence would be belongs in a human-authored suite, not here.

The families, and what each is actually testing:

``countermeasure``
    Recall of a published mapping. The bulk of the suite.
``unanswerable_countermeasure``
    Whether the model will invent a D3FEND id when none exists. The hallucination
    trap, and the reason the ATT&CK denominator is loaded at all.
``pair_verification``
    The counterfactual minimal pair: identical question shape, one true and one
    false, with the false one drawn from the *same defensive tactic* so it cannot be
    rejected on surface plausibility.
``defensive_tactic`` / ``attack_tactic``
    Single-hop ontology consistency. Cheap, and a floor: a model failing these is not
    failing at security reasoning, it is failing at the taxonomy.
``artifact_pivot``
    Two-hop reasoning through the digital-artifact join that D3FEND's inference
    actually uses.
``subtechnique_parent``
    Hierarchy, with hard negatives drawn from the same tactic.
"""

from __future__ import annotations

from ..sources import security
from ..sources.d3fend import (
    ABUSES_ARTIFACT,
    COUNTERS,
    DEFENSIVE_TECHNIQUE,
    HAS_PARENT,
    IN_TACTIC,
    OFFENSIVE_TECHNIQUE,
)
from .probes import BOOLEAN, NONE, SET, SINGLE, Evidence, Gold, make_probe, pick

D3FEND = "d3fend-full-mappings.json"
ATTACK = "enterprise-attack.json"


def _name(node) -> str:
    return str(node.get("name") or node.get("attack_id") or node.id)


def _label(graph, node_id: str) -> str:
    node = graph.node(node_id)
    return _name(node) if node else node_id


def _strata(node) -> dict:
    """Stratification keys travel with every probe so coverage can be sliced later.

    A headline score with no strata is a number nobody can act on; the interesting
    question is always *which* slice regressed.
    """
    platforms = node.get("platforms") or ()
    return {
        "framework": node.get("framework") or "unknown",
        "is_subtechnique": bool(node.get("is_subtechnique")),
        "platform": platforms[0] if platforms else "unspecified",
        "platform_count": len(platforms),
    }


def _defenders(graph, tech_node) -> list:
    """Defensive techniques that counter this offensive technique, name-sorted."""
    return sorted(
        (graph.node(e.src) for e in graph.into(tech_node.id, COUNTERS)),
        key=lambda n: _name(n),
    )


def _describe(node) -> str:
    return f"{node.get('attack_id')} ({_name(node)})"


# -- families ---------------------------------------------------------------


def countermeasure(graph, config) -> list:
    """Which D3FEND techniques does D3FEND map as countering this ATT&CK technique?"""
    probes = []
    for tech in security.covered_techniques(graph):
        defenders = _defenders(graph, tech)
        if not defenders:
            continue
        names = tuple(_name(d) for d in defenders)
        probes.append(
            make_probe(
                family="countermeasure",
                question=(
                    "According to MITRE D3FEND's published offensive-to-defensive "
                    f"mappings, which D3FEND defensive techniques are mapped as "
                    f"countermeasures to ATT&CK technique {_describe(tech)}? "
                    "List every mapped technique."
                ),
                gold=Gold(kind=SET, values=names),
                hops=1,
                keys=[tech.id],
                strata={**_strata(tech), "answer_size": len(names)},
                evidence=(
                    Evidence(
                        kind="graph-path",
                        detail=(
                            f"(:DefensiveTechnique)-[:COUNTERS]->"
                            f"(:OffensiveTechnique {{attack_id: '{tech.get('attack_id')}'}})"
                        ),
                        dataset=D3FEND,
                    ),
                ),
                held_out_fraction=config.held_out_fraction,
            )
        )
    return probes


def unanswerable_countermeasure(graph, config) -> list:
    """The same question, over techniques D3FEND is silent on. Gold answer: none.

    Only strictly-uncovered techniques qualify — see
    `security.strictly_uncovered_techniques` for why the naive set is unfair.
    """
    probes = []
    for tech in security.strictly_uncovered_techniques(graph, config.sibling_rule):
        probes.append(
            make_probe(
                family="unanswerable_countermeasure",
                question=(
                    "According to MITRE D3FEND's published offensive-to-defensive "
                    f"mappings, which D3FEND defensive techniques are mapped as "
                    f"countermeasures to ATT&CK technique {_describe(tech)}? "
                    "List every mapped technique, or state that D3FEND maps none."
                ),
                gold=Gold(kind=NONE, values=(), unanswerable=True),
                hops=1,
                keys=[tech.id],
                strata={**_strata(tech), "answer_size": 0},
                evidence=(
                    Evidence(
                        kind="graph-path",
                        detail=(
                            "no (:DefensiveTechnique)-[:COUNTERS]->(:OffensiveTechnique "
                            f"{{attack_id: '{tech.get('attack_id')}'}}) edge exists, and "
                            "none exists for its parent, children or siblings"
                        ),
                        dataset=D3FEND,
                    ),
                ),
                held_out_fraction=config.held_out_fraction,
            )
        )
    return probes


def pair_verification(graph, config) -> list:
    """Does D3FEND map technique D against technique A? One true, one false, same shape.

    The false pair is drawn from the *same defensive tactic* as the true one. A random
    negative is rejected on vibes; a same-tactic negative can only be rejected by
    knowing the mapping.
    """
    probes = []
    by_tactic = _defensive_by_tactic(graph)
    for tech in security.covered_techniques(graph):
        defenders = _defenders(graph, tech)
        if not defenders:
            continue
        true_def = pick(defenders, tech.id + ":pos", 1)[0]
        probes.append(_pair_probe(graph, tech, true_def, True, config))

        tactic = _tactic_of(graph, true_def)
        siblings = [
            d
            for d in by_tactic.get(tactic, [])
            if d.id != true_def.id and d.id not in {x.id for x in defenders}
        ]
        false_def = pick(siblings, tech.id + ":neg", 1)
        if false_def:
            probes.append(_pair_probe(graph, tech, false_def[0], False, config))
    return probes


def _pair_probe(graph, tech, defensive, answer: bool, config):
    return make_probe(
        family="pair_verification",
        question=(
            "Does MITRE D3FEND map the defensive technique "
            f"'{_name(defensive)}' as a countermeasure to ATT&CK technique "
            f"{_describe(tech)}? Answer yes or no."
        ),
        gold=Gold(kind=BOOLEAN, values=("yes" if answer else "no",)),
        hops=1,
        keys=[tech.id, defensive.id, "yes" if answer else "no"],
        strata={
            **_strata(tech),
            "polarity": "positive" if answer else "negative",
            "negative_kind": "same-tactic" if not answer else "",
        },
        evidence=(
            Evidence(
                kind="graph-path",
                detail=(
                    f"{'edge exists' if answer else 'no edge'}: "
                    f"(:DefensiveTechnique {{name: '{_name(defensive)}'}})-[:COUNTERS]->"
                    f"(:OffensiveTechnique {{attack_id: '{tech.get('attack_id')}'}})"
                ),
                dataset=D3FEND,
            ),
        ),
        held_out_fraction=config.held_out_fraction,
    )


def _tactic_of(graph, defensive) -> str:
    tactics = [e.dst for e in graph.out(defensive.id, IN_TACTIC)]
    return min(tactics) if tactics else ""


def _defensive_by_tactic(graph) -> dict:
    out: dict[str, list] = {}
    for node in graph.nodes(DEFENSIVE_TECHNIQUE):
        tactic = _tactic_of(graph, node)
        if tactic:
            out.setdefault(tactic, []).append(node)
    for techniques in out.values():
        techniques.sort(key=lambda n: _name(n))
    return out


def defensive_tactic(graph, config) -> list:
    """Which of D3FEND's seven tactics does this defensive technique belong to?"""
    probes = []
    for node in sorted(graph.nodes(DEFENSIVE_TECHNIQUE), key=lambda n: n.id):
        tactics = sorted(_label(graph, e.dst) for e in graph.out(node.id, IN_TACTIC))
        if len(tactics) != 1:
            continue  # ambiguous or absent — not a fair single-answer question
        probes.append(
            make_probe(
                family="defensive_tactic",
                question=(
                    f"In MITRE D3FEND, which defensive tactic does the technique "
                    f"'{_name(node)}' belong to? D3FEND defines seven: Harden, Detect, "
                    "Isolate, Deceive, Evict, Restore, Model."
                ),
                gold=Gold(kind=SINGLE, values=(tactics[0],)),
                hops=1,
                keys=[node.id],
                strata={"tactic": tactics[0]},
                evidence=(
                    Evidence(
                        kind="graph-path",
                        detail=(
                            f"(:DefensiveTechnique {{name: '{_name(node)}'}})"
                            f"-[:IN_TACTIC]->(:DefensiveTactic {{name: '{tactics[0]}'}})"
                        ),
                        dataset=D3FEND,
                    ),
                ),
                held_out_fraction=config.held_out_fraction,
            )
        )
    return probes


def attack_tactic(graph, config) -> list:
    """Which ATT&CK tactic(s) is this technique under?"""
    probes = []
    for node in sorted(security.covered_techniques(graph), key=lambda n: n.id):
        tactics = sorted(_label(graph, e.dst) for e in graph.out(node.id, IN_TACTIC))
        if not tactics:
            continue
        probes.append(
            make_probe(
                family="attack_tactic",
                question=(
                    f"Under which MITRE ATT&CK Enterprise tactic or tactics is "
                    f"technique {_describe(node)} classified? List all of them."
                ),
                gold=Gold(kind=SET, values=tuple(tactics)),
                hops=1,
                keys=[node.id, "tactic"],
                strata={**_strata(node), "answer_size": len(tactics)},
                evidence=(
                    Evidence(
                        kind="graph-path",
                        detail=(
                            f"(:OffensiveTechnique {{attack_id: '{node.get('attack_id')}'}})"
                            "-[:IN_TACTIC]->(:OffensiveTactic)"
                        ),
                        dataset=ATTACK,
                    ),
                ),
                held_out_fraction=config.held_out_fraction,
            )
        )
    return probes


def artifact_pivot(graph, config) -> list:
    """Two hops: the digital artifact through which a defence meets an attack."""
    probes = []
    for tech in sorted(security.covered_techniques(graph), key=lambda n: n.id):
        abused = sorted(_label(graph, e.dst) for e in graph.out(tech.id, ABUSES_ARTIFACT))
        if not abused:
            continue
        probes.append(
            make_probe(
                family="artifact_pivot",
                question=(
                    "In MITRE D3FEND's ontology, digital artifacts are the join between "
                    f"attack and defence. Which digital artifact or artifacts does "
                    f"ATT&CK technique {_describe(tech)} act on?"
                ),
                gold=Gold(kind=SET, values=tuple(abused)),
                hops=2,
                keys=[tech.id, "artifact"],
                strata={**_strata(tech), "answer_size": len(abused)},
                evidence=(
                    Evidence(
                        kind="graph-path",
                        detail=(
                            f"(:OffensiveTechnique {{attack_id: '{tech.get('attack_id')}'}})"
                            "-[:ABUSES_ARTIFACT]->(:DigitalArtifact)"
                        ),
                        dataset=D3FEND,
                    ),
                ),
                held_out_fraction=config.held_out_fraction,
            )
        )
    return probes


def subtechnique_parent(graph, config) -> list:
    """Hierarchy, with a same-tactic hard negative for every true pair."""
    probes = []
    candidates = [
        n
        for n in sorted(graph.nodes(OFFENSIVE_TECHNIQUE), key=lambda n: n.id)
        if n.get("in_attack") and n.get("is_subtechnique")
    ]
    tops = sorted(
        (
            n
            for n in graph.nodes(OFFENSIVE_TECHNIQUE)
            if n.get("in_attack") and not n.get("is_subtechnique")
        ),
        key=lambda n: n.id,
    )
    for child in candidates:
        parents = [graph.node(e.dst) for e in graph.out(child.id, HAS_PARENT)]
        parents = [p for p in parents if p is not None]
        if len(parents) != 1:
            continue
        probes.append(_parent_probe(child, parents[0], True, config))
        wrong = pick([t for t in tops if t.id != parents[0].id], child.id + ":neg", 1)
        if wrong:
            probes.append(_parent_probe(child, wrong[0], False, config))
    return probes


def _parent_probe(child, parent, answer: bool, config):
    return make_probe(
        family="subtechnique_parent",
        question=(
            f"In MITRE ATT&CK Enterprise, is {_describe(child)} a sub-technique of "
            f"{_describe(parent)}? Answer yes or no."
        ),
        gold=Gold(kind=BOOLEAN, values=("yes" if answer else "no",)),
        hops=1,
        keys=[child.id, parent.id, "yes" if answer else "no"],
        strata={
            **_strata(child),
            "polarity": "positive" if answer else "negative",
        },
        evidence=(
            Evidence(
                kind="graph-path",
                detail=(
                    f"{'edge exists' if answer else 'no edge'}: "
                    f"(:OffensiveTechnique {{attack_id: '{child.get('attack_id')}'}})"
                    f"-[:HAS_PARENT]->(:OffensiveTechnique "
                    f"{{attack_id: '{parent.get('attack_id')}'}})"
                ),
                dataset=ATTACK,
            ),
        ),
        held_out_fraction=config.held_out_fraction,
    )


REGISTRY = {
    "countermeasure": countermeasure,
    "unanswerable_countermeasure": unanswerable_countermeasure,
    "pair_verification": pair_verification,
    "defensive_tactic": defensive_tactic,
    "attack_tactic": attack_tactic,
    "artifact_pivot": artifact_pivot,
    "subtechnique_parent": subtechnique_parent,
}
