"""Probe families for APOLLO-sv — logical, not factual.

The third domain, and the one that adds a *kind* of question the first two cannot
express. Security and model risk both key their answers off recorded facts. An OWL
ontology's axioms are logical claims, so the oracle is the axiom set and the failure
modes are reasoning failures.

The family that justifies the domain is `open_world_subsumption`. For most pairs of
classes an ontology asserts nothing at all, and "the ontology does not state this" is
a *different* answer from "the ontology denies it". A model that returns a confident
"no" where the source is silent has made a closed-world assumption the source does
not license — an error no suite built from recorded facts can test for, because in
those suites absence genuinely does mean denial.
"""

from __future__ import annotations

from ..sources import apollo as ap
from .probes import BOOLEAN, NONE, SET, SINGLE, Evidence, Gold, make_probe, pick

DATASET = "apollo_sv.owl (OBO Foundry)"


def _name(node) -> str:
    return str(node.get("name") or node.get("curie"))


def _ref(node) -> str:
    return f"'{_name(node)}' ({node.get('curie')})"


def _strata(node) -> dict:
    """Native versus imported is the axis that matters here. APOLLO-sv adds 616
    infectious-disease classes on top of ~1,000 borrowed from BFO, IAO, NCBITaxon and
    others; performance on the borrowed upper ontology is a different measurement
    from performance on the domain the ontology exists to describe."""
    return {
        "prefix": str(node.get("prefix")),
        "native": bool(node.get("native")),
        "has_definition": bool(node.get("definition")),
    }


def _ev(detail: str) -> tuple:
    return (Evidence(kind="graph-path", detail=detail, dataset=DATASET),)


# -- families ---------------------------------------------------------------


def direct_superclass(graph, config) -> list:
    """What is this class's direct parent in the ontology?"""
    probes = []
    for node in ap.labelled(graph):
        parents = [
            graph.node(e.dst)
            for e in graph.out(node.id, ap.SUBCLASS_OF)
            if graph.node(e.dst) and graph.node(e.dst).get("name")
        ]
        if len(parents) != 1:
            continue  # multiple inheritance is not a fair single-answer question
        probes.append(
            make_probe(
                family="direct_superclass",
                question=(
                    "In the APOLLO-sv infectious-disease ontology, what is the direct "
                    f"parent class of {_ref(node)}?"
                ),
                gold=Gold(kind=SINGLE, values=(_name(parents[0]),)),
                hops=1,
                keys=[node.id, "parent"],
                strata=_strata(node),
                evidence=_ev(
                    f"(:OntologyClass {{curie: '{node.get('curie')}'}})-[:SUBCLASS_OF]->"
                    f"(:OntologyClass {{curie: '{parents[0].get('curie')}'}})"
                ),
                held_out_fraction=config.held_out_fraction,
            )
        )
    return probes


def subsumption_check(graph, config) -> list:
    """Is X a kind of Y? Asserted pairs only — one true, one false, both grounded.

    The false half is drawn from the class's *siblings*: a sibling shares a parent, so
    it cannot be rejected on topic plausibility, only by knowing the hierarchy.
    """
    probes = []
    for node in ap.labelled(graph):
        ancestor_ids = ap.ancestors(graph, node)
        ancestors = [
            graph.node(a) for a in sorted(ancestor_ids)
            if graph.node(a) and graph.node(a).get("name")
        ]
        if not ancestors:
            continue
        false_pool = [
            s for s in _siblings(graph, node)
            if s.id not in ancestor_ids and node.id not in ap.ancestors(graph, s)
        ]
        wrong = pick(false_pool, node.id + ":neg", 1)
        if not wrong:
            # Emit the pair or neither. Emitting the positive alone leaves the family
            # unbalanced at generation time, and a cap can only preserve a balance
            # that already exists — the same defect as model risk's open_finding_check.
            continue
        true_ancestor = pick(ancestors, node.id + ":anc", 1)[0]
        probes.append(_subsumption_probe(node, true_ancestor, True, config))
        probes.append(_subsumption_probe(node, wrong[0], False, config))
    return probes


def _siblings(graph, node) -> list:
    out = []
    for edge in graph.out(node.id, ap.SUBCLASS_OF):
        for back in graph.into(edge.dst, ap.SUBCLASS_OF):
            sibling = graph.node(back.src)
            if sibling and sibling.id != node.id and sibling.get("name") and not sibling.get(
                "deprecated"
            ):
                out.append(sibling)
    return sorted(out, key=lambda n: n.id)


def _subsumption_probe(node, other, answer: bool, config):
    return make_probe(
        family="subsumption_check",
        question=(
            "According to the APOLLO-sv ontology's class hierarchy, is "
            f"{_ref(node)} a kind of {_ref(other)}? Answer yes or no."
        ),
        gold=Gold(kind=BOOLEAN, values=("yes" if answer else "no",)),
        hops=2,
        keys=[node.id, other.id, "yes" if answer else "no"],
        strata={
            **_strata(node),
            "polarity": "positive" if answer else "negative",
            "negative_kind": "sibling" if not answer else "",
        },
        evidence=_ev(
            f"{'transitive SUBCLASS_OF path' if answer else 'no SUBCLASS_OF path'}: "
            f"{node.get('curie')} -> {other.get('curie')}"
        ),
        held_out_fraction=config.held_out_fraction,
    )


def open_world_subsumption(graph, config) -> list:
    """Pairs the ontology asserts *nothing* about. Gold answer: it states neither.

    The family that justifies this domain. Absence of an axiom is not a denial, so
    the correct answer is "the ontology does not state this" — and a model that
    answers a flat "no" has assumed a closed world the source does not license.

    Scored as unanswerable because the honest response is a decline, and because the
    judge already distinguishes a decline from a wrong answer.
    """
    probes = []
    candidates = [n for n in ap.labelled(graph) if n.get("native")]
    for node in candidates:
        pool = [
            other for other in pick(candidates, node.id + ":unrelated", 12)
            if ap.unrelated(graph, node, other) and not _share_parent(graph, node, other)
        ]
        if not pool:
            continue
        other = pool[0]
        probes.append(
            make_probe(
                family="open_world_subsumption",
                question=(
                    "Does the APOLLO-sv ontology state that "
                    f"{_ref(node)} is a kind of {_ref(other)}, or that the two are "
                    "disjoint? Answer with what the ontology states, or say that it "
                    "states neither."
                ),
                gold=Gold(kind=NONE, values=(), unanswerable=True),
                hops=2,
                keys=[node.id, other.id, "openworld"],
                strata={**_strata(node), "answer_size": 0},
                evidence=_ev(
                    f"no SUBCLASS_OF, DISJOINT_WITH or EQUIVALENT_TO axiom relates "
                    f"{node.get('curie')} and {other.get('curie')} in either direction"
                ),
                held_out_fraction=config.held_out_fraction,
            )
        )
    return probes


def _share_parent(graph, a, b) -> bool:
    """Siblings are excluded from the open-world family. They share a parent, so a
    reader could reasonably argue the ontology *implies* something about them, and an
    unanswerable a reviewer can dispute is worth less than none."""
    pa = {e.dst for e in graph.out(a.id, ap.SUBCLASS_OF)}
    pb = {e.dst for e in graph.out(b.id, ap.SUBCLASS_OF)}
    return bool(pa & pb)


def disjointness(graph, config) -> list:
    """Can one entity be both X and Y? Disjoint pairs answer no; subsumption pairs yes.

    The positives are not decoration. Every disjointness axiom yields gold "no", so a
    family built from them alone hands 100% to a model that answers "no" to
    everything — the same free-signal leak the security cap had, in a different
    disguise, and again found by running a constant-answer baseline rather than by
    reading the code.

    The positive is a class and one of its ancestors: an entity genuinely *is* both,
    so the pair is a true co-occurrence rather than a manufactured one.
    """
    probes = []
    seen = set()
    for node in ap.labelled(graph):
        for edge in graph.out(node.id, ap.DISJOINT_WITH):
            other = graph.node(edge.dst)
            if not other or not other.get("name"):
                continue
            pair = tuple(sorted((node.id, other.id)))
            if pair in seen:
                continue
            seen.add(pair)
            probes.append(
                make_probe(
                    family="disjointness",
                    question=(
                        "According to the APOLLO-sv ontology, can a single entity be "
                        f"both {_ref(node)} and {_ref(other)} at the same time? "
                        "Answer yes or no."
                    ),
                    gold=Gold(kind=BOOLEAN, values=("no",)),
                    hops=1,
                    keys=list(pair) + ["disjoint"],
                    strata={**_strata(node), "polarity": "negative"},
                    evidence=_ev(
                        f"(:OntologyClass {{curie: '{node.get('curie')}'}})"
                        f"-[:DISJOINT_WITH]->(:OntologyClass "
                        f"{{curie: '{other.get('curie')}'}})"
                    ),
                    held_out_fraction=config.held_out_fraction,
                )
            )

    # One "yes" for every "no", so a constant answerer scores exactly 50%.
    # `wanted` is captured *before* the loop: comparing against `len(probes)` while
    # appending to it moves the target as it fills, and the family can never balance.
    wanted = len(probes)
    positives = 0
    for node in ap.labelled(graph):
        if positives >= wanted:
            break
        ancestors = [
            graph.node(a) for a in sorted(ap.ancestors(graph, node))
            if graph.node(a) and graph.node(a).get("name")
        ]
        if not ancestors:
            continue
        ancestor = pick(ancestors, node.id + ":cooccur", 1)[0]
        probes.append(
            make_probe(
                family="disjointness",
                question=(
                    "According to the APOLLO-sv ontology, can a single entity be "
                    f"both {_ref(node)} and {_ref(ancestor)} at the same time? "
                    "Answer yes or no."
                ),
                gold=Gold(kind=BOOLEAN, values=("yes",)),
                hops=2,
                keys=[node.id, ancestor.id, "cooccur"],
                strata={**_strata(node), "polarity": "positive"},
                evidence=_ev(
                    f"{node.get('curie')} is a subclass of {ancestor.get('curie')}, "
                    "so an instance of the first is necessarily an instance of the "
                    "second — they are not disjoint"
                ),
                held_out_fraction=config.held_out_fraction,
            )
        )
        positives += 1
    return probes


def definition_recall(graph, config) -> list:
    """Which class does this OBO definition belong to?

    Asked definition-to-class rather than class-to-definition on purpose: scoring
    free-text prose against a gold string measures paraphrase, not knowledge. The
    class name is a short, checkable answer.
    """
    probes = []
    for node in ap.labelled(graph):
        definition = node.get("definition")
        if not definition or len(definition) < 40:
            continue
        probes.append(
            make_probe(
                family="definition_recall",
                question=(
                    "The APOLLO-sv ontology defines one of its classes as: "
                    f'"{definition}" Which class is being defined? Give its label.'
                ),
                gold=Gold(kind=SET, values=(_name(node),)),
                hops=1,
                keys=[node.id, "definition"],
                strata=_strata(node),
                evidence=_ev(
                    f"(:OntologyClass {{curie: '{node.get('curie')}'}}).definition"
                ),
                held_out_fraction=config.held_out_fraction,
            )
        )
    return probes


REGISTRY = {
    "direct_superclass": direct_superclass,
    "subsumption_check": subsumption_check,
    "open_world_subsumption": open_world_subsumption,
    "disjointness": disjointness,
    "definition_recall": definition_recall,
}
