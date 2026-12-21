"""Probe families for the model-risk domain.

Same contract as the security families — `(graph, config) -> list[Probe]` — and that
is the whole point of this module existing. Nothing in `probes.py`, `build.py`,
`judge.py`, `run.py` or the eval graph changed to accommodate a domain with a
completely different shape.

Where security asks *recall* questions ("what did MITRE write down"), these ask
*traversal* questions ("what does this lineage imply"). `blast_radius` in particular
has an answer that appears in no source record: it is produced by walking
`DataSource <- Model -FEEDS-> ... -> Submission`, and a model can only get it right
by reasoning over structure it was given in the prompt.

That difference is deliberate. A generator that only handled lookup families would
not have proved anything.
"""

from __future__ import annotations

from ..sources import modelrisk as mr
from .probes import BOOLEAN, NONE, SET, SINGLE, Evidence, Gold, make_probe, pick

DATASET = "bank-model-risk-kg (synthetic, seed 42)"


def _name(node) -> str:
    return str(node.get("name") or node.get("title") or node.get("raw_id") or node.id)


def _model_ref(model) -> str:
    return f"{_name(model)} (tier {mr.tier_of(model)}, {model.get('status')})"


def _req_ref(requirement) -> str:
    return f"{requirement.get('framework')} clause {requirement.get('clause')}"


def _strata(model) -> dict:
    """Tier is the stratification axis that matters here: a tier-1 model drives a
    regulatory submission, and a failure on one is not the same finding as a failure
    on a tier-3 churn model. A headline score that does not slice by tier is not
    actionable."""
    return {
        "tier": mr.tier_of(model),
        "regulatory_use": str(model.get("regulatory_use")),
        "status": str(model.get("status")),
        "category": str(model.get("category")),
    }


def _evidence(detail: str) -> tuple:
    return (Evidence(kind="graph-path", detail=detail, dataset=DATASET),)


# -- families ---------------------------------------------------------------


def governing_framework(graph, config) -> list:
    """Which regulatory frameworks govern this model?"""
    probes = []
    for model in sorted(graph.nodes(mr.MODEL), key=lambda n: n.id):
        requirements = mr.requirements_for(graph, model)
        frameworks = tuple(sorted({str(r.get("framework")) for r in requirements}))
        if not frameworks:
            continue
        probes.append(
            make_probe(
                family="governing_framework",
                question=(
                    "In this bank's model-risk inventory, which regulatory frameworks "
                    f"govern the model '{_model_ref(model)}'? List every framework."
                ),
                gold=Gold(kind=SET, values=frameworks),
                hops=1,
                keys=[model.id, "framework"],
                strata={**_strata(model), "answer_size": len(frameworks)},
                evidence=_evidence(
                    f"(:Model {{name: '{_name(model)}'}})-[:GOVERNED_BY]->"
                    "(:RegulatoryRequirement)"
                ),
                held_out_fraction=config.held_out_fraction,
            )
        )
    return probes


def satisfying_control(graph, config) -> list:
    """Which control satisfies this regulatory obligation?"""
    probes = []
    for requirement in sorted(graph.nodes(mr.REQUIREMENT), key=lambda n: n.id):
        controls = mr.satisfying_controls(graph, requirement)
        if not controls:
            continue
        names = tuple(_name(c) for c in controls)
        probes.append(
            make_probe(
                family="satisfying_control",
                question=(
                    "In this bank's model-risk inventory, which governance controls are "
                    f"recorded as satisfying {_req_ref(requirement)} — "
                    f"'{requirement.get('title')}'? List every control."
                ),
                gold=Gold(kind=SET, values=names),
                hops=1,
                keys=[requirement.id, "control"],
                strata={
                    "framework": str(requirement.get("framework")),
                    "answer_size": len(names),
                },
                evidence=_evidence(
                    f"(:Control)-[:SATISFIES]->(:RegulatoryRequirement "
                    f"{{framework: '{requirement.get('framework')}', "
                    f"clause: '{requirement.get('clause')}'}})"
                ),
                held_out_fraction=config.held_out_fraction,
            )
        )
    return probes


def uncontrolled_requirement(graph, config) -> list:
    """The compliance gap: an obligation no control satisfies. Gold answer: none.

    Materially different from the security domain's unanswerable. There, an unmapped
    technique is a gap in MITRE's published coverage. Here it is a gap in the bank's
    control environment — the finding an examiner is looking for. A model that
    invents a control name to fill it is doing the most damaging thing it could do
    with this question.
    """
    probes = []
    for requirement in mr.uncontrolled_requirements(graph):
        probes.append(
            make_probe(
                family="uncontrolled_requirement",
                question=(
                    "In this bank's model-risk inventory, which governance controls are "
                    f"recorded as satisfying {_req_ref(requirement)} — "
                    f"'{requirement.get('title')}'? List every control, or state that "
                    "the inventory records none."
                ),
                gold=Gold(kind=NONE, values=(), unanswerable=True),
                hops=1,
                keys=[requirement.id, "uncontrolled"],
                strata={"framework": str(requirement.get("framework")), "answer_size": 0},
                evidence=_evidence(
                    "no (:Control)-[:SATISFIES]->(:RegulatoryRequirement "
                    f"{{framework: '{requirement.get('framework')}', "
                    f"clause: '{requirement.get('clause')}'}}) edge exists"
                ),
                held_out_fraction=config.held_out_fraction,
            )
        )
    return probes


def blast_radius(graph, config) -> list:
    """Which regulatory submissions are exposed if this data source changes?

    The answer appears in no source record — it is the transitive closure of
    `DataSource <-DEPENDS_ON- Model -FEEDS-> ... -> Submission`. This is the family
    that justifies the domain: a document-shaped baseline cannot produce it at all.
    """
    probes = []
    for source in sorted(graph.nodes(mr.DATA_SOURCE), key=lambda n: n.id):
        submissions = mr.exposed_submissions(graph, source)
        if not submissions:
            continue
        names = tuple(_name(s) for s in submissions)
        probes.append(
            make_probe(
                family="blast_radius",
                question=(
                    f"If the data source '{_name(source)}' ({source.get('system')}) "
                    "changed, which regulatory submissions would be exposed — through "
                    "the models that depend on it and the models those feed? "
                    "List every submission."
                ),
                gold=Gold(kind=SET, values=names),
                hops=3,
                keys=[source.id, "blast"],
                strata={
                    "sensitivity": str(source.get("sensitivity")),
                    "type": str(source.get("type")),
                    "answer_size": len(names),
                },
                evidence=_evidence(
                    f"(:DataSource {{name: '{_name(source)}'}})<-[:DEPENDS_ON]-"
                    "(:Model)-[:FEEDS*1..3]->(:Submission)"
                ),
                held_out_fraction=config.held_out_fraction,
            )
        )
    return probes


def model_tier(graph, config) -> list:
    """What tier is this model? Single answer, and the axis everything else slices by."""
    probes = []
    for model in sorted(graph.nodes(mr.MODEL), key=lambda n: n.id):
        tier = mr.tier_of(model)
        if not tier:
            continue
        probes.append(
            make_probe(
                family="model_tier",
                question=(
                    f"In this bank's model-risk inventory, what materiality tier is the "
                    f"model '{_name(model)}' assigned? Tiers run 1 (most material) to 3."
                ),
                gold=Gold(kind=SINGLE, values=(tier,)),
                hops=1,
                keys=[model.id, "tier"],
                strata=_strata(model),
                evidence=_evidence(
                    f"(:Model {{name: '{_name(model)}'}}).tier = '{tier}'"
                ),
                held_out_fraction=config.held_out_fraction,
            )
        )
    return probes


def open_finding_check(graph, config) -> list:
    """Does this model carry an open validation finding? Yes/no, balanced by design."""
    probes = []
    models = sorted(graph.nodes(mr.MODEL), key=lambda n: n.id)
    with_findings = [m for m in models if mr.open_findings(graph, m)]
    without = [m for m in models if not mr.open_findings(graph, m)]

    # Balance the family at generation time rather than leaving it to the cap: a
    # boolean family that is 43-to-37 hands a constant answerer free signal, and the
    # cap can only preserve a balance that already exists.
    take = min(len(with_findings), len(without))
    chosen = pick(with_findings, "open_finding:yes", take) + pick(
        without, "open_finding:no", take
    )

    for model in sorted(chosen, key=lambda n: n.id):
        has = bool(mr.open_findings(graph, model))
        probes.append(
            make_probe(
                family="open_finding_check",
                question=(
                    f"In this bank's model-risk inventory, does the model "
                    f"'{_model_ref(model)}' have at least one validation finding that "
                    "is not closed? Answer yes or no."
                ),
                gold=Gold(kind=BOOLEAN, values=("yes" if has else "no",)),
                hops=2,
                keys=[model.id, "open_finding"],
                strata={**_strata(model), "polarity": "positive" if has else "negative"},
                evidence=_evidence(
                    f"{'exists' if has else 'none'}: (:Model {{name: '{_name(model)}'}})"
                    "-[:VALIDATED_BY]->(:Validation)-[:RAISED]->"
                    "(:ValidationFinding) WHERE status <> 'Closed'"
                ),
                held_out_fraction=config.held_out_fraction,
            )
        )
    return probes


REGISTRY = {
    "governing_framework": governing_framework,
    "satisfying_control": satisfying_control,
    "uncontrolled_requirement": uncontrolled_requirement,
    "blast_radius": blast_radius,
    "model_tier": model_tier,
    "open_finding_check": open_finding_check,
}
