"""The model-risk domain: a synthetic bank's model inventory as a governance graph.

Built from `bank-model-risk-kg`'s deterministic generator. This is the second domain,
and it exists to test the structural bet rather than to restate it: if adding a domain
really is *a profile and a source module*, then a domain shaped nothing like the first
should need no change to the generator, the judge, the runner, or the eval graph.

It is shaped nothing like the first. Security is **recall of a published mapping** —
does the model know what MITRE wrote down. Model risk is **traversal of a lineage** —
if this data feed changes, which regulatory submissions are exposed, and through how
many models. The answer to that is not written down anywhere; it is computed, and it
is exactly the kind of question a graph answers and a document cannot.

Two properties make this domain publishable where a real bank's inventory would not
be: it is **fully synthetic** (no institution, no PII, fixed seed) and its
`RegulatoryRequirement` nodes already carry the **EU AI Act** alongside SR 11-7,
Basel III, IFRS 9 and ECB TRIM. Compliance questions with a derived answer key and no
disclosure risk are rare.

The generator lives in the sibling repo rather than here, so the data is authored
once. `MODEL_RISK_KG` points at it; set `AIEVAL_BANK_MODEL_RISK_KG` to relocate.
"""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path

from ..sourcegraph import InMemoryGraph

# Node labels
MODEL = "Model"
DATA_SOURCE = "DataSource"
FEATURE = "Feature"
ASSUMPTION = "Assumption"
VALIDATION = "Validation"
FINDING = "ValidationFinding"
REQUIREMENT = "RegulatoryRequirement"
CONTROL = "Control"
PERSON = "Person"
BUSINESS_UNIT = "BusinessUnit"
SUBMISSION = "Submission"
DECISION = "Decision"

# Edge types
GOVERNED_BY = "GOVERNED_BY"
SATISFIES = "SATISFIES"
CONTROLLED_BY = "CONTROLLED_BY"
DEPENDS_ON = "DEPENDS_ON"
USES_FEATURE = "USES_FEATURE"
DERIVED_FROM = "DERIVED_FROM"
FEEDS = "FEEDS"
VALIDATED_BY = "VALIDATED_BY"
RAISED = "RAISED"
OWNED_BY = "OWNED_BY"
BELONGS_TO = "BELONGS_TO"
USED_IN = "USED_IN"

DEFAULT_KG_PATH = Path(__file__).resolve().parents[3] / "bank-model-risk-kg"


def kg_path() -> Path:
    return Path(os.environ.get("AIEVAL_BANK_MODEL_RISK_KG", DEFAULT_KG_PATH))


def _load_generator(path: Path):
    """Import `etl/generate.py` from the sibling repo without installing it.

    Loaded by file path rather than by package name: the KG repos are siblings on
    disk, not dependencies, and the generator is not published as a package. Get it
    with `git clone https://github.com/samyama-ai/bank-model-risk-kg` beside this
    repo, or point `AIEVAL_BANK_MODEL_RISK_KG` at a checkout.
    """
    module_path = path / "etl" / "generate.py"
    if not module_path.exists():
        raise FileNotFoundError(
            f"bank-model-risk-kg generator not found at {module_path}. "
            "Clone https://github.com/samyama-ai/bank-model-risk-kg beside this repo, "
            "or set AIEVAL_BANK_MODEL_RISK_KG."
        )
    spec = importlib.util.spec_from_file_location("_bank_model_risk_generate", module_path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def node_id(label: str, raw_id: str) -> str:
    return f"mr:{label.lower()}:{raw_id}"


# Properties that must never reach a probe: the 384-dim embedding is noise here, and
# `text` is the full obligation prose, which would leak the answer into the question.
_SKIP_PROPS = {"embedding"}


# The labels whose names a model could legitimately produce. See the note in
# sources/security.py: an omission here turns a grounded answer into a reported
# fabrication, which is the worst error this judge can make.
VOCABULARY_LABELS = (
    MODEL,
    CONTROL,
    REQUIREMENT,
    SUBMISSION,
    DATA_SOURCE,
    FEATURE,
    BUSINESS_UNIT,
    DECISION,
    FINDING,
)


def build(raw_dir=None, graph: InMemoryGraph | None = None) -> InMemoryGraph:
    """Build the model-risk source graph.

    `raw_dir` is accepted and ignored — this domain generates rather than fetches,
    which is the point of it being synthetic. Keeping the signature identical to the
    other sources is what lets the profile mechanism stay dumb.
    """
    graph = graph if graph is not None else InMemoryGraph()
    generator = _load_generator(kg_path())
    nodes, edges = generator.generate()

    for label, props in nodes:
        clean = {k: v for k, v in props.items() if k not in _SKIP_PROPS}
        raw = clean.pop("id")
        graph.add_node(node_id(label, raw), label, raw_id=raw, **clean)

    for src_label, src_id, rel, dst_label, dst_id, *rest in edges:
        props = rest[0] if rest and isinstance(rest[0], dict) else {}
        graph.add_edge(
            node_id(src_label, src_id), rel, node_id(dst_label, dst_id), **(props or {})
        )
    return graph


# -- domain facts the families and the coverage report are built on ---------


def tier_of(model) -> str:
    """Tier as a string. The generator emits it as a str, and comparing "1" to 1
    silently matches nothing — the same class of bug as the float-vs-int WHERE."""
    return str(model.get("tier", "")).strip()


def controls_for(graph, model) -> list:
    return sorted(
        (graph.node(e.dst) for e in graph.out(model.id, CONTROLLED_BY)),
        key=lambda n: str(n.get("name")),
    )


def requirements_for(graph, model) -> list:
    return sorted(
        (graph.node(e.dst) for e in graph.out(model.id, GOVERNED_BY)),
        key=lambda n: (str(n.get("framework")), str(n.get("clause"))),
    )


def satisfying_controls(graph, requirement) -> list:
    return sorted(
        (graph.node(e.src) for e in graph.into(requirement.id, SATISFIES)),
        key=lambda n: str(n.get("name")),
    )


def uncontrolled_requirements(graph) -> list:
    """Requirements no control satisfies — a real compliance gap, and the honest
    unanswerable for this domain.

    Asked "which control satisfies this obligation?", the correct answer is *none*,
    and a model that names one has invented it. Unlike the security domain, where an
    unmapped technique is a gap in MITRE's coverage, this is a gap in the bank's."""
    return sorted(
        (r for r in graph.nodes(REQUIREMENT) if not satisfying_controls(graph, r)),
        key=lambda n: n.id,
    )


def exposed_submissions(graph, data_source, max_hops: int = 3) -> list:
    """Submissions reachable from a data source through the models that consume it.

    The blast-radius traversal, and the reason this domain is worth having: the
    answer exists nowhere in the source records. It is only produced by walking
    `DataSource <-DEPENDS_ON- Model -FEEDS-> ... -> Submission`, and the fan-out
    through model-to-model FEEDS edges is what makes it more than a join.
    """
    seen_models, frontier = set(), []
    for edge in graph.into(data_source.id, DEPENDS_ON):
        if graph.node(edge.src) and graph.node(edge.src).label == MODEL:
            seen_models.add(edge.src)
            frontier.append(edge.src)

    submissions = set()
    for _ in range(max_hops):
        nxt = []
        for model_id in frontier:
            for edge in graph.out(model_id, FEEDS):
                target = graph.node(edge.dst)
                if target is None:
                    continue
                if target.label == SUBMISSION:
                    submissions.add(target.id)
                elif target.label == MODEL and target.id not in seen_models:
                    seen_models.add(target.id)
                    nxt.append(target.id)
        if not nxt:
            break
        frontier = nxt
    return sorted((graph.node(s) for s in submissions), key=lambda n: str(n.get("name")))


def open_findings(graph, model) -> list:
    """High-severity findings still open against a model, via its validations."""
    findings = []
    for validation in graph.out(model.id, VALIDATED_BY):
        for edge in graph.out(validation.dst, RAISED):
            finding = graph.node(edge.dst)
            if finding is None:
                continue
            if str(finding.get("status", "")).strip().lower() != "closed":
                findings.append(finding)
    return sorted(findings, key=lambda n: str(n.get("title")))


def coverage(graph) -> dict:
    """What fraction of the inventory each question family can actually be asked of.

    Same contract as the security domain's `coverage`, and for the same reason: a
    suite that cannot state its denominator is the thing this repo exists to stop
    shipping.
    """
    models = list(graph.nodes(MODEL))
    requirements = list(graph.nodes(REQUIREMENT))
    sources = list(graph.nodes(DATA_SOURCE))
    uncontrolled = uncontrolled_requirements(graph)
    with_exposure = [d for d in sources if exposed_submissions(graph, d)]
    frameworks = sorted({str(r.get("framework")) for r in requirements})

    return {
        "models": len(models),
        "tier_1_models": sum(1 for m in models if tier_of(m) == "1"),
        "requirements": len(requirements),
        "frameworks": frameworks,
        "controls": graph.count(CONTROL),
        "requirements_with_a_control": len(requirements) - len(uncontrolled),
        "requirements_without_a_control": len(uncontrolled),
        "pct_requirements_controlled": (
            round(100.0 * (len(requirements) - len(uncontrolled)) / len(requirements), 1)
            if requirements else 0.0
        ),
        "data_sources": len(sources),
        "data_sources_reaching_a_submission": len(with_exposure),
        "models_with_open_findings": sum(1 for m in models if open_findings(graph, m)),
    }
