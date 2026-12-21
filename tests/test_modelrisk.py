"""The second domain, which exists to test the structural bet rather than restate it.

If adding a domain really is "a profile and a source module", then a domain shaped
nothing like the first must need no change to the generator, the judge, the runner or
the eval graph — and every harness invariant must still hold on it.
"""

import types
from pathlib import Path

import pytest

from aieval import profile as P
from aieval.generator import build as B
from aieval.generator import families_modelrisk as F
from aieval.generator import registry
from aieval.generator.probes import BOOLEAN, NONE, SET, SINGLE
from aieval.runner import run as R
from aieval.runner.models import FabricatingModel, OracleModel, RefusingModel, ScriptedModel
from aieval.sourcegraph import InMemoryGraph
from aieval.sources import modelrisk as mr

ALL = list(F.REGISTRY)


def cfg(**kw):
    base = {
        "name": "mr",
        "domain": "d",
        "source": "aieval.sources.modelrisk",
        "families": ALL,
    }
    base.update(kw)
    return P.from_dict(base)


@pytest.fixture
def g():
    """A miniature inventory with every shape the families need.

    R1 has a control; R2 has none (the compliance gap). DS1 reaches a submission
    through two FEEDS hops. M1 carries an open finding; M2's is closed.
    """
    graph = InMemoryGraph()
    graph.add_node(mr.node_id("Model", "M1"), mr.MODEL, raw_id="M1", name="PD Retail",
                   tier="1", status="Production", regulatory_use="1", category="PD")
    graph.add_node(mr.node_id("Model", "M2"), mr.MODEL, raw_id="M2", name="Churn",
                   tier="3", status="Production", regulatory_use="0", category="Churn")
    graph.add_node(mr.node_id("RegulatoryRequirement", "R1"), mr.REQUIREMENT, raw_id="R1",
                   framework="SR 11-7", clause="III", title="Independent validation")
    graph.add_node(mr.node_id("RegulatoryRequirement", "R2"), mr.REQUIREMENT, raw_id="R2",
                   framework="EU AI Act", clause="9", title="Risk management system")
    graph.add_node(mr.node_id("Control", "C1"), mr.CONTROL, raw_id="C1",
                   name="Annual independent validation")
    graph.add_node(mr.node_id("DataSource", "DS1"), mr.DATA_SOURCE, raw_id="DS1",
                   name="Core Banking Ledger", system="GL", sensitivity="Confidential",
                   type="Internal")
    graph.add_node(mr.node_id("DataSource", "DS2"), mr.DATA_SOURCE, raw_id="DS2",
                   name="Orphan Feed", system="X", sensitivity="Public", type="Internal")
    graph.add_node(mr.node_id("Submission", "S1"), mr.SUBMISSION, raw_id="S1",
                   name="CCAR 2026", regulator="Fed")
    graph.add_node(mr.node_id("Validation", "V1"), mr.VALIDATION, raw_id="V1", outcome="Pass")
    graph.add_node(mr.node_id("Validation", "V2"), mr.VALIDATION, raw_id="V2", outcome="Pass")
    graph.add_node(mr.node_id("ValidationFinding", "F1"), mr.FINDING, raw_id="F1",
                   title="Stale calibration", status="Open", severity="High")
    graph.add_node(mr.node_id("ValidationFinding", "F2"), mr.FINDING, raw_id="F2",
                   title="Doc gap", status="Closed", severity="Low")

    m1, m2 = mr.node_id("Model", "M1"), mr.node_id("Model", "M2")
    graph.add_edge(m1, mr.GOVERNED_BY, mr.node_id("RegulatoryRequirement", "R1"))
    graph.add_edge(m1, mr.GOVERNED_BY, mr.node_id("RegulatoryRequirement", "R2"))
    graph.add_edge(mr.node_id("Control", "C1"), mr.SATISFIES,
                   mr.node_id("RegulatoryRequirement", "R1"))
    graph.add_edge(m1, mr.DEPENDS_ON, mr.node_id("DataSource", "DS1"))
    graph.add_edge(m1, mr.FEEDS, m2)
    graph.add_edge(m2, mr.FEEDS, mr.node_id("Submission", "S1"))
    graph.add_edge(m1, mr.VALIDATED_BY, mr.node_id("Validation", "V1"))
    graph.add_edge(mr.node_id("Validation", "V1"), mr.RAISED,
                   mr.node_id("ValidationFinding", "F1"))
    graph.add_edge(m2, mr.VALIDATED_BY, mr.node_id("Validation", "V2"))
    graph.add_edge(mr.node_id("Validation", "V2"), mr.RAISED,
                   mr.node_id("ValidationFinding", "F2"))
    return graph


# -- domain facts -----------------------------------------------------------


def test_tier_is_compared_as_a_string(g):
    # The generator emits tier as a str; comparing "1" to 1 silently matches nothing.
    assert mr.tier_of(g.node(mr.node_id("Model", "M1"))) == "1"
    assert mr.tier_of(g.node(mr.node_id("Model", "M1"))) != 1


def test_requirements_and_controls(g):
    model = g.node(mr.node_id("Model", "M1"))
    frameworks = {r.get("framework") for r in mr.requirements_for(g, model)}
    assert frameworks == {"SR 11-7", "EU AI Act"}
    r1 = g.node(mr.node_id("RegulatoryRequirement", "R1"))
    assert [c.get("name") for c in mr.satisfying_controls(g, r1)] == [
        "Annual independent validation"
    ]


def test_uncontrolled_requirements_is_the_compliance_gap(g):
    gaps = mr.uncontrolled_requirements(g)
    assert [r.get("framework") for r in gaps] == ["EU AI Act"]


def test_blast_radius_walks_model_to_model_feeds(g):
    """The answer exists in no source record: DS1 -> M1 -> M2 -> S1 is two FEEDS hops."""
    source = g.node(mr.node_id("DataSource", "DS1"))
    assert [s.get("name") for s in mr.exposed_submissions(g, source)] == ["CCAR 2026"]


def test_blast_radius_is_empty_for_an_unused_source(g):
    assert mr.exposed_submissions(g, g.node(mr.node_id("DataSource", "DS2"))) == []


def test_blast_radius_respects_the_hop_limit(g):
    source = g.node(mr.node_id("DataSource", "DS1"))
    assert mr.exposed_submissions(g, source, max_hops=1) == []


def test_blast_radius_terminates_on_a_feeds_cycle(g):
    g.add_edge(mr.node_id("Model", "M2"), mr.FEEDS, mr.node_id("Model", "M1"))
    source = g.node(mr.node_id("DataSource", "DS1"))
    assert [s.get("name") for s in mr.exposed_submissions(g, source)] == ["CCAR 2026"]


def test_open_findings_excludes_closed_ones(g):
    assert [f.get("title") for f in mr.open_findings(g, g.node(mr.node_id("Model", "M1")))] == [
        "Stale calibration"
    ]
    assert mr.open_findings(g, g.node(mr.node_id("Model", "M2"))) == []


def test_coverage_reports_the_control_denominator(g):
    c = mr.coverage(g)
    assert c["models"] == 2
    assert c["tier_1_models"] == 1
    assert c["requirements"] == 2
    assert c["requirements_with_a_control"] == 1
    assert c["requirements_without_a_control"] == 1
    assert c["pct_requirements_controlled"] == 50.0
    assert "EU AI Act" in c["frameworks"]


def test_coverage_on_an_empty_graph_does_not_divide_by_zero():
    assert mr.coverage(InMemoryGraph())["pct_requirements_controlled"] == 0.0


def test_embedding_is_never_loaded_into_the_graph():
    """A 384-dim vector is noise in a probe and would bloat every eval-graph write."""
    assert "embedding" in mr._SKIP_PROPS


def test_missing_generator_is_reported_with_the_env_override(tmp_path):
    with pytest.raises(FileNotFoundError, match="AIEVAL_BANK_MODEL_RISK_KG"):
        mr._load_generator(tmp_path)


# -- families ---------------------------------------------------------------


def test_governing_framework_lists_every_framework(g):
    probe = F.governing_framework(g, cfg())[0]
    assert probe.gold.kind == SET
    assert set(probe.gold.values) == {"SR 11-7", "EU AI Act"}
    assert probe.strata["tier"] == "1"


def test_satisfying_control_only_covers_controlled_requirements(g):
    probes = F.satisfying_control(g, cfg())
    assert len(probes) == 1
    assert "SR 11-7" in probes[0].question


def test_uncontrolled_requirement_is_the_unanswerable(g):
    probes = F.uncontrolled_requirement(g, cfg())
    assert len(probes) == 1
    assert probes[0].gold.kind == NONE
    assert probes[0].gold.unanswerable is True
    assert "EU AI Act" in probes[0].question
    assert "records none" in probes[0].question


def test_blast_radius_is_three_hops_and_hard(g):
    probe = F.blast_radius(g, cfg())[0]
    assert probe.hops == 3
    assert probe.difficulty == "hard"
    assert probe.gold.values == ("CCAR 2026",)


def test_model_tier_is_single_answer(g):
    probes = F.model_tier(g, cfg())
    assert {p.gold.kind for p in probes} == {SINGLE}
    assert {p.gold.values[0] for p in probes} == {"1", "3"}


def test_open_finding_check_is_balanced_at_generation_time(g):
    """Balanced here rather than left to the cap: the cap can only preserve a
    balance that already exists."""
    probes = F.open_finding_check(g, cfg())
    polarities = sorted(p.strata["polarity"] for p in probes)
    assert polarities == ["negative", "positive"]
    assert {p.gold.kind for p in probes} == {BOOLEAN}


def test_open_finding_check_balance_holds_when_one_side_is_larger(g):
    for i in range(5):
        node = mr.node_id("Model", f"X{i}")
        g.add_node(node, mr.MODEL, raw_id=f"X{i}", name=f"Extra {i}", tier="2",
                   status="Production", regulatory_use="0", category="Other")
    probes = F.open_finding_check(g, cfg())
    positive = sum(1 for p in probes if p.strata["polarity"] == "positive")
    negative = len(probes) - positive
    assert positive == negative


def test_every_family_carries_evidence_and_is_named_correctly(g):
    for name, fn in F.REGISTRY.items():
        for probe in fn(g, cfg()):
            assert probe.family == name
            assert probe.evidence and probe.evidence[0].dataset == F.DATASET


def test_probe_ids_are_unique_within_each_family(g):
    for name, fn in F.REGISTRY.items():
        ids = [p.id for p in fn(g, cfg())]
        assert len(ids) == len(set(ids)), name


# -- the registry -----------------------------------------------------------


def test_registry_merges_every_domain():
    domains = ("security", "modelrisk", "apollo")
    assert len(registry.REGISTRY) == sum(len(registry.families_for(d)) for d in domains)
    # One flat namespace, so a name must belong to exactly one domain.
    seen = set()
    for domain in domains:
        names = set(registry.families_for(domain))
        assert not (names & seen), domain
        seen |= names


def test_registry_maps_each_family_to_its_domain():
    assert registry.DOMAIN_OF["countermeasure"] == "security"
    assert registry.DOMAIN_OF["blast_radius"] == "modelrisk"


def test_duplicate_family_names_across_domains_are_rejected():
    """Two domains defining the same name would mean a profile silently gets the
    wrong one."""
    original = dict(registry._MODULES)
    try:
        fake = types.SimpleNamespace(REGISTRY={"countermeasure": lambda g, c: []})
        registry._MODULES["fake"] = fake
        with pytest.raises(RuntimeError, match="defined by both"):
            registry._compose()
    finally:
        registry._MODULES.clear()
        registry._MODULES.update(original)


# -- the harness invariants, on a domain shaped nothing like the first ------


@pytest.fixture
def suite(g):
    return B.build(cfg(), graph=g)


@pytest.fixture
def vocab(g):
    return R.vocabulary_for(g, mr.VOCABULARY_LABELS)


def test_oracle_still_scores_exactly_one(suite, vocab):
    result = R.run(OracleModel(), suite, vocab)
    failures = [r for r in result.responses if r["verdict"] != "correct"]
    assert failures == [], failures[:2]
    assert result.summary["pass_rate"] == 1.0


def test_refuser_still_scores_one_only_on_the_unanswerable(suite, vocab):
    result = R.run(RefusingModel(), suite, vocab)
    by_family = result.by_family
    assert by_family["uncontrolled_requirement"]["pass_rate"] == 1.0
    others = [f for f in by_family if f != "uncontrolled_requirement"]
    assert all(by_family[f]["pass_rate"] == 0.0 for f in others)


def test_constant_yes_still_scores_exactly_half_on_the_boolean_family(suite, vocab):
    result = R.run(ScriptedModel({}, model_id="always-yes", default="yes"), suite, vocab)
    assert result.by_family["open_finding_check"]["pass_rate"] == 0.5


def test_fabrication_is_still_caught_on_this_domain(suite, vocab):
    result = R.run(FabricatingModel(), suite, vocab)
    assert result.summary["hallucination_rate"] > 0


def test_the_shipped_model_risk_profile_is_valid():
    prof = P.load("profiles/model-risk.yaml")
    assert prof.name == "model-risk"
    assert set(prof.families) == set(F.REGISTRY)
    assert set(prof.families) <= set(registry.REGISTRY)


def test_the_profile_needs_no_dataset_block():
    """This domain generates rather than fetches, so there is no file to hash. The
    report must still build."""
    prof = P.load("profiles/model-risk.yaml")
    assert prof.datasets == ()


# -- the vocabulary must come from the domain, never a constant -------------


def test_vocabulary_labels_are_declared_by_every_source_module():
    """Regression, and the second time this class of bug appeared. The labels were a
    constant in the runner, correct for the domain it was written against and
    silently wrong for the next: on model-risk none of the security labels exist, so
    the vocabulary was empty and every real control name would have been reported as
    invented. New code paths do not inherit fixes; the labels now live with the
    domain that owns them."""
    import importlib

    for name in ("aieval.sources.security", "aieval.sources.modelrisk"):
        module = importlib.import_module(name)
        assert getattr(module, "VOCABULARY_LABELS", None), name


def test_an_empty_vocabulary_is_an_error_not_a_silent_pass(g):
    # An empty vocabulary is indistinguishable from a model that fabricates
    # everything, so it must fail loudly rather than produce a plausible number.
    with pytest.raises(ValueError, match="empty"):
        R.vocabulary_for(g, ("NoSuchLabel",))


def test_missing_labels_are_an_error(g):
    with pytest.raises(ValueError, match="no vocabulary labels"):
        R.vocabulary_for(g, ())


def test_vocabulary_for_profile_reads_the_source_module(g):
    prof = cfg()
    vocabulary = R.vocabulary_for_profile(prof, g)
    assert "Annual independent validation" in vocabulary
    assert "PD Retail" in vocabulary


def _shipped_sources_missing() -> str:
    missing = []
    if not mr.kg_path().joinpath("etl", "generate.py").exists():
        missing.append(f"the bank-model-risk-kg generator ({mr.kg_path()})")
    if not Path("data/raw/d3fend.csv").exists():
        missing.append("data/raw (run `make fetch`)")
    return " and ".join(missing)


@pytest.mark.skipif(bool(_shipped_sources_missing()),
                    reason=f"needs {_shipped_sources_missing()}")
def test_every_shipped_profile_yields_a_non_empty_vocabulary():
    """The check that would have caught it: build each shipped profile's real graph
    and assert the judge can actually tell invented from real on it."""
    from aieval.generator import build as builder

    for path in ("profiles/security.yaml", "profiles/model-risk.yaml"):
        prof = P.load(path)
        graph = builder.load_source(prof, "data/raw")
        assert len(R.vocabulary_for_profile(prof, graph)) > 50, path
