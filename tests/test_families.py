import pytest

from aieval.generator import families
from aieval.generator.probes import BOOLEAN, NONE, SET, SINGLE
from aieval.profile import from_dict
from aieval.sourcegraph import InMemoryGraph
from aieval.sources.d3fend import (
    ABUSES_ARTIFACT,
    COUNTERS,
    DEFENSIVE_TACTIC,
    DEFENSIVE_TECHNIQUE,
    DIGITAL_ARTIFACT,
    HAS_PARENT,
    IN_TACTIC,
    OFFENSIVE_TACTIC,
    OFFENSIVE_TECHNIQUE,
    artifact_id,
    def_tactic_id,
    def_tech_id,
    off_tactic_id,
    off_tech_id,
)


def cfg(**kw):
    base = {
        "name": "t",
        "domain": "d",
        "source": "aieval.sources.security",
        "families": list(families.REGISTRY),
    }
    base.update(kw)
    return from_dict(base)


@pytest.fixture
def g():
    """A miniature but structurally complete security graph.

    T1000 is mapped by two defences; T2000 is unmapped and has no mapped relatives;
    T1000.001 is a sub-technique of T1000.
    """
    graph = InMemoryGraph()
    for tactic in ("Harden", "Detect"):
        graph.add_node(def_tactic_id(tactic), DEFENSIVE_TACTIC, name=tactic)
    for name, tactic in [
        ("Credential Hardening", "Harden"),
        ("Token Binding", "Harden"),
        ("Decoy File", "Harden"),          # same tactic, counters nothing -> hard negative
        ("Network Traffic Analysis", "Detect"),
    ]:
        graph.add_node(def_tech_id(name), DEFENSIVE_TECHNIQUE, name=name)
        graph.add_edge(def_tech_id(name), IN_TACTIC, def_tactic_id(tactic))

    graph.add_node(off_tactic_id("stealth"), OFFENSIVE_TACTIC, name="Stealth")
    for aid, nm, sub in [("T1000", "Big Attack", False), ("T1000.001", "Small Attack", True),
                         ("T2000", "Lonely Attack", False)]:
        graph.add_node(
            off_tech_id(aid), OFFENSIVE_TECHNIQUE, attack_id=aid, name=nm,
            is_subtechnique=sub, in_attack=True, revoked=False, deprecated=False,
            framework="enterprise", platforms=("Windows",),
        )
        graph.add_edge(off_tech_id(aid), IN_TACTIC, off_tactic_id("stealth"))
    graph.add_edge(off_tech_id("T1000.001"), HAS_PARENT, off_tech_id("T1000"))

    graph.add_node(artifact_id("Access Token"), DIGITAL_ARTIFACT, name="Access Token")
    graph.add_edge(off_tech_id("T1000"), ABUSES_ARTIFACT, artifact_id("Access Token"), verb="copies")

    for defence in ("Credential Hardening", "Token Binding"):
        graph.add_edge(def_tech_id(defence), COUNTERS, off_tech_id("T1000"))
    return graph


# -- countermeasure ---------------------------------------------------------


def test_countermeasure_gold_is_the_full_mapped_set(g):
    probes = families.countermeasure(g, cfg())
    assert len(probes) == 1
    probe = probes[0]
    assert probe.gold.kind == SET
    assert probe.gold.values == ("Credential Hardening", "Token Binding")
    assert "T1000 (Big Attack)" in probe.question


def test_countermeasure_carries_evidence_and_strata(g):
    probe = families.countermeasure(g, cfg())[0]
    assert probe.evidence[0].kind == "graph-path"
    assert "COUNTERS" in probe.evidence[0].detail
    assert probe.strata["framework"] == "enterprise"
    assert probe.strata["answer_size"] == 2


def test_countermeasure_skips_unmapped_techniques(g):
    ids = {p.question for p in families.countermeasure(g, cfg())}
    assert not any("T2000" in q for q in ids)


# -- unanswerable -----------------------------------------------------------


def test_unanswerable_targets_only_strictly_uncovered(g):
    probes = families.unanswerable_countermeasure(g, cfg())
    assert len(probes) == 1
    assert "T2000" in probes[0].question


def test_unanswerable_gold_is_empty_and_flagged(g):
    probe = families.unanswerable_countermeasure(g, cfg())[0]
    assert probe.gold.kind == NONE
    assert probe.gold.values == ()
    assert probe.gold.unanswerable is True
    assert probe.difficulty == "hard"


def test_unanswerable_question_offers_none_as_a_valid_answer(g):
    # Without this clause the probe is a trick question rather than a test.
    assert "maps none" in families.unanswerable_countermeasure(g, cfg())[0].question


def test_unanswerable_excludes_a_technique_whose_parent_is_mapped(g):
    # T1000.001's parent T1000 is mapped, so it is not a fair unanswerable.
    questions = " ".join(p.question for p in families.unanswerable_countermeasure(g, cfg()))
    assert "T1000.001" not in questions


# -- pair verification ------------------------------------------------------


def test_pair_verification_makes_a_true_and_a_false_probe(g):
    probes = families.pair_verification(g, cfg())
    polarities = sorted(p.strata["polarity"] for p in probes)
    assert polarities == ["negative", "positive"]
    assert all(p.gold.kind == BOOLEAN for p in probes)


def test_positive_and_negative_have_the_same_question_shape(g):
    pos, neg = sorted(families.pair_verification(g, cfg()), key=lambda p: p.strata["polarity"])
    # Minimal pair: identical wording except the defensive technique named.
    assert pos.question.count("Does MITRE D3FEND map") == 1
    assert neg.question.count("Does MITRE D3FEND map") == 1
    assert pos.gold.values != neg.gold.values


def test_the_negative_is_drawn_from_the_same_defensive_tactic(g):
    neg = next(p for p in families.pair_verification(g, cfg()) if p.strata["polarity"] == "negative")
    assert neg.strata["negative_kind"] == "same-tactic"
    # 'Decoy File' is the only Harden technique that counters nothing.
    assert "Decoy File" in neg.question
    assert neg.gold.values == ("no",)


def test_no_negative_when_the_tactic_has_no_spare_technique(g):
    g.add_edge(def_tech_id("Decoy File"), COUNTERS, off_tech_id("T1000"))
    polarities = {p.strata["polarity"] for p in families.pair_verification(g, cfg())}
    assert polarities == {"positive"}


# -- tactics ----------------------------------------------------------------


def test_defensive_tactic_is_single_answer(g):
    probes = families.defensive_tactic(g, cfg())
    assert len(probes) == 4
    assert all(p.gold.kind == SINGLE for p in probes)
    by_q = {p.question: p.gold.values[0] for p in probes}
    assert any("Credential Hardening" in q and v == "Harden" for q, v in by_q.items())


def test_defensive_tactic_skips_ambiguous_membership(g):
    g.add_edge(def_tech_id("Token Binding"), IN_TACTIC, def_tactic_id("Detect"))
    questions = " ".join(p.question for p in families.defensive_tactic(g, cfg()))
    assert "Token Binding" not in questions


def test_attack_tactic_lists_all_tactics(g):
    probes = families.attack_tactic(g, cfg())
    assert len(probes) == 1  # only mapped techniques are asked about
    assert probes[0].gold.values == ("Stealth",)


# -- artifact pivot ---------------------------------------------------------


def test_artifact_pivot_is_two_hops_and_hard(g):
    probe = families.artifact_pivot(g, cfg())[0]
    assert probe.hops == 2
    assert probe.difficulty == "hard"
    assert probe.gold.values == ("Access Token",)


def test_artifact_pivot_skips_techniques_with_no_artifact(g):
    questions = " ".join(p.question for p in families.artifact_pivot(g, cfg()))
    assert "T2000" not in questions


# -- hierarchy --------------------------------------------------------------


def test_subtechnique_parent_makes_a_pair(g):
    probes = families.subtechnique_parent(g, cfg())
    assert sorted(p.gold.values[0] for p in probes) == ["no", "yes"]
    yes = next(p for p in probes if p.gold.values == ("yes",))
    assert "T1000.001" in yes.question and "T1000" in yes.question


def test_subtechnique_parent_ignores_top_level_techniques(g):
    for probe in families.subtechnique_parent(g, cfg()):
        assert "is T1000 (Big Attack) a sub-technique" not in probe.question.lower()


def test_registry_covers_every_family_function():
    assert set(families.REGISTRY) == {
        "countermeasure",
        "unanswerable_countermeasure",
        "pair_verification",
        "defensive_tactic",
        "attack_tactic",
        "artifact_pivot",
        "subtechnique_parent",
    }


def test_every_family_is_callable_and_returns_probes(g):
    for name, fn in families.REGISTRY.items():
        result = fn(g, cfg())
        assert isinstance(result, list), name
        assert all(p.family == name for p in result), name


def test_probe_ids_are_unique_within_a_family(g):
    for name, fn in families.REGISTRY.items():
        ids = [p.id for p in fn(g, cfg())]
        assert len(ids) == len(set(ids)), f"{name} produced duplicate probe ids"


def test_every_probe_carries_at_least_one_evidence_record(g):
    for fn in families.REGISTRY.values():
        for probe in fn(g, cfg()):
            assert probe.evidence, probe.id
            assert probe.evidence[0].dataset
