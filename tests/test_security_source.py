import json

import pytest

from aieval.sourcegraph import InMemoryGraph
from aieval.sources import security
from aieval.sources.d3fend import (
    COUNTERS,
    DEFENSIVE_TECHNIQUE,
    HAS_PARENT,
    OFFENSIVE_TECHNIQUE,
    def_tech_id,
    off_tech_id,
)

from .test_attack_source import TACTIC, technique
from .test_d3fend_source import CSV_TEXT, binding


def make(graph, attack_id, *, live=True, countered_by=None, parent=None):
    """A live ATT&CK technique, optionally with a D3FEND countermeasure and parent."""
    graph.add_node(
        off_tech_id(attack_id),
        OFFENSIVE_TECHNIQUE,
        attack_id=attack_id,
        in_attack=live,
        revoked=False,
        deprecated=False,
    )
    if parent:
        graph.add_node(
            off_tech_id(parent), OFFENSIVE_TECHNIQUE, attack_id=parent, in_attack=True
        )
        graph.add_edge(off_tech_id(attack_id), HAS_PARENT, off_tech_id(parent))
    if countered_by:
        graph.add_node(def_tech_id(countered_by), DEFENSIVE_TECHNIQUE, name=countered_by)
        graph.add_edge(def_tech_id(countered_by), COUNTERS, off_tech_id(attack_id))


@pytest.fixture
def g():
    """T1055 with three children: two mapped, one not. The real D3FEND shape."""
    graph = InMemoryGraph()
    make(graph, "T1055")
    make(graph, "T1055.001", countered_by="Process Segment Execution Prevention", parent="T1055")
    make(graph, "T1055.002", countered_by="Process Segment Execution Prevention", parent="T1055")
    make(graph, "T1055.011", parent="T1055")
    make(graph, "T9000")  # a lone unmapped technique with no relatives
    return graph


def test_countered_returns_the_mapped_targets(g):
    assert security.countered(g) == {off_tech_id("T1055.001"), off_tech_id("T1055.002")}


def test_coverage_reports_counts_not_just_a_percentage(g):
    c = security.coverage(g)
    assert c["live_attack_techniques"] == 5
    assert c["covered"] == 2
    assert c["uncovered"] == 3
    assert c["pct_covered"] == 40.0
    assert c["counters_edges"] == 2
    assert c["defensive_techniques"] == 1


def test_coverage_on_an_empty_graph_does_not_divide_by_zero():
    assert security.coverage(InMemoryGraph())["pct_covered"] == 0.0


def test_coverage_counts_mapped_ids_outside_enterprise():
    graph = InMemoryGraph()
    make(graph, "T0001", countered_by="D")
    # An ICS id D3FEND maps but ATT&CK Enterprise never published.
    graph.add_node(off_tech_id("DE-0002"), OFFENSIVE_TECHNIQUE, attack_id="DE-0002")
    graph.add_edge(def_tech_id("D"), COUNTERS, off_tech_id("DE-0002"))
    assert security.coverage(graph)["mapped_ids_outside_enterprise"] == 1


def test_broad_uncovered_includes_the_parent_of_mapped_children(g):
    ids = {n.get("attack_id") for n in security.uncovered_techniques(g)}
    assert ids == {"T1055", "T1055.011", "T9000"}


def test_strictly_uncovered_drops_the_parent_of_mapped_children(g):
    # T1055 has mapped children, so "no countermeasure exists" is not defensible.
    ids = {n.get("attack_id") for n in security.strictly_uncovered_techniques(g)}
    assert "T1055" not in ids


def test_strictly_uncovered_drops_a_technique_with_mapped_siblings(g):
    # T1055.011's siblings .001 and .002 are mapped.
    ids = {n.get("attack_id") for n in security.strictly_uncovered_techniques(g)}
    assert "T1055.011" not in ids
    assert ids == {"T9000"}


def test_sibling_rule_can_be_switched_off(g):
    ids = {
        n.get("attack_id")
        for n in security.strictly_uncovered_techniques(g, siblings=False)
    }
    assert ids == {"T1055.011", "T9000"}


def test_family_collects_parent_children_and_siblings(g):
    fam = security.family(g, g.node(off_tech_id("T1055.011")))
    assert fam == {
        off_tech_id("T1055"),
        off_tech_id("T1055.001"),
        off_tech_id("T1055.002"),
    }


def test_family_excludes_the_node_itself(g):
    assert off_tech_id("T1055.011") not in security.family(
        g, g.node(off_tech_id("T1055.011"))
    )


def test_family_without_siblings_is_just_parent_and_children(g):
    assert security.family(g, g.node(off_tech_id("T1055.011")), siblings=False) == {
        off_tech_id("T1055")
    }


def test_covered_techniques_is_the_complement_of_uncovered(g):
    covered = {n.id for n in security.covered_techniques(g)}
    uncovered = {n.id for n in security.uncovered_techniques(g)}
    assert covered & uncovered == set()
    assert len(covered) + len(uncovered) == 5


def test_build_federates_both_sources_onto_shared_ids(tmp_path):
    (tmp_path / "d3fend.csv").write_text(CSV_TEXT, encoding="utf-8")
    (tmp_path / "d3fend-full-mappings.json").write_text(
        json.dumps({"head": {"vars": []}, "results": {"bindings": [binding()]}}),
        encoding="utf-8",
    )
    (tmp_path / "enterprise-attack.json").write_text(
        json.dumps({"objects": [TACTIC, technique("T1134.002")]}), encoding="utf-8"
    )
    graph = security.build(tmp_path)
    node = graph.node(off_tech_id("T1134.002"))
    # One node carrying ATT&CK's platforms *and* D3FEND's countermeasure — the
    # federation happened on the shared id, with no merge pass.
    assert node.get("platforms") == ("Windows",)
    assert node.get("in_attack") is True
    assert security.countered(graph) == {off_tech_id("T1134.002")}
