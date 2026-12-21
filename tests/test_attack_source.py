import json

import pytest

from aieval.sourcegraph import InMemoryGraph
from aieval.sources import attack
from aieval.sources.d3fend import (
    HAS_PARENT,
    IN_TACTIC,
    OFFENSIVE_TACTIC,
    OFFENSIVE_TECHNIQUE,
    off_tactic_id,
    off_tech_id,
)


def technique(attack_id="T1055.011", **overrides):
    obj = {
        "type": "attack-pattern",
        "name": "Extra Window Memory Injection",
        "x_mitre_is_subtechnique": "." in attack_id,
        "x_mitre_platforms": ["Windows"],
        "kill_chain_phases": [
            {"kill_chain_name": "mitre-attack", "phase_name": "stealth"},
            {"kill_chain_name": "other-chain", "phase_name": "ignored"},
        ],
        "external_references": [
            {"source_name": "some-blog", "external_id": "NOPE"},
            {
                "source_name": "mitre-attack",
                "external_id": attack_id,
                "url": "https://attack.mitre.org/techniques/T1055/011",
            },
        ],
    }
    obj.update(overrides)
    return obj


TACTIC = {
    "type": "x-mitre-tactic",
    "name": "Stealth",
    "x_mitre_shortname": "stealth",
}


# -- id helpers -------------------------------------------------------------


def test_attack_id_comes_from_the_mitre_reference():
    assert attack.attack_id_of(technique()) == "T1055.011"


def test_attack_id_is_none_without_a_mitre_reference():
    assert attack.attack_id_of({"external_references": [{"source_name": "x"}]}) is None
    assert attack.attack_id_of({}) is None


@pytest.mark.parametrize(
    "child,parent", [("T1055.011", "T1055"), ("T1055", None), ("T1134.002", "T1134")]
)
def test_parent_is_derived_from_the_id(child, parent):
    assert attack.parent_id_of(child) == parent


# -- loading ----------------------------------------------------------------


@pytest.fixture
def g():
    graph = InMemoryGraph()
    attack.load_tactics([TACTIC], graph)
    attack.load_techniques([technique()], graph)
    return graph


def test_technique_node_carries_the_stratification_fields(g):
    node = g.node(off_tech_id("T1055.011"))
    assert node.get("attack_id") == "T1055.011"
    assert node.get("platforms") == ("Windows",)
    assert node.get("is_subtechnique") is True
    assert node.get("in_attack") is True
    assert node.get("framework") == "enterprise"


def test_only_mitre_kill_chain_phases_become_tactics(g):
    assert [e.dst for e in g.out(off_tech_id("T1055.011"), IN_TACTIC)] == [
        off_tactic_id("stealth")
    ]


def test_parent_stub_is_created_and_linked(g):
    assert [e.dst for e in g.out(off_tech_id("T1055.011"), HAS_PARENT)] == [
        off_tech_id("T1055")
    ]
    assert g.node(off_tech_id("T1055")).get("attack_id") == "T1055"


def test_top_level_technique_has_no_parent():
    graph = InMemoryGraph()
    attack.load_techniques([technique("T1055")], graph)
    assert list(graph.out(off_tech_id("T1055"), HAS_PARENT)) == []


def test_objects_without_an_attack_id_are_skipped():
    graph = InMemoryGraph()
    assert attack.load_techniques([{"type": "attack-pattern"}], graph) == 0
    assert graph.count() == 0


def test_non_technique_objects_are_ignored():
    graph = InMemoryGraph()
    assert attack.load_techniques([{"type": "malware", "name": "x"}], graph) == 0
    assert attack.load_tactics([{"type": "malware"}], graph) == 0


def test_tactic_without_shortname_is_skipped():
    graph = InMemoryGraph()
    assert attack.load_tactics([{"type": "x-mitre-tactic", "name": "X"}], graph) == 0


# -- the denominator --------------------------------------------------------


def test_live_techniques_excludes_revoked_and_deprecated():
    graph = InMemoryGraph()
    attack.load_techniques(
        [
            technique("T0001"),
            technique("T0002", revoked=True),
            technique("T0003", x_mitre_deprecated=True),
        ],
        graph,
    )
    ids = {n.get("attack_id") for n in attack.live_techniques(graph)}
    assert ids == {"T0001"}


def test_live_techniques_excludes_stubs_attack_never_published():
    """A D3FEND-only id (ICS, SPARTA, or retired) must not inflate the denominator."""
    graph = InMemoryGraph()
    graph.add_node(off_tech_id("T9999"), OFFENSIVE_TECHNIQUE, attack_id="T9999")
    attack.load_techniques([technique("T0001")], graph)
    assert {n.get("attack_id") for n in attack.live_techniques(graph)} == {"T0001"}


def test_parent_stubs_do_not_count_as_live():
    graph = InMemoryGraph()
    attack.load_techniques([technique("T1055.011")], graph)
    # T1055 was created only as a stub; it is not in the bundle, so it is not live.
    assert {n.get("attack_id") for n in attack.live_techniques(graph)} == {"T1055.011"}


# -- build ------------------------------------------------------------------


def test_build_reports_a_missing_bundle(tmp_path):
    with pytest.raises(FileNotFoundError, match="enterprise-attack.json"):
        attack.build(tmp_path)


def test_build_reads_the_bundle(tmp_path):
    (tmp_path / "enterprise-attack.json").write_text(
        json.dumps({"objects": [TACTIC, technique()]}), encoding="utf-8"
    )
    graph = attack.build(tmp_path)
    assert graph.count(OFFENSIVE_TECHNIQUE) == 2  # technique + parent stub
    assert graph.count(OFFENSIVE_TACTIC) == 1
    assert graph.node(off_tactic_id("stealth")).get("name") == "Stealth"
