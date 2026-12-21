import json

import pytest

from aieval.sourcegraph import InMemoryGraph
from aieval.sources import d3fend
from aieval.sources.d3fend import (
    ABUSES_ARTIFACT,
    COUNTERS,
    COVERS,
    DEFENDS_ARTIFACT,
    DEFENSIVE_TECHNIQUE,
    HAS_ANCESTOR,
    HAS_PARENT,
    IN_TACTIC,
    OFFENSIVE_TECHNIQUE,
    artifact_id,
    def_tactic_id,
    def_tech_id,
    off_tech_id,
    slug,
)


def binding(**overrides) -> dict:
    """One SPARQL-result row in the shape D3FEND actually publishes."""
    row = {
        "query_def_tech_label": "Token Binding",
        "top_def_tech_label": "Credential Hardening",
        "def_tactic_label": "Harden",
        "def_tech_label": "Credential Hardening",
        "def_artifact_rel_label": "hardens",
        "def_artifact_label": "Credential",
        "off_artifact_label": "Access Token",
        "off_artifact_rel_label": "copies",
        "off_tech_label": "Create Process with Token",
        "off_tech_id": "T1134.002",
        "off_tech_parent_label": "Access Token Manipulation",
        "off_tactic_label": "Stealth",
        "framework_key": "enterprise",
        "off_tech_parent": "http://d3fend.mitre.org/ontologies/d3fend.owl#T1134",
    }
    row.update(overrides)
    return {k: {"type": "literal", "value": v} for k, v in row.items() if v is not None}


@pytest.fixture
def g():
    graph = InMemoryGraph()
    d3fend._apply_row({k: v["value"] for k, v in binding().items()}, graph)
    return graph


# -- id helpers -------------------------------------------------------------


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("Credential Hardening", "credential-hardening"),
        ("  Spaced  Out  ", "spaced-out"),
        ("Non/Alpha_Num!", "non-alpha-num"),
        ("ALLCAPS", "allcaps"),
    ],
)
def test_slug_is_stable_and_normalised(raw, expected):
    assert slug(raw) == expected


def test_attack_ids_are_upper_cased():
    assert off_tech_id("t1134.002") == "attack:tech:T1134.002"
    assert off_tech_id(" T1134 ") == "attack:tech:T1134"


# -- row application --------------------------------------------------------


def test_row_creates_the_counters_answer_key(g):
    assert [e.dst for e in g.out(def_tech_id("Token Binding"), COUNTERS)] == [
        off_tech_id("T1134.002")
    ]


def test_counters_anchors_on_the_leaf_not_the_chain_node(g):
    # The chain node (Credential Hardening) carries the artifact relation, but the
    # technique the row is *about* is the leaf. Anchoring COUNTERS on the chain node
    # would collapse 8,496 leaf-level pairs down to 4,113 and silently coarsen the
    # answer key.
    assert list(g.out(def_tech_id("Credential Hardening"), COUNTERS)) == []


def test_row_creates_tactic_edges_for_both_defensive_nodes(g):
    for name in ("Token Binding", "Credential Hardening"):
        assert [e.dst for e in g.out(def_tech_id(name), IN_TACTIC)] == [
            def_tactic_id("Harden")
        ]


def test_defensive_side_gets_ancestry_not_parenthood(g):
    ancestors = {e.dst for e in g.out(def_tech_id("Token Binding"), HAS_ANCESTOR)}
    assert ancestors == {def_tech_id("Credential Hardening")}
    assert list(g.out(def_tech_id("Token Binding"), HAS_PARENT)) == []


def test_offensive_side_gets_real_parenthood_from_the_iri_fragment(g):
    assert [e.dst for e in g.out(off_tech_id("T1134.002"), HAS_PARENT)] == [
        off_tech_id("T1134")
    ]
    assert g.node(off_tech_id("T1134")).get("name") == "Access Token Manipulation"


def test_subtechnique_flag_is_derived_from_the_id(g):
    assert g.node(off_tech_id("T1134.002")).get("is_subtechnique") is True
    assert g.node(off_tech_id("T1134")).get("is_subtechnique") is False


def test_framework_is_kept_for_stratification(g):
    assert g.node(off_tech_id("T1134.002")).get("framework") == "enterprise"


def test_artifact_edges_carry_the_verb(g):
    defends = list(g.out(def_tech_id("Credential Hardening"), DEFENDS_ARTIFACT))
    assert [(e.dst, e.props["verb"]) for e in defends] == [
        (artifact_id("Credential"), "hardens")
    ]
    abuses = list(g.out(off_tech_id("T1134.002"), ABUSES_ARTIFACT))
    assert [(e.dst, e.props["verb"]) for e in abuses] == [
        (artifact_id("Access Token"), "copies")
    ]


def test_covers_links_the_two_artifacts(g):
    assert [e.dst for e in g.out(artifact_id("Credential"), COVERS)] == [
        artifact_id("Access Token")
    ]


def test_covers_is_not_emitted_when_the_artifacts_are_identical():
    graph = InMemoryGraph()
    row = {k: v["value"] for k, v in binding(off_artifact_label="Credential").items()}
    d3fend._apply_row(row, graph)
    assert list(graph.out(artifact_id("Credential"), COVERS)) == []


def test_ancestor_edge_skipped_when_leaf_is_its_own_top():
    graph = InMemoryGraph()
    row = {
        k: v["value"]
        for k, v in binding(
            query_def_tech_label="Credential Hardening",
            def_tech_label="Credential Hardening",
        ).items()
    }
    d3fend._apply_row(row, graph)
    assert list(graph.out(def_tech_id("Credential Hardening"), HAS_ANCESTOR)) == []


def test_row_without_attack_id_is_skipped():
    graph = InMemoryGraph()
    d3fend._apply_row({"query_def_tech_label": "Token Binding"}, graph)
    assert graph.count() == 0


def test_row_without_defensive_technique_is_skipped():
    graph = InMemoryGraph()
    d3fend._apply_row({"off_tech_id": "T1134"}, graph)
    assert graph.count() == 0


def test_repeated_rows_do_not_inflate_counts(g):
    before = g.summary()
    d3fend._apply_row({k: v["value"] for k, v in binding().items()}, g)
    assert g.summary() == before


def test_parent_without_an_iri_yields_no_parent_edge():
    graph = InMemoryGraph()
    row = {k: v["value"] for k, v in binding().items()}
    row.pop("off_tech_parent")
    d3fend._apply_row(row, graph)
    assert list(graph.out(off_tech_id("T1134.002"), HAS_PARENT)) == []


def test_parent_equal_to_self_yields_no_self_loop():
    graph = InMemoryGraph()
    row = {k: v["value"] for k, v in binding().items()}
    row["off_tech_parent"] = "http://d3fend.mitre.org/ontologies/d3fend.owl#T1134.002"
    d3fend._apply_row(row, graph)
    assert list(graph.out(off_tech_id("T1134.002"), HAS_PARENT)) == []


# -- file loading -----------------------------------------------------------


CSV_TEXT = """ID,D3FEND Tactic,D3FEND Technique,D3FEND Technique Level 0,D3FEND Technique Level 1,Definition
D3-OAM,Model,Operational Activity Mapping,,,Mapping operational activities.
D3-TB,Harden,Credential Hardening,Token Binding,,Cryptographically binds a token.
D3-DEEP,Detect,Network Traffic Analysis,Level Zero,Deepest Level,A deep one.
,Model,,,,Blank row with no technique.
"""


def test_load_catalogue_prefers_the_most_specific_level(tmp_path):
    path = tmp_path / "d3fend.csv"
    path.write_text(CSV_TEXT, encoding="utf-8")
    graph = InMemoryGraph()
    applied = d3fend.load_catalogue(path, graph)

    assert applied == 3  # the blank row is skipped
    assert graph.node(def_tech_id("Token Binding")).get("d3fend_id") == "D3-TB"
    assert graph.node(def_tech_id("Deepest Level")) is not None
    assert graph.node(def_tech_id("Operational Activity Mapping")).get(
        "definition"
    ) == "Mapping operational activities."


def test_load_catalogue_links_the_tactic(tmp_path):
    path = tmp_path / "d3fend.csv"
    path.write_text(CSV_TEXT, encoding="utf-8")
    graph = InMemoryGraph()
    d3fend.load_catalogue(path, graph)
    assert [e.dst for e in graph.out(def_tech_id("Token Binding"), IN_TACTIC)] == [
        def_tactic_id("Harden")
    ]


def test_load_mappings_reads_the_sparql_envelope(tmp_path):
    path = tmp_path / "m.json"
    path.write_text(
        json.dumps({"head": {"vars": []}, "results": {"bindings": [binding()]}}),
        encoding="utf-8",
    )
    graph = InMemoryGraph()
    assert d3fend.load_mappings(path, graph) == 1
    assert graph.count(OFFENSIVE_TECHNIQUE) == 2  # the technique and its parent


def test_build_reports_missing_files_by_name(tmp_path):
    with pytest.raises(FileNotFoundError, match="d3fend.csv, d3fend-full-mappings.json"):
        d3fend.build(tmp_path)


def test_build_composes_both_files(tmp_path):
    (tmp_path / "d3fend.csv").write_text(CSV_TEXT, encoding="utf-8")
    (tmp_path / "d3fend-full-mappings.json").write_text(
        json.dumps({"head": {"vars": []}, "results": {"bindings": [binding()]}}),
        encoding="utf-8",
    )
    graph = d3fend.build(tmp_path)
    # Definition from the CSV survives the mappings pass, which re-adds the node.
    assert graph.node(def_tech_id("Token Binding")).get("d3fend_id") == "D3-TB"
    assert graph.count(DEFENSIVE_TECHNIQUE) >= 3
    assert graph.edge_count(COUNTERS) == 1


# -- what a failed `make fetch` used to leave behind (ai-eval-kg#1 follow-up) --

NOT_FOUND_PAGE = "<!DOCTYPE html>\n<html><head><title>Page not found</title></head></html>\n"


def test_an_error_page_saved_as_the_catalogue_is_refused(tmp_path):
    path = tmp_path / "d3fend.csv"
    path.write_text(NOT_FOUND_PAGE, encoding="utf-8")
    with pytest.raises(ValueError, match="not the D3FEND technique catalogue.*make fetch"):
        d3fend.load_catalogue(path, InMemoryGraph())


@pytest.mark.parametrize(
    "text, why",
    [
        (NOT_FOUND_PAGE, "failed or partial download"),
        # Cut off mid-row, as a download stopped at its time limit leaves it.
        ('{"head": {"vars": ["a"]}, "results": {"bindings": [{"a": {"type": "lit', "partial"),
        ('{"error": "not found"}', "not SPARQL results"),
    ],
)
def test_a_mappings_file_that_is_not_one_is_refused(tmp_path, text, why):
    path = tmp_path / "d3fend-full-mappings.json"
    path.write_text(text, encoding="utf-8")
    graph = InMemoryGraph()
    with pytest.raises(ValueError, match=why):
        d3fend.load_mappings(path, graph)
    assert not list(graph.nodes())


def test_a_catalogue_with_a_byte_order_mark_still_loads(tmp_path):
    path = tmp_path / "d3fend.csv"
    path.write_text("\ufeff" + CSV_TEXT, encoding="utf-8")
    assert d3fend.load_catalogue(path, InMemoryGraph()) > 0
