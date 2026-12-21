import pytest

from aieval.sourcegraph import Edge, InMemoryGraph, Node, SourceGraph, _as_rows, _esc


@pytest.fixture
def g():
    graph = InMemoryGraph()
    graph.add_node("d3f:CredentialHardening", "DefensiveTechnique", name="Credential Hardening")
    graph.add_node("d3f:Harden", "DefensiveTactic", name="Harden")
    graph.add_node("attack:T1134.002", "OffensiveTechnique", attack_id="T1134.002")
    graph.add_edge("d3f:CredentialHardening", "IN_TACTIC", "d3f:Harden")
    graph.add_edge("d3f:CredentialHardening", "COUNTERS", "attack:T1134.002")
    return graph


def test_add_node_returns_node_with_props(g):
    node = g.node("d3f:Harden")
    assert node == Node("d3f:Harden", "DefensiveTactic")
    assert node.get("name") == "Harden"
    assert node.get("missing", "fallback") == "fallback"


def test_missing_node_is_none(g):
    assert g.node("nope") is None


def test_nodes_filters_by_label(g):
    assert [n.id for n in g.nodes("DefensiveTactic")] == ["d3f:Harden"]
    assert len(list(g.nodes())) == 3
    assert list(g.nodes("NoSuchLabel")) == []


def test_counts(g):
    assert g.count() == 3
    assert g.count("DefensiveTechnique") == 1
    assert g.count("NoSuchLabel") == 0
    assert g.edge_count() == 2
    assert g.edge_count("COUNTERS") == 1
    assert g.edge_count("NOPE") == 0


def test_out_and_into(g):
    assert [e.dst for e in g.out("d3f:CredentialHardening")] == [
        "d3f:Harden",
        "attack:T1134.002",
    ]
    assert [e.dst for e in g.out("d3f:CredentialHardening", "COUNTERS")] == [
        "attack:T1134.002"
    ]
    assert [e.src for e in g.into("attack:T1134.002")] == ["d3f:CredentialHardening"]
    assert list(g.into("attack:T1134.002", "IN_TACTIC")) == []
    assert list(g.out("unknown-node")) == []


def test_neighbours_returns_nodes(g):
    assert [n.name if hasattr(n, "name") else n.id for n in g.neighbours("d3f:CredentialHardening", "IN_TACTIC")] == [
        "d3f:Harden"
    ]


def test_repeated_node_merges_props_and_does_not_duplicate(g):
    g.add_node("d3f:Harden", "DefensiveTactic", definition="Harden things")
    assert g.count("DefensiveTactic") == 1
    node = g.node("d3f:Harden")
    assert node.get("name") == "Harden"          # kept
    assert node.get("definition") == "Harden things"  # added


def test_repeated_node_does_not_overwrite_with_none(g):
    g.add_node("d3f:Harden", "DefensiveTactic", name=None)
    assert g.node("d3f:Harden").get("name") == "Harden"


def test_label_conflict_is_an_error(g):
    with pytest.raises(ValueError, match="already exists with label"):
        g.add_node("d3f:Harden", "OffensiveTechnique")


def test_duplicate_edge_is_dropped_not_duplicated(g):
    # The mappings file repeats each chain once per binding row. Without dedup a
    # 16k-row file produces 16k copies of the same edge and every count is wrong.
    assert g.add_edge("d3f:CredentialHardening", "COUNTERS", "attack:T1134.002") is None
    assert g.edge_count("COUNTERS") == 1
    assert len(list(g.out("d3f:CredentialHardening", "COUNTERS"))) == 1


def test_edge_to_unknown_node_is_an_error(g):
    with pytest.raises(KeyError, match="not a node"):
        g.add_edge("d3f:Harden", "X", "ghost")
    with pytest.raises(KeyError, match="not a node"):
        g.add_edge("ghost", "X", "d3f:Harden")


def test_labels_and_edge_types_are_sorted(g):
    assert g.labels() == ["DefensiveTactic", "DefensiveTechnique", "OffensiveTechnique"]
    assert g.edge_types() == ["COUNTERS", "IN_TACTIC"]


def test_summary_shape(g):
    s = g.summary()
    assert s["nodes"] == 3
    assert s["edges"] == 2
    assert s["by_label"]["DefensiveTechnique"] == 1
    assert s["by_edge_type"]["COUNTERS"] == 1


def test_inmemory_satisfies_the_protocol(g):
    assert isinstance(g, SourceGraph)


def test_edge_equality_ignores_props():
    assert Edge("a", "R", "b", {"x": 1}) == Edge("a", "R", "b", {"y": 2})


def test_esc_handles_quotes_and_backslashes():
    assert _esc('say "hi"') == 'say \\"hi\\"'
    assert _esc("back\\slash") == "back\\\\slash"


@pytest.mark.parametrize(
    "raw,expected",
    [
        (None, []),
        ({"rows": [{"a": 1}]}, [{"a": 1}]),
        ({"data": [{"a": 1}]}, [{"a": 1}]),
        ({"a": 1}, [{"a": 1}]),
        ([{"a": 1}], [{"a": 1}]),
        ([5], [{"value": 5}]),
        (7, [{"value": 7}]),
    ],
)
def test_as_rows_normalises_result_shapes(raw, expected):
    assert _as_rows(raw) == expected
