import re

import pytest

from aieval.evalgraph import loader as L
from aieval.evalgraph import schema as S
from aieval.generator.build import Suite
from aieval.generator.probes import Evidence, Gold, make_probe
from aieval.queries import library as Q


@pytest.fixture
def suite():
    probes = [
        make_probe(
            "countermeasure",
            "Which techniques counter T1?",
            Gold("set", ("Credential Hardening",)),
            1,
            ["attack:tech:T1"],
            strata={"framework": "enterprise", "is_subtechnique": False},
            evidence=(Evidence("graph-path", "(:D)-[:COUNTERS]->(:O)", "d3fend.csv"),),
        ),
        make_probe(
            "unanswerable_countermeasure",
            "Which techniques counter T2?",
            Gold("none", (), unanswerable=True),
            1,
            ["attack:tech:T2"],
            evidence=(Evidence("graph-path", "no edge", "d3fend.csv"),),
        ),
    ]
    return Suite(
        profile="security",
        domain="Cyber defence",
        probes=probes,
        report={
            "probe_count": 2,
            "held_out": sum(p.held_out for p in probes),
            "unanswerable": 1,
            "sibling_rule": True,
            "dataset_sha256": {"d3fend.csv": "abc123"},
        },
    )


# -- schema -----------------------------------------------------------------


def test_every_label_has_a_key():
    assert set(S.KEYS) == set(S.LABELS)


def test_every_edge_connects_declared_labels():
    for edge, (src, dst) in S.EDGES.items():
        assert src in S.LABELS, edge
        assert dst in S.LABELS, edge


def test_index_statements_cover_every_label():
    statements = S.index_statements()
    assert len(statements) == len(S.LABELS)
    assert "CREATE INDEX ON :Probe(probe_id)" in statements


def test_schema_cypher_mentions_labels_edges_and_verdicts():
    text = S.schema_cypher()
    assert "(:Probe" in text
    assert "-[:COUNTERS]->" not in text  # that is the source graph, not the eval graph
    assert "-[:JUDGES]->(:Response)" in text
    assert "hallucinated" in text


def test_validate_edge_accepts_the_declared_direction():
    S.validate_edge(S.ANSWERS, S.RESPONSE, S.PROBE)


def test_validate_edge_rejects_a_reversed_edge():
    # The bug this exists to catch: the graph loads, queries run, answers are empty.
    with pytest.raises(ValueError, match="must go"):
        S.validate_edge(S.ANSWERS, S.PROBE, S.RESPONSE)


def test_validate_edge_rejects_an_unknown_type():
    with pytest.raises(ValueError, match="unknown edge type"):
        S.validate_edge("NOPE", S.PROBE, S.SUITE)


def test_verdicts_separate_refusal_and_hallucination():
    assert "refused" in S.VERDICTS
    assert "hallucinated" in S.VERDICTS
    assert "incorrect" in S.VERDICTS


# -- literal emission -------------------------------------------------------


@pytest.mark.parametrize(
    "value,expected",
    [
        (None, "null"),
        (True, "true"),
        (False, "false"),
        (7, "7"),
        ("x", '"x"'),
        (["a", 1], '["a", 1]'),
        (("a",), '["a"]'),
    ],
)
def test_lit_renders_scalars_and_lists(value, expected):
    assert L.lit(value) == expected


def test_lit_avoids_scientific_notation():
    # The engine's parser rejects `1e-07`; every KG loader here works around it.
    assert "e" not in L.lit(0.0000001).lower()
    assert L.lit(1.5) == "1.5"


def test_esc_escapes_quotes_and_backslashes():
    assert L.esc('a "b"') == 'a \\"b\\"'
    assert L.esc("a\\b") == "a\\\\b"


def test_props_drops_nones_and_sorts():
    assert L.props({"b": 1, "a": None, "c": "x"}) == '{b: 1, c: "x"}'
    assert L.props({}) == "{}"


def test_uid_is_stable_and_short():
    assert L.uid("a", "b") == L.uid("a", "b")
    assert L.uid("a", "b") != L.uid("b", "a")
    assert len(L.uid("a")) == 16


# -- writer -----------------------------------------------------------------


def test_writer_deduplicates_nodes_by_uid():
    w = L.CypherWriter()
    w.node(S.PROBE, "u1", probe_id="p")
    w.node(S.PROBE, "u1", probe_id="p")
    assert len(w.statements) == 1


def test_writer_validates_edges():
    w = L.CypherWriter()
    with pytest.raises(ValueError):
        w.edge(S.ANSWERS, S.PROBE, "a", S.RESPONSE, "b")


def test_writer_text_ends_with_a_newline():
    w = L.CypherWriter()
    w.node(S.SUITE, "u", suite_id="s")
    assert w.text().endswith("\n")


# -- suite writes -----------------------------------------------------------


def test_suite_uid_is_stable_for_the_same_datasets(suite):
    assert L.suite_uid(suite) == L.suite_uid(suite)


def test_suite_uid_changes_when_a_dataset_hash_changes(suite):
    before = L.suite_uid(suite)
    suite.report["dataset_sha256"] = {"d3fend.csv": "different"}
    assert L.suite_uid(suite) != before


def test_write_suite_emits_suite_probes_golds_and_evidence(suite):
    text = L.write_suite(suite).text()
    assert "CREATE (:Suite" in text
    assert text.count("CREATE (:Probe") == 2
    assert text.count("CREATE (:Gold") == 2
    assert text.count("CREATE (:Evidence") == 2
    assert "CREATE (:Dataset" in text


def test_write_suite_links_probe_to_suite_and_gold(suite):
    text = L.write_suite(suite).text()
    assert "CREATE (a)-[:IN_SUITE]->(b)" in text
    assert "CREATE (a)-[:HAS_GOLD]->(b)" in text
    assert "CREATE (a)-[:GROUNDED_IN]->(b)" in text
    assert "CREATE (a)-[:DERIVED_FROM]->(b)" in text


def test_write_suite_flattens_strata_onto_the_probe(suite):
    text = L.write_suite(suite).text()
    assert "stratum_framework" in text
    assert "stratum_is_subtechnique" in text


def test_write_suite_records_the_unanswerable_flag(suite):
    assert "unanswerable: true" in L.write_suite(suite).text()


def test_write_suite_is_byte_identical_across_rebuilds(suite):
    assert L.write_suite(suite).text() == L.write_suite(suite).text()


# -- run writes -------------------------------------------------------------


def responses(verdict="correct"):
    return [{"probe_id": "countermeasure:abc", "answer": "X", "verdict": verdict, "score": 1.0}]


def test_write_run_emits_model_run_response_and_judgment(suite):
    text = L.write_run("run-1", "claude-opus-5", suite, responses()).text()
    for label in ("Model", "Run", "Response", "Judgment"):
        assert f"CREATE (:{label}" in text
    assert "CREATE (a)-[:OF_MODEL]->(b)" in text
    assert "CREATE (a)-[:JUDGES]->(b)" in text
    assert "CREATE (a)-[:ANSWERS]->(b)" in text


def test_write_run_rejects_an_unknown_verdict(suite):
    with pytest.raises(ValueError, match="unknown verdict"):
        L.write_run("run-1", "m", suite, responses(verdict="sort-of"))


@pytest.mark.parametrize("verdict", S.VERDICTS)
def test_every_declared_verdict_is_writable(suite, verdict):
    assert L.write_run("r", "m", suite, responses(verdict)).statements


def test_execute_runs_every_statement(suite):
    class FakeClient:
        def __init__(self):
            self.seen = []

        def query(self, cypher, tenant):
            self.seen.append((cypher, tenant))

    writer = L.write_suite(suite)
    client = FakeClient()
    count = L.execute(writer, client, tenant="t")
    assert count == len(writer.statements) == len(client.seen)
    assert not any(c.endswith(";") for c, _ in client.seen)


# -- query library ----------------------------------------------------------


def test_library_has_the_h1_target_of_25_queries():
    assert len(Q.QUERIES) == 25


def test_query_ids_are_unique_and_sequential():
    ids = [q.id for q in Q.QUERIES]
    assert len(set(ids)) == len(ids)
    assert ids == [f"EQ-{n:02d}" for n in range(1, 26)]


def test_every_query_has_a_known_category():
    assert all(q.category in Q.CATEGORIES for q in Q.QUERIES)


def test_every_category_is_represented():
    covered = {q.category for q in Q.QUERIES}
    assert covered == set(Q.CATEGORIES)


def test_every_query_is_a_traversal_not_a_scan():
    # The bar for the library: if it does not walk an edge, it is not a graph
    # question and belongs in a results-file script instead.
    for query in Q.QUERIES:
        assert re.search(r"-\[:[A-Z_]+\]->", query.cypher), query.id


def test_every_query_references_a_declared_edge_type():
    declared = set(S.EDGES)
    for query in Q.QUERIES:
        used = set(re.findall(r"-\[:([A-Z_]+)\]->", query.cypher))
        assert used <= declared, f"{query.id} uses undeclared edges: {used - declared}"


def test_every_query_references_declared_labels():
    declared = set(S.LABELS)
    for query in Q.QUERIES:
        used = set(re.findall(r"\(\w*:([A-Z]\w+)", query.cypher))
        assert used <= declared, f"{query.id} uses undeclared labels: {used - declared}"


def test_by_category_and_by_id():
    assert Q.by_id("EQ-01").category == Q.REGRESSION
    assert all(q.category == Q.EVIDENCE for q in Q.by_category(Q.EVIDENCE))
    with pytest.raises(KeyError, match="no such query"):
        Q.by_id("EQ-99")


def test_to_dict_strips_the_cypher():
    payload = Q.by_id("EQ-01").to_dict()
    assert not payload["cypher"].startswith("\n")
    assert set(payload) == {"id", "category", "question", "cypher"}


def test_as_markdown_lists_every_query():
    table = Q.as_markdown()
    assert table.count("| `EQ-") == 25


# -- metrics and incidents (EVAL-05: the two kinds no build created) --------


def summary(responses=4, pass_rate=0.5, mean_score=0.6, hallucination_rate=0.25):
    return {"responses": responses, "correct": int(responses * pass_rate),
            "pass_rate": pass_rate, "mean_score": mean_score,
            "hallucination_rate": hallucination_rate, "by_verdict": {}}


def metric_nodes(text):
    return [line for line in text.splitlines() if line.startswith("CREATE (:Metric")]


def test_write_metrics_emits_each_metric_per_stratum_and_links_it_to_the_run():
    text = L.write_metrics(
        "run-1", summary(),
        by_family={"countermeasure": summary(2)},
        by_split={"held_out": summary(1), "visible": summary(3)},
    ).text()
    nodes = metric_nodes(text)
    # 4 strata (all, one family, two splits) x 3 metrics.
    assert len(nodes) == 4 * len(L.METRIC_NAMES)
    for stratum in ("all", "family:countermeasure", "split:held_out", "split:visible"):
        assert sum(f'stratum: "{stratum}"' in n for n in nodes) == len(L.METRIC_NAMES)
    assert text.count("CREATE (a)-[:MEASURES]->(b)") == len(nodes)
    assert 'name: "hallucination_rate"' in text
    assert "value: 0.25" in text


def test_write_metrics_leaves_out_a_stratum_with_no_responses():
    """A rate over nothing is not a measurement; 0.0 would read as total failure."""
    text = L.write_metrics(
        "run-1", summary(), by_split={"held_out": summary(responses=0), "visible": summary()}
    ).text()
    assert "split:held_out" not in text
    assert "split:visible" in text


def test_write_metrics_of_an_empty_run_writes_nothing():
    assert L.write_metrics("run-1", summary(responses=0)).statements == []


def test_metric_values_are_floats_even_when_the_rate_is_whole():
    text = L.write_metrics("run-1", summary(pass_rate=1, mean_score=1, hallucination_rate=0)).text()
    assert "value: 1.0" in text and "value: 0.0" in text
    assert "value: 1," not in text and "value: 1}" not in text


def scored(probe_id, family, verdict):
    return {"probe_id": probe_id, "family": family, "verdict": verdict, "answer": "x"}


def incident_nodes(text):
    return [line for line in text.splitlines() if line.startswith("CREATE (:Incident")]


def test_a_hallucination_raises_one_observed_incident_per_family():
    text = L.write_incidents("run-1", [
        scored("countermeasure:a", "countermeasure", "hallucinated"),
        scored("countermeasure:b", "countermeasure", "hallucinated"),
        scored("mitigation:c", "mitigation", "hallucinated"),
        scored("mitigation:d", "mitigation", "correct"),
    ]).text()
    nodes = incident_nodes(text)
    assert len(nodes) == 2
    assert all('status: "observed"' in n and 'kind: "hallucinated"' in n for n in nodes)
    assert any('incident_id: "run-1/hallucinated/countermeasure"' in n and "probe_count: 2" in n
               for n in nodes)
    assert any('incident_id: "run-1/hallucinated/mitigation"' in n and "probe_count: 1" in n
               for n in nodes)
    assert text.count("CREATE (a)-[:RAISED_IN]->(b)") == 2
    # Only the three hallucinated probes, not the correct one.
    assert text.count("CREATE (a)-[:ABOUT_PROBE]->(b)") == 3
    assert f'(b:Probe {{uid: "{L.uid("probe", "mitigation:d")}"}})' not in text


@pytest.mark.parametrize("verdict", [v for v in S.VERDICTS if v != "hallucinated"])
def test_no_other_verdict_raises_an_incident(verdict):
    """A wrong but real answer is counted in the metrics, not raised as an incident."""
    assert L.write_incidents("run-1", [scored("p:1", "f", verdict)]).statements == []


def test_an_incident_lists_a_probe_once_however_often_it_appears():
    text = L.write_incidents("run-1", [scored("p:1", "f", "hallucinated")] * 3).text()
    assert "probe_count: 1" in text
    assert text.count("CREATE (a)-[:ABOUT_PROBE]->(b)") == 1


def test_incidents_are_identical_across_reruns():
    """Same run id, same statements: a re-run regenerates the run's file identically."""
    rs = [scored("p:2", "g", "hallucinated"), scored("p:1", "f", "hallucinated")]
    assert L.write_incidents("r", rs).text() == L.write_incidents("r", list(reversed(rs))).text()


def test_metric_and_incident_edges_point_the_way_the_schema_says():
    """The writer validates every edge; this pins that both new kinds pass it."""
    S.validate_edge(S.MEASURES, S.METRIC, S.RUN)
    S.validate_edge(S.ABOUT_PROBE, S.INCIDENT, S.PROBE)
    S.validate_edge(S.RAISED_IN, S.INCIDENT, S.RUN)
    text = (L.write_metrics("r", summary()).text()
            + L.write_incidents("r", [scored("p:1", "f", "hallucinated")]).text())
    assert "(a:Metric" in text and "(b:Run" in text
    assert "(a:Incident" in text and "(b:Probe" in text


def test_eq16_reads_the_properties_an_incident_is_written_with():
    """Every incident property EQ-16 reads must be one an Incident is written with."""
    eq16 = next(q for q in Q.QUERIES if q.id == "EQ-16")
    node = incident_nodes(L.write_incidents("r", [scored("p:1", "f", "hallucinated")]).text())[0]
    for prop in re.findall(r"\bi\.(\w+)", eq16.cypher):
        assert f"{prop}:" in node, f"EQ-16 reads i.{prop}, which an Incident is not written with"


# -- review of ai-eval-kg#1: lifecycle, edge endpoints, composition ---------


def edge_lines(text, rel):
    return [line for line in text.splitlines() if f"CREATE (a)-[:{rel}]->(b)" in line]


def test_no_incident_promises_a_lifecycle_nothing_drives():
    """Run-scoped: no code closes an incident, so none may be written as `open`."""
    text = L.write_incidents("r", [scored("p:1", "f", "hallucinated")]).text()
    assert L.INCIDENT_STATUS == "observed"
    assert 'status: "open"' not in text


def test_eq16_lists_incidents_per_run_without_an_open_closed_filter():
    eq16 = next(q for q in Q.QUERIES if q.id == "EQ-16")
    assert "still open" not in eq16.question
    assert "closed" not in eq16.cypher and '"open"' not in eq16.cypher
    assert "run.run_id" in eq16.cypher


def test_metric_and_incident_edges_land_on_their_own_run():
    rs = [scored("p:1", "f", "hallucinated")]
    for text, rel in ((L.write_metrics("r1", summary()).text(), "MEASURES"),
                      (L.write_incidents("r1", rs).text(), "RAISED_IN")):
        lines = edge_lines(text, rel)
        assert lines
        assert all(f'(b:Run {{uid: "{L.uid("run", "r1")}"}})' in line for line in lines), rel


def test_incident_ids_carry_the_run():
    rs = [scored("p:1", "f", "hallucinated")]
    one, two = L.write_incidents("r1", rs).text(), L.write_incidents("r2", rs).text()
    uid_of = re.compile(r'CREATE \(:Incident \{[^}]*uid: "([^"]+)"')
    assert uid_of.findall(one) and uid_of.findall(one) != uid_of.findall(two)


def test_each_metric_carries_its_own_strata_response_count():
    text = L.write_metrics("r", summary(responses=6),
                           by_family={"f": summary(responses=2)}).text()
    fam = [n for n in metric_nodes(text) if 'stratum: "family:f"' in n]
    assert fam and all("responses: 2," in n or "responses: 2}" in n for n in fam)
    run = [n for n in metric_nodes(text) if 'stratum: "all"' in n]
    assert run and all("responses: 6" in n for n in run)


def test_metric_nodes_carry_what_a_cross_run_reader_needs():
    """No library query reads Metric yet; pin the properties one would key on."""
    node = metric_nodes(L.write_metrics("r", summary()).text())[0]
    for prop in ("name", "stratum", "value", "responses", "run_id"):
        assert f"{prop}:" in node, prop


def test_a_hallucination_with_no_family_is_an_error_not_unknown():
    with pytest.raises(ValueError, match="no family"):
        L.write_incidents("r", [{"probe_id": "p:1", "verdict": "hallucinated"}])


def test_a_missing_family_is_taken_from_the_suite_map():
    text = L.write_incidents("r", [{"probe_id": "p:1", "verdict": "hallucinated"}],
                             families={"p:1": "countermeasure"}).text()
    assert 'family: "countermeasure"' in text


def test_the_six_correctly_empty_queries_say_why():
    empty = {q.id: q.expected_empty for q in Q.QUERIES if q.expected_empty}
    assert set(empty) == {"EQ-06", "EQ-09", "EQ-10", "EQ-18", "EQ-21", "EQ-25"}
    assert empty["EQ-06"] == empty["EQ-21"] == empty["EQ-25"] == Q.HEALTH_CHECK
    assert empty["EQ-09"] == empty["EQ-10"] == empty["EQ-18"] == Q.NEEDS_AGREEING_MODELS
    assert next(q for q in Q.QUERIES if q.id == "EQ-06").to_dict()["expected_empty"]
    assert "expected_empty" not in next(q for q in Q.QUERIES if q.id == "EQ-16").to_dict()


def test_write_run_result_files_an_incident_under_the_suites_family(suite):
    """A response without `family` is filed under its probe's family, from the suite."""
    from types import SimpleNamespace

    probe = suite.probes[0]
    result = SimpleNamespace(
        run_id="r", model_id="m", summary=summary(responses=1), by_family={}, by_split={},
        responses=[{"probe_id": probe.id, "verdict": "hallucinated", "answer": "x",
                    "score": 0.0, "judge": "derived-exact"}])
    text = L.write_run_result(result, suite).text()
    assert f'family: "{probe.family}"' in "\n".join(incident_nodes(text))
