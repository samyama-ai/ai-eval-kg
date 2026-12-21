import json
import re

import pytest
import yaml

from aieval import cli
from aieval.sourcegraph import SamyamaGraph

from .test_attack_source import TACTIC, technique
from .test_d3fend_source import CSV_TEXT, binding


@pytest.fixture
def workspace(tmp_path):
    """A miniature but complete on-disk workspace: raw sources plus a profile."""
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / "d3fend.csv").write_text(CSV_TEXT, encoding="utf-8")
    (raw / "d3fend-full-mappings.json").write_text(
        json.dumps({"head": {"vars": []}, "results": {"bindings": [binding()]}}),
        encoding="utf-8",
    )
    (raw / "enterprise-attack.json").write_text(
        json.dumps(
            {
                "objects": [
                    TACTIC,
                    technique("T1134.002"),   # mapped by D3FEND
                    technique("T9999"),       # unmapped, no mapped relatives
                    technique("T9998"),       # ditto — two, so a cap of 1 truncates
                ]
            }
        ),
        encoding="utf-8",
    )
    profile = tmp_path / "p.yaml"
    profile.write_text(
        yaml.safe_dump(
            {
                "name": "mini",
                "domain": "test domain",
                "source": "aieval.sources.security",
                "families": ["countermeasure", "unanswerable_countermeasure"],
                "datasets": [{"name": "d3fend.csv"}],
            }
        ),
        encoding="utf-8",
    )
    return tmp_path, raw, profile


# -- build ------------------------------------------------------------------


def test_build_writes_three_artifacts(workspace, capsys):
    root, raw, profile = workspace
    out = root / "build"
    code = cli.main(
        ["build", "--profile", str(profile), "--raw-dir", str(raw), "--out", str(out)]
    )
    assert code == 0
    for name in ("suite.json", "report.json", "eval_graph.cypher"):
        assert (out / "mini" / name).exists(), name


def test_build_output_is_valid_json_and_cypher(workspace):
    root, raw, profile = workspace
    out = root / "build"
    cli.main(["build", "--profile", str(profile), "--raw-dir", str(raw), "--out", str(out)])
    suite = json.loads((out / "mini" / "suite.json").read_text())
    assert suite["profile"] == "mini"
    assert suite["probes"]
    cypher = (out / "mini" / "eval_graph.cypher").read_text()
    assert cypher.startswith("CREATE (:Suite")
    assert all(line.endswith(";") for line in cypher.strip().splitlines())


def test_build_prints_counts_and_the_suite_id(workspace, capsys):
    root, raw, profile = workspace
    cli.main(
        ["build", "--profile", str(profile), "--raw-dir", str(raw), "--out", str(root / "b")]
    )
    out = capsys.readouterr().out
    assert "suite         mini" in out
    assert "probes" in out
    assert "suite id" in out
    assert "by family" in out
    assert "by difficulty" in out


def test_build_reports_a_cap_in_the_family_listing(workspace, capsys):
    root, raw, profile = workspace
    profile.write_text(
        yaml.safe_dump(
            {
                "name": "mini",
                "domain": "d",
                "source": "aieval.sources.security",
                "families": ["unanswerable_countermeasure"],
                "per_family_cap": {"unanswerable_countermeasure": 1},
            }
        ),
        encoding="utf-8",
    )
    cli.main(
        ["build", "--profile", str(profile), "--raw-dir", str(raw), "--out", str(root / "b")]
    )
    assert "capped from" in capsys.readouterr().out


def test_build_is_reproducible(workspace):
    root, raw, profile = workspace
    first_dir, second_dir = root / "a", root / "b"
    for out in (first_dir, second_dir):
        cli.main(["build", "--profile", str(profile), "--raw-dir", str(raw), "--out", str(out)])
    assert (first_dir / "mini" / "suite.json").read_text() == (
        second_dir / "mini" / "suite.json"
    ).read_text()


# -- coverage ---------------------------------------------------------------


def test_coverage_prints_the_denominator(workspace, capsys):
    _, raw, profile = workspace
    assert cli.main(["coverage", "--profile", str(profile), "--raw-dir", str(raw)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["coverage"]["live_attack_techniques"] == 3
    assert payload["coverage"]["covered"] == 1
    assert payload["source_graph"]["nodes"] > 0


def test_coverage_errors_when_the_source_reports_none(workspace, capsys):
    _, raw, profile = workspace
    profile.write_text(
        yaml.safe_dump(
            {
                "name": "m",
                "domain": "d",
                "source": "aieval.sources.d3fend",  # has build() but no coverage()
                "families": ["countermeasure"],
            }
        ),
        encoding="utf-8",
    )
    assert cli.main(["coverage", "--profile", str(profile), "--raw-dir", str(raw)]) == 1
    assert "reports no coverage" in capsys.readouterr().err


# -- schema -----------------------------------------------------------------


def test_schema_prints_cypher(capsys):
    assert cli.main(["schema"]) == 0
    out = capsys.readouterr().out
    assert "CREATE INDEX ON :Probe(probe_id)" in out
    assert "-[:JUDGES]->(:Response)" in out


def test_no_subcommand_is_an_error():
    with pytest.raises(SystemExit):
        cli.main([])


def test_parser_defaults_to_the_shipped_profile():
    args = cli.build_parser().parse_args(["build"])
    assert args.profile == "profiles/security.yaml"
    assert args.raw_dir == "data/raw"


# -- SamyamaGraph -----------------------------------------------------------


class FakeClient:
    """Records queries and replays canned rows, matched by a substring."""

    def __init__(self, responses=None):
        self.responses = responses or {}
        self.seen = []

    def query(self, cypher, tenant="default"):
        self.seen.append(cypher)
        for needle, rows in self.responses.items():
            if needle in cypher:
                return rows
        return []


def test_samyama_nodes_maps_rows_to_nodes():
    client = FakeClient(
        {
            "MATCH (n:Probe)": [
                {"id": "p1", "labels": ["Probe"], "props": {"uid": "p1", "family": "f"}}
            ]
        }
    )
    nodes = list(SamyamaGraph(client).nodes("Probe"))
    assert [(n.id, n.label, n.get("family")) for n in nodes] == [("p1", "Probe", "f")]


def test_samyama_nodes_without_a_label_scans_everything():
    client = FakeClient({"MATCH (n) RETURN": [{"id": "x", "labels": ["A"], "props": {}}]})
    assert [n.id for n in SamyamaGraph(client).nodes()] == ["x"]


def test_samyama_node_returns_none_when_absent():
    assert SamyamaGraph(FakeClient()).node("nope") is None


def test_samyama_node_escapes_the_id():
    client = FakeClient()
    SamyamaGraph(client).node('bad" id')
    assert 'bad\\" id' in client.seen[0]


def test_samyama_node_falls_back_to_the_label_field():
    client = FakeClient({"LIMIT 1": [{"id": "a", "label": "Probe", "props": {}}]})
    assert SamyamaGraph(client).node("a").label == "Probe"


def test_samyama_out_and_into_orient_the_edge():
    rows = [{"src": "a", "type": "ANSWERS", "dst": "b"}]
    out = list(SamyamaGraph(FakeClient({"(a)-[r]->(b)": rows})).out("a"))
    assert (out[0].src, out[0].type, out[0].dst) == ("a", "ANSWERS", "b")

    # For an incoming edge the pattern is reversed, so src/dst must be swapped back.
    into = list(SamyamaGraph(FakeClient({"(b)-[r]->(a)": rows})).into("a"))
    assert (into[0].src, into[0].dst) == ("b", "a")


def test_samyama_edge_type_filter_is_applied():
    client = FakeClient()
    list(SamyamaGraph(client).out("a", "ANSWERS"))
    assert "[r:ANSWERS]" in client.seen[0]


def test_samyama_count_reads_the_aggregate():
    assert SamyamaGraph(FakeClient({"count(n)": [{"c": 12}]})).count("Probe") == 12


def test_samyama_count_of_an_empty_result_is_zero():
    assert SamyamaGraph(FakeClient()).count() == 0


def test_samyama_labels_and_edge_types_are_sorted():
    graph = SamyamaGraph(
        FakeClient(
            {
                "UNWIND labels(n)": [{"l": "Suite"}, {"l": "Probe"}],
                "type(r) AS t": [{"t": "JUDGES"}, {"t": "ANSWERS"}],
            }
        )
    )
    assert graph.labels() == ["Probe", "Suite"]
    assert graph.edge_types() == ["ANSWERS", "JUDGES"]


def test_samyama_uses_the_configured_tenant_and_id_property():
    client = FakeClient()
    SamyamaGraph(client, tenant="t", id_property="probe_id").count("Probe")
    assert client.seen


# -- run --------------------------------------------------------------------


def test_run_writes_a_result_and_eval_graph_writes(workspace, capsys):
    root, raw, profile = workspace
    out = root / "b"
    code = cli.main(
        ["run", "--profile", str(profile), "--raw-dir", str(raw), "--out", str(out),
         "--model", "baseline-oracle"]
    )
    assert code == 0
    runs = out / "mini" / "runs"
    assert (runs / "baseline-oracle.json").exists()
    assert (runs / "baseline-oracle.cypher").exists()
    result = json.loads((runs / "baseline-oracle.json").read_text())
    assert result["summary"]["pass_rate"] == 1.0
    assert result["responses"]


def test_run_prints_the_scoreboard(workspace, capsys):
    root, raw, profile = workspace
    cli.main(
        ["run", "--profile", str(profile), "--raw-dir", str(raw), "--out", str(root / "b"),
         "--model", "baseline-refusing"]
    )
    printed = capsys.readouterr().out
    assert "model        baseline-refusing" in printed
    assert "pass rate" in printed
    assert "hallucinated" in printed
    assert "by verdict" in printed
    assert "by family" in printed


def test_run_rejects_an_unknown_model(workspace, capsys):
    root, raw, profile = workspace
    code = cli.main(
        ["run", "--profile", str(profile), "--raw-dir", str(raw), "--out", str(root / "b"),
         "--model", "gpt-nonexistent"]
    )
    assert code == 1
    assert "unknown model" in capsys.readouterr().err


def test_run_honours_the_limit(workspace):
    root, raw, profile = workspace
    out = root / "b"
    cli.main(
        ["run", "--profile", str(profile), "--raw-dir", str(raw), "--out", str(out),
         "--model", "baseline-oracle", "--limit", "1"]
    )
    runs = out / "mini" / "runs"
    result = json.loads((runs / "baseline-oracle.limit-1.json").read_text())
    assert len(result["responses"]) == 1
    assert result["run_id"].endswith("/limit-1")
    assert (runs / "baseline-oracle.limit-1.cypher").exists()


def test_a_limit_run_does_not_overwrite_or_share_ids_with_the_full_run(workspace):
    root, raw, profile = workspace
    out = root / "b"
    base = ["run", "--profile", str(profile), "--raw-dir", str(raw), "--out", str(out),
            "--model", "baseline-oracle"]
    cli.main(base)
    cli.main(base + ["--limit", "1"])
    runs = out / "mini" / "runs"
    full = json.loads((runs / "baseline-oracle.json").read_text())
    part = json.loads((runs / "baseline-oracle.limit-1.json").read_text())
    assert len(full["responses"]) > 1
    assert full["run_id"] != part["run_id"]
    assert (runs / "baseline-oracle.cypher").read_text() != \
        (runs / "baseline-oracle.limit-1.cypher").read_text()


def test_run_emits_valid_cypher(workspace):
    root, raw, profile = workspace
    out = root / "b"
    cli.main(
        ["run", "--profile", str(profile), "--raw-dir", str(raw), "--out", str(out),
         "--model", "baseline-oracle"]
    )
    cypher = (out / "mini" / "runs" / "baseline-oracle.cypher").read_text()
    assert "CREATE (:Model" in cypher
    assert "CREATE (:Judgment" in cypher
    assert all(line.endswith(";") for line in cypher.strip().splitlines())


def test_run_defaults_to_the_oracle():
    assert cli.build_parser().parse_args(["run"]).model == "baseline-oracle"


def test_a_run_writes_metrics_for_every_model(workspace):
    root, raw, profile = workspace
    out = root / "b"
    cli.main(["run", "--profile", str(profile), "--raw-dir", str(raw), "--out", str(out),
              "--model", "baseline-oracle"])
    cypher = (out / "mini" / "runs" / "baseline-oracle.cypher").read_text()
    assert "CREATE (:Metric" in cypher
    assert 'stratum: "all"' in cypher
    assert "CREATE (a)-[:MEASURES]->(b)" in cypher
    # The oracle invents nothing, so it raises no incident.
    assert "CREATE (:Incident" not in cypher


def test_a_fabricating_model_raises_incidents(workspace):
    """The baseline that exists to be caught inventing names must leave incidents behind."""
    root, raw, profile = workspace
    out = root / "b"
    cli.main(["run", "--profile", str(profile), "--raw-dir", str(raw), "--out", str(out),
              "--model", "baseline-fabricating"])
    runs = out / "mini" / "runs"
    result = json.loads((runs / "baseline-fabricating.json").read_text())
    hallucinated = {r["family"] for r in result["responses"] if r["verdict"] == "hallucinated"}
    assert hallucinated, "the fabricating baseline produced no hallucination to raise"
    cypher = (runs / "baseline-fabricating.cypher").read_text()
    assert cypher.count("CREATE (:Incident") == len(hallucinated)
    assert 'status: "observed"' in cypher
    assert all(line.endswith(";") for line in cypher.strip().splitlines())


def test_a_run_writes_metrics_for_every_family_and_only_the_splits_it_has(workspace):
    """The CLI wiring end to end: write_run_result passes by_family and by_split on."""
    root, raw, profile = workspace
    out = root / "b"
    cli.main(["run", "--profile", str(profile), "--raw-dir", str(raw), "--out", str(out),
              "--model", "baseline-oracle"])
    runs = out / "mini" / "runs"
    result = json.loads((runs / "baseline-oracle.json").read_text())
    families = {r["family"] for r in result["responses"]}
    held_out = sum(r["held_out"] for r in result["responses"])
    cypher = (runs / "baseline-oracle.cypher").read_text()
    strata = set(re.findall(r'stratum: "([^"]+)"', cypher))
    assert {s for s in strata if s.startswith("family:")} == {f"family:{f}" for f in families}
    assert len(families) > 1
    assert "split:visible" in strata
    # The mini workspace has no held-out probe: an empty stratum is left out.
    assert held_out == 0 and "split:held_out" not in strata
