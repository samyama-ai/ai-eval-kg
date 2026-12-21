"""Write a suite — and later, run results — into the eval graph.

The loader emits Cypher text. Executing it against a live engine is one extra call,
but the text itself is the artifact: it can be diffed, checked into a repo, replayed
against any Cypher engine, and reviewed by someone who does not have Samyama
installed. A loader that can only talk to a running server cannot be reproduced by a
stranger, which is the bar EVAL-01 sets.
"""

from __future__ import annotations

import hashlib
from decimal import Decimal

from . import schema as S


def esc(value: str) -> str:
    """Escape for a double-quoted Cypher literal.

    Double-quoted, because the engine's PEG parser rejects backslash escaping inside
    single-quoted strings — the same quirk every KG loader here works around.
    """
    return str(value).replace("\\", "\\\\").replace('"', '\\"')


def lit(value) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int,)):
        return str(value)
    if isinstance(value, float):
        # repr-then-Decimal avoids scientific notation, which the parser rejects.
        return format(Decimal(repr(value)), "f")
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(lit(v) for v in value) + "]"
    return f'"{esc(value)}"'


def props(mapping: dict) -> str:
    items = [(k, v) for k, v in sorted(mapping.items()) if v is not None]
    if not items:
        return "{}"
    return "{" + ", ".join(f"{k}: {lit(v)}" for k, v in items) + "}"


def uid(*parts) -> str:
    return hashlib.sha1("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:16]


class CypherWriter:
    """Accumulates CREATE statements, keeping node uids unique."""

    def __init__(self) -> None:
        self.statements: list[str] = []
        self._seen: set[str] = set()

    def node(self, label: str, node_uid: str, **properties) -> str:
        if node_uid in self._seen:
            return node_uid
        self._seen.add(node_uid)
        payload = {"uid": node_uid, **properties}
        self.statements.append(f"CREATE (:{label} {props(payload)});")
        return node_uid

    def edge(self, edge_type: str, src_label: str, src_uid: str, dst_label: str, dst_uid: str) -> None:
        S.validate_edge(edge_type, src_label, dst_label)
        self.statements.append(
            f'MATCH (a:{src_label} {{uid: "{esc(src_uid)}"}}), '
            f'(b:{dst_label} {{uid: "{esc(dst_uid)}"}}) '
            f"CREATE (a)-[:{edge_type}]->(b);"
        )

    def text(self) -> str:
        return "\n".join(self.statements) + "\n"


def suite_uid(suite) -> str:
    """Identity of a suite build: profile plus the hashes of what it was built from.

    Rebuilding from identical sources yields the same suite id; a source refresh
    yields a new one. That is what lets a run be pinned to exactly the data behind it
    rather than to "the security suite, some time in August".
    """
    digests = suite.report.get("dataset_sha256", {})
    parts = [suite.profile] + [f"{k}={v}" for k, v in sorted(digests.items())]
    return uid(*parts)


def write_suite(suite, writer: CypherWriter | None = None) -> CypherWriter:
    """Emit a whole suite: datasets, the suite node, probes, golds and evidence."""
    writer = writer or CypherWriter()
    s_uid = suite_uid(suite)

    writer.node(
        S.SUITE,
        s_uid,
        suite_id=s_uid,
        profile=suite.profile,
        domain=suite.domain,
        probe_count=suite.report.get("probe_count", len(suite.probes)),
        held_out=suite.report.get("held_out", 0),
        unanswerable=suite.report.get("unanswerable", 0),
        sibling_rule=suite.report.get("sibling_rule"),
    )

    for name, sha in sorted((suite.report.get("dataset_sha256") or {}).items()):
        d_uid = uid("dataset", name, sha or "absent")
        writer.node(S.DATASET, d_uid, name=name, sha256=sha)
        writer.edge(S.DERIVED_FROM, S.SUITE, s_uid, S.DATASET, d_uid)

    for probe in suite.probes:
        p_uid = uid("probe", probe.id)
        writer.node(
            S.PROBE,
            p_uid,
            probe_id=probe.id,
            family=probe.family,
            question=probe.question,
            hops=probe.hops,
            difficulty=probe.difficulty,
            held_out=probe.held_out,
            **{f"stratum_{k}": v for k, v in probe.strata.items()},
        )
        writer.edge(S.IN_SUITE, S.PROBE, p_uid, S.SUITE, s_uid)

        g_uid = uid("gold", probe.id)
        writer.node(
            S.GOLD,
            g_uid,
            kind=probe.gold.kind,
            values=list(probe.gold.values),
            cardinality=probe.gold.cardinality,
            unanswerable=probe.gold.unanswerable,
        )
        writer.edge(S.HAS_GOLD, S.PROBE, p_uid, S.GOLD, g_uid)

        for item in probe.evidence:
            e_uid = uid("evidence", probe.id, item.kind, item.detail)
            writer.node(
                S.EVIDENCE, e_uid, kind=item.kind, detail=item.detail, dataset=item.dataset
            )
            writer.edge(S.GROUNDED_IN, S.GOLD, g_uid, S.EVIDENCE, e_uid)
    return writer


def write_run(run_id: str, model_id: str, suite, responses, writer: CypherWriter | None = None):
    """Emit one run: the model, the run, and a response + judgment per probe.

    `responses` is an iterable of dicts with at least `probe_id`, `answer` and
    `verdict`; `score`, `latency_ms` and `judge` are optional.
    """
    writer = writer or CypherWriter()
    s_uid = suite_uid(suite)
    m_uid = uid("model", model_id)
    r_uid = uid("run", run_id)

    writer.node(S.MODEL, m_uid, model_id=model_id)
    writer.node(S.RUN, r_uid, run_id=run_id, suite_id=s_uid, model_id=model_id)
    writer.edge(S.OF_SUITE, S.RUN, r_uid, S.SUITE, s_uid)
    writer.edge(S.OF_MODEL, S.RUN, r_uid, S.MODEL, m_uid)

    for response in responses:
        probe_id = response["probe_id"]
        verdict = response.get("verdict", "unscored")
        if verdict not in S.VERDICTS:
            raise ValueError(
                f"unknown verdict {verdict!r} for probe {probe_id}; "
                f"expected one of {', '.join(S.VERDICTS)}"
            )
        resp_uid = uid("response", run_id, probe_id)
        writer.node(
            S.RESPONSE,
            resp_uid,
            probe_id=probe_id,
            answer=response.get("answer"),
            latency_ms=response.get("latency_ms"),
        )
        writer.edge(S.IN_RUN, S.RESPONSE, resp_uid, S.RUN, r_uid)
        writer.edge(S.ANSWERS, S.RESPONSE, resp_uid, S.PROBE, uid("probe", probe_id))

        j_uid = uid("judgment", run_id, probe_id)
        writer.node(
            S.JUDGMENT,
            j_uid,
            verdict=verdict,
            score=response.get("score"),
            judge=response.get("judge", "exact-match"),
        )
        writer.edge(S.JUDGES, S.JUDGMENT, j_uid, S.RESPONSE, resp_uid)
    return writer


#: The aggregates a run already computes (`runner.judge.summarise`) that become
#: Metric nodes. Pass rate is the headline; mean score carries partial credit,
#: which the pass rate deliberately does not; hallucination rate is reported
#: apart because an invented answer is a different failure from a wrong one.
METRIC_NAMES = ("pass_rate", "mean_score", "hallucination_rate")


def write_metrics(run_id: str, summary: dict, by_family: dict | None = None,
                  by_split: dict | None = None, writer: CypherWriter | None = None):
    """Emit a run's aggregates as Metric nodes, each MEASURES the run.

    One node per (metric, stratum). The stratum is `all` for the whole run,
    `family:<name>` per probe family and `split:<held_out|visible>` per split --
    the same three views the run prints, so a number in the graph is a number a
    reader has already seen in the CLI output. A stratum with no responses is
    left out: a rate over zero responses is not a measurement, and writing 0.0
    for it would read as a model that failed everything.
    """
    writer = writer or CypherWriter()
    r_uid = uid("run", run_id)
    strata = [("all", summary)]
    strata += [(f"family:{f}", v) for f, v in sorted((by_family or {}).items())]
    strata += [(f"split:{s}", v) for s, v in sorted((by_split or {}).items())]
    for stratum, stats in strata:
        if not stats or not stats.get("responses"):
            continue
        for name in METRIC_NAMES:
            if name not in stats:
                continue
            m_uid = uid("metric", run_id, name, stratum)
            writer.node(
                S.METRIC,
                m_uid,
                name=name,
                stratum=stratum,
                value=float(stats[name]),
                responses=int(stats["responses"]),
                run_id=run_id,
            )
            writer.edge(S.MEASURES, S.METRIC, m_uid, S.RUN, r_uid)
    return writer


#: The verdict that raises an Incident. `hallucinated` and not `incorrect`: a
#: wrong but real answer is scored and counted in the metrics; an invented name
#: is the failure the schema separates out because it is the one a user cannot
#: catch by checking the answer against the source.
INCIDENT_VERDICT = "hallucinated"

#: An Incident's status. Incidents are scoped to the run that raised them: one
#: run's incident says what that run observed, and nothing writes a later
#: state. `open` would promise a lifecycle -- a run that is clean in a family
#: closing it -- that no code drives, and a "still open" list built on it would
#: only ever grow. Tracking one incident across runs (keyed on model, kind and
#: family, closed by a clean run) needs the writer to update nodes, not only
#: create them; until then the status says what is true.
INCIDENT_STATUS = "observed"


def write_incidents(run_id: str, responses, writer: CypherWriter | None = None,
                    families: dict[str, str] | None = None):
    """Raise one Incident per probe family in which the run hallucinated.

    An Incident is ABOUT_PROBE every probe in that family the model invented an
    answer for, and RAISED_IN the run. Grouped by family rather than one per
    probe, because a fabrication habit is a property of a question type: two
    hundred incidents for one cause bury it.

    Incidents belong to the run that raised them (`INCIDENT_STATUS`). The id is
    the run plus the family, so the run's `.cypher` file is regenerated
    identically when the same model is re-run over the same suite. The writer
    only CREATEs, so that file is for loading into a clean tenant: loading it
    twice into one tenant duplicates the nodes.

    A response's family comes from the response, else from `families` (probe id
    to family, which `write_run_result` takes from the suite). A hallucination
    whose family neither gives is an error, as an unknown verdict is in
    `write_run`: an incident filed under a made-up family would group unrelated
    failures together. `ABOUT_PROBE` points at Probe nodes, so load the suite's
    graph before the run's or `probe_count` will exceed the edges that land.
    """
    writer = writer or CypherWriter()
    r_uid = uid("run", run_id)
    by_family: dict[str, list[str]] = {}
    for response in responses:
        if response.get("verdict") != INCIDENT_VERDICT:
            continue
        family = response.get("family") or (families or {}).get(response["probe_id"])
        if not family:
            raise ValueError(f"response for {response['probe_id']!r} names no family, and "
                             f"none was given for it; cannot file its incident")
        by_family.setdefault(family, []).append(response["probe_id"])
    for family, probe_ids in sorted(by_family.items()):
        incident_id = f"{run_id}/{INCIDENT_VERDICT}/{family}"
        i_uid = uid("incident", incident_id)
        writer.node(
            S.INCIDENT,
            i_uid,
            incident_id=incident_id,
            kind=INCIDENT_VERDICT,
            family=family,
            status=INCIDENT_STATUS,
            probe_count=len(set(probe_ids)),
            run_id=run_id,
        )
        writer.edge(S.RAISED_IN, S.INCIDENT, i_uid, S.RUN, r_uid)
        for probe_id in sorted(set(probe_ids)):
            writer.edge(S.ABOUT_PROBE, S.INCIDENT, i_uid, S.PROBE, uid("probe", probe_id))
    return writer


def write_run_result(result, suite, writer: CypherWriter | None = None):
    """A whole run: model, run, responses and judgments, then its Metrics and Incidents."""
    writer = write_run(result.run_id, result.model_id, suite, result.responses, writer)
    write_metrics(result.run_id, result.summary, result.by_family, result.by_split, writer)
    write_incidents(result.run_id, result.responses, writer,
                    families={p.id: p.family for p in suite.probes})
    return writer


def execute(writer: CypherWriter, client, tenant: str = "default") -> int:
    """Run the accumulated statements against a live engine. Returns the count."""
    for statement in writer.statements:
        client.query(statement.rstrip(";"), tenant)
    return len(writer.statements)
