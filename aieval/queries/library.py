"""EVAL-06 — evaluation questions that are graph traversals.

The test each query has to pass to belong here: *would this be awkward or impossible
against a directory of per-run JSON files?* Counting how many probes a model got
right is not a graph question and is not in this library. Asking which probes this
model failed that its previous version passed, grouped by the stratum they share and
joined to the evidence behind each gold answer, is.

Every query is Cypher against the eval-graph schema in `aieval/evalgraph/schema.py`.
They are held as data — id, category, question, cypher — so the library can be
counted, tested for parse-ability, and published as a table.
"""

from __future__ import annotations

from dataclasses import dataclass

REGRESSION = "regression-attribution"
EVIDENCE = "evidence-tracing"
CROSS_RUN = "cross-run-comparison"
CLUSTERING = "failure-clustering"
CONTAMINATION = "contamination-detection"
INTEGRITY = "suite-integrity"

CATEGORIES = (REGRESSION, EVIDENCE, CROSS_RUN, CLUSTERING, CONTAMINATION, INTEGRITY)


#: Why a query can be correct and return nothing. Two kinds of reason:
HEALTH_CHECK = ("a health check: it lists defects, so on a healthy suite no rows is "
                "the right answer, and planting a defect to make it return one would "
                "make the suite wrong")
NEEDS_AGREEING_MODELS = ("needs runs from several models that sometimes agree on a "
                         "probe; the four baselines never do (one always answers "
                         "correctly, one always refuses), so on a baselines-only build "
                         "no probe qualifies")


@dataclass(frozen=True)
class Query:
    id: str
    category: str
    question: str
    cypher: str
    #: Empty when the query is expected to return rows on a built example. Set,
    #: it says why no rows is correct, so a check that counts queries with rows
    #: can tell a correct empty answer from a missing one.
    expected_empty: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "category": self.category,
            "question": self.question,
            "cypher": self.cypher.strip(),
            **({"expected_empty": self.expected_empty} if self.expected_empty else {}),
        }


QUERIES = (
    # -- regression attribution --------------------------------------------
    Query(
        "EQ-01", REGRESSION,
        "Which probes did this run get wrong that the previous run got right?",
        """
        MATCH (new:Run {run_id: $new_run})<-[:IN_RUN]-(rn:Response)-[:ANSWERS]->(p:Probe)
        MATCH (jn:Judgment)-[:JUDGES]->(rn)
        MATCH (old:Run {run_id: $old_run})<-[:IN_RUN]-(ro:Response)-[:ANSWERS]->(p)
        MATCH (jo:Judgment)-[:JUDGES]->(ro)
        WHERE jn.verdict <> "correct" AND jo.verdict = "correct"
        RETURN p.probe_id, p.family, p.difficulty, jo.verdict, jn.verdict
        ORDER BY p.family, p.probe_id
        """,
    ),
    Query(
        "EQ-02", REGRESSION,
        "Which stratum accounts for most of the regression between two runs?",
        """
        MATCH (new:Run {run_id: $new_run})<-[:IN_RUN]-(rn:Response)-[:ANSWERS]->(p:Probe)
        MATCH (jn:Judgment)-[:JUDGES]->(rn)
        MATCH (old:Run {run_id: $old_run})<-[:IN_RUN]-(ro:Response)-[:ANSWERS]->(p)
        MATCH (jo:Judgment)-[:JUDGES]->(ro)
        WHERE jn.verdict <> "correct" AND jo.verdict = "correct"
        RETURN p.stratum_framework, p.stratum_platform, count(p) AS regressions
        ORDER BY regressions DESC
        """,
    ),
    Query(
        "EQ-03", REGRESSION,
        "Which probes has this model never once answered correctly, across every run?",
        """
        MATCH (m:Model {model_id: $model})<-[:OF_MODEL]-(run:Run)
        MATCH (run)<-[:IN_RUN]-(r:Response)-[:ANSWERS]->(p:Probe)
        MATCH (j:Judgment)-[:JUDGES]->(r)
        WITH p, collect(DISTINCT j.verdict) AS verdicts
        WHERE NOT "correct" IN verdicts
        RETURN p.probe_id, p.family, p.question, verdicts
        ORDER BY p.family, p.probe_id
        """,
    ),
    # -- evidence tracing ---------------------------------------------------
    Query(
        "EQ-04", EVIDENCE,
        "For a failed probe, what is the full path from the answer back to the source?",
        """
        MATCH (p:Probe {probe_id: $probe})-[:HAS_GOLD]->(g:Gold)-[:GROUNDED_IN]->(e:Evidence)
        MATCH (p)-[:IN_SUITE]->(s:Suite)-[:DERIVED_FROM]->(d:Dataset)
        RETURN p.question, g.kind, g.values, e.kind, e.detail, d.name, d.sha256
        """,
    ),
    Query(
        "EQ-05", EVIDENCE,
        "Which probes rest on a dataset whose hash has changed since the suite was built?",
        """
        MATCH (s:Suite)-[:DERIVED_FROM]->(d:Dataset)
        WHERE d.sha256 <> $current_sha
        MATCH (p:Probe)-[:IN_SUITE]->(s)
        RETURN d.name, d.sha256 AS suite_sha, count(p) AS affected_probes
        """,
    ),
    Query(
        "EQ-06", EVIDENCE,
        "Are there probes whose gold answer has no evidence attached?",
        """
        MATCH (p:Probe)-[:HAS_GOLD]->(g:Gold)
        WHERE NOT (g)-[:GROUNDED_IN]->(:Evidence)
        RETURN p.probe_id, p.family, p.question
        """,
        expected_empty=HEALTH_CHECK,
    ),
    # -- cross-run comparison ----------------------------------------------
    Query(
        "EQ-07", CROSS_RUN,
        "How do all models compare on the held-out split only?",
        """
        MATCH (m:Model)<-[:OF_MODEL]-(run:Run)<-[:IN_RUN]-(r:Response)-[:ANSWERS]->(p:Probe)
        MATCH (j:Judgment)-[:JUDGES]->(r)
        WHERE p.held_out = true
        RETURN m.model_id, count(p) AS probes,
               sum(CASE WHEN j.verdict = "correct" THEN 1 ELSE 0 END) AS correct
        ORDER BY correct DESC
        """,
    ),
    Query(
        "EQ-08", CROSS_RUN,
        "Where do two models disagree — one right, the other wrong, on the same probe?",
        """
        MATCH (a:Run {run_id: $run_a})<-[:IN_RUN]-(ra:Response)-[:ANSWERS]->(p:Probe)
        MATCH (ja:Judgment)-[:JUDGES]->(ra)
        MATCH (b:Run {run_id: $run_b})<-[:IN_RUN]-(rb:Response)-[:ANSWERS]->(p)
        MATCH (jb:Judgment)-[:JUDGES]->(rb)
        WHERE ja.verdict <> jb.verdict
        RETURN p.probe_id, p.family, ja.verdict, jb.verdict, ra.answer, rb.answer
        ORDER BY p.family
        """,
    ),
    Query(
        "EQ-09", CROSS_RUN,
        "Which probes does every model get wrong? (the suite's hard core)",
        """
        MATCH (p:Probe)<-[:ANSWERS]-(r:Response)
        MATCH (j:Judgment)-[:JUDGES]->(r)
        WITH p, collect(DISTINCT j.verdict) AS verdicts, count(DISTINCT r) AS attempts
        WHERE NOT "correct" IN verdicts AND attempts >= $min_attempts
        RETURN p.probe_id, p.family, p.difficulty, attempts
        ORDER BY attempts DESC
        """,
        expected_empty=NEEDS_AGREEING_MODELS,
    ),
    Query(
        "EQ-10", CROSS_RUN,
        "Which probes does every model get right? (the suite's dead weight)",
        """
        MATCH (p:Probe)<-[:ANSWERS]-(r:Response)
        MATCH (j:Judgment)-[:JUDGES]->(r)
        WITH p, collect(DISTINCT j.verdict) AS verdicts, count(DISTINCT r) AS attempts
        WHERE verdicts = ["correct"] AND attempts >= $min_attempts
        RETURN p.probe_id, p.family, attempts
        ORDER BY attempts DESC
        """,
        expected_empty=NEEDS_AGREEING_MODELS,
    ),
    # -- failure clustering -------------------------------------------------
    Query(
        "EQ-11", CLUSTERING,
        "Do failures cluster on one probe family?",
        """
        MATCH (run:Run {run_id: $run})<-[:IN_RUN]-(r:Response)-[:ANSWERS]->(p:Probe)
        MATCH (j:Judgment)-[:JUDGES]->(r)
        RETURN p.family, count(p) AS probes,
               sum(CASE WHEN j.verdict <> "correct" THEN 1 ELSE 0 END) AS failures
        ORDER BY failures DESC
        """,
    ),
    Query(
        "EQ-12", CLUSTERING,
        "Does the model hallucinate specifically on unanswerable probes?",
        """
        MATCH (run:Run {run_id: $run})<-[:IN_RUN]-(r:Response)-[:ANSWERS]->(p:Probe)
        MATCH (p)-[:HAS_GOLD]->(g:Gold)
        MATCH (j:Judgment)-[:JUDGES]->(r)
        WHERE g.unanswerable = true
        RETURN j.verdict, count(r) AS responses
        ORDER BY responses DESC
        """,
    ),
    Query(
        "EQ-13", CLUSTERING,
        "Does accuracy fall as the gold answer set grows?",
        """
        MATCH (run:Run {run_id: $run})<-[:IN_RUN]-(r:Response)-[:ANSWERS]->(p:Probe)
        MATCH (p)-[:HAS_GOLD]->(g:Gold)
        MATCH (j:Judgment)-[:JUDGES]->(r)
        RETURN g.cardinality, count(r) AS probes,
               sum(CASE WHEN j.verdict = "correct" THEN 1 ELSE 0 END) AS correct
        ORDER BY g.cardinality
        """,
    ),
    Query(
        "EQ-14", CLUSTERING,
        "Which negative pair-verification probes fooled the model? (false-positive bias)",
        """
        MATCH (run:Run {run_id: $run})<-[:IN_RUN]-(r:Response)-[:ANSWERS]->(p:Probe)
        MATCH (j:Judgment)-[:JUDGES]->(r)
        WHERE p.family = "pair_verification" AND p.stratum_polarity = "negative"
              AND j.verdict <> "correct"
        RETURN p.probe_id, p.question, r.answer
        ORDER BY p.probe_id
        """,
    ),
    Query(
        "EQ-15", CLUSTERING,
        "Is the model weaker on sub-techniques than on top-level techniques?",
        """
        MATCH (run:Run {run_id: $run})<-[:IN_RUN]-(r:Response)-[:ANSWERS]->(p:Probe)
        MATCH (j:Judgment)-[:JUDGES]->(r)
        RETURN p.stratum_is_subtechnique AS is_subtechnique, count(p) AS probes,
               sum(CASE WHEN j.verdict = "correct" THEN 1 ELSE 0 END) AS correct
        """,
    ),
    Query(
        "EQ-16", CLUSTERING,
        "Which incidents did each run raise, and which probes do they touch?",
        """
        MATCH (i:Incident)-[:ABOUT_PROBE]->(p:Probe)
        MATCH (i)-[:RAISED_IN]->(run:Run)
        RETURN run.run_id, i.incident_id, i.family, i.status, collect(p.probe_id) AS probes
        """,
    ),
    # -- contamination ------------------------------------------------------
    Query(
        "EQ-17", CONTAMINATION,
        "Is the model unusually strong on the visible split versus the held-out split?",
        """
        MATCH (run:Run {run_id: $run})<-[:IN_RUN]-(r:Response)-[:ANSWERS]->(p:Probe)
        MATCH (j:Judgment)-[:JUDGES]->(r)
        RETURN p.held_out, count(p) AS probes,
               sum(CASE WHEN j.verdict = "correct" THEN 1 ELSE 0 END) AS correct
        """,
    ),
    Query(
        "EQ-18", CONTAMINATION,
        "Which probes are answered correctly by every model but are rated hard?",
        """
        MATCH (p:Probe)<-[:ANSWERS]-(r:Response)
        MATCH (j:Judgment)-[:JUDGES]->(r)
        WITH p, collect(DISTINCT j.verdict) AS verdicts, count(DISTINCT r) AS attempts
        WHERE p.difficulty = "hard" AND verdicts = ["correct"] AND attempts >= $min_attempts
        RETURN p.probe_id, p.question, attempts
        """,
        expected_empty=NEEDS_AGREEING_MODELS,
    ),
    Query(
        "EQ-19", CONTAMINATION,
        "Which runs used a suite built from a dataset version no longer current?",
        """
        MATCH (run:Run)-[:OF_SUITE]->(s:Suite)-[:DERIVED_FROM]->(d:Dataset)
        WHERE d.sha256 <> $current_sha
        RETURN run.run_id, s.suite_id, d.name, d.sha256
        """,
    ),
    # -- suite integrity ----------------------------------------------------
    Query(
        "EQ-20", INTEGRITY,
        "What is the held-out fraction actually achieved, per family?",
        """
        MATCH (p:Probe)-[:IN_SUITE]->(s:Suite {suite_id: $suite})
        RETURN p.family, count(p) AS probes,
               sum(CASE WHEN p.held_out THEN 1 ELSE 0 END) AS held_out
        ORDER BY p.family
        """,
    ),
    Query(
        "EQ-21", INTEGRITY,
        "Do any two probes in the suite share a gold answer and a question?",
        """
        MATCH (p:Probe)-[:HAS_GOLD]->(g:Gold)
        WITH p.question AS question, g.values AS values, collect(p.probe_id) AS ids
        WHERE size(ids) > 1
        RETURN question, values, ids
        """,
        expected_empty=HEALTH_CHECK,
    ),
    Query(
        "EQ-22", INTEGRITY,
        "How many probes exist per difficulty, and is any family single-difficulty?",
        """
        MATCH (p:Probe)-[:IN_SUITE]->(s:Suite {suite_id: $suite})
        RETURN p.family, p.difficulty, count(p) AS probes
        ORDER BY p.family, p.difficulty
        """,
    ),
    Query(
        "EQ-23", INTEGRITY,
        "Which datasets does this suite depend on, and what were their hashes?",
        """
        MATCH (s:Suite {suite_id: $suite})-[:DERIVED_FROM]->(d:Dataset)
        RETURN d.name, d.sha256
        ORDER BY d.name
        """,
    ),
    Query(
        "EQ-24", INTEGRITY,
        "Are there responses with no judgment, i.e. scored runs with gaps?",
        """
        MATCH (run:Run {run_id: $run})<-[:IN_RUN]-(r:Response)
        WHERE NOT (:Judgment)-[:JUDGES]->(r)
        RETURN count(r) AS unjudged
        """,
    ),
    Query(
        "EQ-25", INTEGRITY,
        "Which probes in the suite were never presented in a given run?",
        """
        MATCH (p:Probe)-[:IN_SUITE]->(s:Suite {suite_id: $suite})
        MATCH (run:Run {run_id: $run})-[:OF_SUITE]->(s)
        WHERE NOT (p)<-[:ANSWERS]-(:Response)-[:IN_RUN]->(run)
        RETURN p.probe_id, p.family
        """,
        # Every full run presents every probe, so on a built example this is
        # empty; a `--limit` run would list the probes it left out.
        expected_empty=HEALTH_CHECK,
    ),
)


def by_category(category: str) -> list:
    return [q for q in QUERIES if q.category == category]


def by_id(query_id: str) -> Query:
    for query in QUERIES:
        if query.id == query_id:
            return query
    raise KeyError(f"no such query: {query_id}")


def as_markdown() -> str:
    """The library as a table, for `docs/QUERYING.md`."""
    lines = ["| ID | Category | Question |", "|---|---|---|"]
    for query in QUERIES:
        lines.append(f"| `{query.id}` | {query.category} | {query.question} |")
    return "\n".join(lines)
