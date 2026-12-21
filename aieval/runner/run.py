"""Execute a suite against a model and record the result.

The run is the unit a finding is attached to. It carries the suite id (which carries
the dataset hashes), so a score is always traceable to exactly the questions and
exactly the data behind them.
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass, field

from ..evalgraph import loader as evalloader
from .judge import Vocabulary, judge, summarise


@dataclass
class RunResult:
    run_id: str
    model_id: str
    suite_id: str
    responses: list = field(default_factory=list)
    summary: dict = field(default_factory=dict)
    by_family: dict = field(default_factory=dict)
    by_split: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "run_id": self.run_id,
            "model_id": self.model_id,
            "suite_id": self.suite_id,
            "summary": self.summary,
            "by_family": self.by_family,
            "by_split": self.by_split,
            "responses": self.responses,
        }


def run(model, suite, vocabulary: Vocabulary | None = None, run_id: str | None = None,
        limit: int | None = None) -> RunResult:
    """Ask `model` every probe in `suite`, judge each answer, aggregate.

    `run_id` defaults to model + suite, which makes a re-run of the same model over
    the same suite overwrite rather than accumulate. Deliberate: two runs that
    differ in nothing but wall-clock are not two results. A `limit` is part of
    the default id: a run over the first N probes is a different result from the
    full run, and sharing its id would give its Metrics the full run's ids.
    """
    suite_id = evalloader.suite_uid(suite)
    run_id = run_id or f"{model.model_id}@{suite_id}" + (f"/limit-{limit}" if limit else "")
    probes = suite.probes[:limit] if limit else suite.probes

    responses, verdicts = [], []
    per_family: dict[str, list] = {}
    per_split: dict[bool, list] = {True: [], False: []}

    for probe in probes:
        answer = model.answer(probe)
        verdict = judge(probe, answer, vocabulary)
        verdicts.append(verdict)
        per_family.setdefault(probe.family, []).append(verdict)
        per_split[probe.held_out].append(verdict)
        responses.append(
            {
                "probe_id": probe.id,
                "family": probe.family,
                "held_out": probe.held_out,
                "answer": answer,
                "verdict": verdict.verdict,
                "score": verdict.score,
                "judge": "derived-exact",
                **{k: v for k, v in verdict.to_dict().items()
                   if k in ("matched", "missed", "spurious", "invented", "note")},
            }
        )

    return RunResult(
        run_id=run_id,
        model_id=model.model_id,
        suite_id=suite_id,
        responses=responses,
        summary=summarise(verdicts),
        by_family={f: summarise(v) for f, v in sorted(per_family.items())},
        by_split={
            "held_out": summarise(per_split[True]),
            "visible": summarise(per_split[False]),
        },
    )


def vocabulary_for(graph, labels=None) -> Vocabulary:
    """The ontology's own names — what makes 'invented' decidable rather than judged.

    Labels come from the **source module**, never from a constant here. A hardcoded
    list was right for the domain it was written against and silently wrong for the
    next one: on model-risk none of the security labels exist, so the vocabulary was
    empty and every real control name would have been reported as invented.

    `labels=None` with a graph that declares none is therefore an error rather than
    an empty vocabulary — a silent empty vocabulary is indistinguishable from a model
    that fabricates everything.
    """
    if labels is None:
        labels = getattr(graph, "vocabulary_labels", None)
    if not labels:
        raise ValueError(
            "no vocabulary labels: pass them explicitly, or set VOCABULARY_LABELS on "
            "the source module (an empty vocabulary reports every answer as invented)"
        )
    vocabulary = Vocabulary.from_graph(graph, labels)
    if not len(vocabulary):
        raise ValueError(
            f"vocabulary built from {list(labels)} is empty — the labels do not match "
            "this graph, and every answer would be reported as a fabrication"
        )
    return vocabulary


def vocabulary_for_profile(profile, graph) -> Vocabulary:
    """The vocabulary for a profile's domain, read from its source module."""
    module = importlib.import_module(profile.source)
    return vocabulary_for(graph, getattr(module, "VOCABULARY_LABELS", None))
