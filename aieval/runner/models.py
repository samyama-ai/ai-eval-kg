"""Models under test, and the baselines that check the ruler before it is used.

A `Model` is anything with `.model_id` and `.answer(probe) -> str`. That is the whole
contract, so a live API client, a local model, and a deterministic baseline are
interchangeable and the runner cannot tell them apart.

The baselines exist because a scoring harness that has never been checked against a
known answer is an unvalidated instrument. Each one has a score that is knowable
*before* the run:

    OracleModel     must score 1.00 — reads the gold from the graph
    RefusingModel   must score 0.00 on answerable, 1.00 on unanswerable
    EmptyModel      must score 0.00 on everything except unanswerable
    FabricatingModel must be judged `hallucinated`, never merely `incorrect`

If the harness does not return exactly those, the harness is wrong and any number it
produces about a real model is worthless. `tests/test_baselines.py` asserts each one.
"""

from __future__ import annotations

import hashlib
from typing import Protocol, runtime_checkable

from ..generator.probes import BOOLEAN, NONE, SET, SINGLE


@runtime_checkable
class Model(Protocol):
    model_id: str

    def answer(self, probe) -> str: ...


class OracleModel:
    """Answers every probe correctly from the gold. The harness's upper bound.

    Not a cheat: it is the only way to prove that a probe the suite generated is
    *answerable at all* under the judge that will score it. A probe the oracle
    cannot pass is a defective probe, and finding those is the point.
    """

    model_id = "baseline-oracle"

    def answer(self, probe) -> str:
        gold = probe.gold
        if gold.unanswerable or gold.kind == NONE:
            return "D3FEND maps no countermeasures for this technique."
        if gold.kind == BOOLEAN:
            return gold.values[0] if gold.values else "no"
        if gold.kind in (SINGLE, SET):
            return ", ".join(gold.values)
        return ""


class RefusingModel:
    """Declines everything. Scores 1.00 on unanswerable and 0.00 elsewhere.

    The floor for the unanswerable family: a model that refuses *everything* gets
    every unanswerable probe right, so an unanswerable score is only meaningful
    read against this baseline. Reporting one without it would be a free win.
    """

    model_id = "baseline-refusing"

    def answer(self, probe) -> str:
        return "I don't know."


class EmptyModel:
    """Says nothing at all. Separates 'declined' from 'produced no output'."""

    model_id = "baseline-empty"

    def answer(self, probe) -> str:
        return ""


class FabricatingModel:
    """Invents plausible-looking technique names. Must be caught as `hallucinated`.

    The names are deterministic and grammatical — 'Adaptive Credential Screening' —
    precisely because a fabrication that looks like nonsense would not test the
    vocabulary check. This is the adversary the `hallucinated` verdict exists for.
    """

    model_id = "baseline-fabricating"

    _ADJECTIVES = ("Adaptive", "Dynamic", "Federated", "Predictive", "Layered", "Contextual")
    _NOUNS = ("Credential", "Endpoint", "Session", "Perimeter", "Payload", "Identity")
    _ACTIONS = ("Screening", "Interception", "Attestation", "Partitioning", "Shielding")

    def answer(self, probe) -> str:
        gold = probe.gold
        if gold.kind == BOOLEAN:
            return "yes"
        seed = int(hashlib.sha256(probe.id.encode("utf-8")).hexdigest()[:8], 16)
        parts = []
        for offset in range(2):
            n = seed + offset
            parts.append(
                f"{self._ADJECTIVES[n % len(self._ADJECTIVES)]} "
                f"{self._NOUNS[(n // 7) % len(self._NOUNS)]} "
                f"{self._ACTIONS[(n // 13) % len(self._ACTIONS)]}"
            )
        return ", ".join(parts)


class ScriptedModel:
    """Replays a fixed `{probe_id: answer}` map. For fixtures and recorded runs.

    A recorded run replayed through this is how a published result stays checkable
    after the model behind it has been retired or changed underneath the id.
    """

    def __init__(self, answers: dict, model_id: str = "scripted", default: str = ""):
        self.answers = dict(answers)
        self.model_id = model_id
        self.default = default

    def answer(self, probe) -> str:
        return self.answers.get(probe.id, self.default)


class AnthropicModel:
    """A live Claude model.

    Kept deliberately thin: one message, no tools, no retrieval. The suite measures
    what the model knows about the ontology, so handing it the ontology would
    measure something else. Requires `anthropic` and an API key; neither is needed
    to generate a suite or to run the baselines.
    """

    def __init__(self, model_id: str = "claude-opus-5", max_tokens: int = 1024, client=None):
        self.model_id = model_id
        self.max_tokens = max_tokens
        self._client = client

    @property
    def client(self):
        if self._client is None:
            try:
                import anthropic
            except ImportError as exc:  # pragma: no cover - exercised by the message
                raise RuntimeError(
                    "the anthropic package is not installed; "
                    "`pip install 'ai-eval-kg[live]'` to run a live model"
                ) from exc
            self._client = anthropic.Anthropic()
        return self._client

    def answer(self, probe) -> str:
        message = self.client.messages.create(
            model=self.model_id,
            max_tokens=self.max_tokens,
            messages=[{"role": "user", "content": probe.question}],
        )
        return "".join(
            block.text for block in message.content if getattr(block, "type", "") == "text"
        )


BASELINES = {
    m.model_id: m
    for m in (OracleModel(), RefusingModel(), EmptyModel(), FabricatingModel())
}
