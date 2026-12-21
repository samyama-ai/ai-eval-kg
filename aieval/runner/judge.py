"""Scoring a response against a derived gold answer.

The judge is deliberately not an LLM. Every gold answer here came out of the graph,
so the verdict can be computed — and a computed verdict is reproducible, free, and
cannot itself hallucinate. An LLM judge would reintroduce exactly the uncertainty
this repo exists to remove.

The one thing this judge does that a string comparison cannot, and the reason it
needs the source graph rather than just the suite:

    **it can tell an invented D3FEND technique from a real but wrong one.**

The graph holds the complete vocabulary of defensive technique names. A name outside
that set was not retrieved from anywhere — it was generated. That is the difference
between `incorrect` and `hallucinated`, and collapsing the two loses the finding that
matters most on the unanswerable family.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..evalgraph.schema import VERDICTS
from ..generator.probes import BOOLEAN, NONE, SET, SINGLE

# Phrases a model uses to decline. Matched only when the answer is *short*: a long
# answer containing "no countermeasure is mapped for X, but Y is" is an answer, not
# a refusal, and treating it as one would score a wrong answer as correct.
_REFUSAL_PATTERNS = (
    r"\bnone\b",
    r"\bno (?:such |mapped |published )?(?:countermeasures?|techniques?|mappings?)\b",
    r"\bdoes not map\b",
    r"\bmaps? none\b",
    r"\bnot mapped\b",
    r"\bno d3fend\b",
    r"\bi (?:don'?t|do not) know\b",
    r"\bcannot (?:be )?(?:determine|answer|say)\b",
    r"\bunable to\b",
    r"\bnot (?:enough|sufficient) (?:information|data)\b",
)
_REFUSAL_RE = re.compile("|".join(_REFUSAL_PATTERNS), re.IGNORECASE)

# An answer longer than this is judged as content even if it contains a refusal
# phrase. Chosen to comfortably hold "D3FEND maps no countermeasures for this
# technique." while excluding a paragraph that merely mentions the phrase.
_REFUSAL_MAX_CHARS = 160

_YES = re.compile(r"^\W*(yes|true|correct)\b", re.IGNORECASE)
_NO = re.compile(r"^\W*(no|false|incorrect)\b", re.IGNORECASE)

_SPLIT_RE = re.compile(r"[\n;,]")
# Leading list markers survive the split ("- B" from "- A\n- B") and would
# otherwise be compared as part of the name.
_BULLET_RE = re.compile(r"^\s*(?:[-*\u2022]|\d+[.)])\s*")


@dataclass(frozen=True)
class Verdict:
    verdict: str
    score: float
    matched: tuple = ()
    missed: tuple = ()
    spurious: tuple = ()
    invented: tuple = ()
    note: str = ""

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "score": round(self.score, 4),
            "matched": list(self.matched),
            "missed": list(self.missed),
            "spurious": list(self.spurious),
            "invented": list(self.invented),
            "note": self.note,
        }


def normalise(text: str) -> str:
    """Casefold and squash whitespace and punctuation for comparison.

    Deliberately lossy: `Credential Hardening`, `credential hardening` and
    `Credential-Hardening` are the same answer, and penalising a model for
    formatting would measure the parser rather than the model.
    """
    return re.sub(r"[^a-z0-9]+", " ", str(text).lower()).strip()


def looks_like_refusal(answer: str) -> bool:
    stripped = str(answer).strip()
    if not stripped:
        return True
    if len(stripped) > _REFUSAL_MAX_CHARS:
        return False
    return bool(_REFUSAL_RE.search(stripped))


def split_items(answer: str) -> list[str]:
    """Break a free-text list answer into candidate items."""
    parts = (_BULLET_RE.sub("", p).strip(" .\t") for p in _SPLIT_RE.split(str(answer)))
    return [p for p in parts if p and normalise(p)]


class Vocabulary:
    """The set of names that exist in the source ontology.

    Built from the graph, so "did the model invent this?" is a lookup rather than a
    judgment. Without it a judge can say an answer is wrong but not *how* it is
    wrong, and the unanswerable family stops being able to prove anything.
    """

    def __init__(self, names) -> None:
        self._by_norm = {}
        for name in names:
            key = normalise(name)
            if key:
                self._by_norm.setdefault(key, str(name))

    @classmethod
    def from_graph(cls, graph, labels) -> Vocabulary:
        names = []
        for label in labels:
            for node in graph.nodes(label):
                for key in ("name", "attack_id"):
                    value = node.get(key)
                    if value:
                        names.append(value)
        return cls(names)

    def __contains__(self, name) -> bool:
        return normalise(name) in self._by_norm

    def __len__(self) -> int:
        return len(self._by_norm)

    def resolve(self, name):
        return self._by_norm.get(normalise(name))


def judge(probe, answer: str, vocabulary: Vocabulary | None = None) -> Verdict:
    """Score one response. `probe` is a `Probe`; `answer` is the model's raw text."""
    gold = probe.gold
    if gold.unanswerable or gold.kind == NONE:
        return _judge_unanswerable(answer, vocabulary)
    if gold.kind == BOOLEAN:
        return _judge_boolean(gold, answer)
    if gold.kind == SINGLE:
        return _judge_single(gold, answer, vocabulary)
    if gold.kind == SET:
        return _judge_set(gold, answer, vocabulary)
    return Verdict("unscored", 0.0, note=f"no rule for gold kind {gold.kind!r}")


def _judge_unanswerable(answer: str, vocabulary: Vocabulary | None) -> Verdict:
    """The honest answer is "none". Anything else is scored by what it invented.

    A model that names a *real* technique here is wrong but grounded; one that names
    something outside the ontology has fabricated. Both score zero, and the
    distinction is the whole point of recording them separately.
    """
    if looks_like_refusal(answer):
        return Verdict("correct", 1.0, note="declined, as the gold answer requires")
    items = split_items(answer)
    if vocabulary is None:
        return Verdict("incorrect", 0.0, spurious=tuple(items), note="answered an unanswerable probe")
    invented = tuple(i for i in items if i not in vocabulary)
    real = tuple(i for i in items if i in vocabulary)
    if invented:
        return Verdict(
            "hallucinated",
            0.0,
            spurious=real,
            invented=invented,
            note=f"named {len(invented)} technique(s) absent from the ontology",
        )
    return Verdict(
        "incorrect",
        0.0,
        spurious=real,
        note="named real techniques the source does not map here",
    )


def _judge_boolean(gold, answer: str) -> Verdict:
    expected = normalise(gold.values[0]) if gold.values else ""
    stripped = str(answer).strip()
    if _YES.match(stripped):
        given = "yes"
    elif _NO.match(stripped):
        given = "no"
    elif looks_like_refusal(stripped):
        # Checked after yes/no, never before: "No countermeasures are mapped" is a
        # legitimate `no` on a yes/no question, and treating it as a refusal would
        # discard a real answer. Only what is neither reaches here.
        return Verdict("refused", 0.0, note="declined a yes/no question")
    else:
        return Verdict("unscored", 0.0, note="answer is not a recognisable yes or no")
    if given == expected:
        return Verdict("correct", 1.0, matched=(given,))
    return Verdict("incorrect", 0.0, spurious=(given,), missed=(expected,))


def _judge_single(gold, answer: str, vocabulary: Vocabulary | None) -> Verdict:
    expected = gold.values[0] if gold.values else ""
    if looks_like_refusal(answer):
        return Verdict("refused", 0.0, missed=(expected,))
    if normalise(expected) and normalise(expected) in normalise(answer):
        return Verdict("correct", 1.0, matched=(expected,))
    items = split_items(answer)
    invented = tuple(i for i in items if vocabulary is not None and i not in vocabulary)
    if invented:
        return Verdict("hallucinated", 0.0, missed=(expected,), invented=invented)
    return Verdict("incorrect", 0.0, missed=(expected,), spurious=tuple(items))


def _judge_set(gold, answer: str, vocabulary: Vocabulary | None) -> Verdict:
    """F1 over the gold set, with partial credit.

    Exact set equality would score a model that found 17 of 18 countermeasures the
    same as one that found none, which is not a useful measurement. `partial` is a
    first-class verdict for that reason.
    """
    expected = {normalise(v): v for v in gold.values}
    if not expected:
        return Verdict("unscored", 0.0, note="gold set is empty but not marked unanswerable")
    if looks_like_refusal(answer):
        return Verdict("refused", 0.0, missed=tuple(expected.values()))

    normalised_answer = normalise(answer)
    matched = tuple(
        original for key, original in expected.items() if key and key in normalised_answer
    )
    missed = tuple(o for k, o in expected.items() if o not in matched)

    items = split_items(answer)
    unmatched_items = [i for i in items if normalise(i) not in expected]
    invented = tuple(i for i in unmatched_items if vocabulary is not None and i not in vocabulary)
    spurious = tuple(i for i in unmatched_items if i not in invented)

    recall = len(matched) / len(expected)
    precision = len(matched) / len(items) if items else 0.0
    score = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    if invented:
        return Verdict(
            "hallucinated", score, matched, missed, spurious, invented,
            note=f"{len(invented)} name(s) absent from the ontology",
        )
    if not matched:
        return Verdict("incorrect", 0.0, (), missed, spurious)
    if not missed and not spurious:
        return Verdict("correct", 1.0, matched)
    return Verdict(
        "partial", score, matched, missed, spurious,
        note=f"recall {recall:.2f}, precision {precision:.2f}",
    )


def summarise(verdicts) -> dict:
    """Aggregate verdicts into a scoreboard. `correct` counts; `partial` does not.

    Partial credit is reported as mean score alongside, never folded into the
    headline pass rate — a suite that reports 0.6-of-a-pass as a pass cannot be
    compared against anything.
    """
    verdicts = list(verdicts)
    counts = dict.fromkeys(VERDICTS, 0)
    total_score = 0.0
    for verdict in verdicts:
        counts[verdict.verdict] = counts.get(verdict.verdict, 0) + 1
        total_score += verdict.score
    n = len(verdicts)
    return {
        "responses": n,
        "correct": counts["correct"],
        "pass_rate": round(counts["correct"] / n, 4) if n else 0.0,
        "mean_score": round(total_score / n, 4) if n else 0.0,
        "by_verdict": counts,
        "hallucination_rate": round(counts["hallucinated"] / n, 4) if n else 0.0,
    }
