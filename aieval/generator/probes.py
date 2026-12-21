"""The probe: one evaluation question whose answer was derived, not authored.

Everything here is deterministic. No clocks, no `random`, no set-iteration order
leaking into an id — rebuild the suite tomorrow from the same source files and you
get byte-identical probes, which is what makes a result attributable to a model
rather than to a regenerated question set.

`Probe.id` is a hash of the family plus the entity keys the question is about. It
survives changes to wording (rephrase the template, keep the id) but not changes to
what is being asked (different entities, different probe). That is the property a
regression-attribution query needs: "did this model get *this* question wrong last
run too?" is only answerable if the id means the same thing across runs.
"""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field

EASY, MEDIUM, HARD = "easy", "medium", "hard"

# Gold-answer kinds
SET = "set"
SINGLE = "single"
BOOLEAN = "boolean"
NONE = "none"


def stable_id(family: str, *keys: str) -> str:
    """A short, stable probe id. Keys are sorted so argument order cannot change it."""
    payload = "|".join([family, *sorted(str(k) for k in keys)])
    return f"{family}:{hashlib.sha1(payload.encode('utf-8')).hexdigest()[:12]}"


def _bucket(probe_id: str, buckets: int = 100) -> int:
    """A stable 0..buckets-1 position for a probe, from its id alone."""
    digest = hashlib.sha256(probe_id.encode("utf-8")).digest()
    return int.from_bytes(digest[:4], "big") % buckets


def is_held_out(probe_id: str, fraction: float = 0.2) -> bool:
    """Deterministic held-out split (EVAL-12).

    Derived from the id, not from a shuffle, so a probe stays on the same side of the
    split forever. Adding probes to the suite therefore never moves an existing one
    from held-out to visible — the failure mode that quietly invalidates a held-out
    set the moment the suite grows.
    """
    if fraction <= 0:
        return False
    if fraction >= 1:
        return True
    return _bucket(probe_id) < round(fraction * 100)


def _identity(item) -> str:
    """A stable key for an arbitrary candidate. Nodes and probes both carry `id`."""
    return str(getattr(item, "id", None) or item)


def pick(candidates: list, seed: str, count: int = 1) -> list:
    """Deterministically choose `count` items, spread across the candidate list.

    Sampling without a random source: order the candidates by a hash of
    `seed + identity` and take the front. Different seeds give different selections,
    the same seed always gives the same one, and adding a candidate cannot reshuffle
    the ones already chosen ahead of it.

    This used to stride modularly through the list. When the stride shared a factor
    with the list length it walked a proper subgroup — revisiting the same few
    indices forever while the quota stayed unfilled — and the build hung. Hash
    ordering has no such degenerate case.
    """
    if not candidates or count <= 0:
        return []
    ordered = sorted(
        candidates,
        key=lambda item: hashlib.sha256(
            f"{seed}|{_identity(item)}".encode()
        ).hexdigest(),
    )
    return ordered[:count]


@dataclass(frozen=True)
class Evidence:
    """Where a gold answer came from. Without this a suite is unauditable."""

    kind: str  # "graph-path" | "cypher" | "source-row"
    detail: str
    dataset: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Gold:
    kind: str
    values: tuple = ()
    unanswerable: bool = False

    @property
    def cardinality(self) -> int:
        return len(self.values)

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "values": list(self.values),
            "cardinality": self.cardinality,
            "unanswerable": self.unanswerable,
        }


@dataclass(frozen=True)
class Probe:
    id: str
    family: str
    question: str
    gold: Gold
    hops: int
    strata: dict = field(default_factory=dict)
    evidence: tuple = ()
    difficulty: str = MEDIUM
    held_out: bool = False

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "family": self.family,
            "question": self.question,
            "gold": self.gold.to_dict(),
            "hops": self.hops,
            "difficulty": self.difficulty,
            "held_out": self.held_out,
            "strata": dict(self.strata),
            "evidence": [e.to_dict() for e in self.evidence],
        }


def difficulty_of(gold: Gold, hops: int) -> str:
    """Label difficulty from the shape of the answer, never by hand.

    A hand-assigned label drifts from what the question actually demands; this one
    is a function of the graph, so it is reproducible and arguable.
    """
    if gold.unanswerable:
        # Answering "none" against a plausible-looking question is the hardest thing
        # in the suite — it requires knowing the boundary of the source.
        return HARD
    if hops >= 2:
        return HARD
    if gold.kind == BOOLEAN:
        return EASY
    if gold.cardinality >= 8:
        return HARD
    if gold.cardinality <= 2:
        return EASY
    return MEDIUM


def make_probe(
    family: str,
    question: str,
    gold: Gold,
    hops: int,
    keys: list,
    strata: dict | None = None,
    evidence: tuple = (),
    held_out_fraction: float = 0.2,
) -> Probe:
    probe_id = stable_id(family, *keys)
    return Probe(
        id=probe_id,
        family=family,
        question=question,
        gold=gold,
        hops=hops,
        strata=strata or {},
        evidence=evidence,
        difficulty=difficulty_of(gold, hops),
        held_out=is_held_out(probe_id, held_out_fraction),
    )
