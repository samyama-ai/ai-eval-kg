"""Suite assembly: profile + source graph -> a stratified, reproducible suite.

The build report is not decoration. It records the dataset hashes the suite was
derived from, every cap that truncated a family, and the held-out split — the three
things that, if unstated, let a number be quoted against data that no longer exists.
"""

from __future__ import annotations

import hashlib
import importlib
from dataclasses import dataclass, field
from pathlib import Path

from ..profile import Profile
from . import registry as families_module
from .probes import pick


@dataclass
class Suite:
    profile: str
    domain: str
    probes: list
    report: dict = field(default_factory=dict)

    def __len__(self) -> int:
        return len(self.probes)

    @property
    def held_out(self) -> list:
        return [p for p in self.probes if p.held_out]

    @property
    def visible(self) -> list:
        return [p for p in self.probes if not p.held_out]

    def by_family(self) -> dict:
        out: dict[str, list] = {}
        for probe in self.probes:
            out.setdefault(probe.family, []).append(probe)
        return out

    def to_dict(self) -> dict:
        return {
            "profile": self.profile,
            "domain": self.domain,
            "report": self.report,
            "probes": [p.to_dict() for p in self.probes],
        }


def file_digest(path: Path | str) -> str:
    """SHA-256 of a source file. A result carries this, so a number is always
    attached to exactly the data that produced it (EVAL-13)."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def dataset_digests(raw_dir: Path | str, names) -> dict:
    raw = Path(raw_dir)
    out = {}
    for name in names:
        path = raw / name
        out[name] = file_digest(path) if path.exists() else None
    return out


def load_source(profile: Profile, raw_dir: Path | str):
    module = importlib.import_module(profile.source)
    return module.build(raw_dir)


def build(profile: Profile, raw_dir: Path | str = "data/raw", graph=None) -> Suite:
    graph = graph if graph is not None else load_source(profile, raw_dir)

    unknown = [f for f in profile.families if f not in families_module.REGISTRY]
    if unknown:
        raise ValueError(
            f"profile {profile.name} enables unknown families: {', '.join(unknown)}. "
            f"Known: {', '.join(sorted(families_module.REGISTRY))}"
        )

    probes, truncation = [], {}
    for family in profile.families:
        generated = families_module.REGISTRY[family](graph, profile)
        cap = profile.cap(family)
        if cap is not None and len(generated) > cap:
            truncation[family] = {"generated": len(generated), "kept": cap}
            generated = _capped(generated, cap, family)
        probes.extend(generated)

    probes.sort(key=lambda p: (p.family, p.id))
    suite = Suite(profile=profile.name, domain=profile.domain, probes=probes)
    suite.report = _report(suite, profile, graph, raw_dir, truncation)
    return suite


def _capped(probes: list, cap: int, family: str) -> list:
    """Truncate a family to `cap`, preserving yes/no balance where it exists.

    A plain hash-ordered prefix does not. Found by running the baselines: a model
    that answers "yes" to everything scored 52.3% on `pair_verification`, because
    the cap took 157 positives and 143 negatives from a set that was generated
    exactly balanced (311 of each). A constant answerer must score 50.0% on a
    balanced boolean family — anything else is free signal the family is leaking.
    """
    ordered = sorted(probes, key=lambda p: p.id)
    polarities = {p.strata.get("polarity") for p in ordered}
    if not {"positive", "negative"} <= polarities:
        return pick(ordered, f"cap:{family}", cap)

    positive = [p for p in ordered if p.strata.get("polarity") == "positive"]
    negative = [p for p in ordered if p.strata.get("polarity") == "negative"]
    other = [p for p in ordered if p.strata.get("polarity") not in ("positive", "negative")]

    # Halve the budget, then let each side lend the other whatever it cannot fill.
    want = cap // 2
    take_pos = min(want, len(positive))
    take_neg = min(cap - take_pos, len(negative))
    take_pos = min(cap - take_neg, len(positive))

    kept = pick(positive, f"cap:{family}:positive", take_pos)
    kept += pick(negative, f"cap:{family}:negative", take_neg)
    shortfall = cap - len(kept)
    if shortfall > 0 and other:
        kept += pick(other, f"cap:{family}:other", shortfall)
    return sorted(kept, key=lambda p: p.id)


def _report(suite: Suite, profile: Profile, graph, raw_dir, truncation: dict) -> dict:
    by_family = suite.by_family()
    strata_counts: dict[str, dict] = {}
    for probe in suite.probes:
        for key, value in probe.strata.items():
            strata_counts.setdefault(key, {})
            bucket = str(value)
            strata_counts[key][bucket] = strata_counts[key].get(bucket, 0) + 1

    dataset_names = [d.get("name") for d in profile.datasets if isinstance(d, dict)]

    return {
        "probe_count": len(suite),
        "held_out": len(suite.held_out),
        "visible": len(suite.visible),
        "held_out_fraction_requested": profile.held_out_fraction,
        "held_out_fraction_actual": (
            round(len(suite.held_out) / len(suite), 4) if len(suite) else 0.0
        ),
        "by_family": {name: len(items) for name, items in sorted(by_family.items())},
        "by_difficulty": _counter(p.difficulty for p in suite.probes),
        "unanswerable": sum(1 for p in suite.probes if p.gold.unanswerable),
        # Named `truncated_families` rather than omitted: a cap that is not reported
        # turns a partial suite into an implicit completeness claim.
        "truncated_families": truncation,
        # A constant answerer must score 50% on a balanced boolean family. Reported
        # so the balance cannot drift back without showing up.
        "boolean_balance": _balance(by_family),
        "strata": strata_counts,
        "source_graph": graph.summary() if hasattr(graph, "summary") else {},
        "dataset_sha256": dataset_digests(raw_dir, dataset_names),
        "sibling_rule": profile.sibling_rule,
    }


def _balance(by_family: dict) -> dict:
    """Positive/negative split per family that has one, with the constant-answer floor."""
    out = {}
    for family, items in sorted(by_family.items()):
        positive = sum(1 for p in items if p.strata.get("polarity") == "positive")
        negative = sum(1 for p in items if p.strata.get("polarity") == "negative")
        if not (positive or negative):
            continue
        total = positive + negative
        out[family] = {
            "positive": positive,
            "negative": negative,
            "constant_answer_floor": round(max(positive, negative) / total, 4),
        }
    return out


def _counter(values) -> dict:
    out: dict[str, int] = {}
    for value in values:
        out[str(value)] = out.get(str(value), 0) + 1
    return dict(sorted(out.items()))
