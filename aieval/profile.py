"""Eval profiles: the per-domain configuration that turns a KG into a suite.

A profile is the whole of what is domain-specific. Adding a second domain means
adding a profile and a source module — never a second copy of the generator, and
never a second repository. That is the entire structural bet of this project, so
the profile deliberately stays small enough to read in one screen.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass(frozen=True)
class Profile:
    name: str
    domain: str
    source: str
    description: str = ""
    families: tuple = ()
    per_family_cap: dict = field(default_factory=dict)
    held_out_fraction: float = 0.2
    sibling_rule: bool = True
    datasets: tuple = ()

    @property
    def cap_for(self):
        return self.per_family_cap

    def cap(self, family: str) -> int | None:
        value = self.per_family_cap.get(family)
        return int(value) if value is not None else None


def load(path: Path | str) -> Profile:
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"no such profile: {path}")
    with open(path, encoding="utf-8") as handle:
        raw = yaml.safe_load(handle) or {}
    return from_dict(raw, origin=str(path))


def from_dict(raw: dict, origin: str = "<dict>") -> Profile:
    missing = [k for k in ("name", "domain", "source") if not raw.get(k)]
    if missing:
        raise ValueError(f"profile {origin} is missing required key(s): {', '.join(missing)}")

    fraction = float(raw.get("held_out_fraction", 0.2))
    if not 0.0 <= fraction < 1.0:
        raise ValueError(
            f"profile {origin}: held_out_fraction must be in [0.0, 1.0), got {fraction}"
        )

    families = tuple(raw.get("families") or ())
    if not families:
        raise ValueError(f"profile {origin} enables no families")

    caps = dict(raw.get("per_family_cap") or {})
    unknown_caps = set(caps) - set(families)
    if unknown_caps:
        raise ValueError(
            f"profile {origin}: per_family_cap names families that are not enabled: "
            f"{', '.join(sorted(unknown_caps))}"
        )

    return Profile(
        name=str(raw["name"]),
        domain=str(raw["domain"]),
        source=str(raw["source"]),
        description=str(raw.get("description") or ""),
        families=families,
        per_family_cap=caps,
        held_out_fraction=fraction,
        sibling_rule=bool(raw.get("sibling_rule", True)),
        datasets=tuple(raw.get("datasets") or ()),
    )
