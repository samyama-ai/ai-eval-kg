"""Build a `SourceGraph` from MITRE D3FEND's published ontology projection.

Two files, both MITRE-published and fetched by `make fetch`:

* `d3fend.csv` — the defensive technique catalogue: D3FEND id, tactic, name,
  two levels of hierarchy, definition.
* `d3fend-full-mappings.json` — the pre-inferred flat projection of the OWL
  ontology. Every row is one complete offensive↔defensive chain with all labels
  resolved, which is why no OWL toolchain is needed here.

Each mappings row asserts a chain::

    def_tactic <- def_tech -[def_artifact_rel]-> def_artifact
                                                     |
                                                  (covers)
                                                     v
    off_tactic <- off_tech -[off_artifact_rel]-> off_artifact

The `COUNTERS` edge is the transitive closure of that chain, and it is the reason
this source is worth probing: it is a **published answer key** for "which defence
addresses this attack", authored by MITRE rather than by us.

Modelling notes, because the honest shape is not the obvious one:

* ``query_def_tech_label`` is the leaf technique the row was queried for;
  ``def_tech_label`` is the (possibly ancestor) node carrying the artifact
  relation; ``top_def_tech_label`` is the top-level ancestor. We emit
  ``HAS_ANCESTOR``, not ``HAS_PARENT``, for the defensive side — the rows state
  ancestry, and asserting direct parenthood from them would be inventing an edge.
  The offensive side does carry a real parent field, so that one is ``HAS_PARENT``.
* ``def_artifact`` and ``off_artifact`` are usually different nodes joined by the
  ontology's own inference (a defence hardening "Credential" covers an attack that
  copies an "Access Token"). We record that join as ``COVERS`` and do not claim it
  is strict subsumption, which these files do not state.
"""

from __future__ import annotations

import csv
import json
import re
from pathlib import Path

from ..sourcegraph import InMemoryGraph

# Node labels
DEFENSIVE_TECHNIQUE = "DefensiveTechnique"
DEFENSIVE_TACTIC = "DefensiveTactic"
OFFENSIVE_TECHNIQUE = "OffensiveTechnique"
OFFENSIVE_TACTIC = "OffensiveTactic"
DIGITAL_ARTIFACT = "DigitalArtifact"

# Edge types
COUNTERS = "COUNTERS"
IN_TACTIC = "IN_TACTIC"
DEFENDS_ARTIFACT = "DEFENDS_ARTIFACT"
ABUSES_ARTIFACT = "ABUSES_ARTIFACT"
COVERS = "COVERS"
HAS_ANCESTOR = "HAS_ANCESTOR"
HAS_PARENT = "HAS_PARENT"

_SLUG_RE = re.compile(r"[^a-z0-9]+")


def slug(text: str) -> str:
    """Stable id fragment. Lowercased, non-alphanumerics collapsed to '-'.

    Ids must not depend on insertion order or on run time — a probe id generated
    from them has to still resolve after the next rebuild.
    """
    return _SLUG_RE.sub("-", str(text).strip().lower()).strip("-")


def def_tech_id(label: str) -> str:
    return f"d3f:tech:{slug(label)}"


def def_tactic_id(label: str) -> str:
    return f"d3f:tactic:{slug(label)}"


def artifact_id(label: str) -> str:
    return f"d3f:artifact:{slug(label)}"


def off_tech_id(attack_id: str) -> str:
    return f"attack:tech:{str(attack_id).strip().upper()}"


def off_tactic_id(label: str) -> str:
    return f"attack:tactic:{slug(label)}"


def _flatten(binding: dict) -> dict:
    """SPARQL-result bindings are `{var: {"value": ...}}`. Flatten to `{var: value}`."""
    return {k: v.get("value") for k, v in binding.items() if isinstance(v, dict)}


# The catalogue columns this loader reads; a file without them is not it.
CATALOGUE_COLUMNS = frozenset(
    {"ID", "D3FEND Tactic", "D3FEND Technique", "D3FEND Technique Level 0",
     "D3FEND Technique Level 1", "Definition"}
)


def load_catalogue(csv_path: Path | str, graph: InMemoryGraph) -> int:
    """Add the defensive technique catalogue (ids, definitions, tactics).

    Returns the number of catalogue rows applied.
    """
    applied = 0
    # utf-8-sig: a byte-order mark would otherwise turn the first column into
    # "\ufeffID" and the column check below would refuse a valid file.
    with open(csv_path, newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        missing = CATALOGUE_COLUMNS - set(reader.fieldnames or ())
        if missing:
            raise ValueError(
                f"{csv_path} is not the D3FEND technique catalogue: no "
                f"{', '.join(sorted(missing))} column. A download that failed (an "
                f"HTML error page, say) looks like this; run `make fetch` again."
            )
        for row in reader:
            name = (row.get("D3FEND Technique") or "").strip()
            # The CSV repeats the technique name down the level columns; the most
            # specific non-empty one is the row's actual technique.
            for column in ("D3FEND Technique Level 1", "D3FEND Technique Level 0"):
                candidate = (row.get(column) or "").strip()
                if candidate:
                    name = candidate
                    break
            if not name:
                continue
            tactic = (row.get("D3FEND Tactic") or "").strip()
            graph.add_node(
                def_tech_id(name),
                DEFENSIVE_TECHNIQUE,
                name=name,
                d3fend_id=(row.get("ID") or "").strip() or None,
                definition=(row.get("Definition") or "").strip() or None,
                source="d3fend.csv",
            )
            if tactic:
                graph.add_node(def_tactic_id(tactic), DEFENSIVE_TACTIC, name=tactic)
                graph.add_edge(def_tech_id(name), IN_TACTIC, def_tactic_id(tactic))
            applied += 1
    return applied


def load_mappings(json_path: Path | str, graph: InMemoryGraph) -> int:
    """Add the inferred offensive↔defensive chains. Returns the row count read."""
    with open(json_path, encoding="utf-8") as handle:
        try:
            document = json.load(handle)
        except json.JSONDecodeError as e:
            # A 404 page or a download cut short: both are what a failed fetch
            # used to leave behind under this name.
            raise ValueError(
                f"{json_path} is not D3FEND's mappings file ({e}); it looks like a "
                f"failed or partial download. Run `make fetch` again."
            ) from e
    try:
        bindings = document["results"]["bindings"]
    except (KeyError, TypeError) as e:
        raise ValueError(
            f"{json_path} is JSON but not SPARQL results (no results.bindings); "
            f"it is not D3FEND's mappings file."
        ) from e
    rows = [_flatten(b) for b in bindings]
    for row in rows:
        _apply_row(row, graph)
    return len(rows)


def _apply_row(row: dict, graph: InMemoryGraph) -> None:
    query_tech = (row.get("query_def_tech_label") or "").strip()
    chain_tech = (row.get("def_tech_label") or "").strip()
    top_tech = (row.get("top_def_tech_label") or "").strip()
    def_tactic = (row.get("def_tactic_label") or "").strip()
    def_artifact = (row.get("def_artifact_label") or "").strip()
    off_artifact = (row.get("off_artifact_label") or "").strip()
    attack_id = (row.get("off_tech_id") or "").strip()
    off_label = (row.get("off_tech_label") or "").strip()
    off_tactic = (row.get("off_tactic_label") or "").strip()
    parent_id = _parent_attack_id(row)
    framework = (row.get("framework_key") or "").strip() or None

    if not query_tech or not attack_id:
        return

    # -- defensive side ----------------------------------------------------
    for name in (query_tech, chain_tech, top_tech):
        if name:
            graph.add_node(def_tech_id(name), DEFENSIVE_TECHNIQUE, name=name)
    if def_tactic:
        graph.add_node(def_tactic_id(def_tactic), DEFENSIVE_TACTIC, name=def_tactic)
        for name in (query_tech, chain_tech):
            if name:
                graph.add_edge(def_tech_id(name), IN_TACTIC, def_tactic_id(def_tactic))

    # Ancestry, not parenthood: the rows state that query is under chain is under
    # top, but not that any of those steps is a single level.
    if chain_tech and chain_tech != query_tech:
        graph.add_edge(def_tech_id(query_tech), HAS_ANCESTOR, def_tech_id(chain_tech))
    if top_tech and top_tech != query_tech:
        graph.add_edge(def_tech_id(query_tech), HAS_ANCESTOR, def_tech_id(top_tech))
    if top_tech and chain_tech and top_tech != chain_tech:
        graph.add_edge(def_tech_id(chain_tech), HAS_ANCESTOR, def_tech_id(top_tech))

    # -- offensive side ----------------------------------------------------
    graph.add_node(
        off_tech_id(attack_id),
        OFFENSIVE_TECHNIQUE,
        attack_id=attack_id.upper(),
        name=off_label or None,
        framework=framework,
        is_subtechnique="." in attack_id,
    )
    if off_tactic:
        graph.add_node(off_tactic_id(off_tactic), OFFENSIVE_TACTIC, name=off_tactic)
        graph.add_edge(off_tech_id(attack_id), IN_TACTIC, off_tactic_id(off_tactic))
    if parent_id and parent_id.upper() != attack_id.upper():
        graph.add_node(
            off_tech_id(parent_id),
            OFFENSIVE_TECHNIQUE,
            attack_id=parent_id.upper(),
            name=(row.get("off_tech_parent_label") or "").strip() or None,
            framework=framework,
            is_subtechnique="." in parent_id,
        )
        graph.add_edge(off_tech_id(attack_id), HAS_PARENT, off_tech_id(parent_id))

    # -- artifacts ---------------------------------------------------------
    if def_artifact:
        graph.add_node(artifact_id(def_artifact), DIGITAL_ARTIFACT, name=def_artifact)
        source_tech = chain_tech or query_tech
        graph.add_edge(
            def_tech_id(source_tech),
            DEFENDS_ARTIFACT,
            artifact_id(def_artifact),
            verb=(row.get("def_artifact_rel_label") or "").strip() or None,
        )
    if off_artifact:
        graph.add_node(artifact_id(off_artifact), DIGITAL_ARTIFACT, name=off_artifact)
        graph.add_edge(
            off_tech_id(attack_id),
            ABUSES_ARTIFACT,
            artifact_id(off_artifact),
            verb=(row.get("off_artifact_rel_label") or "").strip() or None,
        )
    if def_artifact and off_artifact and def_artifact != off_artifact:
        graph.add_edge(artifact_id(def_artifact), COVERS, artifact_id(off_artifact))

    # -- the answer key ----------------------------------------------------
    graph.add_edge(def_tech_id(query_tech), COUNTERS, off_tech_id(attack_id))


def _parent_attack_id(row: dict) -> str | None:
    """The parent technique id, taken from the IRI fragment.

    `off_tech_parent` is an IRI like `...d3fend.owl#T1134`; the label field next to
    it is a name, not an id, so the fragment is the only place the id appears.
    """
    iri = row.get("off_tech_parent") or ""
    if "#" not in iri:
        return None
    fragment = iri.rsplit("#", 1)[1].strip()
    return fragment or None


def build(raw_dir: Path | str = "data/raw", graph: InMemoryGraph | None = None) -> InMemoryGraph:
    """Build the D3FEND source graph from the fetched files."""
    raw = Path(raw_dir)
    graph = graph if graph is not None else InMemoryGraph()
    catalogue = raw / "d3fend.csv"
    mappings = raw / "d3fend-full-mappings.json"
    missing = [p.name for p in (catalogue, mappings) if not p.exists()]
    if missing:
        raise FileNotFoundError(
            f"missing D3FEND source file(s): {', '.join(missing)} in {raw}. Run `make fetch`."
        )
    load_catalogue(catalogue, graph)
    load_mappings(mappings, graph)
    return graph
