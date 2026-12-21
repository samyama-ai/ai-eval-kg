"""A minimal property-graph abstraction the generator reads through.

The generator must not care whether the ontology it is probing lives in a Samyama
snapshot, a Neo4j instance, or a pair of files on disk. It asks a `SourceGraph`
for nodes, edges and neighbours; everything else is the source's problem.

Two implementations ship here:

* `InMemoryGraph` — built from raw source files. This is what CI runs against, so
  the suite is reproducible by a stranger with no engine installed.
* `SamyamaGraph` — the same interface backed by Cypher against a live engine, for
  when the KG is already loaded as a `.sgsnap`.

Both must answer identically for the same ontology; `tests/test_parity.py` asserts
that on the shared subset.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable


@dataclass(frozen=True)
class Node:
    """A node. `id` is stable across rebuilds — it is derived from the source key,
    never from insertion order, so a probe id generated today still resolves
    tomorrow."""

    id: str
    label: str
    props: dict = field(default_factory=dict, compare=False)

    def get(self, key: str, default=None):
        return self.props.get(key, default)


@dataclass(frozen=True)
class Edge:
    src: str
    type: str
    dst: str
    props: dict = field(default_factory=dict, compare=False)


@runtime_checkable
class SourceGraph(Protocol):
    """The read surface the generator is written against."""

    def nodes(self, label: str | None = None) -> Iterator[Node]: ...

    def node(self, node_id: str) -> Node | None: ...

    def out(self, src: str, edge_type: str | None = None) -> Iterator[Edge]: ...

    def into(self, dst: str, edge_type: str | None = None) -> Iterator[Edge]: ...

    def count(self, label: str | None = None) -> int: ...

    def labels(self) -> list[str]: ...

    def edge_types(self) -> list[str]: ...


class InMemoryGraph:
    """Dict-backed `SourceGraph`. Deterministic iteration order — insertion order,
    which the source loaders keep stable by sorting their input keys.

    A duplicate node id is a merge, not an error: the ontology sources genuinely
    repeat the same entity across thousands of binding rows, and the alternative
    (dedup at every call site) is where the wrong-answer bugs live.
    """

    def __init__(self) -> None:
        self._nodes: dict[str, Node] = {}
        self._by_label: dict[str, list[str]] = defaultdict(list)
        self._out: dict[str, list[Edge]] = defaultdict(list)
        self._in: dict[str, list[Edge]] = defaultdict(list)
        self._edge_keys: set[tuple[str, str, str]] = set()

    # -- writes -------------------------------------------------------------

    def add_node(self, node_id: str, label: str, **props) -> Node:
        existing = self._nodes.get(node_id)
        if existing is not None:
            if existing.label != label:
                raise ValueError(
                    f"node {node_id!r} already exists with label {existing.label!r}, "
                    f"cannot re-add as {label!r}"
                )
            merged = dict(existing.props)
            merged.update({k: v for k, v in props.items() if v is not None})
            node = Node(node_id, label, merged)
            self._nodes[node_id] = node
            return node
        node = Node(node_id, label, {k: v for k, v in props.items() if v is not None})
        self._nodes[node_id] = node
        self._by_label[label].append(node_id)
        return node

    def add_edge(self, src: str, edge_type: str, dst: str, **props) -> Edge | None:
        """Add an edge. Returns None if this exact (src, type, dst) already exists —
        the mappings file repeats each chain once per binding row, so without this
        a 16k-row file yields 16k duplicate edges and every count is inflated."""
        key = (src, edge_type, dst)
        if key in self._edge_keys:
            return None
        if src not in self._nodes:
            raise KeyError(f"edge source {src!r} is not a node")
        if dst not in self._nodes:
            raise KeyError(f"edge target {dst!r} is not a node")
        edge = Edge(src, edge_type, dst, dict(props))
        self._edge_keys.add(key)
        self._out[src].append(edge)
        self._in[dst].append(edge)
        return edge

    # -- reads --------------------------------------------------------------

    def nodes(self, label: str | None = None) -> Iterator[Node]:
        if label is None:
            yield from self._nodes.values()
            return
        for node_id in self._by_label.get(label, ()):
            yield self._nodes[node_id]

    def node(self, node_id: str) -> Node | None:
        return self._nodes.get(node_id)

    def out(self, src: str, edge_type: str | None = None) -> Iterator[Edge]:
        for edge in self._out.get(src, ()):
            if edge_type is None or edge.type == edge_type:
                yield edge

    def into(self, dst: str, edge_type: str | None = None) -> Iterator[Edge]:
        for edge in self._in.get(dst, ()):
            if edge_type is None or edge.type == edge_type:
                yield edge

    def count(self, label: str | None = None) -> int:
        if label is None:
            return len(self._nodes)
        return len(self._by_label.get(label, ()))

    def edge_count(self, edge_type: str | None = None) -> int:
        if edge_type is None:
            return len(self._edge_keys)
        return sum(1 for _, t, _ in self._edge_keys if t == edge_type)

    def labels(self) -> list[str]:
        return sorted(self._by_label)

    def edge_types(self) -> list[str]:
        return sorted({t for _, t, _ in self._edge_keys})

    def neighbours(self, src: str, edge_type: str | None = None) -> list[Node]:
        return [self._nodes[e.dst] for e in self.out(src, edge_type)]

    def summary(self) -> dict:
        return {
            "nodes": self.count(),
            "edges": self.edge_count(),
            "by_label": {lab: self.count(lab) for lab in self.labels()},
            "by_edge_type": {t: self.edge_count(t) for t in self.edge_types()},
        }


class SamyamaGraph:
    """`SourceGraph` over a live Samyama engine.

    Used when the KG is already loaded from a `.sgsnap` rather than rebuilt from
    source files. The generator cannot tell the difference, which is the point:
    the same profile produces the same suite either way.
    """

    def __init__(self, client, tenant: str = "default", id_property: str = "uid"):
        self.client = client
        self.tenant = tenant
        self.id_property = id_property

    def _rows(self, cypher: str) -> list[dict]:
        result = self.client.query(cypher, self.tenant)
        return _as_rows(result)

    def _to_node(self, row: dict) -> Node:
        props = dict(row.get("props") or {})
        labels = row.get("labels") or []
        label = labels[0] if isinstance(labels, list) and labels else row.get("label", "")
        return Node(str(row.get("id") or props.get(self.id_property, "")), label, props)

    def nodes(self, label: str | None = None) -> Iterator[Node]:
        match = f"MATCH (n:{label})" if label else "MATCH (n)"
        cypher = (
            f"{match} RETURN n.{self.id_property} AS id, labels(n) AS labels, "
            "properties(n) AS props"
        )
        for row in self._rows(cypher):
            yield self._to_node(row)

    def node(self, node_id: str) -> Node | None:
        cypher = (
            f'MATCH (n) WHERE n.{self.id_property} = "{_esc(node_id)}" '
            f"RETURN n.{self.id_property} AS id, labels(n) AS labels, "
            "properties(n) AS props LIMIT 1"
        )
        rows = self._rows(cypher)
        return self._to_node(rows[0]) if rows else None

    def _edges(self, node_id: str, edge_type: str | None, outgoing: bool) -> Iterator[Edge]:
        rel = f":{edge_type}" if edge_type else ""
        pattern = (
            f"(a)-[r{rel}]->(b)" if outgoing else f"(b)-[r{rel}]->(a)"
        )
        cypher = (
            f'MATCH {pattern} WHERE a.{self.id_property} = "{_esc(node_id)}" '
            f"RETURN a.{self.id_property} AS src, type(r) AS type, "
            f"b.{self.id_property} AS dst"
        )
        for row in self._rows(cypher):
            src, dst = str(row["src"]), str(row["dst"])
            if not outgoing:
                src, dst = dst, src
            yield Edge(src, str(row["type"]), dst)

    def out(self, src: str, edge_type: str | None = None) -> Iterator[Edge]:
        yield from self._edges(src, edge_type, outgoing=True)

    def into(self, dst: str, edge_type: str | None = None) -> Iterator[Edge]:
        yield from self._edges(dst, edge_type, outgoing=False)

    def count(self, label: str | None = None) -> int:
        match = f"MATCH (n:{label})" if label else "MATCH (n)"
        rows = self._rows(f"{match} RETURN count(n) AS c")
        return int(rows[0]["c"]) if rows else 0

    def labels(self) -> list[str]:
        rows = self._rows("MATCH (n) UNWIND labels(n) AS l RETURN DISTINCT l AS l")
        return sorted(str(r["l"]) for r in rows)

    def edge_types(self) -> list[str]:
        rows = self._rows("MATCH ()-[r]->() RETURN DISTINCT type(r) AS t")
        return sorted(str(r["t"]) for r in rows)


def _esc(value: str) -> str:
    """Escape for a double-quoted Cypher literal.

    Double quotes, not single: the engine's PEG parser rejects backslash escaping
    inside single-quoted strings. Same convention as the KG loaders.
    """
    return str(value).replace("\\", "\\\\").replace('"', '\\"')


def _as_rows(result) -> list[dict]:
    """Normalise the several shapes a Samyama query result arrives in."""
    if result is None:
        return []
    if isinstance(result, dict):
        for key in ("rows", "data", "results", "records"):
            if key in result:
                return _as_rows(result[key])
        return [result]
    if isinstance(result, Iterable) and not isinstance(result, (str, bytes)):
        return [r if isinstance(r, dict) else {"value": r} for r in result]
    return [{"value": result}]
