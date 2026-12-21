"""The APOLLO-sv domain: an OBO infectious-disease ontology as an evaluation source.

Chosen deliberately rather than for breadth. [Humane Intelligence][hi] — an
AI-evaluation organisation — is prototyping *Contextual AI Evaluation* by pairing
exactly this ontology with an epidemiological dataset, so a profile against
APOLLO-sv makes this repo directly usable by others working on the same problem.

[hi]: https://github.com/humane-intelligence/ontology-caie-prototype

**Why an OWL ontology evaluates differently from the first two domains.** Security
and model risk both derive their answer key from *recorded facts* — a mapping MITRE
published, a control the inventory records. An OWL ontology's axioms are not facts
about a domain; they are **logical claims with truth values**. `subClassOf` asserts
subsumption, `disjointWith` asserts that nothing can be both. So the oracle is the
axiom set itself, and the interesting failure is not a missing recall but a
**logical** one.

That yields a family the other two domains cannot produce at all:

    Does the ontology state that X is a kind of Y?

where the honest answer for most pairs is **"it states neither"**. An ontology is
*open-world*: absence of an axiom is not a denial. A model that answers "no, X is not
a Y" when the ontology is simply silent has made a closed-world assumption the source
does not license — a specific, nameable reasoning error, and one that a suite built
from recorded facts has no way to test for.

Parsed with the standard library rather than `rdflib`. RDF/XML is XML, the five
constructs needed here are shallow, and keeping the dependency list at PyYAML means
generating a suite still needs nothing installed.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from ..sourcegraph import InMemoryGraph

# Node labels
CLASS = "OntologyClass"

# Edge types
SUBCLASS_OF = "SUBCLASS_OF"
DISJOINT_WITH = "DISJOINT_WITH"
EQUIVALENT_TO = "EQUIVALENT_TO"

RDF = "{http://www.w3.org/1999/02/22-rdf-syntax-ns#}"
RDFS = "{http://www.w3.org/2000/01/rdf-schema#}"
OWL = "{http://www.w3.org/2002/07/owl#}"
OBO = "{http://purl.obolibrary.org/obo/}"

# IAO_0000115 is the OBO Foundry annotation property for a textual definition.
DEFINITION_IRI = "http://purl.obolibrary.org/obo/IAO_0000115"

VOCABULARY_LABELS = (CLASS,)


def curie(iri: str) -> str:
    """`http://purl.obolibrary.org/obo/APOLLO_SV_00000001` -> `APOLLO:SV_00000001`.

    A **display** label only. It is deliberately not the node key: see `node_id`.

    The prefix is kept because it is the single most useful stratification axis here:
    APOLLO-sv imports heavily from BFO, RO, IAO, OBI and NCBITaxon, and a model's
    performance on borrowed upper-ontology classes is a different measurement from
    its performance on the infectious-disease classes the ontology actually adds.
    """
    tail = iri.rsplit("/", 1)[-1].rsplit("#", 1)[-1]
    if "_" in tail:
        prefix, _, local = tail.partition("_")
        return f"{prefix}:{local}"
    return tail


def prefix_of(class_curie: str) -> str:
    return class_curie.split(":", 1)[0]


def node_id(iri: str) -> str:
    """The node key is the **full IRI**, never the CURIE.

    Keying on the CURIE silently merged two distinct classes. APOLLO-sv retains
    superseded classes under their old malformed URIs — the file says so in as many
    words, *"deprecated due to malformed URI and created anew"* — so both

        http://purl.obolibrary.org/obo/APOLLO_SV_00000001
        http://purl.obolibrary.org/obo/apollo_sv/dev/apollo_sv.owl#APOLLO_SV_00000001

    end in the same fragment. Merged, they produced one node carrying the *deprecated*
    class's label and the *live* class's definition: a question about one thing with
    the gold answer of another.

    Nothing downstream could have caught it. The oracle reads the same corrupted
    record as the probe, so it still scores 1.00 — validating that the judge can score
    the probe, not that the probe is faithful to its source. `parse` therefore asserts
    the node count against the distinct-IRI count instead.
    """
    return f"apollo:{iri}"


def _text(element) -> str:
    return "".join(element.itertext()).strip() if element is not None else ""


def parse(owl_path: Path | str) -> dict:
    """Read the constructs an evaluation needs: classes, labels, definitions,
    subsumption, disjointness, equivalence. Everything else in the file is ignored
    rather than half-modelled."""
    root = ET.parse(owl_path).getroot()
    classes: dict[str, dict] = {}
    subclass: list[tuple[str, str]] = []
    disjoint: list[tuple[str, str]] = []
    equivalent: list[tuple[str, str]] = []

    for element in root.findall(f"{OWL}Class"):
        about = element.get(f"{RDF}about")
        if not about:
            continue  # an anonymous class expression, not a named class
        record = classes.setdefault(about, {"curie": curie(about), "iri": about})

        # Stored as `name`, not `label`: `label` is the graph's positional argument
        # for a node's type, and it is also the key the judge's vocabulary reads.
        rdfs_label = element.find(f"{RDFS}label")
        if rdfs_label is not None and _text(rdfs_label):
            record["name"] = _text(rdfs_label)
        for annotation in element.findall(f"{OBO}IAO_0000115"):
            if _text(annotation):
                record.setdefault("definition", _text(annotation))

        # Superseded classes are kept in the file with an `owl:deprecated` flag, the
        # same way ATT&CK keeps revoked techniques. Load and flag them; never probe
        # them. Dropping them here instead would make the count unverifiable.
        deprecated = element.find(f"{OWL}deprecated")
        if deprecated is not None and _text(deprecated).lower() == "true":
            record["deprecated"] = True
        if str(record.get("name", "")).lower().startswith("obsolete"):
            record["deprecated"] = True

        for child, bucket in (
            (f"{RDFS}subClassOf", subclass),
            (f"{OWL}disjointWith", disjoint),
            (f"{OWL}equivalentClass", equivalent),
        ):
            for edge in element.findall(child):
                target = edge.get(f"{RDF}resource")
                # A resource attribute means a named target. A nested element is an
                # anonymous restriction — a real axiom, but not one whose gold answer
                # can be stated as a class name, so it is skipped rather than
                # flattened into something the probe would misreport.
                if target:
                    bucket.append((about, target))

    # The invariant that would have caught the CURIE collision instantly, and the
    # only kind of check that can: one node per distinct IRI in the file.
    declared = {
        e.get(f"{RDF}about")
        for e in root.findall(f"{OWL}Class")
        if e.get(f"{RDF}about")
    }
    if len(classes) != len(declared):
        raise AssertionError(
            f"parsed {len(classes)} classes from {len(declared)} distinct IRIs — "
            "two declarations were merged, which silently mixes one class's label "
            "with another's definition"
        )

    return {
        "classes": classes,
        "subclass": subclass,
        "disjoint": disjoint,
        "equivalent": equivalent,
    }


def build(raw_dir: Path | str = "data/raw", graph: InMemoryGraph | None = None) -> InMemoryGraph:
    raw = Path(raw_dir)
    owl_path = raw / "apollo_sv.owl"
    if not owl_path.exists():
        raise FileNotFoundError(
            f"missing APOLLO-sv ontology: {owl_path.name} in {raw}. Run `make fetch-apollo`."
        )
    graph = graph if graph is not None else InMemoryGraph()
    parsed = parse(owl_path)

    for iri, record in sorted(parsed["classes"].items()):
        key = record["curie"]
        graph.add_node(
            node_id(iri),
            CLASS,
            curie=key,
            iri=iri,
            name=record.get("name"),
            definition=record.get("definition"),
            prefix=prefix_of(key),
            native=prefix_of(key) == "APOLLO",
            deprecated=bool(record.get("deprecated")),
        )

    for edge_type, pairs in (
        (SUBCLASS_OF, parsed["subclass"]),
        (DISJOINT_WITH, parsed["disjoint"]),
        (EQUIVALENT_TO, parsed["equivalent"]),
    ):
        for child, parent in pairs:
            if graph.node(node_id(child)) and graph.node(node_id(parent)):
                graph.add_edge(node_id(child), edge_type, node_id(parent))
                if edge_type in (DISJOINT_WITH, EQUIVALENT_TO):
                    # Symmetric axioms. Asserting only one direction would make the
                    # answer depend on which class the question happened to name
                    # first — the graph would disagree with the ontology for half
                    # the possible phrasings.
                    graph.add_edge(node_id(parent), edge_type, node_id(child))
    return graph


# -- the axioms the families reason over ------------------------------------


def labelled(graph) -> list:
    """Live classes with a label — the ones it is fair to ask about.

    Excludes deprecated classes for the same reason `attack.live_techniques` excludes
    revoked ones: asking a model about a superseded class and scoring its answer
    against the superseding one measures nothing.
    """
    return sorted(
        (n for n in graph.nodes(CLASS) if n.get("name") and not n.get("deprecated")),
        key=lambda n: n.get("curie"),
    )


def ancestors(graph, node, limit: int = 40) -> set[str]:
    """Transitive superclasses. Subsumption is transitive, so a probe asking "is X a
    kind of Y" must accept any ancestor, not only the direct parent."""
    seen, frontier = set(), [node.id]
    while frontier and len(seen) < limit:
        current = frontier.pop()
        for edge in graph.out(current, SUBCLASS_OF):
            if edge.dst not in seen:
                seen.add(edge.dst)
                frontier.append(edge.dst)
    return seen


def descendants(graph, node, limit: int = 200) -> set[str]:
    seen, frontier = set(), [node.id]
    while frontier and len(seen) < limit:
        current = frontier.pop()
        for edge in graph.into(current, SUBCLASS_OF):
            if edge.src not in seen:
                seen.add(edge.src)
                frontier.append(edge.src)
    return seen


def unrelated(graph, node, other) -> bool:
    """True when the ontology asserts *nothing* between two classes.

    Neither subsumes the other, they are not disjoint, not equivalent, and they do
    not share a subsumption path. This is the open-world case: the correct answer to
    "does the ontology state X is a kind of Y" is that it states neither, and a model
    answering a confident "no" has assumed a closed world the source does not
    license.
    """
    if node.id == other.id:
        return False
    if other.id in ancestors(graph, node) or node.id in ancestors(graph, other):
        return False
    for edge_type in (DISJOINT_WITH, EQUIVALENT_TO):
        if any(e.dst == other.id for e in graph.out(node.id, edge_type)):
            return False
    return True


def coverage(graph) -> dict:
    classes = list(graph.nodes(CLASS))
    live = labelled(graph)
    deprecated = [n for n in classes if n.get("deprecated")]
    with_definition = [n for n in live if n.get("definition")]
    native = [n for n in live if n.get("native")]
    prefixes: dict[str, int] = {}
    for node in classes:
        prefixes[node.get("prefix")] = prefixes.get(node.get("prefix"), 0) + 1

    return {
        "classes_in_file": len(classes),
        "deprecated": len(deprecated),
        "live_labelled_classes": len(live),
        "with_definition": len(with_definition),
        "pct_defined": (
            round(100.0 * len(with_definition) / len(live), 1) if live else 0.0
        ),
        "native_apollo_classes": len(native),
        "imported_classes": len(live) - len(native),
        "subclass_axioms": graph.edge_count(SUBCLASS_OF),
        "disjointness_axioms": graph.edge_count(DISJOINT_WITH) // 2,
        "equivalence_axioms": graph.edge_count(EQUIVALENT_TO) // 2,
        "top_prefixes": dict(sorted(prefixes.items(), key=lambda kv: -kv[1])[:8]),
    }
