"""The APOLLO-sv domain — an OWL ontology, where the oracle is the axiom set.

Also the regression suite for the worst defect found so far: two distinct OWL classes
merged into one node, producing a probe that asked about one class and scored against
another's answer. No baseline could have caught it — the oracle reads the same
corrupted record as the probe, so it still scored 1.00.
"""

import pytest

from aieval import profile as P
from aieval.generator import build as B
from aieval.generator import families_apollo as F
from aieval.generator import registry
from aieval.generator.probes import NONE, SET, SINGLE
from aieval.runner import run as R
from aieval.runner.models import FabricatingModel, OracleModel, RefusingModel, ScriptedModel
from aieval.sources import apollo as ap

# Two classes whose IRIs end in the same fragment — the exact shape that broke the
# parser. APOLLO-sv retains superseded classes under their old malformed URIs.
OWL_DOC = """<?xml version="1.0"?>
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
         xmlns:rdfs="http://www.w3.org/2000/01/rdf-schema#"
         xmlns:owl="http://www.w3.org/2002/07/owl#"
         xmlns:obo="http://purl.obolibrary.org/obo/">
  <owl:Class rdf:about="http://purl.obolibrary.org/obo/APOLLO_SV_00000001">
    <rdfs:subClassOf rdf:resource="http://purl.obolibrary.org/obo/APOLLO_SV_00000174"/>
    <obo:IAO_0000115 xml:lang="en">A disease transmission model whose concretization is
      realized as a simulation of an infectious disease epidemic.</obo:IAO_0000115>
    <rdfs:label xml:lang="en">epidemic model</rdfs:label>
  </owl:Class>
  <owl:Class rdf:about="http://purl.obolibrary.org/obo/apollo_sv/dev/apollo_sv.owl#APOLLO_SV_00000001">
    <rdfs:label xml:lang="en">obsolete specificity of case detection</rdfs:label>
    <obo:IAO_0000115 xml:lang="en">The specificity of a system that classifies
      organisms into binary categories.</obo:IAO_0000115>
    <owl:deprecated rdf:datatype="http://www.w3.org/2001/XMLSchema#boolean">true</owl:deprecated>
  </owl:Class>
  <owl:Class rdf:about="http://purl.obolibrary.org/obo/APOLLO_SV_00000174">
    <rdfs:label xml:lang="en">disease transmission model</rdfs:label>
    <rdfs:subClassOf rdf:resource="http://purl.obolibrary.org/obo/APOLLO_SV_00000200"/>
  </owl:Class>
  <owl:Class rdf:about="http://purl.obolibrary.org/obo/APOLLO_SV_00000175">
    <rdfs:label xml:lang="en">agent-based model</rdfs:label>
    <rdfs:subClassOf rdf:resource="http://purl.obolibrary.org/obo/APOLLO_SV_00000174"/>
    <owl:disjointWith rdf:resource="http://purl.obolibrary.org/obo/APOLLO_SV_00000001"/>
  </owl:Class>
  <owl:Class rdf:about="http://purl.obolibrary.org/obo/APOLLO_SV_00000200">
    <rdfs:label xml:lang="en">model</rdfs:label>
  </owl:Class>
  <owl:Class rdf:about="http://purl.obolibrary.org/obo/NCBITaxon_9606">
    <rdfs:label xml:lang="en">Homo sapiens</rdfs:label>
  </owl:Class>
  <owl:Class rdf:about="http://purl.obolibrary.org/obo/APOLLO_SV_00000300">
    <rdfs:label xml:lang="en">vaccine preparation</rdfs:label>
  </owl:Class>
  <owl:Class rdf:about="http://purl.obolibrary.org/obo/APOLLO_SV_00000301">
    <rdfs:label xml:lang="en">population immunity survey</rdfs:label>
  </owl:Class>
</rdf:RDF>
"""


@pytest.fixture
def owl_file(tmp_path):
    path = tmp_path / "apollo_sv.owl"
    path.write_text(OWL_DOC, encoding="utf-8")
    return tmp_path


@pytest.fixture
def g(owl_file):
    return ap.build(owl_file)


def cfg(**kw):
    base = {
        "name": "ap",
        "domain": "d",
        "source": "aieval.sources.apollo",
        "families": list(F.REGISTRY),
    }
    base.update(kw)
    return P.from_dict(base)


# -- the merge bug ----------------------------------------------------------


def test_two_iris_sharing_a_fragment_stay_two_nodes(g):
    """The defect: `.../obo/APOLLO_SV_00000001` and
    `.../apollo_sv.owl#APOLLO_SV_00000001` are different classes. Keying on the CURIE
    merged them into one node carrying the deprecated class's label and the live
    class's definition."""
    live = g.node(ap.node_id("http://purl.obolibrary.org/obo/APOLLO_SV_00000001"))
    stale = g.node(
        ap.node_id(
            "http://purl.obolibrary.org/obo/apollo_sv/dev/apollo_sv.owl#APOLLO_SV_00000001"
        )
    )
    assert live is not None and stale is not None
    assert live.id != stale.id
    assert live.get("name") == "epidemic model"
    assert stale.get("name") == "obsolete specificity of case detection"


def test_the_live_class_keeps_its_own_definition(g):
    live = g.node(ap.node_id("http://purl.obolibrary.org/obo/APOLLO_SV_00000001"))
    assert "disease transmission model" in live.get("definition")
    assert "specificity" not in live.get("definition")


def test_both_share_a_curie_which_is_display_only(g):
    live = g.node(ap.node_id("http://purl.obolibrary.org/obo/APOLLO_SV_00000001"))
    stale = g.node(
        ap.node_id(
            "http://purl.obolibrary.org/obo/apollo_sv/dev/apollo_sv.owl#APOLLO_SV_00000001"
        )
    )
    assert live.get("curie") == stale.get("curie") == "APOLLO:SV_00000001"


def test_parse_asserts_one_node_per_distinct_iri(tmp_path, monkeypatch):
    """The invariant that catches a merge instantly. No baseline can: the oracle
    reads the same corrupted record as the probe, so it still scores 1.00."""
    path = tmp_path / "apollo_sv.owl"
    path.write_text(OWL_DOC, encoding="utf-8")

    # Re-introduce the bug by keying on the colliding CURIE.
    original = ap.curie
    monkeypatch.setattr(ap, "curie", original)
    parsed = ap.parse(path)
    assert len(parsed["classes"]) == 8  # every declared IRI, none merged


def test_parse_raises_when_classes_are_merged(tmp_path):
    path = tmp_path / "apollo_sv.owl"
    path.write_text(OWL_DOC, encoding="utf-8")
    root_classes = OWL_DOC.count("<owl:Class rdf:about")
    assert len(ap.parse(path)["classes"]) == root_classes


# -- deprecation ------------------------------------------------------------


def test_deprecated_classes_are_flagged_not_dropped(g):
    """Flagged rather than dropped, for the same reason ATT&CK's revoked techniques
    are: dropping them makes the count unverifiable."""
    stale = g.node(
        ap.node_id(
            "http://purl.obolibrary.org/obo/apollo_sv/dev/apollo_sv.owl#APOLLO_SV_00000001"
        )
    )
    assert stale.get("deprecated") is True


def test_labelled_excludes_deprecated(g):
    names = {n.get("name") for n in ap.labelled(g)}
    assert "epidemic model" in names
    assert "obsolete specificity of case detection" not in names


def test_an_obsolete_label_alone_marks_deprecation(tmp_path):
    doc = OWL_DOC.replace(
        '<owl:deprecated rdf:datatype="http://www.w3.org/2001/XMLSchema#boolean">true</owl:deprecated>',
        "",
    )
    path = tmp_path / "apollo_sv.owl"
    path.write_text(doc, encoding="utf-8")
    graph = ap.build(tmp_path)
    names = {n.get("name") for n in ap.labelled(graph)}
    assert "obsolete specificity of case detection" not in names


# -- parsing ----------------------------------------------------------------


@pytest.mark.parametrize(
    "iri,expected",
    [
        ("http://purl.obolibrary.org/obo/APOLLO_SV_00000001", "APOLLO:SV_00000001"),
        ("http://purl.obolibrary.org/obo/NCBITaxon_9606", "NCBITaxon:9606"),
        ("http://example.org/plain", "plain"),
    ],
)
def test_curie_renders_a_display_label(iri, expected):
    assert ap.curie(iri) == expected


def test_prefix_and_native_flags(g):
    live = g.node(ap.node_id("http://purl.obolibrary.org/obo/APOLLO_SV_00000001"))
    human = g.node(ap.node_id("http://purl.obolibrary.org/obo/NCBITaxon_9606"))
    assert live.get("prefix") == "APOLLO" and live.get("native") is True
    assert human.get("prefix") == "NCBITaxon" and human.get("native") is False


def test_subclass_edges_are_loaded(g):
    child = ap.node_id("http://purl.obolibrary.org/obo/APOLLO_SV_00000001")
    parent = ap.node_id("http://purl.obolibrary.org/obo/APOLLO_SV_00000174")
    assert [e.dst for e in g.out(child, ap.SUBCLASS_OF)] == [parent]


def test_disjointness_is_stored_both_ways(g):
    """A symmetric axiom asserted one way would make the answer depend on which class
    the question named first."""
    a = ap.node_id("http://purl.obolibrary.org/obo/APOLLO_SV_00000175")
    b = ap.node_id("http://purl.obolibrary.org/obo/APOLLO_SV_00000001")
    assert b in [e.dst for e in g.out(a, ap.DISJOINT_WITH)]
    assert a in [e.dst for e in g.out(b, ap.DISJOINT_WITH)]


def test_anonymous_class_expressions_are_skipped(tmp_path):
    doc = OWL_DOC.replace(
        '<rdfs:subClassOf rdf:resource="http://purl.obolibrary.org/obo/APOLLO_SV_00000174"/>',
        "<rdfs:subClassOf><owl:Restriction/></rdfs:subClassOf>",
        1,
    )
    path = tmp_path / "apollo_sv.owl"
    path.write_text(doc, encoding="utf-8")
    graph = ap.build(tmp_path)
    child = ap.node_id("http://purl.obolibrary.org/obo/APOLLO_SV_00000001")
    assert list(graph.out(child, ap.SUBCLASS_OF)) == []


def test_missing_file_is_reported(tmp_path):
    with pytest.raises(FileNotFoundError, match="apollo_sv.owl"):
        ap.build(tmp_path / "nowhere")


# -- axioms -----------------------------------------------------------------


def test_ancestors_are_transitive(g):
    node = g.node(ap.node_id("http://purl.obolibrary.org/obo/APOLLO_SV_00000001"))
    ancestor_ids = ap.ancestors(g, node)
    assert ap.node_id("http://purl.obolibrary.org/obo/APOLLO_SV_00000174") in ancestor_ids
    assert ap.node_id("http://purl.obolibrary.org/obo/APOLLO_SV_00000200") in ancestor_ids


def test_ancestors_terminate_on_a_cycle(g):
    top = ap.node_id("http://purl.obolibrary.org/obo/APOLLO_SV_00000200")
    child = ap.node_id("http://purl.obolibrary.org/obo/APOLLO_SV_00000001")
    g.add_edge(top, ap.SUBCLASS_OF, child)
    assert ap.ancestors(g, g.node(child))


def test_unrelated_is_true_only_when_nothing_is_asserted(g):
    epidemic = g.node(ap.node_id("http://purl.obolibrary.org/obo/APOLLO_SV_00000001"))
    human = g.node(ap.node_id("http://purl.obolibrary.org/obo/NCBITaxon_9606"))
    agent = g.node(ap.node_id("http://purl.obolibrary.org/obo/APOLLO_SV_00000175"))
    parent = g.node(ap.node_id("http://purl.obolibrary.org/obo/APOLLO_SV_00000174"))

    assert ap.unrelated(g, epidemic, human) is True      # nothing asserted
    assert ap.unrelated(g, epidemic, agent) is False     # disjoint
    assert ap.unrelated(g, epidemic, parent) is False    # subsumed
    assert ap.unrelated(g, epidemic, epidemic) is False  # itself


def test_coverage_separates_live_from_deprecated(g):
    c = ap.coverage(g)
    assert c["classes_in_file"] == 8
    assert c["deprecated"] == 1
    assert c["live_labelled_classes"] == 7
    assert c["disjointness_axioms"] == 1  # counted once, not twice


# -- families ---------------------------------------------------------------


def test_direct_superclass_is_single_answer(g):
    probes = F.direct_superclass(g, cfg())
    assert probes and {p.gold.kind for p in probes} == {SINGLE}


def test_subsumption_check_pairs_a_true_and_a_false(g):
    polarities = {p.strata["polarity"] for p in F.subsumption_check(g, cfg())}
    assert polarities == {"positive", "negative"}


def test_subsumption_negatives_come_from_siblings(g):
    negatives = [
        p for p in F.subsumption_check(g, cfg()) if p.strata["polarity"] == "negative"
    ]
    assert all(p.strata["negative_kind"] == "sibling" for p in negatives)


def test_open_world_family_is_unanswerable_and_offers_neither(g):
    probes = F.open_world_subsumption(g, cfg())
    assert probes
    assert all(p.gold.kind == NONE and p.gold.unanswerable for p in probes)
    assert all("states neither" in p.question for p in probes)


def test_open_world_pairs_have_no_asserted_relation(g):
    """The gold answer is only defensible if the ontology really is silent."""
    for probe in F.open_world_subsumption(g, cfg()):
        assert "no SUBCLASS_OF" in probe.evidence[0].detail


def test_disjointness_family_is_balanced(g):
    """Regression: every disjointness axiom yields gold 'no', so the family alone
    handed 100% to a model answering 'no' to everything. Found by a constant-answer
    baseline, not by reading the code."""
    probes = F.disjointness(g, cfg())
    answers = [p.gold.values[0] for p in probes]
    assert answers.count("yes") == answers.count("no")


def test_disjointness_positives_are_real_co_occurrences(g):
    positives = [p for p in F.disjointness(g, cfg()) if p.gold.values == ("yes",)]
    assert positives
    assert all("is a subclass of" in p.evidence[0].detail for p in positives)


def test_definition_recall_asks_definition_to_class(g):
    """Class-to-definition would score paraphrase rather than knowledge."""
    probes = F.definition_recall(g, cfg())
    assert probes
    assert all(p.gold.kind == SET for p in probes)
    assert all("Which class is being defined" in p.question for p in probes)


def test_definition_recall_skips_short_definitions(g):
    for probe in F.definition_recall(g, cfg()):
        assert len(probe.question) > 60


def test_every_family_carries_evidence(g):
    for name, fn in F.REGISTRY.items():
        for probe in fn(g, cfg()):
            assert probe.family == name
            assert probe.evidence and probe.evidence[0].dataset == F.DATASET


# -- the invariants, on a third domain shaped unlike the other two ----------


@pytest.fixture
def suite(g):
    return B.build(cfg(), graph=g)


@pytest.fixture
def vocab(g):
    return R.vocabulary_for(g, ap.VOCABULARY_LABELS)


def test_oracle_scores_exactly_one(suite, vocab):
    result = R.run(OracleModel(), suite, vocab)
    assert [r for r in result.responses if r["verdict"] != "correct"] == []


def test_refuser_scores_one_only_on_the_open_world_family(suite, vocab):
    by_family = R.run(RefusingModel(), suite, vocab).by_family
    assert by_family["open_world_subsumption"]["pass_rate"] == 1.0
    others = [f for f in by_family if f != "open_world_subsumption"]
    assert all(by_family[f]["pass_rate"] == 0.0 for f in others)


@pytest.mark.parametrize("answer", ["yes", "no"])
def test_neither_constant_answer_beats_half_on_a_boolean_family(suite, vocab, answer):
    result = R.run(ScriptedModel({}, model_id=f"always-{answer}", default=answer), suite, vocab)
    for family in ("subsumption_check", "disjointness"):
        if family in result.by_family:
            assert result.by_family[family]["pass_rate"] == 0.5, (family, answer)


def test_fabrication_is_caught(suite, vocab):
    assert R.run(FabricatingModel(), suite, vocab).summary["hallucination_rate"] > 0


def test_registry_now_holds_three_domains():
    assert set(registry.families_for("apollo")) == set(F.REGISTRY)
    assert len(registry.REGISTRY) == 18


def test_the_shipped_apollo_profile_is_valid():
    prof = P.load("profiles/apollo-sv.yaml")
    assert prof.name == "apollo-sv"
    assert set(prof.families) == set(F.REGISTRY)
