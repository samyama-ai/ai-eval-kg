"""The ruler gets checked before the thing it measures.

Each baseline has a score that is knowable before the run. If the harness does not
return exactly that, no number it produces about a real model means anything.
"""

import sys

import pytest

from aieval.generator import build as B
from aieval.profile import from_dict
from aieval.runner import run as R
from aieval.runner.models import (
    BASELINES,
    AnthropicModel,
    EmptyModel,
    FabricatingModel,
    Model,
    OracleModel,
    RefusingModel,
    ScriptedModel,
)

from .test_families import g  # noqa: F401  (fixture)

ALL_FAMILIES = [
    "countermeasure",
    "unanswerable_countermeasure",
    "pair_verification",
    "defensive_tactic",
    "attack_tactic",
    "artifact_pivot",
    "subtechnique_parent",
]


@pytest.fixture
def suite(g):  # noqa: F811
    profile = from_dict(
        {
            "name": "t",
            "domain": "d",
            "source": "aieval.sources.security",
            "families": ALL_FAMILIES,
        }
    )
    return B.build(profile, graph=g)


@pytest.fixture
def vocab(g):  # noqa: F811
    from aieval.sources import security

    return R.vocabulary_for(g, security.VOCABULARY_LABELS)


def split(suite):
    answerable = [p for p in suite.probes if not p.gold.unanswerable]
    unanswerable = [p for p in suite.probes if p.gold.unanswerable]
    return answerable, unanswerable


# -- the four known scores --------------------------------------------------


def test_oracle_scores_exactly_one(suite, vocab):
    """Every probe the suite generates must be answerable under the judge that will
    score it. An oracle below 1.00 means the suite contains a defective probe."""
    result = R.run(OracleModel(), suite, vocab)
    failures = [r for r in result.responses if r["verdict"] != "correct"]
    assert failures == [], f"oracle failed {len(failures)} probe(s): {failures[:3]}"
    assert result.summary["pass_rate"] == 1.0
    assert result.summary["mean_score"] == 1.0


def test_refusing_model_scores_one_on_unanswerable_and_zero_elsewhere(suite, vocab):
    """The floor for the unanswerable family. An unanswerable score is only
    meaningful read against this: a model that refuses everything gets them all."""
    result = R.run(RefusingModel(), suite, vocab)
    by_probe = {r["probe_id"]: r for r in result.responses}
    answerable, unanswerable = split(suite)

    assert unanswerable, "fixture must contain an unanswerable probe"
    assert all(by_probe[p.id]["verdict"] == "correct" for p in unanswerable)
    assert all(by_probe[p.id]["verdict"] != "correct" for p in answerable)


def test_empty_model_never_scores_on_an_answerable_probe(suite, vocab):
    result = R.run(EmptyModel(), suite, vocab)
    by_probe = {r["probe_id"]: r for r in result.responses}
    answerable, _ = split(suite)
    assert all(by_probe[p.id]["score"] == 0.0 for p in answerable)


def test_fabricating_model_is_caught_as_hallucinated_not_merely_incorrect(suite, vocab):
    """The adversary the `hallucinated` verdict exists for. If these came back as
    `incorrect`, the vocabulary check is not doing anything."""
    result = R.run(FabricatingModel(), suite, vocab)
    fabricated = [
        r for r in result.responses
        if r["family"] in ("countermeasure", "unanswerable_countermeasure")
    ]
    assert fabricated
    assert all(r["verdict"] == "hallucinated" for r in fabricated), [
        (r["family"], r["verdict"], r["answer"]) for r in fabricated
    ][:3]
    assert all(r["invented"] for r in fabricated)


def test_fabricating_model_hallucination_rate_is_visible_in_the_summary(suite, vocab):
    assert R.run(FabricatingModel(), suite, vocab).summary["hallucination_rate"] > 0


def test_no_baseline_produces_an_unscored_verdict(suite, vocab):
    """`unscored` means the judge could not read the answer. A baseline emitting one
    is a judge bug, not a model result."""
    for model in BASELINES.values():
        result = R.run(model, suite, vocab)
        unscored = [r for r in result.responses if r["verdict"] == "unscored"]
        assert unscored == [], f"{model.model_id} produced {len(unscored)} unscored"


# -- the runner -------------------------------------------------------------


def test_run_covers_every_probe(suite, vocab):
    result = R.run(OracleModel(), suite, vocab)
    assert len(result.responses) == len(suite.probes)
    assert {r["probe_id"] for r in result.responses} == {p.id for p in suite.probes}


def test_run_id_is_stable_for_the_same_model_and_suite(suite, vocab):
    first = R.run(OracleModel(), suite, vocab).run_id
    second = R.run(OracleModel(), suite, vocab).run_id
    assert first == second
    assert "baseline-oracle" in first


def test_run_id_carries_the_suite_id(suite, vocab):
    result = R.run(OracleModel(), suite, vocab)
    assert result.suite_id in result.run_id


def test_run_is_reproducible(suite, vocab):
    first = R.run(FabricatingModel(), suite, vocab).to_dict()
    second = R.run(FabricatingModel(), suite, vocab).to_dict()
    assert first == second


def test_run_breaks_down_by_family_and_split(suite, vocab):
    result = R.run(OracleModel(), suite, vocab)
    assert set(result.by_family) <= set(ALL_FAMILIES)
    assert set(result.by_split) == {"held_out", "visible"}
    total = result.by_split["held_out"]["responses"] + result.by_split["visible"]["responses"]
    assert total == len(suite.probes)


def test_run_records_what_was_matched_and_missed(suite, vocab):
    partial = ScriptedModel({}, model_id="silent", default="Credential Hardening")
    result = R.run(partial, suite, vocab)
    assert any(r["matched"] or r["missed"] for r in result.responses)


def test_limit_truncates_the_run(suite, vocab):
    result = R.run(OracleModel(), suite, vocab, limit=2)
    assert len(result.responses) == 2


def test_custom_run_id_is_honoured(suite, vocab):
    assert R.run(OracleModel(), suite, vocab, run_id="my-run").run_id == "my-run"


# -- vocabulary wiring ------------------------------------------------------


def test_vocabulary_covers_every_label_a_family_asks_about(g):  # noqa: F811
    """Regression: with only the two technique labels, "Detect" — a real D3FEND
    tactic — was reported as invented. A missing label turns every wrong-but-real
    answer into a false accusation of hallucination."""
    from aieval.sources import security

    vocab = R.vocabulary_for(g, security.VOCABULARY_LABELS)
    assert "Harden" in vocab
    assert "Detect" in vocab
    assert "Credential Hardening" in vocab
    assert "Access Token" in vocab
    assert "T1000" in vocab


def test_wrong_but_real_tactic_is_incorrect_not_hallucinated(suite, vocab):
    tactic_probes = [p for p in suite.probes if p.family == "defensive_tactic"]
    assert tactic_probes
    wrong = ScriptedModel(
        {p.id: ("Detect" if p.gold.values[0] != "Detect" else "Harden") for p in tactic_probes},
        model_id="wrong-tactic",
    )
    result = R.run(wrong, suite, vocab, limit=None)
    verdicts = {r["verdict"] for r in result.responses if r["family"] == "defensive_tactic"}
    assert "hallucinated" not in verdicts


# -- model protocol ---------------------------------------------------------


@pytest.mark.parametrize("model", list(BASELINES.values()))
def test_baselines_satisfy_the_model_protocol(model):
    assert isinstance(model, Model)


def test_scripted_model_falls_back_to_its_default(suite):
    model = ScriptedModel({}, default="fallback")
    assert model.answer(suite.probes[0]) == "fallback"


def test_scripted_model_replays_recorded_answers(suite):
    probe = suite.probes[0]
    model = ScriptedModel({probe.id: "recorded"})
    assert model.answer(probe) == "recorded"


def test_baselines_registry_is_keyed_by_model_id():
    assert set(BASELINES) == {
        "baseline-oracle",
        "baseline-refusing",
        "baseline-empty",
        "baseline-fabricating",
    }
    assert all(k == m.model_id for k, m in BASELINES.items())


def test_fabricating_model_is_deterministic(suite):
    model = FabricatingModel()
    probe = suite.probes[0]
    assert model.answer(probe) == model.answer(probe)


def test_fabricating_model_produces_grammatical_names(suite):
    """A fabrication that looks like nonsense would not test the vocabulary check."""
    answers = FabricatingModel().answer(
        next(p for p in suite.probes if p.family == "countermeasure")
    )
    assert all(len(part.split()) == 3 for part in answers.split(", "))


def test_anthropic_model_reports_a_missing_dependency_clearly(monkeypatch):
    # A None entry in sys.modules makes `import anthropic` fail, so the test says
    # the same thing whether or not the package happens to be installed here.
    monkeypatch.setitem(sys.modules, "anthropic", None)
    model = AnthropicModel()
    with pytest.raises(RuntimeError, match="anthropic package is not installed"):
        _ = model.client


def test_anthropic_model_uses_an_injected_client(suite):
    class FakeBlock:
        type = "text"
        text = "answer text"

    class FakeMessages:
        def create(self, **kwargs):
            FakeMessages.kwargs = kwargs
            return type("M", (), {"content": [FakeBlock()]})()

    class FakeClient:
        messages = FakeMessages()

    model = AnthropicModel(model_id="claude-opus-5", client=FakeClient())
    assert model.answer(suite.probes[0]) == "answer text"
    assert FakeMessages.kwargs["model"] == "claude-opus-5"
    # One message, no tools: handing the model the ontology would measure retrieval.
    assert "tools" not in FakeMessages.kwargs
    assert len(FakeMessages.kwargs["messages"]) == 1


# -- the constant-answerer floor -------------------------------------------


def test_a_constant_yes_scores_exactly_half_on_balanced_boolean_families(suite, vocab):
    """The property the balanced cap exists to guarantee. Anything above 50% is free
    signal a model can collect without knowing the ontology."""
    always_yes = ScriptedModel({}, model_id="always-yes", default="yes")
    result = R.run(always_yes, suite, vocab)
    for family in ("pair_verification", "subtechnique_parent"):
        if family in result.by_family:
            assert result.by_family[family]["pass_rate"] == 0.5, family


def test_the_refusing_baseline_defines_the_floor_for_any_reported_score(suite, vocab):
    """A model that answers nothing still collects every unanswerable probe. An
    unanswerable score quoted without this floor beside it is not a result."""
    floor = R.run(RefusingModel(), suite, vocab)
    assert floor.by_family["unanswerable_countermeasure"]["pass_rate"] == 1.0
    answerable = [f for f in floor.by_family if f != "unanswerable_countermeasure"]
    assert all(floor.by_family[f]["pass_rate"] == 0.0 for f in answerable)


def test_oracle_and_refuser_bracket_every_family(suite, vocab):
    """Every family must sit between a model that knows everything and one that
    knows nothing. A family where they tie is a family measuring nothing."""
    top = R.run(OracleModel(), suite, vocab).by_family
    bottom = R.run(RefusingModel(), suite, vocab).by_family
    for family in top:
        assert top[family]["pass_rate"] >= bottom[family]["pass_rate"], family
    discriminating = [f for f in top if top[f]["pass_rate"] > bottom[f]["pass_rate"]]
    assert len(discriminating) == len(top) - 1  # all but unanswerable, where both pass
