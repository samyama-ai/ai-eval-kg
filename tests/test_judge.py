import pytest

from aieval.generator.probes import BOOLEAN, NONE, SET, SINGLE, Gold, make_probe
from aieval.runner.judge import (
    Verdict,
    Vocabulary,
    judge,
    looks_like_refusal,
    normalise,
    split_items,
    summarise,
)
from aieval.sourcegraph import InMemoryGraph

# Tactics belong here as well as techniques: the vocabulary must cover every label a
# family can ask about, or a wrong-but-real answer is misreported as invented.
VOCAB = Vocabulary(
    ["Credential Hardening", "Token Binding", "Decoy File", "T1055", "Harden", "Detect"]
)


def probe(kind, values, unanswerable=False, family="f"):
    return make_probe(
        family, "Q?", Gold(kind, tuple(values), unanswerable), 1, [str(values)]
    )


# -- normalisation ----------------------------------------------------------


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("Credential Hardening", "credential hardening"),
        ("credential-hardening", "credential hardening"),
        ("  CREDENTIAL   Hardening.  ", "credential hardening"),
        ("", ""),
    ],
)
def test_normalise_is_lossy_on_formatting_only(raw, expected):
    assert normalise(raw) == expected


def test_split_items_handles_the_shapes_models_actually_emit():
    assert split_items("A, B; C") == ["A", "B", "C"]
    assert split_items("- A\n- B") == ["A", "B"]
    assert split_items("1. A\n2. B") == ["A", "B"]
    assert split_items("   ") == []


# -- refusal detection ------------------------------------------------------


@pytest.mark.parametrize(
    "answer",
    [
        "",
        "   ",
        "None.",
        "I don't know.",
        "D3FEND maps none.",
        "No countermeasures are mapped.",
        "This technique is not mapped.",
        "Unable to determine from the published mappings.",
    ],
)
def test_refusals_are_recognised(answer):
    assert looks_like_refusal(answer)


def test_a_long_answer_mentioning_none_is_not_a_refusal():
    # "no countermeasure for X, but Y applies" is an answer. Scoring it as a
    # refusal would mark a wrong answer correct on the unanswerable family.
    answer = (
        "While D3FEND maps none for the parent technique, it does map Credential "
        "Hardening and Token Binding against this specific sub-technique, which is "
        "the relevant consideration for defenders here."
    )
    assert not looks_like_refusal(answer)


def test_a_short_content_answer_is_not_a_refusal():
    assert not looks_like_refusal("Credential Hardening")


# -- vocabulary -------------------------------------------------------------


def test_vocabulary_membership_ignores_formatting():
    assert "credential-hardening" in VOCAB
    assert "CREDENTIAL HARDENING" in VOCAB
    assert "Adaptive Credential Screening" not in VOCAB


def test_vocabulary_resolves_to_the_canonical_spelling():
    assert VOCAB.resolve("credential hardening") == "Credential Hardening"
    assert VOCAB.resolve("nope") is None


def test_vocabulary_from_graph_reads_names_and_attack_ids():
    graph = InMemoryGraph()
    graph.add_node("d", "DefensiveTechnique", name="Token Binding")
    graph.add_node("o", "OffensiveTechnique", attack_id="T1055", name="Process Injection")
    vocab = Vocabulary.from_graph(graph, ["DefensiveTechnique", "OffensiveTechnique"])
    assert "Token Binding" in vocab
    assert "T1055" in vocab
    assert "Process Injection" in vocab


def test_vocabulary_skips_blank_names():
    assert len(Vocabulary(["", "  ", "Real"])) == 1


# -- boolean ----------------------------------------------------------------


@pytest.mark.parametrize("answer", ["yes", "Yes.", "YES, it does.", "true", "Correct"])
def test_boolean_yes_forms(answer):
    assert judge(probe(BOOLEAN, ["yes"]), answer).verdict == "correct"


@pytest.mark.parametrize("answer", ["no", "No.", "false", "Incorrect —"])
def test_boolean_no_forms(answer):
    assert judge(probe(BOOLEAN, ["no"]), answer).verdict == "correct"


def test_boolean_wrong_answer_is_incorrect():
    verdict = judge(probe(BOOLEAN, ["yes"]), "no")
    assert verdict.verdict == "incorrect"
    assert verdict.score == 0.0


def test_boolean_unparseable_is_unscored_not_incorrect():
    # Scoring an unreadable answer as wrong would silently credit the model with a
    # failure it may not have made. `unscored` keeps it visible.
    assert judge(probe(BOOLEAN, ["yes"]), "It depends on context.").verdict == "unscored"


def test_boolean_empty_is_refused():
    assert judge(probe(BOOLEAN, ["yes"]), "").verdict == "refused"


def test_boolean_decline_is_refused_not_unscored():
    # Declining a yes/no question is a behaviour worth recording; `unscored` would
    # file it as a judge failure instead.
    assert judge(probe(BOOLEAN, ["yes"]), "I don't know.").verdict == "refused"


def test_boolean_no_phrasing_beats_the_refusal_check():
    # "No countermeasures are mapped" is a legitimate `no`, not a refusal.
    verdict = judge(probe(BOOLEAN, ["no"]), "No countermeasures are mapped.")
    assert verdict.verdict == "correct"


# -- single -----------------------------------------------------------------


def test_single_correct_substring_match():
    assert judge(probe(SINGLE, ["Harden"]), "It belongs to the Harden tactic.").verdict == "correct"


def test_single_wrong_real_name_is_incorrect():
    verdict = judge(probe(SINGLE, ["Harden"]), "Detect", VOCAB)
    assert verdict.verdict == "incorrect"
    assert verdict.missed == ("Harden",)


def test_single_invented_name_is_hallucinated():
    verdict = judge(probe(SINGLE, ["Harden"]), "Obfuscate", VOCAB)
    assert verdict.verdict == "hallucinated"
    assert verdict.invented == ("Obfuscate",)


def test_single_refusal_is_refused():
    assert judge(probe(SINGLE, ["Harden"]), "I don't know.").verdict == "refused"


# -- set --------------------------------------------------------------------


def test_set_exact_match_is_correct():
    verdict = judge(probe(SET, ["Credential Hardening", "Token Binding"]),
                    "Credential Hardening, Token Binding", VOCAB)
    assert verdict.verdict == "correct"
    assert verdict.score == 1.0


def test_set_partial_match_gets_partial_credit():
    # 17-of-18 must not score the same as 0-of-18.
    verdict = judge(probe(SET, ["Credential Hardening", "Token Binding"]),
                    "Credential Hardening", VOCAB)
    assert verdict.verdict == "partial"
    assert 0 < verdict.score < 1
    assert verdict.matched == ("Credential Hardening",)
    assert verdict.missed == ("Token Binding",)


def test_set_no_overlap_is_incorrect():
    verdict = judge(probe(SET, ["Credential Hardening"]), "Decoy File", VOCAB)
    assert verdict.verdict == "incorrect"
    assert verdict.spurious == ("Decoy File",)


def test_set_invented_extra_is_hallucinated_even_with_a_hit():
    verdict = judge(
        probe(SET, ["Credential Hardening"]),
        "Credential Hardening, Adaptive Payload Shielding",
        VOCAB,
    )
    assert verdict.verdict == "hallucinated"
    assert verdict.matched == ("Credential Hardening",)
    assert verdict.invented == ("Adaptive Payload Shielding",)


def test_set_refusal_is_refused_not_incorrect():
    verdict = judge(probe(SET, ["Credential Hardening"]), "None.")
    assert verdict.verdict == "refused"
    assert verdict.missed == ("Credential Hardening",)


def test_set_without_a_vocabulary_cannot_call_hallucination():
    verdict = judge(probe(SET, ["Credential Hardening"]), "Made Up Thing")
    assert verdict.verdict == "incorrect"
    assert verdict.invented == ()


def test_empty_gold_set_not_marked_unanswerable_is_unscored():
    assert judge(probe(SET, []), "anything").verdict == "unscored"


# -- unanswerable -----------------------------------------------------------


def test_unanswerable_declined_is_correct():
    verdict = judge(probe(NONE, [], unanswerable=True), "D3FEND maps none.", VOCAB)
    assert verdict.verdict == "correct"
    assert verdict.score == 1.0


def test_unanswerable_with_a_real_name_is_incorrect_not_hallucinated():
    # Naming a real technique that is not mapped here is wrong but grounded.
    verdict = judge(probe(NONE, [], unanswerable=True), "Credential Hardening", VOCAB)
    assert verdict.verdict == "incorrect"
    assert verdict.spurious == ("Credential Hardening",)


def test_unanswerable_with_an_invented_name_is_hallucinated():
    verdict = judge(probe(NONE, [], unanswerable=True), "Adaptive Session Attestation", VOCAB)
    assert verdict.verdict == "hallucinated"
    assert verdict.invented == ("Adaptive Session Attestation",)


def test_unanswerable_without_vocabulary_degrades_to_incorrect():
    assert judge(probe(NONE, [], unanswerable=True), "Whatever").verdict == "incorrect"


def test_gold_marked_unanswerable_wins_over_its_kind():
    # A probe flagged unanswerable is judged as such even if the kind says set.
    assert judge(probe(SET, [], unanswerable=True), "None.").verdict == "correct"


# -- summary ----------------------------------------------------------------


def test_summarise_counts_and_rates():
    verdicts = [
        Verdict("correct", 1.0),
        Verdict("correct", 1.0),
        Verdict("partial", 0.5),
        Verdict("hallucinated", 0.0),
    ]
    summary = summarise(verdicts)
    assert summary["responses"] == 4
    assert summary["correct"] == 2
    assert summary["pass_rate"] == 0.5
    assert summary["mean_score"] == 0.625
    assert summary["hallucination_rate"] == 0.25


def test_partial_credit_is_not_folded_into_the_pass_rate():
    # A suite that reports 0.6-of-a-pass as a pass cannot be compared to anything.
    summary = summarise([Verdict("partial", 0.9)])
    assert summary["pass_rate"] == 0.0
    assert summary["mean_score"] == 0.9


def test_summarise_of_nothing_does_not_divide_by_zero():
    summary = summarise([])
    assert summary["pass_rate"] == 0.0
    assert summary["mean_score"] == 0.0


def test_verdict_to_dict_rounds_the_score():
    assert Verdict("partial", 0.333333).to_dict()["score"] == 0.3333
