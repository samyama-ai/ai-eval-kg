import dataclasses

import pytest

from aieval.generator.probes import (
    BOOLEAN,
    EASY,
    HARD,
    MEDIUM,
    NONE,
    SET,
    SINGLE,
    Evidence,
    Gold,
    difficulty_of,
    is_held_out,
    make_probe,
    pick,
    stable_id,
)


class Item:
    def __init__(self, id):
        self.id = id


# -- ids --------------------------------------------------------------------


def test_stable_id_is_deterministic():
    assert stable_id("fam", "a", "b") == stable_id("fam", "a", "b")


def test_stable_id_ignores_key_order():
    assert stable_id("fam", "a", "b") == stable_id("fam", "b", "a")


def test_stable_id_is_prefixed_by_family():
    assert stable_id("countermeasure", "x").startswith("countermeasure:")


def test_stable_id_changes_with_family_and_keys():
    assert stable_id("a", "x") != stable_id("b", "x")
    assert stable_id("a", "x") != stable_id("a", "y")


# -- held-out split ---------------------------------------------------------


def test_held_out_is_deterministic():
    ids = [stable_id("f", str(i)) for i in range(500)]
    assert [is_held_out(i) for i in ids] == [is_held_out(i) for i in ids]


def test_held_out_fraction_is_roughly_honoured():
    ids = [stable_id("f", str(i)) for i in range(2000)]
    share = sum(is_held_out(i) for i in ids) / len(ids)
    assert 0.17 < share < 0.23


def test_held_out_boundaries():
    probe_id = stable_id("f", "x")
    assert is_held_out(probe_id, 0.0) is False
    assert is_held_out(probe_id, 1.0) is True


def test_adding_probes_does_not_move_existing_ones_across_the_split():
    # The split is a function of the id alone, so a suite that grows keeps every
    # existing probe on the side it was already on.
    first = {i: is_held_out(i) for i in (stable_id("f", str(n)) for n in range(50))}
    for n in range(50, 500):
        stable_id("f", str(n))
    assert all(is_held_out(i) == was for i, was in first.items())


# -- pick -------------------------------------------------------------------


def test_pick_is_deterministic():
    items = [Item(f"n{i}") for i in range(50)]
    assert [x.id for x in pick(items, "seed", 5)] == [x.id for x in pick(items, "seed", 5)]


def test_pick_varies_with_the_seed():
    items = [Item(f"n{i}") for i in range(50)]
    assert [x.id for x in pick(items, "a", 5)] != [x.id for x in pick(items, "b", 5)]


def test_pick_handles_empty_and_zero():
    assert pick([], "s", 3) == []
    assert pick([Item("a")], "s", 0) == []
    assert pick([Item("a")], "s", -1) == []


def test_pick_caps_at_the_candidate_count():
    items = [Item(f"n{i}") for i in range(3)]
    assert len(pick(items, "s", 99)) == 3


@pytest.mark.parametrize("total", [2, 4, 6, 8, 9, 10, 12, 16, 100, 984])
def test_pick_terminates_when_stride_would_share_a_factor(total):
    # Regression: modular striding walked a proper subgroup forever whenever the
    # stride shared a factor with the list length, and the build hung.
    items = [Item(f"n{i}") for i in range(total)]
    assert len(pick(items, "seed", total // 2)) == total // 2


def test_pick_returns_a_prefix_that_is_stable_as_the_list_grows():
    small = pick([Item(f"n{i}") for i in range(20)], "s", 3)
    large = pick([Item(f"n{i}") for i in range(20)] + [Item("extra")], "s", 4)
    assert {x.id for x in small}.issubset({x.id for x in large})


def test_pick_falls_back_to_str_for_items_without_an_id():
    assert pick(["b", "a", "c"], "s", 2) == pick(["b", "a", "c"], "s", 2)
    assert len(pick(["b", "a", "c"], "s", 2)) == 2


# -- gold -------------------------------------------------------------------


def test_gold_cardinality_and_dict():
    gold = Gold(kind=SET, values=("a", "b"))
    assert gold.cardinality == 2
    assert gold.to_dict() == {
        "kind": SET,
        "values": ["a", "b"],
        "cardinality": 2,
        "unanswerable": False,
    }


def test_unanswerable_gold_has_no_values():
    gold = Gold(kind=NONE, values=(), unanswerable=True)
    assert gold.cardinality == 0
    assert gold.to_dict()["unanswerable"] is True


# -- difficulty -------------------------------------------------------------


@pytest.mark.parametrize(
    "gold,hops,expected",
    [
        (Gold(NONE, (), True), 1, HARD),          # unanswerable is always hard
        (Gold(NONE, (), True), 2, HARD),
        (Gold(SET, tuple("abc")), 2, HARD),        # multi-hop is hard
        (Gold(BOOLEAN, ("yes",)), 1, EASY),        # yes/no is easy
        (Gold(SET, tuple("abcdefgh")), 1, HARD),   # 8 answers is hard
        (Gold(SET, ("a", "b")), 1, EASY),          # <=2 is easy
        (Gold(SINGLE, ("a",)), 1, EASY),
        (Gold(SET, tuple("abcd")), 1, MEDIUM),     # 3..7 is medium
    ],
)
def test_difficulty_is_a_function_of_the_answer_shape(gold, hops, expected):
    assert difficulty_of(gold, hops) == expected


def test_unanswerable_beats_the_boolean_easy_rule():
    assert difficulty_of(Gold(BOOLEAN, ("no",), unanswerable=True), 1) == HARD


# -- make_probe -------------------------------------------------------------


def test_make_probe_fills_derived_fields():
    probe = make_probe(
        family="countermeasure",
        question="Q?",
        gold=Gold(SET, ("a", "b")),
        hops=1,
        keys=["attack:tech:T1"],
        strata={"framework": "enterprise"},
        evidence=(Evidence("graph-path", "d", "ds"),),
    )
    assert probe.id == stable_id("countermeasure", "attack:tech:T1")
    assert probe.difficulty == EASY
    assert probe.held_out == is_held_out(probe.id, 0.2)
    assert probe.strata["framework"] == "enterprise"


def test_probe_to_dict_is_json_shaped():
    probe = make_probe(
        "f", "Q?", Gold(SET, ("a",)), 1, ["k"], evidence=(Evidence("graph-path", "d", "ds"),)
    )
    payload = probe.to_dict()
    assert payload["gold"]["values"] == ["a"]
    assert payload["evidence"] == [{"kind": "graph-path", "detail": "d", "dataset": "ds"}]
    assert set(payload) == {
        "id", "family", "question", "gold", "hops", "difficulty",
        "held_out", "strata", "evidence",
    }


def test_probe_is_frozen():
    probe = make_probe("f", "Q?", Gold(SET, ("a",)), 1, ["k"])
    with pytest.raises(dataclasses.FrozenInstanceError):
        probe.id = "nope"


def test_held_out_fraction_zero_marks_nothing():
    probe = make_probe("f", "Q?", Gold(SET, ("a",)), 1, ["k"], held_out_fraction=0.0)
    assert probe.held_out is False
