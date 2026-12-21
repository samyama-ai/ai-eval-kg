import json

import pytest
import yaml

from aieval import profile as P
from aieval.generator import build as B

from .test_families import g  # noqa: F401  (fixture)

MINIMAL = {
    "name": "t",
    "domain": "d",
    "source": "aieval.sources.security",
    "families": ["countermeasure"],
}


# -- profile ----------------------------------------------------------------


def test_from_dict_defaults():
    prof = P.from_dict(MINIMAL)
    assert prof.held_out_fraction == 0.2
    assert prof.sibling_rule is True
    assert prof.cap("countermeasure") is None


@pytest.mark.parametrize("key", ["name", "domain", "source"])
def test_missing_required_keys_are_named(key):
    raw = dict(MINIMAL)
    raw.pop(key)
    with pytest.raises(ValueError, match=key):
        P.from_dict(raw)


def test_a_profile_with_no_families_is_rejected():
    with pytest.raises(ValueError, match="enables no families"):
        P.from_dict({**MINIMAL, "families": []})


@pytest.mark.parametrize("bad", [-0.1, 1.0, 1.5])
def test_held_out_fraction_is_range_checked(bad):
    with pytest.raises(ValueError, match="held_out_fraction"):
        P.from_dict({**MINIMAL, "held_out_fraction": bad})


def test_cap_for_a_disabled_family_is_an_error():
    # A cap on a family that never runs is always a typo, and a silent one would
    # look like the cap was applied.
    with pytest.raises(ValueError, match="not enabled"):
        P.from_dict({**MINIMAL, "per_family_cap": {"artifact_pivot": 5}})


def test_cap_is_returned_as_an_int():
    prof = P.from_dict({**MINIMAL, "per_family_cap": {"countermeasure": "7"}})
    assert prof.cap("countermeasure") == 7


def test_load_reads_yaml(tmp_path):
    path = tmp_path / "p.yaml"
    path.write_text(yaml.safe_dump(MINIMAL), encoding="utf-8")
    assert P.load(path).name == "t"


def test_load_reports_a_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError, match="no such profile"):
        P.load(tmp_path / "absent.yaml")


def test_the_shipped_security_profile_is_valid():
    prof = P.load("profiles/security.yaml")
    assert prof.name == "security"
    assert prof.source == "aieval.sources.security"
    assert set(prof.families) <= set(
        __import__("aieval.generator.families", fromlist=["REGISTRY"]).REGISTRY
    )


# -- build ------------------------------------------------------------------


def test_build_rejects_unknown_families(g):  # noqa: F811
    prof = P.from_dict({**MINIMAL, "families": ["no_such_family"]})
    with pytest.raises(ValueError, match="unknown families"):
        B.build(prof, graph=g)


def test_build_sorts_probes_deterministically(g):  # noqa: F811
    prof = P.from_dict({**MINIMAL, "families": list(B.families_module.REGISTRY)})
    first = [p.id for p in B.build(prof, graph=g).probes]
    second = [p.id for p in B.build(prof, graph=g).probes]
    assert first == second == sorted(first)


def test_build_applies_caps_and_reports_the_truncation(g):  # noqa: F811
    prof = P.from_dict(
        {
            **MINIMAL,
            "families": ["defensive_tactic"],
            "per_family_cap": {"defensive_tactic": 2},
        }
    )
    suite = B.build(prof, graph=g)
    assert len(suite) == 2
    assert suite.report["truncated_families"]["defensive_tactic"] == {
        "generated": 4,
        "kept": 2,
    }


def test_a_family_under_its_cap_is_not_reported_as_truncated(g):  # noqa: F811
    prof = P.from_dict(
        {**MINIMAL, "families": ["defensive_tactic"], "per_family_cap": {"defensive_tactic": 99}}
    )
    assert B.build(prof, graph=g).report["truncated_families"] == {}


def test_caps_are_stable_across_rebuilds(g):  # noqa: F811
    prof = P.from_dict(
        {**MINIMAL, "families": ["defensive_tactic"], "per_family_cap": {"defensive_tactic": 2}}
    )
    assert [p.id for p in B.build(prof, graph=g).probes] == [
        p.id for p in B.build(prof, graph=g).probes
    ]


def test_report_counts_and_splits(g):  # noqa: F811
    prof = P.from_dict({**MINIMAL, "families": list(B.families_module.REGISTRY)})
    report = B.build(prof, graph=g).report
    assert report["probe_count"] == report["held_out"] + report["visible"]
    assert report["unanswerable"] >= 1
    assert set(report["by_difficulty"]) <= {"easy", "medium", "hard"}
    assert report["source_graph"]["nodes"] > 0


def test_report_records_strata_distributions(g):  # noqa: F811
    prof = P.from_dict({**MINIMAL, "families": ["countermeasure"]})
    strata = B.build(prof, graph=g).report["strata"]
    assert strata["framework"]["enterprise"] == 1


def test_suite_partitions_into_held_out_and_visible(g):  # noqa: F811
    prof = P.from_dict({**MINIMAL, "families": list(B.families_module.REGISTRY)})
    suite = B.build(prof, graph=g)
    assert len(suite.held_out) + len(suite.visible) == len(suite)
    assert not ({p.id for p in suite.held_out} & {p.id for p in suite.visible})


def test_suite_to_dict_is_json_serialisable(g):  # noqa: F811
    prof = P.from_dict({**MINIMAL, "families": ["countermeasure"]})
    payload = B.build(prof, graph=g).to_dict()
    assert json.loads(json.dumps(payload))["profile"] == "t"


def test_by_family_groups_probes(g):  # noqa: F811
    prof = P.from_dict({**MINIMAL, "families": ["countermeasure", "defensive_tactic"]})
    grouped = B.build(prof, graph=g).by_family()
    assert set(grouped) == {"countermeasure", "defensive_tactic"}


# -- digests ----------------------------------------------------------------


def test_file_digest_is_sha256(tmp_path):
    path = tmp_path / "f.txt"
    path.write_bytes(b"abc")
    assert B.file_digest(path) == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


def test_dataset_digests_reports_none_for_absent_files(tmp_path):
    (tmp_path / "there.json").write_bytes(b"x")
    digests = B.dataset_digests(tmp_path, ["there.json", "absent.json"])
    assert digests["absent.json"] is None
    assert digests["there.json"] is not None


def test_report_includes_dataset_hashes(g, tmp_path):  # noqa: F811
    prof = P.from_dict(
        {
            **MINIMAL,
            "datasets": [{"name": "d3fend.csv"}],
        }
    )
    (tmp_path / "d3fend.csv").write_bytes(b"x")
    report = B.build(prof, raw_dir=tmp_path, graph=g).report
    assert report["dataset_sha256"]["d3fend.csv"] is not None


def test_suite_len_matches_probe_count(g):  # noqa: F811
    prof = P.from_dict(MINIMAL)
    suite = B.build(prof, graph=g)
    assert len(suite) == len(suite.probes) == suite.report["probe_count"]


# -- boolean balance --------------------------------------------------------


def _polarised(n_pos, n_neg):
    """Probes carrying a polarity stratum, as the boolean families emit."""
    from aieval.generator.probes import BOOLEAN, Gold, make_probe

    probes = []
    for i in range(n_pos):
        probes.append(make_probe("f", "Q?", Gold(BOOLEAN, ("yes",)), 1, [f"p{i}"],
                                 strata={"polarity": "positive"}))
    for i in range(n_neg):
        probes.append(make_probe("f", "Q?", Gold(BOOLEAN, ("no",)), 1, [f"n{i}"],
                                 strata={"polarity": "negative"}))
    return probes


def _split(kept):
    pos = sum(1 for p in kept if p.strata.get("polarity") == "positive")
    return pos, len(kept) - pos


def test_cap_preserves_yes_no_balance():
    # Regression: a hash-ordered prefix took 157 positives and 143 negatives from a
    # set generated exactly balanced, so a model answering "yes" to everything
    # scored 52.3% instead of 50.0%.
    kept = B._capped(_polarised(311, 311), 300, "pair_verification")
    assert _split(kept) == (150, 150)
    assert len(kept) == 300


def test_cap_borrows_from_the_larger_side_when_one_runs_short():
    kept = B._capped(_polarised(200, 20), 100, "f")
    pos, neg = _split(kept)
    assert len(kept) == 100
    assert neg == 20 and pos == 80


def test_cap_on_an_odd_budget_fills_the_whole_budget():
    kept = B._capped(_polarised(50, 50), 51, "f")
    assert len(kept) == 51


def test_cap_without_polarity_falls_back_to_a_plain_prefix():
    from aieval.generator.probes import SET, Gold, make_probe

    probes = [make_probe("f", "Q?", Gold(SET, ("a",)), 1, [str(i)]) for i in range(20)]
    assert len(B._capped(probes, 5, "f")) == 5


def test_capped_output_is_deterministic():
    probes = _polarised(311, 311)
    assert [p.id for p in B._capped(probes, 300, "f")] == [
        p.id for p in B._capped(probes, 300, "f")
    ]


def test_report_exposes_the_constant_answer_floor(g):  # noqa: F811
    prof = P.from_dict({**MINIMAL, "families": ["pair_verification", "subtechnique_parent"]})
    balance = B.build(prof, graph=g).report["boolean_balance"]
    assert balance
    for family, stats in balance.items():
        assert stats["positive"] + stats["negative"] > 0, family
        assert 0.5 <= stats["constant_answer_floor"] <= 1.0


def test_families_without_polarity_are_absent_from_the_balance_report(g):  # noqa: F811
    prof = P.from_dict({**MINIMAL, "families": ["countermeasure"]})
    assert B.build(prof, graph=g).report["boolean_balance"] == {}
