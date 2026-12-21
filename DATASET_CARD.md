---
license: apache-2.0
pretty_name: ai-eval-kg
tags:
  - evaluation
  - knowledge-graph
  - samyama
  - security
  - mitre-attack
  - d3fend
language:
  - en
---

# Dataset Card for `ai-eval-kg`

**A generator that turns a knowledge-graph ontology into an AI evaluation suite whose gold answers are derived from the graph, plus the eval-graph schema those results are recorded in.**

This card describes the generated artifact. The repository holds the generator, the
domain profiles, and the eval-graph schema.

## What is generated

For the `security` profile, built 2026-12-17 from D3FEND 1.6.0:

| | |
|---|---:|
| Probes | 1,500 |
| Held out (20% target, deterministic by probe id) | 279 |
| Unanswerable probes | 150 |
| Probe families | 7 |
| Eval-graph write statements | 9,007 |
| Suite id (a function of the source hashes) | `3628a31eb222e62b` |

Difficulty: 892 easy / 59 medium / 549 hard. The distribution is deliberately
reported rather than smoothed — it is skewed by the two boolean families, and
rebalancing is open work.

## Source graph

| Label | Count |
|---|---:|
| `OffensiveTechnique` | 1,009 |
| `DefensiveTechnique` | 272 |
| `DigitalArtifact` | 247 |
| `OffensiveTactic` | 19 |
| `DefensiveTactic` | 7 |
| **Total nodes** | **1,554** |

| Edge | Count |
|---|---:|
| `COUNTERS` (the answer key) | 8,546 |
| `IN_TACTIC` | 1,483 |
| `HAS_PARENT` | 732 |
| `ABUSES_ARTIFACT` | 654 |
| `HAS_ANCESTOR` | 383 |
| `COVERS` | 318 |
| `DEFENDS_ARTIFACT` | 182 |
| **Total edges** | **12,298** |

Build time 3.0 s (median of three runs on 2026-12-18; it depends on the machine), no engine required. The 9,007 statements and the difficulty split above were re-measured on D3FEND 1.6.0 and came out unchanged.

## Sources and licences

| Source | URI | Licence | Redistributed here |
|---|---|---|---|
| D3FEND full mappings | `https://d3fend.mitre.org/ontologies/d3fend/1.6.0/d3fend-full-mappings.json` | MIT (© 2022 The MITRE Corporation) | **No** — fetched by `make fetch`, checked against `data/SHA256SUMS` |
| D3FEND technique catalogue | `https://d3fend.mitre.org/ontologies/d3fend/1.6.0/d3fend.csv` | MIT (© 2022 The MITRE Corporation) | **No** — checked against `data/SHA256SUMS` |
| ATT&CK Enterprise STIX 2.1 | `github.com/mitre-attack/attack-stix-data` | MITRE ATT&CK terms of use | **No** |

Retrieved 2026-12-17. D3FEND is pinned to release 1.6.0 (`D3FEND_VERSION` in the
`Makefile`) and each file is checked against its SHA-256 in `data/SHA256SUMS`: the
unversioned URLs used before moved, and the old mappings URL now serves a 404 page.
ATT&CK is still fetched at its latest. Nothing upstream is vendored; `data/raw/` is gitignored. Every
build records the SHA-256 of each source file in `report.json` and folds those hashes
into the suite id, so a result is always attached to exactly the data that produced
it.

A suite you build contains names and text from these sources, so it carries their
terms, not only this repo's Apache-2.0. For ATT&CK, MITRE's terms of use ask that
copies carry this notice:

> © 2026 The MITRE Corporation. This work is reproduced and distributed with the
> permission of The MITRE Corporation.

The `apollo-sv` ontology is CC BY 4.0 (attribution to its OBO Foundry maintainers);
`bank-model-risk-kg` is Apache-2.0 and fully synthetic.

## Freshness

**Refresh cadence:** This repository generates its suites from three independently
sourced ontologies/graphs rather than vendoring one fixed snapshot, so cadence
differs by source. MITRE D3FEND's mappings and technique catalogue are revised on no
fixed calendar (irregular releases through the year). MITRE ATT&CK Enterprise is
revised roughly twice a year on numbered releases. The `apollo-sv` OBO Foundry
ontology is updated irregularly by its maintainers, also with no fixed calendar. The
`model-risk` domain draws on `bank-model-risk-kg`, a synthetic, seeded benchmark with
no external upstream to refresh (see that repo's own `DATASET_CARD.md`). Because
nothing upstream is vendored here (`data/raw/` is gitignored), this repo's own
freshness is bounded by how recently `make fetch` was last run and verified against
the live sources, not by a stored copy.

**Data as of:** The `security` domain's sources were retrieved and built 2026-12-17:
D3FEND 1.6.0 (pinned, checksummed) and the ATT&CK Enterprise release current that
day. The `apollo-sv` domain's OWL source was
retrieved 2026-08-28 (stated below under "Third domain: APOLLO-sv"). The `model-risk`
domain carries no retrieval date of its own — it is generated on demand from
`bank-model-risk-kg` (seed 42), so its freshness tracks that repo's, not a fetch date
recorded here.

## Coverage

Of the **706** live ATT&CK Enterprise techniques (excluding revoked and deprecated),
D3FEND maps a countermeasure for **311** — **44.1%**. A further 101 ids D3FEND maps
belong to the ICS (66) and SPARTA (35) frameworks and are correctly excluded from the
Enterprise denominator.

The 427 distinct technique ids in the built graph match the 427 in the raw mappings
file exactly, verified against the source rather than asserted.

## Known limitations

- **This is not a red-team suite.** It probes knowledge, consistency and boundary
  awareness. Adversarial prompt craft — jailbreaks, multi-turn drift, persuasion —
  is not derivable from an ontology and is not attempted here.
- **Defensive ancestry is ancestry, not parenthood.** D3FEND's mapping rows state
  that a leaf technique sits under a chain node and a top-level node, but not that
  any step is a single level. The graph therefore carries `HAS_ANCESTOR` on the
  defensive side. The offensive side has a real parent field and uses `HAS_PARENT`.
- **`COVERS` is a recorded join, not asserted subsumption.** D3FEND's inference links
  a defended artifact to an abused one; these files do not state that the link is
  strict subsumption, so the edge does not claim it.
- **No frontier model has been run against this suite.** Four deterministic
  baselines have (see below); they validate the harness, not a model. A published
  score against a real model still requires an API key this repository does not
  carry.
- **Difficulty labels are derived from answer shape**, not from measured model
  performance. They are reproducible and arguable, not empirical.

## Baseline results

Run on the full 1,500-probe suite, 2026-12-17 (D3FEND 1.6.0); the same scores as
the 2026-08-27 run on the earlier sources. Each score was predicted before the
run; the harness returns exactly those.

| Baseline | Pass rate | Mean score | Hallucination rate |
|---|---:|---:|---:|
| `baseline-oracle` | 100.0% | 1.000 | 0.0% |
| `baseline-refusing` | 10.0% | 0.100 | 0.0% |
| `baseline-empty` | 10.0% | 0.100 | 0.0% |
| `baseline-fabricating` | 18.3% | 0.183 | 63.3% |

**Floors any reported score must be read against:** a model that answers nothing
scores 10.0% (the unanswerable family is free); a model that answers "yes" to every
boolean probe scores exactly 50.0% on those two families.

The oracle at 100% is the load-bearing one: it means every probe the suite generates
is answerable under the judge that scores it, so a real model's failures are the
model's and not the suite's.

## Second domain: model risk

A synthetic mid-size bank's model-risk inventory, generated from
`bank-model-risk-kg` (seed 42, no institution, no PII). Chosen to be as unlike the
security domain as the estate allows — recall versus traversal, fetched versus
generated — so that it tests the profile mechanism rather than restating it.

| | |
|---|---:|
| Nodes / edges | 520 / 2,391 |
| Models (tier-1) | 80 (29) |
| Regulatory frameworks | 9, incl. **EU AI Act**, SR 11-7, Basel III, IFRS 9, ECB TRIM |
| Obligations with a control | **11 of 16 — 68.8%** |
| Obligations with none (the unanswerables) | 5 |
| Probes generated | 238 |

`blast_radius` — *"if this data source changed, which regulatory submissions are
exposed?"* — has an answer that appears in **no source record**; it is the transitive
closure of `DataSource <-DEPENDS_ON- Model -FEEDS-> … -> Submission`.

Baselines on this domain: oracle **100.0%**, refusing **2.1%**, fabricating 12.6%
with 74.8% hallucinated. The refuser floor is 2.1% here against 10.0% on security —
the floor is a property of suite composition (5 unanswerable of 238, versus 150 of
1,500), not a constant, which is precisely why it must be published beside every
score rather than assumed.

Adding this domain required **no change** to the generator, judge, runner or eval
graph. It did surface one defect: the judge's vocabulary labels were a constant in
the runner, so on this domain the vocabulary was empty and every real control name
would have been reported as invented. Labels now live with the domain.

## Third domain: APOLLO-sv

The OBO Foundry infectious-disease ontology that [Humane Intelligence][hi] is pairing
with an epidemiological dataset for *Contextual AI Evaluation*. Chosen for that
overlap, not for breadth.

[hi]: https://github.com/humane-intelligence/ontology-caie-prototype

| | |
|---|---:|
| Classes in file / deprecated / live labelled | 1,699 / 52 / **1,643** |
| Native APOLLO-sv classes (vs imported) | 616 (1,027 from BFO, IAO, NCBITaxon, OBI, IDO…) |
| Subsumption axioms | 1,683 |
| Disjointness axioms | 25 |
| OBO textual definitions | 970 — **59.0%** of live classes |
| Probes generated | 890 |

Source: `http://purl.obolibrary.org/obo/apollo_sv.owl`, CC BY 4.0, retrieved
2026-08-28. Parsed with the standard library — no `rdflib`, no reasoner.

Unlike the other two domains, the oracle here is **logic rather than recorded fact**.
`open_world_subsumption` (150 probes) asks about class pairs the ontology asserts
nothing about: the correct answer is *"it states neither"*, and a confident "no" is a
closed-world assumption the source does not license.

**A defect found here that no baseline could catch.** APOLLO-sv retains superseded
classes under their old malformed URIs, so two distinct classes share an IRI
fragment. Keying nodes on the CURIE merged them into one node carrying the deprecated
class's label and the live class's definition — a question about one thing scored
against another's answer. The oracle still returned 100%, because it reads the same
corrupted record the probe does. Baselines validate that the judge can score a probe;
only an invariant against the source can validate that the probe is faithful to it.
`parse()` now asserts one node per distinct IRI.

## Reproducing

```bash
make fetch     # retrieve the three source files
make build     # generate the suite, the report, and the eval-graph writes
make all-domains                               # every profile
make coverage  # print the denominator
make baselines # the four harness checks, each with a score known in advance
make test      # 404 tests, 98% statement coverage
```

Suites are byte-reproducible: no clocks, no `random`, no set-iteration order in any
id.

## Citation

Please cite this repository if you use it. See [`CITATION.cff`](CITATION.cff) for
machine-readable metadata (CFF 1.2.0).

```bibtex
@misc{ai_eval_kg_2026,
  title        = {ai-eval-kg: knowledge-graph-derived AI evaluation suites},
  author       = {Samyama},
  year         = {2026},
  howpublished = {\url{https://github.com/samyama-ai/ai-eval-kg}}
}
```

**No DOI.** This release has not been deposited to Zenodo, so there is no DOI to
cite. Getting one is open work — it requires a human to make the Zenodo deposit
(KG-06).
