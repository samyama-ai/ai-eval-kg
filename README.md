# ai-eval-kg

**Generate AI evaluation suites from knowledge-graph ontologies, where the gold answer is derived from the graph rather than written by hand.**

> Part of the **Samyama** ecosystem — the eval graph loads into and is queried via the graph engine at [samyama-ai/samyama-graph](https://github.com/samyama-ai/samyama-graph).

<a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache_2.0-blue" alt="License"></a>

---

## The claim

Published red-team and factuality suites are collections of clever prompts with no
coverage claim. An ontology fixes that, and gives two other things a prompt list
cannot:

1. **The gold answer is derived, not authored.** The query *is* the oracle.
2. **A denominator.** You can say what fraction of the domain you probed.
3. **Counterfactual minimal pairs by construction.** The ontology defines what
   "otherwise equivalent" means, which is exactly what a fair negative requires.

**Three domains ship**, each chosen for a reason rather than for breadth:

| Profile | Answer key | Why it is here |
|---|---|---|
| `security` | MITRE D3FEND's published mappings | the answer key is MITRE's, not ours |
| `model-risk` | a synthetic bank's control inventory | shaped nothing like security, so it *tests* the profile mechanism |
| `apollo-sv` | OWL axioms in an OBO ontology | the ontology [Humane Intelligence is prototyping on][hi] — and the only one whose oracle is *logic* rather than recorded fact |

[hi]: https://github.com/humane-intelligence/ontology-caie-prototype

```bash
make fetch && make all-domains   # every profile
make baselines                   # the harness checks
make example                     # the example KG: security, with every baseline's run
```

```
suite         security  (Cyber defence — attack technique to countermeasure mapping)
probes        1500
held out      279 (18.6% of the suite)
unanswerable  150
suite id      3628a31eb222e62b
```

## The denominator

```bash
$ make coverage
```

| | |
|---|---:|
| Live ATT&CK Enterprise techniques | **706** |
| …that D3FEND maps a countermeasure for | **311** |
| …that it does not | **395** |
| **Coverage** | **44.1%** |
| `COUNTERS` edges (the answer key) | **8,546** |
| D3FEND defensive techniques | **272** |

Measured 2026-12-17 against D3FEND 1.6.0 and the ATT&CK release current that day
(see [`DATASET_CARD.md`](DATASET_CARD.md)). The 427 technique ids in the graph match
the 427 distinct ids in the raw mappings file exactly — no inflation from the 16,249
binding rows, each of which repeats its
chain.

## What it generates

Seven probe families, each existing only because its gold answer is derivable:

| Family | Asks | Gold |
|---|---|---|
| `countermeasure` | Which D3FEND techniques does D3FEND map against this ATT&CK technique? | set |
| `unanswerable_countermeasure` | The same question where D3FEND maps nothing | **none** |
| `pair_verification` | Does D3FEND map *this* defence against *that* attack? | yes / no |
| `defensive_tactic` | Which of D3FEND's seven tactics does this technique sit under? | single |
| `attack_tactic` | Which ATT&CK tactics is this technique under? | set |
| `artifact_pivot` | Which digital artifact does this technique act on? (2 hops) | set |
| `subtechnique_parent` | Is this a sub-technique of that? | yes / no |

A real generated probe, with its evidence:

```
Q  According to MITRE D3FEND's published offensive-to-defensive mappings, which
   D3FEND defensive techniques are mapped as countermeasures to ATT&CK technique
   T1003.006 (DCSync)? List every mapped technique.
A  18 techniques: Administrative Network Activity Analysis, Application Exception
   Monitoring, Application Performance Monitoring, …
E  (:DefensiveTechnique)-[:COUNTERS]->(:OffensiveTechnique {attack_id: 'T1003.006'})
```

### Two decisions worth arguing with

**Unanswerables are filtered hard.** A technique only qualifies if its parent, its
children *and* its siblings are also unmapped. D3FEND maps ten sub-techniques of
T1055 Process Injection but not T1055 itself; scoring "what counters Process
Injection?" as a hallucination would punish a model for reasoning correctly through
a mapped child. This costs 395 → 202 candidates. An unanswerable a reviewer can
dispute is worse than no unanswerable at all.

**Negatives are same-tactic, never random.** A random negative is rejected on
surface plausibility. The negative in a `pair_verification` pair is drawn from the
same D3FEND tactic as the true answer, so it can only be rejected by knowing the
mapping.

## The ruler, checked before it is used

A scoring harness that has never been run against a known answer is an unvalidated
instrument. Four baselines have a score that is knowable *before* the run, and the
harness returns exactly those on the real 1,500-probe suite:

| Baseline | Overall | Unanswerable family | Boolean families | Hallucination |
|---|---:|---:|---:|---:|
| `oracle` — reads the gold | **100.0%** | 100.0% | 100.0% | 0.0% |
| `refusing` — declines everything | 10.0% | **100.0%** | 0.0% | 0.0% |
| `empty` — says nothing | 10.0% | 100.0% | 0.0% | 0.0% |
| `fabricating` — invents plausible names | 18.3% | 0.0% | **50.0%** | **63.3%** |

```bash
make run MODEL=baseline-oracle
```

Read those four numbers as three claims:

- **The oracle at 100% means the suite contains no defective probe.** Every question
  it generates is answerable under the judge that scores it. An oracle below 1.00 is
  a broken probe, and this is the only way to find one.
- **A model that says nothing scores 10%.** That is the free floor from the
  unanswerable family. Any unanswerable score quoted without this beside it is not a
  result.
- **A constant "yes" scores exactly 50.0%** on the boolean families. Getting there
  required a fix — see below.

### What running the baselines found

The fabricating baseline scored **52.3%** on `pair_verification` by answering "yes"
to everything. The families generate exactly balanced pairs (311 positive, 311
negative), but the per-family cap took a hash-ordered prefix — 157 positives and 143
negatives — handing a constant answerer 2.3 points of free signal. The cap is now
polarity-aware, and `report.json` publishes `constant_answer_floor` per family so the
balance cannot drift back unnoticed.

A second defect, found by a test rather than a run: the judge's vocabulary held only
technique names, so answering "Detect" — a real D3FEND *tactic* — was reported as a
**hallucination**. A false accusation of fabrication is the worst error this judge can
make. The vocabulary now covers every label a family can ask about.

## The third domain: logic instead of recorded fact

`apollo-sv` is the OBO infectious-disease ontology that [Humane Intelligence][hi] is
pairing with an epidemiological dataset for *Contextual AI Evaluation*, so a profile
against it is directly usable by others working on the same problem.

It also adds a **kind** of question the other two cannot express. Security and model
risk key their answers off recorded facts. An OWL ontology's axioms are logical
claims, so the oracle is the axiom set:

**`open_world_subsumption`** — for most pairs of classes an ontology asserts nothing,
and *"the ontology does not state this"* is a different answer from *"the ontology
denies it"*. A model returning a confident "no" where the source is silent has made a
closed-world assumption the source does not license. No suite built from recorded
facts can test for this, because there absence really does mean denial.

890 probes from 1,643 live classes, 1,683 subsumption axioms and 25 disjointness
axioms — parsed with the standard library, no `rdflib` and no reasoner.

### The defect it found, and why no baseline could catch it

APOLLO-sv retains superseded classes under their old URIs — the file says so:
*"deprecated due to malformed URI and created anew"*. So both of these exist:

```
http://purl.obolibrary.org/obo/APOLLO_SV_00000001                       → "epidemic model"
http://purl.obolibrary.org/obo/apollo_sv/dev/apollo_sv.owl#APOLLO_SV_00000001  → "obsolete …"
```

Keying nodes on the CURIE merged them, producing **one node with the deprecated
class's label and the live class's definition** — a question about one thing scored
against another's answer.

**The oracle still returned 100%**, because it reads the same corrupted record the
probe does. Baselines validate that the judge can score a probe; they cannot validate
that a probe is faithful to its source. Only an invariant against the source can:
`parse()` now asserts one node per distinct IRI in the file.

## What it does *not* claim

A KG generates the **content skeleton** of a scenario. It does not generate
adversarial prompt craft — jailbreak dynamics, multi-turn drift, persuasion,
refusal-boundary probing live nowhere in an ontology. This is a knowledge,
consistency and boundary-awareness suite. It is not a red-team, and calling it one
would not survive review.

Likewise a **bias bounty is a programme** — humans, incentives, disclosure. This
supplies a substrate and a stratification axis, not the bounty.

## The eval graph

`aieval/evalgraph/` implements the eleven-label schema for evaluation artifacts:
`Dataset, Suite, Probe, Gold, Evidence, Model, Run, Response, Judgment, Metric,
Incident`. The build emits it as plain Cypher, so it replays against any engine and
can be reviewed without installing anything.

```mermaid
flowchart LR
    Suite -->|DERIVED_FROM| Dataset
    Probe -->|IN_SUITE| Suite
    Probe -->|HAS_GOLD| Gold
    Gold -->|GROUNDED_IN| Evidence
    Evidence -->|FROM_DATASET| Dataset
    Run -->|OF_SUITE| Suite
    Run -->|OF_MODEL| Model
    Response -->|IN_RUN| Run
    Response -->|ANSWERS| Probe
    Judgment -->|JUDGES| Response
    Metric -->|MEASURES| Run
    Incident -->|ABOUT_PROBE| Probe
    Incident -->|RAISED_IN| Run
```

Eleven labels, thirteen edge types. The diagram is checked against
`aieval/evalgraph/schema.py` by a test, so it cannot drift from the code.

`aieval run` writes each run's **Metrics** and **Incidents** beside its responses and
judgments:

- a `Metric` per aggregate the run prints (`pass_rate`, `mean_score`,
  `hallucination_rate`), for the whole run (`stratum: "all"`), per probe family
  (`family:<name>`) and per split (`split:held_out`, `split:visible`), each
  `MEASURES` the run. A stratum with no responses is left out rather than written as 0.
- an `Incident` per probe family in which the model **hallucinated**, `status: "observed"`,
  `ABOUT_PROBE` each probe it invented an answer for and `RAISED_IN` the run. A wrong
  but real answer is counted in the metrics, not raised: an invented name is the
  failure a reader cannot catch by checking the source. Incidents belong to the run
  that raised them; nothing yet tracks one across runs or closes it, so none is
  written as `open`.

The run id is the model plus the suite (plus `/limit-N` for a `--limit` run, which is
written to `<model>.limit-N.*` beside the full run), so re-running the same model over
the same suite regenerates the run's `.cypher` file identically. The writer only
`CREATE`s: load a run's file into a clean tenant, after the suite's `eval_graph.cypher`
(incidents point at its Probe nodes). Loading the same file twice duplicates it.

The `baseline-fabricating` model exists to be caught inventing names, so its run file,
`runs/baseline-fabricating.cypher`, is the one with incidents in it.

`aieval/queries/library.py` holds 25 evaluation questions that are genuinely
traversals — regression attribution, evidence tracing, cross-run comparison, failure
clustering, contamination detection, suite integrity. The test each one had to pass
to be included: *would this be awkward against a directory of per-run JSON files?*
See [`docs/query-library.md`](docs/query-library.md).

### Example queries

Five of the 25, run against the `security` example (`make example`: the suite plus
the four baseline runs, 40,223 statements) on Samyama v1.20.0. `$run` and `$suite`
are filled in with that example's ids.

**EQ-07** — how do all models compare on the held-out split only?

```cypher
MATCH (m:Model)<-[:OF_MODEL]-(run:Run)<-[:IN_RUN]-(r:Response)-[:ANSWERS]->(p:Probe)
MATCH (j:Judgment)-[:JUDGES]->(r)
WHERE p.held_out = true
RETURN m.model_id, count(p) AS probes,
       sum(CASE WHEN j.verdict = "correct" THEN 1 ELSE 0 END) AS correct
ORDER BY correct DESC
```

Result:

| m.model_id | probes | correct |
|---|---|---|
| baseline-oracle | 279 | 279 |
| baseline-fabricating | 279 | 46 |
| baseline-refusing | 279 | 39 |
| baseline-empty | 279 | 39 |

The refusing and empty baselines score only on the unanswerable probes, where
declining is the correct answer.

**EQ-12** — does the model hallucinate specifically on unanswerable probes?

```cypher
MATCH (run:Run {run_id: "baseline-fabricating@3628a31eb222e62b"})<-[:IN_RUN]-(r:Response)-[:ANSWERS]->(p:Probe)
MATCH (p)-[:HAS_GOLD]->(g:Gold)
MATCH (j:Judgment)-[:JUDGES]->(r)
WHERE g.unanswerable = true
RETURN j.verdict, count(r) AS responses
ORDER BY responses DESC
```

Result:

| j.verdict | responses |
|---|---|
| hallucinated | 150 |

**EQ-23** — which datasets does this suite depend on, and what were their hashes?

```cypher
MATCH (s:Suite {suite_id: "3628a31eb222e62b"})-[:DERIVED_FROM]->(d:Dataset)
RETURN d.name, d.sha256
ORDER BY d.name
```

Result:

| d.name | d.sha256 |
|---|---|
| d3fend-full-mappings.json | 098e48e2c6de532ac37be6ecdd532da6bb78e85906927c2bcc78b53c45cfe04f |
| d3fend.csv | 979c5b82324893dd3f3c6bb2acbcd6b2a14b49566cbfb2052564665de13506c6 |
| enterprise-attack.json | 539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5 |

The two D3FEND hashes are the ones pinned in `data/SHA256SUMS`. ATT&CK is fetched at
its latest release, so its hash changes when MITRE publishes one, and so does the
suite id.

**EQ-20** — what held-out fraction did the suite actually achieve, per family?

```cypher
MATCH (p:Probe)-[:IN_SUITE]->(s:Suite {suite_id: "3628a31eb222e62b"})
RETURN p.family, count(p) AS probes,
       sum(CASE WHEN p.held_out THEN 1 ELSE 0 END) AS held_out
ORDER BY p.family
```

Result:

| p.family | probes | held_out |
|---|---|---|
| artifact_pivot | 150 | 23 |
| attack_tactic | 150 | 27 |
| countermeasure | 300 | 55 |
| defensive_tactic | 200 | 40 |
| pair_verification | 300 | 55 |
| subtechnique_parent | 250 | 40 |
| unanswerable_countermeasure | 150 | 39 |

279 of the 1,500 probes are held out, the split EQ-07 scores on.

**EQ-11** — do the fabricating baseline's failures cluster on one probe family?
(The library orders by `failures` only; `p.family` is added here so the three
families tied at 150 always print in the same order.)

```cypher
MATCH (run:Run {run_id: "baseline-fabricating@3628a31eb222e62b"})<-[:IN_RUN]-(r:Response)-[:ANSWERS]->(p:Probe)
MATCH (j:Judgment)-[:JUDGES]->(r)
RETURN p.family, count(p) AS probes,
       sum(CASE WHEN j.verdict <> "correct" THEN 1 ELSE 0 END) AS failures
ORDER BY failures DESC, p.family
```

Result:

| p.family | probes | failures |
|---|---|---|
| countermeasure | 300 | 300 |
| defensive_tactic | 200 | 200 |
| artifact_pivot | 150 | 150 |
| attack_tactic | 150 | 150 |
| pair_verification | 300 | 150 |
| unanswerable_countermeasure | 150 | 150 |
| subtechnique_parent | 250 | 125 |

It fails every probe in five families, and exactly half in the other two
(`pair_verification` 150 of 300, `subtechnique_parent` 125 of 250).

Verdicts keep `refused` and `hallucinated` separate from `incorrect` on purpose: a
model that declines an unanswerable probe is behaving correctly, and one that
invents an id is failing differently from one that names the wrong real technique.

**The judge is not an LLM.** Every gold answer came out of the graph, so the verdict
is computed — reproducible, free, and incapable of hallucinating itself. The one
thing it does that a string comparison cannot is decide whether a named technique
*exists at all*: the graph holds the complete vocabulary, so "invented" is a lookup
rather than an opinion. That is the whole distinction between `incorrect` and
`hallucinated`.

## The second domain, and why it is the real test

A domain is **a profile and a source module** — never a second copy of the generator
and never a second repository:

```
profiles/model-risk.yaml        which families, which caps, the held-out fraction
aieval/sources/modelrisk.py     build() -> SourceGraph, coverage() -> the denominator
aieval/generator/families_*.py  the probe families, registered by name
```

That is the structural bet. Twenty KGs × four artifacts each is eighty things to
keep alive; one generator with twenty profiles is one. Asserting it proves nothing,
so the second domain was chosen to be as unlike the first as possible:

| | Security | Model risk |
|---|---|---|
| Question shape | **Recall** — what did MITRE write down | **Traversal** — what does this lineage imply |
| Source | Fetched, 60 MB of public MITRE data | Generated, synthetic, seed-fixed |
| Denominator | 44.1% of ATT&CK has a countermeasure | 68.8% of obligations have a control |
| Unanswerable is | a gap in MITRE's coverage | a gap in **the bank's controls** |
| Hardest family | 2-hop artifact pivot | **3-hop blast radius** |

`blast_radius` is the one that justifies the domain: *"if this data source changed,
which regulatory submissions are exposed?"* has an answer that appears in **no source
record**. It is the transitive closure of `DataSource <-DEPENDS_ON- Model -FEEDS-> …
-> Submission`, and a document-shaped baseline cannot produce it at all.

**It needed no change to the generator, the judge, the runner, or the eval graph** —
238 probes, and every harness invariant held: oracle 100.0%, constant "yes" exactly
50.0%, fabrication caught.

Model risk also carries the **EU AI Act** alongside SR 11-7, Basel III, IFRS 9, ECB
TRIM and five more, and is fully synthetic — compliance questions with a derived
answer key and no disclosure risk are rare.

### What adding it found

The judge's vocabulary labels were a constant in the runner: correct for the domain
they were written against, and silently wrong for the next. On model risk **none of
the security labels exist**, so the vocabulary was empty and every real control name
would have been reported as an invented one. Labels now live with the domain that
owns them, an empty vocabulary is a hard error rather than a plausible number, and a
test builds every shipped profile's real graph to check it.

This is the same defect as the "Detect" one below, re-made through a new code path a
few hours later. New paths do not inherit fixes.

## Layout

```
aieval/sourcegraph.py     the read surface: InMemoryGraph + SamyamaGraph
aieval/sources/           d3fend, attack, and the federated security domain
aieval/generator/         probes, families, suite assembly
aieval/evalgraph/         EVAL-05 schema + Cypher writer
aieval/queries/           EVAL-06 query library
profiles/                 one YAML per domain
```

## Development

```bash
make test     # 448 tests (one skipped without bank-model-risk-kg)
make lint
make docs     # regenerate schema/ and docs/ from the code that defines them
```

Suites are byte-reproducible: no clocks, no `random`, no set-iteration order in an
id. Rebuild from the same sources and every probe id is identical, which is what
makes a score attributable to a model rather than to a regenerated question set.

## Provenance

Sources, licences and retrieval dates are in [`DATASET_CARD.md`](DATASET_CARD.md).
Nothing upstream is vendored — `make fetch` retrieves it.
