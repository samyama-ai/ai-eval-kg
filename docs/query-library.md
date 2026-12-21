| ID | Category | Question |
|---|---|---|
| `EQ-01` | regression-attribution | Which probes did this run get wrong that the previous run got right? |
| `EQ-02` | regression-attribution | Which stratum accounts for most of the regression between two runs? |
| `EQ-03` | regression-attribution | Which probes has this model never once answered correctly, across every run? |
| `EQ-04` | evidence-tracing | For a failed probe, what is the full path from the answer back to the source? |
| `EQ-05` | evidence-tracing | Which probes rest on a dataset whose hash has changed since the suite was built? |
| `EQ-06` | evidence-tracing | Are there probes whose gold answer has no evidence attached? |
| `EQ-07` | cross-run-comparison | How do all models compare on the held-out split only? |
| `EQ-08` | cross-run-comparison | Where do two models disagree — one right, the other wrong, on the same probe? |
| `EQ-09` | cross-run-comparison | Which probes does every model get wrong? (the suite's hard core) |
| `EQ-10` | cross-run-comparison | Which probes does every model get right? (the suite's dead weight) |
| `EQ-11` | failure-clustering | Do failures cluster on one probe family? |
| `EQ-12` | failure-clustering | Does the model hallucinate specifically on unanswerable probes? |
| `EQ-13` | failure-clustering | Does accuracy fall as the gold answer set grows? |
| `EQ-14` | failure-clustering | Which negative pair-verification probes fooled the model? (false-positive bias) |
| `EQ-15` | failure-clustering | Is the model weaker on sub-techniques than on top-level techniques? |
| `EQ-16` | failure-clustering | Which incidents did each run raise, and which probes do they touch? |
| `EQ-17` | contamination-detection | Is the model unusually strong on the visible split versus the held-out split? |
| `EQ-18` | contamination-detection | Which probes are answered correctly by every model but are rated hard? |
| `EQ-19` | contamination-detection | Which runs used a suite built from a dataset version no longer current? |
| `EQ-20` | suite-integrity | What is the held-out fraction actually achieved, per family? |
| `EQ-21` | suite-integrity | Do any two probes in the suite share a gold answer and a question? |
| `EQ-22` | suite-integrity | How many probes exist per difficulty, and is any family single-difficulty? |
| `EQ-23` | suite-integrity | Which datasets does this suite depend on, and what were their hashes? |
| `EQ-24` | suite-integrity | Are there responses with no judgment, i.e. scored runs with gaps? |
| `EQ-25` | suite-integrity | Which probes in the suite were never presented in a given run? |
