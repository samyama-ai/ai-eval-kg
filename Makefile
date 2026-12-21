VENV ?= $(HOME)/projects/venv/bin
PROFILE ?= profiles/security.yaml
MODEL ?= baseline-oracle
RAW ?= data/raw

.PHONY: fetch build all-domains run baselines example coverage test lint schema docs clean

## Download the source ontologies. Not vendored: they are MITRE's to publish.
##
## D3FEND is pinned to a release and checked against data/SHA256SUMS: its
## unversioned URLs moved, and the old ones now serve a 404 page that a plain
## `curl -o` saved as if it were the data. Every download goes to a `.part`
## file, fails on an HTTP error (`-f`), and is renamed only once it is whole:
## the two D3FEND files only after *both* match (aieval/checksums.py).
## ATT&CK and APOLLO-SV are not pinned yet: they are fetched at their latest.
D3FEND_VERSION ?= 1.6.0
D3FEND_URL := https://d3fend.mitre.org/ontologies/d3fend/$(D3FEND_VERSION)
CURL := curl -fsSL --retry 3 --max-time 900

fetch:
	mkdir -p $(RAW)
	$(CURL) -o $(RAW)/d3fend.csv.part $(D3FEND_URL)/d3fend.csv
	$(CURL) -o $(RAW)/d3fend-full-mappings.json.part $(D3FEND_URL)/d3fend-full-mappings.json
	$(VENV)/python -m aieval.checksums data/SHA256SUMS $(RAW) d3fend.csv d3fend-full-mappings.json
	gh api repos/mitre-attack/attack-stix-data/contents/enterprise-attack/enterprise-attack.json \
	  -H "Accept: application/vnd.github.raw" > $(RAW)/enterprise-attack.json.part
	mv $(RAW)/enterprise-attack.json.part $(RAW)/enterprise-attack.json
	$(CURL) -o $(RAW)/apollo_sv.owl.part http://purl.obolibrary.org/obo/apollo_sv.owl
	mv $(RAW)/apollo_sv.owl.part $(RAW)/apollo_sv.owl
	@ls -la $(RAW)

## Build and run every shipped profile.
all-domains:
	@for p in security model-risk apollo-sv; do \
	  $(VENV)/python -m aieval build --profile profiles/$$p.yaml --raw-dir $(RAW) | head -4; \
	  echo; \
	done

## Generate the suite, the report and the eval-graph writes.
build:
	$(VENV)/python -m aieval build --profile $(PROFILE) --raw-dir $(RAW)

## Run a model against the suite. MODEL=baseline-oracle|refusing|empty|fabricating
run:
	$(VENV)/python -m aieval run --profile $(PROFILE) --raw-dir $(RAW) --model $(MODEL)

## Run every baseline. The harness check: each score is known before the run.
baselines:
	@for m in baseline-oracle baseline-refusing baseline-empty baseline-fabricating; do \
	  $(VENV)/python -m aieval run --profile $(PROFILE) --raw-dir $(RAW) --model $$m \
	    | head -6; echo; \
	done

## The example KG: the security build and one run per baseline, in
## data/build/security/ (eval_graph.cypher, then runs/*.cypher). The runs are what
## put Metric and Incident nodes in it (the fabricating baseline raises incidents).
## Old runs are removed first: `build` keeps runs/, and a leftover run (a
## `--limit` smoke run, or one from an earlier suite id) would change the counts.
example:
	rm -rf data/build/security/runs
	$(MAKE) build PROFILE=profiles/security.yaml
	$(MAKE) baselines PROFILE=profiles/security.yaml

## How much of the source ontology the answer key actually covers.
coverage:
	$(VENV)/python -m aieval coverage --profile $(PROFILE) --raw-dir $(RAW)

test:
	$(VENV)/python -m pytest tests/ -q --cov=aieval --cov-report=term-missing

lint:
	$(VENV)/python -m ruff check aieval tests

## Regenerate the checked-in schema and query docs from the code that defines them.
schema:
	$(VENV)/python -m aieval schema > schema/eval_graph.cypher

docs: schema
	$(VENV)/python -c "from aieval.queries import library; print(library.as_markdown())" \
	  > docs/query-library.md

clean:
	rm -rf data/build .pytest_cache .coverage
	find . -name __pycache__ -type d -exec rm -rf {} +
