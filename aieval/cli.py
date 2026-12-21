"""Command line: build a suite, emit the eval graph, show what was built.

    python -m aieval build   --profile profiles/security.yaml
    python -m aieval coverage --profile profiles/security.yaml
    python -m aieval schema  > schema/eval_graph.cypher

`build` writes three artifacts to `data/build/<profile>/`:

    suite.json        the probes, golds and evidence
    report.json       counts, strata, caps applied, dataset hashes
    eval_graph.cypher the suite as eval-graph writes

One command, no engine required, reproducible from the fetched sources (EVAL-01).
"""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from pathlib import Path

from . import profile as profile_module
from .evalgraph import loader as evalloader
from .evalgraph import schema as evalschema
from .generator import build as builder
from .runner import run as runner
from .runner.models import BASELINES


def _load(profile_path: str):
    return profile_module.load(profile_path)


def cmd_build(args) -> int:
    prof = _load(args.profile)
    suite = builder.build(prof, args.raw_dir)

    out_dir = Path(args.out) / prof.name
    out_dir.mkdir(parents=True, exist_ok=True)

    (out_dir / "suite.json").write_text(
        json.dumps(suite.to_dict(), indent=1, sort_keys=True), encoding="utf-8"
    )
    (out_dir / "report.json").write_text(
        json.dumps(suite.report, indent=1, sort_keys=True), encoding="utf-8"
    )
    writer = evalloader.write_suite(suite)
    (out_dir / "eval_graph.cypher").write_text(writer.text(), encoding="utf-8")

    report = suite.report
    print(f"suite         {prof.name}  ({prof.domain})")
    print(f"probes        {report['probe_count']}")
    print(
        f"held out      {report['held_out']} "
        f"({report['held_out_fraction_actual']:.1%} of the suite)"
    )
    print(f"unanswerable  {report['unanswerable']}")
    print(f"suite id      {evalloader.suite_uid(suite)}")
    print()
    print("by family")
    for family, count in report["by_family"].items():
        capped = report["truncated_families"].get(family)
        note = f"   (capped from {capped['generated']})" if capped else ""
        print(f"  {family:<32} {count:>5}{note}")
    print()
    print("by difficulty")
    for level, count in report["by_difficulty"].items():
        print(f"  {level:<32} {count:>5}")
    print()
    print(f"eval-graph writes  {len(writer.statements)} statements")
    print(f"written to         {out_dir}/")
    return 0


def cmd_run(args) -> int:
    prof = _load(args.profile)
    graph = builder.load_source(prof, args.raw_dir)
    suite = builder.build(prof, args.raw_dir, graph=graph)
    vocabulary = runner.vocabulary_for_profile(prof, graph)

    if args.model not in BASELINES:
        print(
            f"unknown model {args.model!r}; available baselines: "
            f"{', '.join(sorted(BASELINES))}",
            file=sys.stderr,
        )
        return 1
    model = BASELINES[args.model]

    result = runner.run(model, suite, vocabulary, limit=args.limit)

    out_dir = Path(args.out) / prof.name / "runs"
    out_dir.mkdir(parents=True, exist_ok=True)
    # A --limit run is written beside the full run, not over it.
    stem = model.model_id + (f".limit-{args.limit}" if args.limit else "")
    path = out_dir / f"{stem}.json"
    path.write_text(json.dumps(result.to_dict(), indent=1, sort_keys=True), encoding="utf-8")

    writer = evalloader.write_run_result(result, suite)
    (out_dir / f"{stem}.cypher").write_text(writer.text(), encoding="utf-8")

    summary = result.summary
    print(f"model        {model.model_id}")
    print(f"run          {result.run_id}")
    print(f"responses    {summary['responses']}")
    print(f"pass rate    {summary['pass_rate']:.1%}")
    print(f"mean score   {summary['mean_score']:.3f}")
    print(f"hallucinated {summary['hallucination_rate']:.1%}")
    print()
    print("by verdict")
    for verdict, count in summary["by_verdict"].items():
        if count:
            print(f"  {verdict:<16} {count:>5}")
    print()
    print(f"{'by family':<32} {'n':>5} {'pass':>7} {'mean':>7}")
    for family, stats in result.by_family.items():
        print(
            f"  {family:<30} {stats['responses']:>5} "
            f"{stats['pass_rate']:>6.1%} {stats['mean_score']:>7.3f}"
        )
    print()
    print(f"{'split':<32} {'n':>5} {'pass':>7}")
    for split, stats in result.by_split.items():
        print(f"  {split:<30} {stats['responses']:>5} {stats['pass_rate']:>6.1%}")
    print()
    print(f"written to   {path}")
    return 0


def cmd_coverage(args) -> int:
    prof = _load(args.profile)
    module = importlib.import_module(prof.source)
    graph = module.build(args.raw_dir)
    if not hasattr(module, "coverage"):
        print(f"source {prof.source} reports no coverage", file=sys.stderr)
        return 1
    stats = module.coverage(graph)
    print(json.dumps({"source_graph": graph.summary(), "coverage": stats}, indent=1))
    return 0


def cmd_schema(args) -> int:
    print(evalschema.schema_cypher())
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aieval", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--profile", default="profiles/security.yaml")
    common.add_argument("--raw-dir", default="data/raw")

    p_build = sub.add_parser("build", parents=[common], help="generate a suite")
    p_build.add_argument("--out", default="data/build")
    p_build.set_defaults(func=cmd_build)

    p_run = sub.add_parser("run", parents=[common], help="run a model against the suite")
    p_run.add_argument("--model", default="baseline-oracle")
    p_run.add_argument("--limit", type=int, default=None)
    p_run.add_argument("--out", default="data/build")
    p_run.set_defaults(func=cmd_run)

    p_cov = sub.add_parser("coverage", parents=[common], help="report source coverage")
    p_cov.set_defaults(func=cmd_coverage)

    p_schema = sub.add_parser("schema", help="print the eval-graph schema as Cypher")
    p_schema.set_defaults(func=cmd_schema)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
