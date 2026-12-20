#!/usr/bin/env python3
"""Unified contributor CLI for SDK preparation/import and local PR preflight checks."""

import argparse
import sys
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parent
for _sub in (_SCRIPTS / "crawl", _SCRIPTS / "rules"):
    if str(_sub) not in sys.path:
        sys.path.insert(0, str(_sub))

import catalog_lookup
import check_contribution
import sdk_contribute
import validate
from rulelib import ROOT, RuleError


def _cmd_sdk_prepare(args):
    specs = sdk_contribute.parse_sdk_spec(args.artifacts)
    result = sdk_contribute.prepare_sdk_job(args.root, specs, work_dir=args.work_dir)
    print(f"Prepared SDK job: {result['job_dir']}")
    print(f"  brief:    {result['brief']}")
    print(f"  response: {result['response']}")
    if result["owner"]:
        print(f"  existing: {result['owner']}")
    for ref, meta in sorted(result["artifacts"].items()):
        staged = result["job_dir"] / meta["path"]
        print(f"  artifact: {ref} ({meta['repository']}, sha256={meta['sha256']})")
        print(
            f"            staged={staged} namespace={meta['namespace']} "
            f"classes={meta['class_count']} (in namespace: {meta['namespace_class_count']})"
        )
        if meta.get("approved_root"):
            print(f"            approvedImplementationRoot={meta['approved_root']}")
    for warn in result.get("warnings", ()):
        print(f"WARNING: {warn}", file=sys.stderr)
    return 0


def _cmd_sdk_apply(args):
    historical = None
    if args.historical:
        historical = sdk_contribute.parse_sdk_spec(args.historical)
        missing_local = [ref for ref, path in historical.items() if path is None]
        if missing_local:
            raise RuleError(
                "Historical overrides must provide local AAR paths (group:artifact@version=/path/to/file.aar): "
                + ", ".join(missing_local)
            )
    result = sdk_contribute.apply_sdk_job(
        args.root,
        args.job_dir,
        response_path=args.response,
        historical_files=historical,
    )
    print(result["summary"], end="")
    return 0


def _cmd_check(args):
    rc = check_contribution.main(
        [
            "--root",
            str(args.root),
            *(["--base", args.base] if args.base else []),
            *(["--head", args.head] if args.head else []),
            *(["--allow-history-rewrite"] if args.allow_history_rewrite else []),
            *(["--allow-v2-rule-link"] if args.allow_v2_rule_link else []),
            *(["--allow-head-namespaces"] if args.allow_head_namespaces else []),
            *(["--allow-large"] if args.allow_large else []),
        ]
    )
    if rc != 0:
        return rc
    if not args.skip_validate:
        print("Validating brands and running two deterministic v2 catalog builds...", flush=True)
        validate.check_brands(args.root)
        validate.load_sdk_archive(args.root)
        validate.check_determinism(args.root)
    return 0


def _cmd_lookup(args):
    argv = ["--root", str(args.root)]
    if args.from_file is not None:
        argv.extend(["--from-file", str(args.from_file)])
    if args.as_json:
        argv.append("--json")
    argv.extend(args.queries)
    return catalog_lookup.main(argv)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="Catalog repository root")
    top = parser.add_subparsers(dest="group", required=True)

    sdk_parser = top.add_parser("sdk", help="Prepare or apply a verified SDK contribution")
    sdk_sub = sdk_parser.add_subparsers(dest="action", required=True)

    prep = sdk_sub.add_parser("prepare", help="Stage Maven or local AARs and write brief.txt")
    prep.add_argument("--work-dir", type=Path, help="Custom job directory (defaults under .local/contribute/sdk/)")
    prep.add_argument(
        "artifacts",
        nargs="+",
        metavar="ARTIFACT",
        help="group:artifact:version or group:artifact@version=/path/to/file.aar",
    )
    prep.set_defaults(func=_cmd_sdk_prepare)

    app = sdk_sub.add_parser("apply", help="Validate response.yaml against pinned AARs and update catalog")
    app.add_argument("job_dir", type=Path, help="Job directory produced by 'sdk prepare'")
    app.add_argument("--response", type=Path, help="Path to YAML response (defaults to <job_dir>/response.yaml)")
    app.add_argument(
        "--historical",
        action="append",
        metavar="COORD@VER=PATH",
        help="Optional local historical AAR for capability re-verification (repeatable)",
    )
    app.set_defaults(func=_cmd_sdk_apply)

    chk = top.add_parser("check", help="Run contribution policy checks and full catalog validation")
    chk.add_argument(
        "--base",
        help="Base git ref (defaults to merge-base with origin/main or main, falling back to HEAD)",
    )
    chk.add_argument("--head", help="Head git ref (omit for working tree including untracked files)")
    chk.add_argument("--allow-history-rewrite", action="store_true")
    chk.add_argument("--allow-v2-rule-link", action="store_true")
    chk.add_argument("--allow-head-namespaces", action="store_true")
    chk.add_argument("--allow-large", action="store_true")
    chk.add_argument("--skip-validate", action="store_true", help="Run only PR policy checks without full build")
    chk.set_defaults(func=_cmd_check)

    lkp = top.add_parser("lookup", help="Check whether classes or package prefixes are already covered")
    lkp.add_argument("--from-file", type=Path, help="Read newline-delimited queries from file ('-' for stdin)")
    lkp.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    lkp.add_argument("queries", nargs="*", help="Class names or dotted package prefixes (e.g. cn.jpush.android.)")
    lkp.set_defaults(func=_cmd_lookup)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (RuleError, ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
