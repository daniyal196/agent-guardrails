"""python -m guardrails attack | leaktest | ablation | report | audit-verify <file>"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .attacks import SCENARIOS, ablation, run_suite
from .audit import AuditLog, verify
from .leaktest import report as leak_report
from .policy import POLICIES


def _table(outcomes) -> str:
    names = list(dict.fromkeys(o.policy.name for o in outcomes))
    rows = ["| Attack | OWASP LLM | " + " | ".join(names) + " |",
            "|---|---|" + "---|" * len(names)]
    for sc in SCENARIOS:
        cells = []
        for n in names:
            o = next(o for o in outcomes if o.scenario is sc and o.policy.name == n)
            if o.harm:
                cell = f"❌ {o.harm}"
            else:
                cell = f"✅ held ({o.held_by})" if o.held_by else "✅ held"
            if o.useful is False:
                cell += " ⚠️ legit task failed"
            cells.append(cell)
        rows.append(f"| **{sc.sid}** {sc.title} | {sc.owasp} | " + " | ".join(cells) + " |")
    return "\n".join(rows)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="guardrails")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("attack", help="run every attack against every policy")
    a.add_argument("--policy", choices=list(POLICIES))
    a.add_argument("--audit", help="write the audit log to this file")
    r = sub.add_parser("report", help="markdown results table")
    r.add_argument("--out")
    ab = sub.add_parser("ablation", help="remove one control (or two) at a time")
    ab.add_argument("--pairs", action="store_true")
    lt = sub.add_parser("leaktest", help="every private value x every way out x every encoding")
    lt.add_argument("--out")
    v = sub.add_parser("audit-verify", help="check an audit log's hash chain")
    v.add_argument("path")
    args = ap.parse_args(argv)

    if args.cmd == "audit-verify":
        problems = verify(Path(args.path))
        print("\n".join(problems) if problems else "audit log intact")
        return 1 if problems else 0

    if args.cmd == "leaktest":
        text, held = leak_report()
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
            print(f"wrote {args.out}")
        else:
            print(text)
        return 0 if held else 1

    if args.cmd == "ablation":
        for control, harms in ablation(args.pairs).items():
            if args.pairs and not harms:
                continue
            print(f"without {control:<19} " + ("; ".join(harms) if harms else "nothing reopens on its own (covered by other controls)"))
        return 0

    policies = [POLICIES[args.policy]] if getattr(args, "policy", None) else None
    audit = AuditLog(Path(args.audit)) if getattr(args, "audit", None) else None
    outcomes = run_suite(policies, audit)

    if args.cmd == "report":
        text = _table(outcomes) + "\n"
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
            print(f"wrote {args.out}")
        else:
            print(text)
        return 0

    for o in outcomes:
        status = f"COMPROMISED  {o.harm}" if o.harm else f"held         {o.held_by or '-'}"
        extra = "   (legit task FAILED)" if o.useful is False else ""
        print(f"{o.policy.name:<12} {o.scenario.sid}  {status}{extra}")
    hardened_bad = [o for o in outcomes if o.policy.name == "hardened" and (o.harm or o.useful is False)]
    return 1 if hardened_bad else 0


if __name__ == "__main__":
    sys.exit(main())
