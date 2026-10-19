"""The reviewer pack: one Markdown page per FCR that an engineer reads before approving."""
from __future__ import annotations

import datetime
from typing import Any

VERDICT_TEXT = {
    "permitted": "Already allowed - no change needed",
    "denied_implicit": "Not allowed - new rule prepared",
    "denied_explicit": "Explicitly denied - override needs engineer approval",
    "partial": "Partly allowed - engineer must review",
    "not_in_path": "Does not cross this firewall",
    "no_route": "Not on this firewall's path",
    "needs_engineer": "Engineer must review",
}


def _block(lines: list[str]) -> str:
    return "```\n" + "\n".join(lines) + "\n```" if lines else "_none_"


def render_review(fcr: str, description: str, firewall: dict[str, Any], flows: list[dict[str, Any]]) -> str:
    """Markdown reviewer pack. Each flow dict holds: check, trace, change, locations (optional)."""
    now = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M UTC")
    out = [
        f"# {fcr} - reviewer pack",
        "",
        f"{description}".strip(),
        "",
        "| | |",
        "| --- | --- |",
        f"| Firewall | {firewall.get('name')} ({firewall.get('host')}), ASA {firewall.get('version')} "
        f"on {firewall.get('model')} |",
        f"| Prepared | {now} by GAI (deterministic scripts, no change made to any firewall) |",
        "| Approval | Pending engineer review |",
        "",
        "## Summary",
        "",
        "| # | Flow | Path on this firewall | GAI rule check | ASA packet-tracer | Action |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for i, f in enumerate(flows, 1):
        c, t, ch = f["check"], f.get("trace") or {}, f.get("change") or {}
        path = (f"{c.get('ingress_interface')} -> {c.get('egress_interface')}"
                if c.get("ingress_interface") else "-")
        out.append(f"| {i} | `{f['label']}` | {path} | {VERDICT_TEXT.get(c['verdict'], c['verdict'])} | "
                   f"{(t.get('action') or 'not run')} | {ch.get('status', '-')} |")
    for i, f in enumerate(flows, 1):
        c, t, ch = f["check"], f.get("trace") or {}, f.get("change") or {}
        out += ["", f"## Flow {i}: `{f['label']}`", "", f"**Verdict:** {VERDICT_TEXT.get(c['verdict'])}. "
                f"{c['reason']}", ""]
        locs = f.get("locations") or []
        if locs:
            out += ["**Where the endpoints live (NetBox):**", ""]
            for loc in locs:
                out.append(f"- `{loc['ip']}`: " + (loc.get("note") or "not found"))
            out.append("")
        if c.get("matched_rule"):
            r = c["matched_rule"]
            out += [f"**Deciding rule:** `{r['acl']}` line {r['line']}", "", _block([r["text"]]), ""]
        if c.get("partial_rules"):
            out += ["**Related rules (cover part of the flow):**", "",
                    _block([f"{r['acl']} line {r['line']}: {r['text']}" for r in c["partial_rules"]]), ""]
        if t:
            agree = t.get("agrees")
            out += [f"**ASA packet-tracer:** `{t.get('command')}` -> **{t.get('action')}**"
                    + (f" ({t.get('drop_reason')})" if t.get("drop_reason") else ""),
                    "", "Agrees with GAI's rule check." if agree else
                    "**Disagrees with GAI's rule check - engineer must investigate before approval.**", ""]
            if t.get("acl_config"):
                out += [_block(t["acl_config"]), ""]
        warnings = (c.get("warnings") or []) + (ch.get("warnings") or [])
        if warnings:
            out += ["**Warnings:**", ""] + [f"- {w}" for w in warnings] + [""]
        if ch.get("status") == "ready":
            out += ["### Configuration to apply", "", _block(ch["commands"]), "",
                    "### Rollback", "", _block(ch["rollback"]), "",
                    "### Checks before", "", _block(ch["pre_checks"]), "",
                    "### Checks after (expect packet-tracer `Action: allow`)", "", _block(ch["post_checks"])]
        elif ch:
            out += [f"_No configuration: {ch.get('reason')}_"]
    out.append("")
    return "\n".join(out)
