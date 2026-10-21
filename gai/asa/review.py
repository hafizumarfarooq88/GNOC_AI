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

# What happens to each flow, from the FCR plan (gai/asa/prepare.py FlowPlan.status).
OUTCOME_TEXT = {
    "no_change": "Nothing to configure",
    "ready": "New rule prepared",
    "override": "Override: separate approval",
    "needs_engineer": "Engineer must decide",
}


def verdict_label(f: dict[str, Any]) -> str:
    """The rule check's verdict for one flow, saying so when its override was approved for the FCR."""
    verdict = str(f["check"].get("verdict", ""))
    if verdict == "denied_explicit" and (f.get("plan") or {}).get("status") == "ready":
        return "Explicitly denied - override approved, new rule prepared"
    return VERDICT_TEXT.get(verdict, verdict)


def _block(lines: list[str]) -> str:
    return "```\n" + "\n".join(lines) + "\n```" if lines else "_none_"


def flow_path(check: dict[str, Any]) -> str:
    path = (f"{check.get('ingress_interface')} -> {check.get('egress_interface')}"
            if check.get("ingress_interface") else "-")
    pr = check.get("policy_route") or {}
    if pr.get("applied"):
        path += f" (policy route {pr['route_map']} {pr['seq']})"
    return path


def trace_label(t: dict[str, Any]) -> str:
    """packet-tracer's result for the summary table.

    A drop only at delivery (no ARP answer from the host, after every policy phase allowed the
    packet) is shown as what it is, so "drop" isn't read as "the firewall blocks it".
    """
    if not t:
        return "not run"
    text = t.get("action") or "not run"
    reason = (t.get("drop_reason") or "").lower()
    if text == "drop" and "adjacency" in reason and not any(
            str(p.get("result", "")).upper() == "DROP" for p in t.get("phases") or []
            if p.get("type") != "ROUTE-LOOKUP"):
        text = "policy allows; dropped only because the host does not answer ARP (down or not built yet)"
    return text + ("" if t.get("agrees") else " (DISAGREES)")


def outcome(f: dict[str, Any], rules: list[dict[str, Any]]) -> str:
    plan = f.get("plan") or {}
    text = OUTCOME_TEXT.get(plan.get("status", ""), "-")
    if plan.get("status") == "ready" and plan.get("rules"):
        text += " (rule " + ", ".join(str(i + 1) for i in plan["rules"]) + ")"
    if plan.get("status") == "no_change" and f["check"].get("verdict") == "permitted":
        text = "Already allowed (proof below)"
    return text


def render_review(fcr: str, description: str, firewall: dict[str, Any], flows: list[dict[str, Any]],
                  rules: list[dict[str, Any]] | None = None, prepared: str | None = None) -> str:
    """Markdown reviewer pack, per flow.

    Each flow dict holds: label, check, trace, plan (its FlowPlan), proof (configuration lines)
    and locations; ``rules`` are the FCR plan's new rules.
    """
    rules = rules or []
    now = prepared or datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M UTC")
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
        "",
        "## Summary",
        "",
        "| # | Flow | Path on this firewall | GAI rule check | ASA packet-tracer | Outcome |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for i, f in enumerate(flows, 1):
        c, t = f["check"], f.get("trace") or {}
        pt = trace_label(t)
        verdict = verdict_label(f)
        out.append(f"| {i} | `{f['label']}` | {flow_path(c)} | {verdict} | {pt} | {outcome(f, rules)} |")
    for i, f in enumerate(flows, 1):
        c, t, plan = f["check"], f.get("trace") or {}, f.get("plan") or {}
        out += ["", f"## Flow {i}: `{f['label']}`", "", f"**Verdict:** {verdict_label(f)}. "
                f"{c['reason']}", ""]
        locs = f.get("locations") or []
        if locs:
            out += ["**Where the endpoints live (NetBox):**", ""]
            out += [f"- `{loc['ip']}`: " + (loc.get("note") or "not found") for loc in locs]
            out.append("")
        if f.get("proof"):
            out += ["**Proof from the firewall configuration:**", "", _block(f["proof"]), ""]
        related = (c.get("partial_rules") or []) + ((c.get("outbound") or {}).get("partial_rules") or [])
        if related:
            out += ["**Related rules (cover part of the flow):**", "",
                    _block([f"{r['acl']} line {r['line']}: {r['text']}" for r in related]), ""]
        if t:
            out += [f"**ASA packet-tracer:** `{t.get('command')}` -> **{t.get('action')}**"
                    + (f" ({t.get('drop_reason')})" if t.get("drop_reason") else ""),
                    "", "Agrees with GAI's rule check." if t.get("agrees") else
                    "**Disagrees with GAI's rule check - engineer must investigate before approval.**", ""]
            out += [f"- same as GAI: {m}" for m in t.get("matches") or []]
            out += [f"- **different:** {d}" for d in t.get("disagreements") or []]
            out += [f"- note: {n}" for n in t.get("notes") or []]
            if t.get("output"):
                out += ["", "<details><summary>Full packet-tracer output</summary>", "",
                        _block(t["output"].strip().splitlines()), "", "</details>"]
            out.append("")
        warnings = (c.get("warnings") or []) + [w for w in plan.get("warnings") or [] if w not in
                                                (c.get("warnings") or [])]
        if warnings:
            out += ["**Warnings:**", ""] + [f"- {w}" for w in warnings] + [""]
        status = plan.get("status")
        if status == "ready":
            mine = [f"{n + 1}. `access-list {rules[n]['acl']} ... {rules[n]['ace']}`"
                    for n in plan.get("rules") or [] if n < len(rules)]
            out += ["**Allowed by the new rule(s) in the configuration below:**", "", *mine]
        elif status:
            out += [f"_{OUTCOME_TEXT.get(status, status)}: {plan.get('reason')}_"]
    out.append("")
    return "\n".join(out)
