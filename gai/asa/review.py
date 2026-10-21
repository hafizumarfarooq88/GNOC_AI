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
        pr = c.get("policy_route") or {}
        if pr.get("applied"):
            path += f" (policy route {pr['route_map']} {pr['seq']})"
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
        pr = c.get("policy_route") or {}
        if pr:
            if pr.get("applied"):
                how = f"sends it out {pr.get('egress_interface')}"
                how += f" via {pr['next_hop']}" if pr.get("next_hop") else ""
            else:
                how = "matches, but normal routing still decides"
            out += [f"**Policy routing on {pr['interface']}:** route-map `{pr['route_map']}` entry "
                    f"{pr['seq']} {how}.", "", _block(pr.get("lines") or []), ""]
        ob = c.get("outbound") or {}
        if c.get("matched_rule"):
            r = c["matched_rule"]
            out += [f"**Inbound deciding rule:** `{r['acl']}` line {r['line']}", "", _block([r["text"]]), ""]
        elif c.get("acl"):
            out += [f"**Inbound:** `{c['acl']}`, no line matches (implicit deny).", ""]
        if ob:
            if ob.get("matched_rule"):
                r = ob["matched_rule"]
                out += [f"**Outbound deciding rule on {ob['interface']}:** `{r['acl']}` line {r['line']}", "",
                        _block([r["text"]]), ""]
            else:
                out += [f"**Outbound on {ob['interface']}:** `{ob['acl']}`: {ob.get('reason')}", ""]
        else:
            out += [f"**Outbound:** no outbound ACL on {c.get('egress_interface') or '-'}.", ""]
        related = (c.get("partial_rules") or []) + (ob.get("partial_rules") or [])
        if related:
            out += ["**Related rules (cover part of the flow):**", "",
                    _block([f"{r['acl']} line {r['line']}: {r['text']}" for r in related]), ""]
        if t:
            agree = t.get("agrees")
            out += [f"**ASA packet-tracer:** `{t.get('command')}` -> **{t.get('action')}**"
                    + (f" ({t.get('drop_reason')})" if t.get("drop_reason") else ""),
                    "", "Agrees with GAI's rule check." if agree else
                    "**Disagrees with GAI's rule check - engineer must investigate before approval.**", ""]
            out += [f"- same as GAI: {m}" for m in t.get("matches") or []]
            out += [f"- **different:** {d}" for d in t.get("disagreements") or []]
            out += [f"- note: {n}" for n in t.get("notes") or []]
            out.append("")
            applied = [f"access-group {a['acl']} {a['direction']}"
                       + (f" interface {a['interface']}" if a.get("interface") else "") + f" -> {a['result']}"
                       for a in t.get("acls") or []]
            lines = [x for a in t.get("acls") or [] for x in a.get("lines", [])]
            if applied:
                out += [_block(applied + lines + (t.get("policy_route") or [])), ""]
            elif t.get("acl_config"):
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
