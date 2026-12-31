#!/usr/bin/env python3
"""Run every ASA step for one FCR, in order, by calling the individual GAI scripts.

This is exactly what the GAI agent does for an ASA firewall change request, without any AI:

  0. fcr-word-intent-import.py        read the FCR Word document (with --fcr-file)
     fcr-destinations-check.py      resolve DNS names and URLs; internal, our public range or internet
     fcr-intent-validate.py           check the request before touching the firewall
  1. asa-firewall-login-check.py      log in, identify the firewall
  2. asa-firewall-config-collect.py   read interfaces, routes, ACLs, objects
  3. netbox-ipam-sync.py              keep NetBox up to date with what the firewall reports
     netbox-ip-address-check.py       which DC, firewall and DMZ each endpoint lives in
  4. asa-fcr-coverage-check.py        already allowed? which rule? or where a new rule goes
  5. asa-packet-tracer-validate.py    the ASA's own verdict, compared with GAI's
  6. asa-change-commands-generate.py  one configuration for the whole FCR, reusing existing objects,
                                      with rollback and checks, for the engineer to approve; an
                                      internet host gets the deny-to-private-ranges + permit-any pair
  7. fcr-reviewer-pack-export.py      the evidence report (<FCR>_<date>_<time>UTC_evidence.docx and
                                      _review.md, plus _config.txt and _rollback.txt if a change is needed)

Flows come from --fcr-file (the FCR .docx, or an intent JSON a person or the AI agent
reviewed), from --flow, or both. Every step prints the exact command it ran, so an engineer can
repeat any step by hand.

Changes firewalls: no (every step is read-only; the configuration is prepared, not applied)
Database locks: none

Before running:
- SSH from this server to the ASA works with a read-only GAI user (see asa-firewall-login-check.py).
- For the NetBox steps: NETBOX_URL and the token credential (see netbox-ipam-sync.py), or --skip-netbox.

Examples:
    scripts/run-all-asa-fcr-steps.py --fcr-file input/fcr/FCR-2001.docx --host fw-dc1-edge01.example.com \\
        --cred-ref asa-lab --site DC1
    scripts/run-all-asa-fcr-steps.py --fcr-file tests/fixtures/fcr/FCR-2001-sample.docx \\
        --host fw-dc1-edge01 --replay tests/fixtures/asa/demo --skip-netbox
    scripts/run-all-asa-fcr-steps.py --fcr FCR-1001 --description "App tier access" \\
        --host fw-dc1-edge01.example.com --cred-ref asa-lab --site DC1 \\
        --flow 10.10.0.25,10.20.20.30,tcp,8443 --flow 10.10.0.25,10.20.10.10,tcp,443
    scripts/run-all-asa-fcr-steps.py --fcr FCR-1001 --host fw-dc1-edge01 --replay tests/fixtures/asa/demo \\
        --skip-netbox --flow 10.10.0.25,10.20.20.30,tcp,8443
"""
from __future__ import annotations

import argparse
import ipaddress
import re
import sys
from pathlib import Path
from typing import Any

from gai.asa.cli import now, read_json
from gai.asa.review import VERDICT_TEXT
from gai.fcr.intent import FcrIntent
from gai.fcr.word import read_word_fcr
from gai.results import DeviceResult, RunResult
from gai.runs import default_spool_recorder_from_env, run_status_from_result
from gai.script_common import build_parser, run
from gai.steps import Steps, say


def parse_flow(text: str) -> dict[str, str]:
    parts = [p.strip() for p in text.split(",")]
    if len(parts) < 2:
        raise argparse.ArgumentTypeError("--flow is SRC,DST[,PROTO[,PORT]]")
    return {"src": parts[0], "dst": parts[1], "proto": parts[2] if len(parts) > 2 else "tcp",
            "port": parts[3] if len(parts) > 3 else "any"}


def _folder(fcr: str) -> str:
    """The run folder's name: the FCR number with anything unsafe in a path replaced."""
    return re.sub(r"[^A-Za-z0-9._-]+", "-", fcr).strip("-.") or "FCR"


def _failed(started: Any, device: str, error: str) -> RunResult:
    return RunResult(collector="run-all-asa-fcr-steps", started_at=started, finished_at=now(),
                     results=[DeviceResult(device=device, status="failed", error=error)])


def _first_error(doc: dict[str, Any]) -> str:
    """The first error a step reported, for the flow's ERROR column."""
    for r in doc.get("results") or []:
        if isinstance(r, dict) and r.get("error"):
            return str(r["error"])
    if doc.get("error"):
        return str(doc["error"])
    for r in doc.get("results") or []:
        if isinstance(r, dict) and r.get("status") not in (None, "ok"):
            return f"step ended {r.get('status')}: " + "; ".join(str(c) for c in r.get("changes") or [])[:300]
    return "a step failed; see the step log above"


def _read_intent(path: Path) -> FcrIntent | None:
    try:
        return FcrIntent.model_validate(read_json(path)) if path.exists() else None
    except ValueError:
        return None


def _intake(args: argparse.Namespace, steps: Steps) -> tuple[FcrIntent | None, Path | None, str | None]:
    """(intent, intent file in the run folder, error) for --fcr-file."""
    src = Path(args.fcr_file)
    if args.dry_run:
        # QA-C-15: a dry run only prints the steps, so the import never wrote the intent file and
        # the run always failed. Read the document in this process (read-only) and write nothing.
        steps.run("Read the FCR Word document", "fcr-word-intent-import.py",
                  ["--input", str(src), "--output", "<run folder>/intent.json"])
        try:
            intent = (read_word_fcr(src) if src.suffix.lower() == ".docx"
                      else FcrIntent.model_validate(read_json(src)))
        except (OSError, ValueError, KeyError) as exc:
            return None, None, f"the FCR document could not be read: {exc}"
        steps.run("Resolve names and classify destinations (internal or internet)",
                  "fcr-destinations-check.py", ["--input", "<run folder>/intent.json"])
        steps.run("Check the request", "fcr-intent-validate.py", ["--input", "<run folder>/intent.json"])
        return intent, None, None
    if src.suffix.lower() == ".docx":
        staged = Path(args.out_dir or "output/fcr") / "_intake" / f"{src.stem}.json"
        ok, _ = steps.run("Read the FCR Word document", "fcr-word-intent-import.py",
                          ["--input", str(src), "--output", str(staged)])
        if not ok or not staged.exists():
            return None, None, "the FCR document could not be read"
    else:
        staged = src
    intent = FcrIntent.model_validate(read_json(staged))
    out = Path(args.out_dir or f"output/fcr/{_folder(args.fcr or intent.fcr_id or src.stem)}")
    if not args.out_dir and (earlier := _read_intent(out / "intent.json")) and \
            earlier.source_file != intent.source_file:
        # Another document with the same FCR number: keep that run's evidence, use a folder of its own.
        out = out.with_name(f"{out.name}_{_folder(src.stem)}")
        say(f"{out.parent / _folder(args.fcr or intent.fcr_id or src.stem)} holds a run of "
            f"{earlier.source_file} (same FCR number): this run goes to {out}")
    target = out / "intent.json"
    out.mkdir(parents=True, exist_ok=True)
    if staged.resolve() != target.resolve():
        target.write_text(staged.read_text(encoding="utf-8"), encoding="utf-8")
    nb = (["--no-netbox"] if args.skip_netbox else
          [*(["--netbox-url", args.netbox_url] if args.netbox_url else []), "--token-ref", args.token_ref])
    ok, _ = steps.run("Resolve names and classify destinations (internal or internet)",
                      "fcr-destinations-check.py", ["--input", str(target), *nb])
    if not ok:
        return intent, target, "the names in the request could not be resolved (see above)"
    ok, _ = steps.run("Check the request", "fcr-intent-validate.py", ["--input", str(target)])
    if not ok:
        return intent, target, "the request has problems to fix first (see above)"
    return _read_intent(target) or intent, target, None


def main(args: argparse.Namespace) -> RunResult:
    started = now()
    recorder = default_spool_recorder_from_env()
    run_id = (
        recorder.open_run(kind="fcr_device", actor="run-all-asa-fcr-steps")
        if recorder is not None
        else None
    )
    steps = Steps(args.dry_run, recorder=recorder, run_id=run_id)
    results: list[DeviceResult] = []
    final_result: RunResult | None = None
    try:
        intent: FcrIntent | None = None
        intent_file: Path | None = None
        if args.fcr_file:
            say(f"GAI - reading {args.fcr_file}")
            intent, intent_file, error = _intake(args, steps)
            if error:
                final_result = _failed(started, args.fcr_file, error)
                return final_result
        flows = [{**parse_flow(f.flow_arg()), "name": f.name, "scope": f.scope}
                 for f in (intent.flows if intent else [])] + list(args.flow or [])
        fcr = args.fcr or (intent.fcr_id if intent else None)
        if not fcr or not flows:
            final_result = _failed(started, args.host, "give --fcr-file, or --fcr with at least one --flow")
            return final_result
        description = args.description or (intent.title or intent.purpose if intent else "")
        out = intent_file.parent if intent_file else Path(args.out_dir or f"output/fcr/{_folder(fcr)}")
        if not args.dry_run:  # QA-C-6: a dry run must not delete an earlier run's results
            out.mkdir(parents=True, exist_ok=True)
            for old in [*out.glob("flow*-*.*"), *out.glob("change.*"), out / "locations.json"]:
                old.unlink(missing_ok=True)
        disc_path = out / f"discovery-{_folder(args.host)}.json"  # QA-C-26: --host is not a path
        dev = ["--host", args.host, "--port", str(args.port)]
        if args.replay:
            dev += ["--replay", args.replay]
        else:
            if args.cred_ref:
                dev += ["--cred-ref", args.cred_ref]
            if args.enable_ref:
                dev += ["--enable-ref", args.enable_ref]
        nb = [*(["--netbox-url", args.netbox_url] if args.netbox_url else []), "--token-ref", args.token_ref]
        mode = " [replay]" if args.replay else ""
        say(f"GAI - {fcr}: {len(flows)} flow(s) on ASA {args.host}{mode}")

        ok, _ = steps.run("Log in to the firewall", "asa-firewall-login-check.py", dev)
        if not ok:
            final_result = _failed(started, args.host, "login failed")
            return final_result
        ok, _ = steps.run("Discover the firewall configuration", "asa-firewall-config-collect.py",
                          [*dev, "--output", str(disc_path)])
        if not ok:
            final_result = _failed(started, args.host, "discovery failed")
            return final_result
        if recorder is not None and run_id is not None and not args.dry_run and disc_path.exists():
            recorder.register_artifact(run_id, kind="discovery", path=disc_path)

        if not args.skip_netbox:
            steps.run("Update NetBox (IPAM) from the firewall", "netbox-ipam-sync.py",
                      ["--input", str(disc_path), "--site", args.site, *nb])
            ips = sorted({str(ipaddress.ip_network(f[k], strict=False).network_address)
                          if "/" in f[k] else f[k] for f in flows for k in ("src", "dst")})
            loc_path = out / "locations.json"
            steps.run("Locate each endpoint in NetBox (DC, firewall, DMZ)", "netbox-ip-address-check.py",
                      [*[a for ip in ips for a in ("--ip", ip)], *nb, "--output", str(loc_path)])
            if recorder is not None and run_id is not None and not args.dry_run and loc_path.exists():
                recorder.register_artifact(run_id, kind="discovery", path=loc_path)

        for i, f in enumerate(flows, 1):
            label = f"{f['src']} -> {f['dst']} {f['proto']}/{f['port']}"
            say(f"\n##### Flow {i}: {label}")
            check_p, trace_p = (out / f"flow{i}-{kind}.json" for kind in ("check", "trace"))
            ok_c, doc_c = steps.run("Is it already allowed? Which rule?", "asa-fcr-coverage-check.py",
                                ["--input", str(disc_path), "--src", f["src"], "--dst", f["dst"],
                                 "--proto", f["proto"], "--port", f["port"], "--output", str(check_p),
                                 *(["--name", f["name"]] if f.get("name") else []),
                                 *(["--scope", f["scope"]] if f.get("scope") else [])])
            ok_t, doc_t = steps.run("Validate with packet-tracer on the ASA", "asa-packet-tracer-validate.py",
                                [*dev, "--input", str(check_p), "--discovery", str(disc_path),
                                 "--output", str(trace_p)])
            if args.dry_run or not check_p.exists():
                continue
            if recorder is not None and run_id is not None:
                recorder.register_artifact(run_id, kind="check", path=check_p)
                if trace_p.exists():
                    recorder.register_artifact(run_id, kind="trace", path=trace_p)
            check = read_json(check_p)
            ok = ok_c and ok_t
            # QA-W-9: a failed flow says why (the reason was only in the step log on stderr).
            error = None if ok else (_first_error(doc_c) if not ok_c else _first_error(doc_t))
            results.append(DeviceResult(device=label, status="ok" if ok else "failed", error=error,
                                        changes=[VERDICT_TEXT.get(check["verdict"], check["verdict"])]))

        say("\n#####")
        checks = [str(p) for i in range(1, len(flows) + 1)
                  if (p := out / f"flow{i}-check.json").exists() or args.dry_run]
        change_path = out / "change.json"
        steps.run("Prepare the configuration for the whole FCR (reusing existing objects)",
                  "asa-change-commands-generate.py",
                  ["--discovery", str(disc_path), *[a for c in checks for a in ("--input", c)], "--fcr", fcr,
                   "--description", description, "--output", str(change_path)])
        if recorder is not None and run_id is not None and not args.dry_run and change_path.exists():
            recorder.register_artifact(run_id, kind="config", path=change_path)
        ok, _ = steps.run("Write the evidence report", "fcr-reviewer-pack-export.py",
                          ["--run-dir", str(out), "--fcr", fcr, "--description", description])
        reports = sorted(out.glob("*_evidence.docx"), key=lambda p: p.stat().st_mtime)
        if ok and reports:
            prefix = str(reports[-1]).removesuffix("_evidence.docx")
            say(f"\nEvidence report: {reports[-1]}\nReviewer pack:   {prefix}_review.md")
            if recorder is not None and run_id is not None and not args.dry_run:
                recorder.register_artifact(run_id, kind="evidence", path=reports[-1])
                review_p = Path(f"{prefix}_review.md")
                if review_p.exists():
                    recorder.register_artifact(run_id, kind="review", path=review_p)
                cfg_p = Path(f"{prefix}_config.txt")
                if cfg_p.exists():
                    recorder.register_artifact(run_id, kind="config", path=cfg_p)
                rb_p = Path(f"{prefix}_rollback.txt")
                if rb_p.exists():
                    recorder.register_artifact(run_id, kind="rollback", path=rb_p)
            if Path(f"{prefix}_config.txt").exists():
                say(f"Configuration:   {prefix}_config.txt (rollback: {prefix}_rollback.txt)")
        final_result = RunResult(collector="run-all-asa-fcr-steps", started_at=started, finished_at=now(),
                                 results=results)
        return final_result
    finally:
        if recorder is not None and run_id is not None:
            done_res = final_result or RunResult(
                collector="run-all-asa-fcr-steps",
                started_at=started,
                finished_at=now(),
                results=results,
            )
            recorder.finish_run(
                run_id,
                status=run_status_from_result(done_res),
                summary={
                    "fcr": args.fcr,
                    "host": args.host,
                    "results": [r.model_dump() for r in done_res.results],
                },
            )


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    parser.add_argument("--fcr-file", help="The FCR as a Word .docx, or an intent JSON (from "
                                           "fcr-word-intent-import.py, possibly reviewed)")
    parser.add_argument("--fcr", help="FCR ticket number, e.g. FCR-1001 (default: from --fcr-file)")
    parser.add_argument("--description", default="",
                        help="What the requester needs, for the ACL remark (default: the FCR title)")
    parser.add_argument("--flow", action="append", type=parse_flow,
                        help="SRC,DST,PROTO,PORT e.g. 10.10.0.25,10.20.20.30,tcp,8443 (repeatable; added "
                             "to the flows from --fcr-file)")
    g = parser.add_argument_group("ASA connection")
    g.add_argument("--host", required=True, help="ASA management address or DNS name")
    g.add_argument("--cred-ref", help="Credential reference for the SSH user")
    g.add_argument("--enable-ref", help="Credential reference whose password is the enable secret")
    g.add_argument("--port", type=int, default=22, help="SSH port (default 22)")
    g.add_argument("--replay", metavar="DIR", help="Use recorded outputs in DIR instead of SSH")
    n = parser.add_argument_group("NetBox")
    n.add_argument("--site", default="DC1", help="Data centre of this firewall (default DC1)")
    n.add_argument("--netbox-url", help="NetBox base URL (default NETBOX_URL)")
    n.add_argument("--token-ref", default="netbox", help="Credential reference holding the NetBox token")
    n.add_argument("--skip-netbox", action="store_true", help="Skip the NetBox steps")
    parser.add_argument("--out-dir", help="Where to write the results (default output/fcr/<FCR>)")
    return parser


if __name__ == "__main__":
    sys.exit(run(main, parser=make_parser()))
