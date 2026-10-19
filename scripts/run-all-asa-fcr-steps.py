#!/usr/bin/env python3
"""Run every ASA step for one FCR, in order, by calling the individual GAI scripts.

This is exactly what the GAI agent does for an ASA firewall change request, without any AI:

  1. asa-firewall-login-check.py      log in, identify the firewall
  2. asa-firewall-config-collect.py   read interfaces, routes, ACLs, objects
  3. netbox-ipam-sync.py              keep NetBox up to date with what the firewall reports
     netbox-ip-address-check.py       which DC, firewall and DMZ each endpoint lives in
  4. asa-fcr-coverage-check.py        already allowed? which rule? or where a new rule goes
  5. asa-packet-tracer-validate.py    the ASA's own verdict, compared with GAI's
  6. asa-change-commands-generate.py     configuration, rollback and checks for the engineer

It ends with a reviewer pack (review.md) in --out-dir. Every step prints the exact command it
ran, so an engineer can repeat any step by hand.

Changes firewalls: no (every step is read-only; the configuration is prepared, not applied)
Database locks: none

Before running:
- SSH from this server to the ASA works with a read-only GAI user (see asa-firewall-login-check.py).
- For the NetBox steps: NETBOX_URL and the token credential (see netbox-ipam-sync.py), or --skip-netbox.

Examples:
    scripts/run-all-asa-fcr-steps.py --fcr FCR-1001 --description "App tier access" \\
        --host fw-dc1-edge01.example.com --cred-ref asa-lab --site DC1 \\
        --flow 10.10.0.25,10.20.20.30,tcp,8443 --flow 10.10.0.25,10.20.10.10,tcp,443
    scripts/run-all-asa-fcr-steps.py --fcr FCR-1001 --host fw-dc1-edge01 --replay tests/fixtures/asa/demo \\
        --skip-netbox --flow 10.10.0.25,10.20.20.30,tcp,8443
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

from gai.asa.cli import now, read_json
from gai.asa.review import VERDICT_TEXT, render_review
from gai.results import DeviceResult, RunResult
from gai.script_common import build_parser, run

SCRIPTS = Path(__file__).resolve().parent


def say(text: str = "") -> None:
    sys.stderr.write(text + "\n")
    sys.stderr.flush()


class Steps:
    def __init__(self, dry_run: bool) -> None:
        self.n = 0
        self.dry_run = dry_run

    def run(self, title: str, script: str, args: list[str]) -> tuple[bool, dict[str, Any]]:
        self.n += 1
        cmd = [sys.executable, str(SCRIPTS / script), *args, "--json"]
        shown = " ".join(shlex.quote(a) for a in [f"scripts/{script}", *args])
        say(f"\n=== Step {self.n}: {title}")
        say(f"    $ {shown}")
        if self.dry_run:
            return True, {}
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)  # noqa: S603
        try:
            doc: dict[str, Any] = json.loads(proc.stdout)
        except json.JSONDecodeError:
            doc = {"status": "error", "error": (proc.stderr or proc.stdout).strip()[-500:]}
        for r in doc.get("results", []):
            for c in r.get("changes", []):
                say(f"    {c}")
            if r.get("error"):
                say(f"    ERROR: {r['error']}")
        if doc.get("status") == "error":
            say(f"    ERROR: {doc.get('error')}")
        ok = proc.returncode == 0
        say(f"    -> {'OK' if ok else 'FAILED'}")
        return ok, doc


def parse_flow(text: str) -> dict[str, str]:
    parts = [p.strip() for p in text.split(",")]
    if len(parts) < 2:
        raise argparse.ArgumentTypeError("--flow is SRC,DST[,PROTO[,PORT]]")
    return {"src": parts[0], "dst": parts[1], "proto": parts[2] if len(parts) > 2 else "tcp",
            "port": parts[3] if len(parts) > 3 else "any"}


def main(args: argparse.Namespace) -> RunResult:
    started = now()
    out = Path(args.out_dir or f"output/fcr/{args.fcr}")
    disc_path = out / f"discovery-{args.host}.json"
    dev = ["--host", args.host, "--port", str(args.port)]
    if args.replay:
        dev += ["--replay", args.replay]
    else:
        if args.cred_ref:
            dev += ["--cred-ref", args.cred_ref]
        if args.enable_ref:
            dev += ["--enable-ref", args.enable_ref]
    nb = [*(["--netbox-url", args.netbox_url] if args.netbox_url else []), "--token-ref", args.token_ref]
    steps = Steps(args.dry_run)
    mode = " [replay]" if args.replay else ""
    say(f"GAI - {args.fcr}: {len(args.flow)} flow(s) on ASA {args.host}{mode}")

    ok, _ = steps.run("Log in to the firewall", "asa-firewall-login-check.py", dev)
    if not ok:
        return RunResult(collector="run-all-asa-fcr-steps", started_at=started, finished_at=now(),
                         results=[DeviceResult(device=args.host, status="failed", error="login failed")])
    ok, _ = steps.run("Discover the firewall configuration", "asa-firewall-config-collect.py",
                      [*dev, "--output", str(disc_path)])
    if not ok:
        return RunResult(collector="run-all-asa-fcr-steps", started_at=started, finished_at=now(),
                         results=[DeviceResult(device=args.host, status="failed", error="discovery failed")])

    locations: dict[str, dict[str, Any]] = {}
    if not args.skip_netbox:
        steps.run("Update NetBox (IPAM) from the firewall", "netbox-ipam-sync.py",
                  ["--input", str(disc_path), "--site", args.site, *nb])
        ips = sorted({str(ipaddress.ip_network(f[k], strict=False).network_address)
                      if "/" in f[k] else f[k] for f in args.flow for k in ("src", "dst")})
        loc_path = out / "locations.json"
        ok, _ = steps.run("Locate each endpoint in NetBox (DC, firewall, DMZ)", "netbox-ip-address-check.py",
                          [*[a for ip in ips for a in ("--ip", ip)], *nb, "--output", str(loc_path)])
        if ok and loc_path.exists():
            locations = {loc["ip"]: loc for loc in read_json(loc_path)}

    flows_out: list[dict[str, Any]] = []
    results: list[DeviceResult] = []
    for i, f in enumerate(args.flow, 1):
        label = f"{f['src']} -> {f['dst']} {f['proto']}/{f['port']}"
        say(f"\n##### Flow {i}: {label}")
        check_p, trace_p, change_p = (out / f"flow{i}-{kind}.json" for kind in ("check", "trace", "change"))
        ok_c, _ = steps.run("Is it already allowed? Which rule?", "asa-fcr-coverage-check.py",
                            ["--input", str(disc_path), "--src", f["src"], "--dst", f["dst"],
                             "--proto", f["proto"], "--port", f["port"], "--output", str(check_p)])
        ok_t, _ = steps.run("Validate with packet-tracer on the ASA", "asa-packet-tracer-validate.py",
                            [*dev, "--input", str(check_p), "--discovery", str(disc_path),
                             "--output", str(trace_p)])
        steps.run("Prepare the configuration", "asa-change-commands-generate.py",
                  ["--discovery", str(disc_path), "--input", str(check_p), "--fcr", args.fcr,
                   "--description", args.description, "--output", str(change_p)])
        if args.dry_run or not check_p.exists():
            continue
        check = read_json(check_p)
        flows_out.append({
            "label": label, "check": check,
            "trace": read_json(trace_p) if trace_p.exists() else None,
            "change": read_json(change_p) if change_p.exists() else None,
            "locations": [locations[k] for k in (f["src"], f["dst"]) if k in locations],
        })
        results.append(DeviceResult(device=label, status="ok" if ok_c and ok_t else "failed",
                                    changes=[VERDICT_TEXT.get(check["verdict"], check["verdict"])]))

    if flows_out:
        disc = read_json(disc_path)
        fw = {"name": disc["config"].get("hostname") or args.host, "host": args.host,
              "version": disc["version"].get("version"), "model": disc["version"].get("model")}
        review = out / "review.md"
        review.write_text(render_review(args.fcr, args.description, fw, flows_out), encoding="utf-8")
        say(f"\nReviewer pack: {review}")
    return RunResult(collector="run-all-asa-fcr-steps", started_at=started, finished_at=now(),
                     results=results)


def make_parser() -> argparse.ArgumentParser:
    parser = build_parser(description=__doc__ or "")
    parser.add_argument("--fcr", required=True, help="FCR ticket number, e.g. FCR-1001")
    parser.add_argument("--description", default="", help="What the requester needs, for the ACL remark")
    parser.add_argument("--flow", action="append", type=parse_flow, required=True,
                        help="SRC,DST,PROTO,PORT e.g. 10.10.0.25,10.20.20.30,tcp,8443 (repeatable)")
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
