"""Repository guards. These encode GAI's non-negotiable rules as tests, so any agent or
person who breaks one gets a failing build rather than a review comment.

1. No LLM library is imported anywhere in the deterministic firewall path.
2. Collectors and device clients never write to a firewall (no POST/PUT/PATCH/DELETE,
   no netmiko config mode), except on a line explicitly marked for review.
3. No private keys, tokens or hard-coded passwords are committed.
4. No public IPv4 addresses are committed outside fwexpert/ (use RFC 5737 or private ranges).
"""
import ast
import ipaddress
import pathlib
import re
import subprocess
from collections.abc import Iterable

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]

# Directories that make or validate firewall or switch/router changes, or collect from devices.
DETERMINISTIC_DIRS = [
    "fwexpert",
    "scripts",
    "fpa",
    "asa",
    "ftd",
    "collectors",
    "gai/fmc",
    "gai/asa",
    "gai/collectors",
    "gai/ipam_sync",
    "gai/ftd",
    "gai/fpa",
    "gai/netstate",
    "gai/netchange",
    "gai/vendors",
    "gai/plans",
]
LLM_MODULES = {"openai", "anthropic", "langchain", "langchain_core", "langchain_community",
               "langgraph", "litellm", "ollama", "transformers", "llama_index", "vertexai",
               "google.generativeai", "google.genai", "mistralai", "cohere", "groq"}

# Directories whose code talks to firewalls and must stay read-only.
READ_ONLY_DIRS = ["gai/collectors", "gai/fmc", "gai/asa"]
WRITE_CALLS = {"post", "put", "patch", "delete", "send_config_set", "send_config_from_file",
               "config_mode", "save_config", "commit", "deploy"}
ALLOW_MARK = "qa: allow-write"


def _tracked_files():
    out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True)
    return [ROOT / p for p in out.stdout.splitlines() if p]


def _py_files(dirs):
    for d in dirs:
        base = ROOT / d
        if base.is_dir():
            yield from (p for p in base.rglob("*.py") if "__pycache__" not in p.parts)


def _imported_modules(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                yield a.name
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            yield node.module


def find_llm_import_violations(paths: Iterable[pathlib.Path], *, root: pathlib.Path = ROOT) -> list[str]:
    """Return violations where any Python file imports a disallowed LLM module."""
    offenders: list[str] = []
    for path in paths:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for mod in _imported_modules(tree):
            if any(mod == m or mod.startswith(m + ".") for m in LLM_MODULES):
                offenders.append(f"{path.relative_to(root)} imports {mod}")
    return offenders


def test_no_llm_imports_in_deterministic_path():
    offenders = find_llm_import_violations(_py_files(DETERMINISTIC_DIRS), root=ROOT)
    assert not offenders, "LLM imports in the deterministic path:\n" + "\n".join(offenders)


def test_collectors_and_clients_are_read_only():
    offenders = []
    for path in _py_files(READ_ONLY_DIRS):
        lines = path.read_text(encoding="utf-8").splitlines()
        tree = ast.parse("\n".join(lines), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr in WRITE_CALLS:
                line = lines[node.lineno - 1]
                if ALLOW_MARK not in line:
                    offenders.append(f"{path.relative_to(ROOT)}:{node.lineno}: {line.strip()}")
    assert not offenders, ("Write calls in read-only code (mark a reviewed exception with "
                           f"'# {ALLOW_MARK}: <reason>'):\n" + "\n".join(offenders))


SECRET_PATTERNS = [
    re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    re.compile(r"\bghp_[A-Za-z0-9]{30,}"),                       # GitHub token
    re.compile(r"\bATATT3[A-Za-z0-9_\-=]{20,}"),                 # Atlassian API token
    re.compile(r"\bhvs\.[A-Za-z0-9_\-]{20,}"),                   # OpenBao/Vault token
    re.compile(r"(?i)\b(password|passwd|secret|api_token)\s*[:=]\s*['\"][^'\"\s]{6,}['\"]"),
]
# Obvious test values, and psql variable binding (PASSWORD :'var') in install.sh.
SECRET_ALLOW = re.compile(r"(?i)(example|changeme|placeholder|dummy|fake|test|qa|ci|redacted|unused|"
                          r"s3cr3t|['\"]password['\"]|\*\*\*|<.*>|:\s*'[a-z_]+'$)")
TEXT_SUFFIXES = {".py", ".sh", ".md", ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".txt",
                 ".env", ".example", ".sql", ".hcl", ".service", ""}


def _text_files():
    for p in _tracked_files():
        if p.is_file() and (p.suffix in TEXT_SUFFIXES or p.name.endswith(".env.example")):
            try:
                yield p, p.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue


def test_no_committed_secrets():
    offenders = []
    for path, text in _text_files():
        for n, line in enumerate(text.splitlines(), 1):
            for pat in SECRET_PATTERNS:
                m = pat.search(line)
                if m and not SECRET_ALLOW.search(m.group(0)):
                    offenders.append(f"{path.relative_to(ROOT)}:{n}")
    assert not offenders, "Possible secrets committed:\n" + "\n".join(offenders)


IPV4 = re.compile(r"(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\d.])")
ALLOWED_NETS = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",       # RFC 5737 documentation
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",           # RFC 1918
    "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/32", "100.64.0.0/10",
    "224.0.0.0/4", "240.0.0.0/4")]                             # multicast, masks like 255.x


def _ip_allowlist():
    f = ROOT / "tools" / "qa" / "ip_allowlist.txt"
    if not f.exists():
        return set()
    return {ln.split("#")[0].strip() for ln in f.read_text().splitlines() if ln.split("#")[0].strip()}


def test_no_public_ip_addresses():
    allow = _ip_allowlist()
    offenders = []
    for path, text in _text_files():
        rel = path.relative_to(ROOT)
        if rel.parts[0] == "fwexpert":
            continue  # imported unchanged; its own tests use its own sample data
        for n, line in enumerate(text.splitlines(), 1):
            for raw in IPV4.findall(line):
                try:
                    ip = ipaddress.ip_address(raw)
                except ValueError:
                    continue  # version strings such as 2025.07.07.2423
                if raw in allow or any(ip in net for net in ALLOWED_NETS):
                    continue
                offenders.append(f"{rel}:{n}: {raw}")
    assert not offenders, ("Public IPv4 addresses committed (use 192.0.2.0/24, 198.51.100.0/24, "
                           "203.0.113.0/24 or private ranges; add a reviewed exception to "
                           "tools/qa/ip_allowlist.txt):\n" + "\n".join(offenders))


@pytest.mark.parametrize("name", ["gai.env", "openbao-init.json"])
def test_never_commit_runtime_secret_files(name):
    assert not [p for p in _tracked_files() if p.name == name], f"{name} must never be committed"
