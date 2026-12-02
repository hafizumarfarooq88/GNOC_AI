"""Guard tests enforcing strict Netmiko SSH host-key verification.

Every netmiko.ConnectHandler call site under gai/ and scripts/ must:
1. Call verify_host_key(...) earlier in the same function.
2. Pass ssh_strict=True, system_host_keys=False, alt_host_keys=True, and alt_key_file.
"""
from __future__ import annotations

import ast
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _iter_python_files(*dirs: str, root: pathlib.Path = ROOT) -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for d in dirs:
        base = root / d
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*.py")):
            if "__pycache__" not in p.parts:
                files.append(p)
    return files


def _is_connect_handler_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Name) and func.id == "ConnectHandler":
        return True
    return isinstance(func, ast.Attribute) and func.attr == "ConnectHandler"


def _is_verify_host_key_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Name) and func.id == "verify_host_key":
        return True
    return isinstance(func, ast.Attribute) and func.attr == "verify_host_key"


def _collect_dict_assignments(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, dict[str, ast.expr]]:
    """Collect constant-keyed dict literals and subscript assignments per local variable name."""
    dicts: dict[str, dict[str, ast.expr]] = {}
    for node in ast.walk(func_node):
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            if isinstance(target, ast.Name) and isinstance(node.value, ast.Dict):
                mapping = dicts.setdefault(target.id, {})
                for k, v in zip(node.value.keys, node.value.values, strict=True):
                    if isinstance(k, ast.Constant) and isinstance(k.value, str):
                        mapping[k.value] = v
            elif (
                isinstance(target, ast.Subscript)
                and isinstance(target.value, ast.Name)
                and isinstance(target.slice, ast.Constant)
                and isinstance(target.slice.value, str)
            ):
                dicts.setdefault(target.value.id, {})[target.slice.value] = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if isinstance(node.value, ast.Dict):
                mapping = dicts.setdefault(node.target.id, {})
                for k, v in zip(node.value.keys, node.value.values, strict=True):
                    if isinstance(k, ast.Constant) and isinstance(k.value, str):
                        mapping[k.value] = v
    return dicts


def _resolved_kwargs(
    call: ast.Call,
    local_dicts: dict[str, dict[str, ast.expr]],
) -> dict[str, ast.expr]:
    kwargs: dict[str, ast.expr] = {}
    for kw in call.keywords:
        if kw.arg is None:
            if isinstance(kw.value, ast.Name) and kw.value.id in local_dicts:
                kwargs.update(local_dicts[kw.value.id])
            elif isinstance(kw.value, ast.Dict):
                for k, v in zip(kw.value.keys, kw.value.values, strict=True):
                    if isinstance(k, ast.Constant) and isinstance(k.value, str):
                        kwargs[k.value] = v
        else:
            kwargs[kw.arg] = kw.value
    return kwargs


def _is_bool_constant(expr: ast.expr | None, expected: bool) -> bool:
    return isinstance(expr, ast.Constant) and expr.value is expected


def _is_nonempty_expr(expr: ast.expr | None) -> bool:
    if expr is None:
        return False
    if isinstance(expr, ast.Constant):
        return bool(expr.value)
    return True


def find_ssh_host_key_violations(
    paths: list[pathlib.Path], *, root: pathlib.Path = ROOT
) -> list[str]:
    """Return violations for any ConnectHandler call lacking pre-login verify_host_key or strict params."""
    violations: list[str] = []
    for path in paths:
        try:
            rel = path.relative_to(root)
        except ValueError:
            rel = path
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))

        # Check top-level ConnectHandler calls outside any function.
        fn_nodes: set[int] = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for child in ast.walk(node):
                    if _is_connect_handler_call(child):
                        fn_nodes.add(id(child))

                local_dicts = _collect_dict_assignments(node)
                verify_lines = [
                    child.lineno for child in ast.walk(node) if _is_verify_host_key_call(child)
                ]
                for child in ast.walk(node):
                    if not _is_connect_handler_call(child):
                        continue
                    assert isinstance(child, ast.Call)
                    if not any(ln < child.lineno for ln in verify_lines):
                        violations.append(
                            f"{rel}:{child.lineno}: ConnectHandler called without prior verify_host_key()"
                        )
                    kwargs = _resolved_kwargs(child, local_dicts)
                    if not _is_bool_constant(kwargs.get("ssh_strict"), True):
                        violations.append(f"{rel}:{child.lineno}: ConnectHandler missing ssh_strict=True")
                    if not _is_bool_constant(kwargs.get("system_host_keys"), False):
                        violations.append(
                            f"{rel}:{child.lineno}: ConnectHandler missing system_host_keys=False"
                        )
                    if not _is_bool_constant(kwargs.get("alt_host_keys"), True):
                        violations.append(f"{rel}:{child.lineno}: ConnectHandler missing alt_host_keys=True")
                    if not _is_nonempty_expr(kwargs.get("alt_key_file")):
                        violations.append(f"{rel}:{child.lineno}: ConnectHandler missing alt_key_file")

        for node in ast.walk(tree):
            if _is_connect_handler_call(node) and id(node) not in fn_nodes:
                violations.append(
                    f"{rel}:{node.lineno}: ConnectHandler called outside a function without verify_host_key()"
                )
    return violations


def test_every_netmiko_connect_handler_enforces_strict_host_keys() -> None:
    """Every ConnectHandler call in gai/ and scripts/ must verify_host_key first and pass strict params."""
    files = _iter_python_files("gai", "scripts", root=ROOT)
    violations = find_ssh_host_key_violations(files, root=ROOT)
    assert not violations, (
        "Netmiko ConnectHandler calls must verify_host_key() first and enforce strict known_hosts:\n"
        + "\n".join(violations)
    )


def test_planted_unsafe_netmiko_calls_are_rejected(tmp_path: pathlib.Path) -> None:
    """Planted-problem self-tests: guard rejects missing ssh_strict, alt_key_file, or verify_host_key."""
    bad1 = tmp_path / "bad_no_strict.py"
    bad1.write_text(
        "def f(params):\n"
        "    verify_host_key('192.0.2.1', 22, known_hosts=kh, mode='tofu')\n"
        "    params = {'ssh_strict': False, 'system_host_keys': False, 'alt_host_keys': True, 'alt_key_file': '/k'}\n"
        "    netmiko.ConnectHandler(**params)\n",
        encoding="utf-8",
    )
    hits1 = find_ssh_host_key_violations([bad1], root=tmp_path)
    assert any("ssh_strict=True" in h for h in hits1), hits1

    bad2 = tmp_path / "bad_no_alt_key.py"
    bad2.write_text(
        "def f():\n"
        "    verify_host_key('192.0.2.1', 22, known_hosts=kh, mode='tofu')\n"
        "    netmiko.ConnectHandler(ssh_strict=True, system_host_keys=False, alt_host_keys=True)\n",
        encoding="utf-8",
    )
    hits2 = find_ssh_host_key_violations([bad2], root=tmp_path)
    assert any("alt_key_file" in h for h in hits2), hits2

    bad3 = tmp_path / "bad_no_verify.py"
    bad3.write_text(
        "def f():\n"
        "    netmiko.ConnectHandler(ssh_strict=True, system_host_keys=False, alt_host_keys=True, alt_key_file='/k')\n",
        encoding="utf-8",
    )
    hits3 = find_ssh_host_key_violations([bad3], root=tmp_path)
    assert any("verify_host_key" in h for h in hits3), hits3
