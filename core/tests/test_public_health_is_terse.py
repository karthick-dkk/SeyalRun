"""The public health route (/api/v1/health, reachable through the edge without
auth) must not reveal the internal component map; /health keeps it."""

import ast
from pathlib import Path

MAIN = Path(__file__).resolve().parents[1] / "services" / "api-gateway" / "app" / "main.py"


def _func(name: str) -> ast.AsyncFunctionDef:
    tree = ast.parse(MAIN.read_text())
    for node in tree.body:
        if isinstance(node, ast.AsyncFunctionDef) and node.name == name:
            return node
    raise AssertionError(f"{name} not found")


def test_public_health_returns_status_only():
    fn = _func("health_v1")
    returns = [n for n in ast.walk(fn) if isinstance(n, ast.Return)]
    assert len(returns) == 1
    value = returns[0].value
    assert isinstance(value, ast.Dict), "health_v1 must build its own terse dict"
    keys = [k.value for k in value.keys if isinstance(k, ast.Constant)]
    assert keys == ["status"]


def test_internal_health_keeps_component_map():
    src = ast.unparse(_func("health"))
    assert "identity_service" in src and "redis" in src
