"""Packaging ke guards: jo cheezein chupchap toot jaati hain (signatures ka package-data, dependencies ka sync)."""
import re
import tempfile
import unittest
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 (tomllib stdlib mein 3.11 se hai)
    tomllib = None

from traceract.detect.engine import SIGNATURE_DIR, SignatureError, load_signatures

ROOT = Path(__file__).resolve().parent.parent


def _load_toml(text):
    if tomllib is not None:
        return tomllib.loads(text)
    # Python 3.10 ke liye chhota fallback: sirf pyproject.toml ka wo subset jo ye tests padhte hain
    # (sections, string/array values, multiline arrays, comments).
    root, table, lines, i = {}, None, text.splitlines(), 0
    while i < len(lines):
        line = lines[i].strip()
        i += 1
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            table = root
            for part in line[1:-1].split("."):
                table = table.setdefault(part.strip(), {})
            continue
        key, sep, value = line.partition("=")
        if not sep:
            continue
        key = key.strip().strip('"')
        value = value.strip()
        while value.startswith("[") and not value.endswith("]"):
            value += " " + lines[i].strip()
            i += 1
        value = value.split(" #", 1)[0].strip()
        if value.startswith("[") and value.endswith("]"):
            items = [v.strip().strip('"') for v in value[1:-1].split(",") if v.strip()]
            parsed = items
        elif value.startswith(('"', "'")) and value.endswith(value[0]):
            parsed = value[1:-1]
        else:
            parsed = value
        table[key] = parsed
    return root


PYPROJECT = _load_toml((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def names(specs):
    return {re.split(r"[<>=!~\s#\[]", s.strip(), maxsplit=1)[0].lower() for s in specs
            if s.strip() and not s.strip().startswith("#")}


class PackagingTests(unittest.TestCase):
    def test_signature_yaml_is_declared_as_package_data(self):
        data = PYPROJECT["tool"]["setuptools"]["package-data"]
        self.assertIn("signatures/*.yaml", data["traceract.detect"])
        self.assertTrue(list(SIGNATURE_DIR.glob("*.yaml")), "no signature files next to engine.py")

    def test_console_script_points_at_a_real_main(self):
        target = PYPROJECT["project"]["scripts"]["trace"]
        module, func = target.split(":")
        source = (ROOT / (module.replace(".", "/") + ".py")).read_text(encoding="utf-8")
        self.assertRegex(source, rf"(?m)^def {func}\(")

    def test_pyproject_and_requirements_list_the_same_dependencies(self):
        req = names((ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines())
        self.assertEqual(names(PYPROJECT["project"]["dependencies"]), req)

    def test_missing_signatures_fail_loudly_not_silently(self):
        with tempfile.TemporaryDirectory() as empty:
            with self.assertRaisesRegex(SignatureError, "no signature files"):
                load_signatures(empty)

    def test_every_package_directory_has_an_init(self):
        for d in (ROOT / "traceract").rglob("*"):
            if d.is_dir() and d.name not in ("__pycache__", "signatures"):
                self.assertTrue((d / "__init__.py").exists(), f"{d} has no __init__.py (not picked up when packaging)")


if __name__ == "__main__":
    unittest.main()
