"""The image runs unprivileged without local data, and dependency ranges agree."""
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_requirements_and_pyproject_agree_and_are_bounded():
    listed = set((ROOT / "requirements.txt").read_text().split())
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    declared = set(project["dependencies"]) | set(project["optional-dependencies"]["dev"])
    assert listed == declared
    assert all(re.fullmatch(r"[a-z\-]+>=[\d.]+,<\d+", item) for item in listed)


def test_container_drops_root_and_leaves_local_files_out():
    lines = (ROOT / "Dockerfile").read_text().splitlines()
    assert [line for line in lines if line.startswith("USER ")] == ["USER app"]
    ignored = (ROOT / ".dockerignore").read_text().split()
    for name in ("_backup", ".git", "**/*.db", "**/.env", ".streamlit/secrets.toml"):
        assert name in ignored
