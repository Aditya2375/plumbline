"""Settings. Everything has a default that works with no keys and no network."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def load_dotenv(path: str | Path = ".env") -> None:
    """Read KEY=VALUE lines into os.environ without overriding values that are already set."""
    p = Path(path)
    if not p.is_file():
        return
    for raw in p.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


@dataclass
class Settings:
    home: Path = field(default_factory=lambda: Path(os.environ.get("PLUMBLINE_HOME", "runs")))
    planner: str = field(default_factory=lambda: os.environ.get("PLUMBLINE_PLANNER", "rules"))
    projects_file: Path = field(default_factory=lambda: Path(os.environ.get("PLUMBLINE_PROJECTS", "projects.json")))
    step_budget: int = field(default_factory=lambda: _int("PLUMBLINE_STEP_BUDGET", 30))
    run_timeout: int = field(default_factory=lambda: _int("PLUMBLINE_RUN_TIMEOUT", 300))
    test_timeout: int = field(default_factory=lambda: _int("PLUMBLINE_TEST_TIMEOUT", 60))
    llm_base_url: str = field(default_factory=lambda: os.environ.get("PLUMBLINE_LLM_BASE_URL", ""))
    llm_api_key: str = field(default_factory=lambda: os.environ.get("PLUMBLINE_LLM_API_KEY", ""))
    llm_model: str = field(default_factory=lambda: os.environ.get("PLUMBLINE_LLM_MODEL", ""))
    monitor_port: int = field(default_factory=lambda: _int("PLUMBLINE_MONITOR_PORT", 8765))

    def ensure(self) -> "Settings":
        self.home.mkdir(parents=True, exist_ok=True)
        return self
