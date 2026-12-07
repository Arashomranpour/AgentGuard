from __future__ import annotations

from pathlib import Path

import pytest

from agentguard_policy import Guard

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
SUPPORT_POLICY = EXAMPLES / "support_policy.toml"


class FakeClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def db(tmp_path: Path) -> str:
    return str(tmp_path / "guard.db")


@pytest.fixture
def support_guard(db: str, clock: FakeClock) -> Guard:
    g = Guard(SUPPORT_POLICY, db=db, clock=clock)
    yield g
    g.close()
