"""In-process sliding-window rate limiter used by ``rate_limit`` on allow rules."""

from __future__ import annotations

import threading
from collections import defaultdict, deque
from collections.abc import Callable, Iterable

from .decision import Request
from .policy import RateLimit, Rule


def bucket_key(rule: Rule, limit: RateLimit, req: Request) -> tuple[str, ...]:
    if limit.per == "global":
        return (rule.id,)
    if limit.per == "agent":
        return (rule.id, req.agent)
    if limit.per == "agent_action":
        return (rule.id, req.agent, req.action)
    return (rule.id, req.agent, req.action, req.resource)


class RateLimiter:
    """Thread-safe sliding window. Limits are per process (documented)."""

    def __init__(self, clock: Callable[[], float]) -> None:
        self._clock = clock
        self._hits: dict[tuple[str, ...], deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check_and_record(
        self, rules: Iterable[Rule], req: Request, *, record: bool = True
    ) -> Rule | None:
        """Return the first rule whose limit is exceeded, else record one hit on all of them.

        Check-then-record is atomic so a call rejected by one rule does not use up
        quota on the others.
        """
        limited = [(r, r.rate_limit) for r in rules if r.rate_limit is not None]
        if not limited:
            return None
        now = self._clock()
        with self._lock:
            windows = []
            for rule, limit in limited:
                assert limit is not None
                window = self._hits[bucket_key(rule, limit, req)]
                while window and window[0] <= now - limit.per_seconds:
                    window.popleft()
                if len(window) >= limit.max:
                    return rule
                windows.append(window)
            if record:
                for window in windows:
                    window.append(now)
        return None

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()
