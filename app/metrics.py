from __future__ import annotations

import threading
from collections import Counter

_counter_types: dict[str, str] = {}


class Metrics:
    """Minimal Prometheus-compatible registry (single process).

    Deliberately dependency-free: counters, gauges and a couple of summaries
    are all the dashboard and alerts need.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._values: Counter[str] = Counter()
        self._gauges: dict[str, float] = {}
        self._sum: Counter[str] = Counter()
        self._count: Counter[str] = Counter()

    @staticmethod
    def _key(name: str, labels: dict[str, str] | None) -> str:
        if not labels:
            return name
        rendered = ",".join(f'{k}="{v}"' for k, v in sorted(labels.items()))
        return f"{name}{{{rendered}}}"

    def inc(self, name: str, labels: dict[str, str] | None = None, value: float = 1.0) -> None:
        key = self._key(name, labels)
        _counter_types.setdefault(name, "counter")
        with self._lock:
            self._values[key] += value

    def observe(self, name: str, value: float, labels: dict[str, str] | None = None) -> None:
        key = self._key(name, labels)
        _counter_types.setdefault(name, "summary")
        with self._lock:
            self._sum[key] += value
            self._count[key] += 1

    def gauge(self, name: str, value: float) -> None:
        _counter_types.setdefault(name, "gauge")
        with self._lock:
            self._gauges[name] = value

    def render(self) -> str:
        lines: list[str] = []
        seen_types: set[str] = set()
        with self._lock:
            entries = dict(self._values)
            sums = dict(self._sum)
            counts = dict(self._count)
            gauges = dict(self._gauges)

        for key, value in sorted(entries.items()):
            base = key.split("{", 1)[0]
            if base not in seen_types:
                lines.append(f"# TYPE {base} {_counter_types.get(base, 'counter')}")
                seen_types.add(base)
            lines.append(f"{key} {value:g}")

        for key, value in sorted(sums.items()):
            base = key.split("{", 1)[0]
            if base not in seen_types:
                lines.append(f"# TYPE {base} {_counter_types.get(base, 'summary')}")
                seen_types.add(base)
            lines.append(f"{key}_sum {value:.6f}")

        for key, value in sorted(counts.items()):
            lines.append(f"{key}_count {value}")

        for name, value in sorted(gauges.items()):
            if name not in seen_types:
                lines.append(f"# TYPE {name} gauge")
                seen_types.add(name)
            lines.append(f"{name} {value:g}")

        return "\n".join(lines) + "\n"


metrics = Metrics()
