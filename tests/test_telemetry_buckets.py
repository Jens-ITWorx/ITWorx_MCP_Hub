from __future__ import annotations

import unittest

from packages.hub_observability import MetricsRegistry


class HistogramBucketTests(unittest.TestCase):
    def test_observe_renders_cumulative_buckets(self) -> None:
        registry = MetricsRegistry()
        for value in (0.003, 0.2, 200.0):
            registry.observe("x", value)
        lines = set(registry.render_prometheus().splitlines())
        for expected in (
            'x_bucket{le="0.005"} 1',
            'x_bucket{le="0.25"} 2',
            'x_bucket{le="120"} 2',
            'x_bucket{le="+Inf"} 3',
            "x_count 3",
            "x_sum 200.203",
        ):
            with self.subTest(line=expected):
                self.assertIn(expected, lines)

    def test_bucket_labels_keep_metric_labels(self) -> None:
        registry = MetricsRegistry()
        registry.observe("x", 0.01, labels={"operation": "gitea.branch.create"})
        self.assertIn(
            'x_bucket{operation="gitea.branch.create",le="0.01"} 1',
            registry.render_prometheus().splitlines(),
        )

    def test_observe_memory_is_bounded(self) -> None:
        registry = MetricsRegistry()
        registry.observe("x", 0.1)
        metric = next(iter(registry._metrics.values()))
        size = len(vars(metric).get("observations", ())) + len(metric.bucket_counts)
        for _ in range(10_000):
            registry.observe("x", 0.1)
        self.assertEqual(
            len(vars(metric).get("observations", ())) + len(metric.bucket_counts), size
        )
