"""Health aggregation and operational telemetry service boundaries."""

from .health import AggregateHealth, DependencyHealth, aggregate_health

__all__ = ["AggregateHealth", "DependencyHealth", "aggregate_health"]
