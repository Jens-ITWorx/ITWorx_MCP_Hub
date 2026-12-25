from __future__ import annotations

import unittest
from datetime import UTC, datetime, timedelta

from packages.hub_policy.audit import audit_retention_until

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)


class AuditRetentionTests(unittest.TestCase):
    def test_audit_retention_until_by_category(self) -> None:
        self.assertEqual(audit_retention_until("mcp.tool.invoked", NOW), NOW + timedelta(days=30))
        for event_type in ("client.revoke", "client.disable", "client.onboarding.verify"):
            self.assertEqual(
                audit_retention_until(event_type, NOW), NOW + timedelta(days=365), event_type
            )

    def test_unknown_event_types_keep_the_long_retention(self) -> None:
        self.assertEqual(audit_retention_until("something.new", NOW), NOW + timedelta(days=365))
        self.assertEqual(audit_retention_until("", NOW), NOW + timedelta(days=365))


if __name__ == "__main__":
    unittest.main()
