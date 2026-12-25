from __future__ import annotations

import time
import unittest

from packages.hub_policy import AuditEvent, Decision, DecisionTrace, InvocationContext
from packages.hub_policy.attribution import WorkAttribution
from services.control_api.persistence.db import Base, create_engine_from_url, session_factory
from services.control_api.persistence.models import EnvironmentRow, ProjectRow, WorkspaceRow
from services.runtime.audit import SqlAlchemyAuditLog


def _context(attribution: WorkAttribution | None) -> InvocationContext:
    return InvocationContext(
        workspace="itworx",
        project="hub",
        environment="prod",
        principal="agent-fixture",
        tool="gitea.branch.create",
        connector="gitea",
        attribution=attribution,
    )


def _trace() -> DecisionTrace:
    return DecisionTrace(trace_id="t-1", decision=Decision.ALLOW, reason_code="ALLOWED")


class AuditAttributionTests(unittest.TestCase):
    def test_from_context_copies_attribution(self) -> None:
        event = AuditEvent.from_context(
            _context(WorkAttribution(repository_ref="hub", branch="feat/x", pull_request=3)),
            _trace(),
            outcome="success",
            started=time.monotonic(),
        )
        self.assertEqual(event.repository_ref, "hub")
        self.assertEqual(event.branch, "feat/x")
        self.assertEqual(event.pull_request, 3)
        self.assertIsNone(event.commit_sha)

    def test_from_context_without_attribution_leaves_fields_null(self) -> None:
        event = AuditEvent.from_context(
            _context(None), _trace(), outcome="success", started=time.monotonic()
        )
        self.assertIsNone(event.repository_ref)
        self.assertIsNone(event.branch)
        self.assertIsNone(event.pull_request)
        self.assertIsNone(event.commit_sha)

    def test_sqlalchemy_audit_log_round_trips_attribution(self) -> None:
        engine = create_engine_from_url("sqlite:///:memory:")
        Base.metadata.create_all(engine)
        sessions = session_factory(engine)
        with sessions() as session, session.begin():
            workspace = WorkspaceRow(slug="itworx", name="ITWorx")
            session.add(workspace)
            session.flush()
            project = ProjectRow(workspace_id=workspace.id, slug="hub", name="Hub")
            session.add(project)
            session.flush()
            session.add(
                EnvironmentRow(
                    workspace_id=workspace.id,
                    project_id=project.id,
                    name="prod",
                    classification="production",
                )
            )
        log = SqlAlchemyAuditLog(sessions, issuer="https://identity.fixture.invalid")
        log.append(
            AuditEvent.from_context(
                _context(
                    WorkAttribution(
                        repository_ref="hub", branch="feat/x", pull_request=7, commit_sha="b" * 40
                    )
                ),
                _trace(),
                outcome="success",
                started=time.monotonic(),
            )
        )
        stored = log.search(workspace="itworx", project="hub").items[0]
        self.assertEqual(
            (stored.repository_ref, stored.branch, stored.pull_request, stored.commit_sha),
            ("hub", "feat/x", 7, "b" * 40),
        )
        engine.dispose()


if __name__ == "__main__":
    unittest.main()
