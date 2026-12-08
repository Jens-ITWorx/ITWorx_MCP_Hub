from pathlib import Path


def test_legacy_unraid_deploy_workflow_is_retired() -> None:
    workflow = Path(__file__).resolve().parents[1] / ".gitea/workflows/unraid-deploy.yml"

    assert not workflow.exists()
