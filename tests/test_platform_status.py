from scripts.render_platform_status import render, update


def test_status_separates_qualified_merged_running_and_never_echoes_untrusted_fields():
    state = {
        "last_verified_commit": "a" * 40,
        "packets": {"WP-240": "completed", "WP-400": "in_progress"},
        "gitea_28_runtime_recovery_20261008": {
            "protectedReleaseSource": "b" * 40,
            "runtimeBuildSha": "c" * 40,
            "normalReleaseRun": "Bearer sensitive-canary",
        },
    }
    block = render(state)
    assert "a" * 40 in block and "b" * 40 in block and "c" * 40 in block
    assert "sensitive-canary" not in block
    assert "1/2 completed" in block
    assert "not evidence" in block


def test_regeneration_preserves_handoff_and_is_idempotent():
    original = "# Current State\n\nManual recovery handoff.\n"
    block = render({"packets": {}})
    once = update(original, block)
    assert once.endswith("Manual recovery handoff.\n")
    assert update(once, block) == once


def test_current_successor_replaces_older_protected_release_without_implying_runtime():
    block = render(
        {
            "gitea_28_runtime_recovery_20261008": {
                "protectedReleaseSource": "a" * 40,
                "normalReleaseRun": 22495,
                "runtimeBuildSha": "b" * 40,
            },
            "release_checkout_recovery_20261014": {
                "successorProtectedRevision": "c" * 40,
                "successorNativeRun": 23349,
                "liveUpdated": False,
            },
        }
    )
    assert f"| Protected release source | `{'c' * 40}` |" in block
    assert f"| Observed running Gitea component | `{'b' * 40}` |" in block
    assert "| Canonical image run | 23349 |" in block
    assert "a" * 40 not in block and "22495" not in block


def test_invalid_current_record_does_not_silently_advertise_the_older_release():
    block = render(
        {
            "gitea_28_runtime_recovery_20261008": {
                "protectedReleaseSource": "a" * 40,
                "normalReleaseRun": 22495,
            },
            "release_checkout_recovery_20261014": {
                "successorProtectedRevision": "Bearer private-canary",
                "successorNativeRun": True,
            },
        }
    )
    assert "| Protected release source | `unknown` |" in block
    assert "| Canonical image run | unknown |" in block
    assert "private-canary" not in block and "22495" not in block
