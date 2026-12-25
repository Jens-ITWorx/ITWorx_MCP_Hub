"""Narrow relationship columns for two read-only ContextForge inventory queries."""

import sys
from pathlib import Path

from contextforge_lazy_providers import checked

SERVER = "036263013ea0a37852a7dfe510541817b9d74c7344e3039d89c0a6338a7ae40b"
TOOL = "66aa58936b9d4930f15bf38df3843860c21a44a619a61c79052cbc608834fda6"


def generate(root: Path) -> None:
    server = checked(root / "server.src", SERVER)
    tool = checked(root / "tool.src", TOOL)
    # Scope to list_servers, keeping the complete ORM entities for writes and detail reads.
    start = server.index("    async def list_servers(")
    end = server.index("        pag_result = ", start)
    page = server[start:end]
    for relation, model, fields in (
        ("tools", "DbTool", "id enabled _computed_name custom_name_slug gateway_id"),
        ("resources", "DbResource", "id enabled"),
        ("prompts", "DbPrompt", "id enabled"),
        ("a2a_agents", "DbA2AAgent", "id enabled"),
        ("email_team", "DbEmailTeam", "id name"),
    ):
        loader = "joinedload" if relation == "email_team" else "selectinload"
        pattern = f"{loader}(DbServer.{relation})"
        if page.count(pattern) != 1:
            raise ValueError(f"Unexpected relationship loader: {relation}")
        columns = ", ".join(f"{model}.{name}" for name in fields.split())
        page = page.replace(pattern, f"{pattern}.load_only({columns})")
    server = server[:start] + page + server[end:]
    pattern = "joinedload(DbTool.gateway), joinedload(DbTool.email_team)).order_by("
    if tool.count(pattern) != 1:
        raise ValueError("Unexpected gateway join")
    tool = tool.replace(
        pattern,
        "joinedload(DbTool.gateway).load_only(DbGateway.id, DbGateway.slug, DbGateway.name), "
        "joinedload(DbTool.email_team)).order_by(",
    )
    for filename, code in (("server.py", server), ("tool.py", tool)):
        compile(code, filename, "exec")
        (root / filename).write_bytes(code.encode())


if __name__ == "__main__":
    generate(Path(sys.argv[1]))
