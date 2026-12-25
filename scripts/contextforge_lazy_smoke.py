"""Run in the offline, read-only ContextForge image with a temporary SQLite DB."""

import asyncio
import gc
import hashlib
import json
import sys
import types

import mcpgateway.main as gateway
import mcpgateway.services.mcp_client_chat_service as chat
from fastapi import HTTPException
from starlette.requests import Request


async def check() -> None:
    if "langchain_core" in sys.modules or "mcpgateway.admin" in sys.modules:
        raise RuntimeError("Optional dependencies loaded at startup")
    spec = gateway.app.openapi()
    digest = hashlib.sha256(json.dumps(spec, sort_keys=True).encode()).hexdigest()
    if digest != "dc8dbd3cdc524636e77a0771c38d5d16e8026a2538d23a84a380ad8e8664f185":
        raise RuntimeError("Unexpected baseline schema")
    await chat._hub_prepare_chat()
    if not chat._LLMCHAT_AVAILABLE or "langchain_core" not in sys.modules:
        raise RuntimeError("Provider initialization failed")
    guards = [
        f
        for f in gc.get_objects()
        if isinstance(f, types.FunctionType)
        and f.__qualname__ == "_assemble_routers.<locals>.enforce_admin_csrf"
    ]
    if len(guards) != 2:
        raise RuntimeError("Expected both v1 and legacy guards")
    request = Request(
        {
            "type": "http",
            "method": "POST",
            "scheme": "https",
            "path": "/admin/llm",
            "headers": [
                (b"cookie", b"jwt_token=fake"),
                (b"origin", b"https://untrusted.invalid"),
                (b"host", b"localhost"),
            ],
        }
    )
    for guard in guards:
        try:
            await guard(request)
        except HTTPException as error:
            if error.status_code != 403:
                raise
        else:
            raise RuntimeError("Cross-origin request was allowed")
    print("Schema, provider initialization and both CSRF guards verified")


if __name__ == "__main__":
    asyncio.run(check())
