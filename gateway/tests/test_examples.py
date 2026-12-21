"""Execute standalone examples without allowing DNS or outbound connections."""

import json
import os
import subprocess
import sys
from pathlib import Path
from uuid import uuid4

import pytest

from app.llm.request import Completion
from app.proxy.router import InvokeRequest

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"


@pytest.mark.parametrize(
    ("name", "path", "stream"),
    [
        ("openai_proxy", "/v1/chat/completions", False),
        ("openai_proxy", "/v1/chat/completions", True),
        ("anthropic_proxy", "/v1/messages", False),
        ("anthropic_proxy", "/v1/messages", True),
        ("mcp_tool", "/v1/mcp/invoke", False),
    ],
)
def test_dry_run(tmp_path, name, path, stream):
    script = EXAMPLES / f"{name}_example.py"
    compile(script.read_bytes(), str(script), "exec")
    (tmp_path / "sitecustomize.py").write_text(
        "import sys\n"
        "def block(event, args):\n"
        "    if event in ('socket.connect', 'socket.getaddrinfo'):\n"
        "        raise SystemExit('network forbidden')\n"
        "sys.addaudithook(block)\n",
        encoding="utf-8",
    )
    secret = uuid4().hex
    url = "https://gateway.invalid"
    env = {
        **os.environ,
        "PYTHONPATH": str(tmp_path),
        "CORDONPLANE_URL": url + "/",
        "CORDONPLANE_AGENT_KEY": secret,
    }
    env.pop("CORDONPLANE_TENANT_ID", None)
    result = subprocess.run(
        [sys.executable, str(script), "--dry-run", *(["--stream"] if stream else [])],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert result.returncode == 0
    assert secret not in result.stdout + result.stderr
    preview = json.loads(result.stdout)
    assert preview["url"] == url + path and preview["method"] == "POST"
    assert preview["headers"]["Authorization"] == "Bearer [REDACTED]"
    if name == "mcp_tool":
        assert (
            InvokeRequest.model_validate(preview["json"]).tool_name
            == "get_customer_profile"
        )
    else:
        assert Completion.model_validate(preview["json"]).stream is stream
