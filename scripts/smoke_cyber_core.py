#!/usr/bin/env python3
"""Cross-repository smoke test: Rust Security Scanner CLI -> live Cyber Core MCP.

Run with an interpreter that can import Cyber Core's test dependencies, for
example the sibling Cyber Core virtualenv:

    ../Axyron-Cyber-Core/.venv/bin/python scripts/smoke_cyber_core.py \
        --cyber-core ../Axyron-Cyber-Core --rss-bin target/debug/rss

The test starts an in-process Cyber Core server with a throwaway signing key,
creates a paid tenant and an unpaid tenant, runs real ``rss scan`` and
``rss ai`` commands against it, and checks responses, audit records, input
bounds and redaction. No external network or production credentials are used.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any

PASSWORD = "correct horse battery staple"
FAKE_TOKEN = "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD"
REQUIRED_AUDIT_ACTIONS = (
    "ai.explain_finding",
    "ai.interpret_risk",
    "ai.summarize_report",
)


def request(
    port: int,
    method: str,
    path: str,
    *,
    json_body: Any = None,
    token: str | None = None,
) -> tuple[int, dict[str, Any]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    headers: dict[str, str] = {}
    body = None
    if json_body is not None:
        body = json.dumps(json_body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    conn.request(method, path, body=body, headers=headers)
    response = conn.getresponse()
    raw = response.read()
    conn.close()
    return response.status, json.loads(raw) if raw else {}


def login(port: int, email: str) -> str:
    status, tokens = request(
        port,
        "POST",
        "/api/v1/auth/login",
        json_body={
            "email": email,
            "password": PASSWORD,
            "device_name": "rss-smoke",
            "platform": "linux",
        },
    )
    assert status == 200, (status, tokens)
    return tokens["access_token"]


class RecordingMcp:
    """Capture MCP request bodies before delegating to Cyber Core."""

    def __init__(self, inner: Any, recorded: list[str]) -> None:
        self._inner = inner
        self._recorded = recorded

    def handle(self, request_obj: Any) -> Any:
        self._recorded.append(
            request_obj.body.decode("utf-8", errors="replace")
        )
        return self._inner.handle(request_obj)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--cyber-core",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "Axyron-Cyber-Core",
        help="path to the Axyron Cyber Core checkout",
    )
    parser.add_argument(
        "--rss-bin",
        type=Path,
        default=Path("target/debug/rss"),
        help="path to the rss binary",
    )
    args = parser.parse_args(argv)

    cyber_core = args.cyber_core.resolve()
    rss_bin = args.rss_bin.resolve()
    if not (cyber_core / "core" / "server").is_dir():
        parser.error(f"--cyber-core does not look like a Cyber Core checkout: {cyber_core}")
    if not rss_bin.is_file():
        parser.error(
            f"--rss-bin not found: {rss_bin} (build it with: cargo build -p rss-cli)"
        )
    sys.path.insert(0, str(cyber_core))

    try:
        from core.server.__main__ import Server
        from core.server.app import ServerApp
        from tests.server.support import (
            entitlement_token,
            make_keypair,
            make_settings,
            write_keystore,
        )
    except ImportError as exc:
        parser.error(
            "cannot import Cyber Core test dependencies; run this script with "
            f"Cyber Core's dev Python environment ({exc})"
        )

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        private, public = make_keypair()
        keystore = write_keystore(root / "keys.json", public)
        settings = make_settings(
            root,
            AXYRON_PLATFORM_ENTITLEMENT_PUBLIC_KEYS=str(keystore),
        )
        app = ServerApp(settings)
        recorded: list[str] = []
        app.mcp = RecordingMcp(app.mcp, recorded)
        server = Server(("127.0.0.1", 0), app)
        port = server.server_address[1]
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        thread.start()
        try:
            tenant = app.auth.create_tenant("Smoke Paid Tenant")
            app.auth.create_local_user(
                tenant_id=tenant,
                email="smoke@example.com",
                display_name="Smoke",
                password=PASSWORD,
                role="owner",
            )
            entitlement = entitlement_token(private, tenant_id=tenant, plan_id="advanced")
            app.entitlements.ingest(entitlement, expected_tenant_id=tenant)
            access_token = login(port, "smoke@example.com")

            unpaid_tenant = app.auth.create_tenant("Smoke Unpaid Tenant")
            app.auth.create_local_user(
                tenant_id=unpaid_tenant,
                email="unpaid@example.com",
                display_name="Unpaid",
                password=PASSWORD,
                role="owner",
            )
            unpaid_token = login(port, "unpaid@example.com")

            project = root / "project"
            (project / "src").mkdir(parents=True)
            (project / "src" / "config.rs").write_text(
                f'pub const TOKEN: &str = "{FAKE_TOKEN}";\n'
            )
            scan = subprocess.run(
                [str(rss_bin), "scan", str(project), "--format", "json"],
                text=True,
                capture_output=True,
                check=False,
            )
            assert scan.returncode in (0, 1), (scan.returncode, scan.stderr)
            report = json.loads(scan.stdout)
            assert len(report["findings"]) == 1, report["findings"]
            finding_id = report["findings"][0]["id"]
            report_path = root / "report.json"
            report_path.write_text(scan.stdout)

            config = root / "rss.toml"
            config.write_text(
                "[ai]\n"
                "enabled = true\n"
                'provider = "cyber-core"\n'
                f'base_url = "http://127.0.0.1:{port}"\n'
                'api_key_env = "RSS_AI_TOKEN"\n'
                "allow_source_code = false\n"
                "timeout_seconds = 5\n"
                "max_output_tokens = 800\n"
                "max_input_chars = 12000\n"
            )

            def rss(token: str, *cli_args: str) -> subprocess.CompletedProcess[str]:
                env = os.environ.copy()
                env["RSS_AI_TOKEN"] = token
                for key in ("RSS_AI_API_KEY", "RSS_API_TOKEN"):
                    env.pop(key, None)
                return subprocess.run(
                    [str(rss_bin), *cli_args],
                    cwd=root,
                    env=env,
                    text=True,
                    capture_output=True,
                    check=False,
                )

            explain = rss(
                access_token,
                "ai",
                "explain",
                str(report_path),
                "--finding-id",
                finding_id,
                "--config",
                str(config),
                "--format",
                "json",
            )
            assert explain.returncode == 0, (explain.returncode, explain.stderr)
            explain_json = json.loads(explain.stdout)

            risk = rss(
                access_token,
                "ai",
                "interpret-risk",
                str(report_path),
                "--finding-id",
                finding_id,
                "--config",
                str(config),
                "--format",
                "json",
            )
            assert risk.returncode == 0, (risk.returncode, risk.stderr)
            risk_json = json.loads(risk.stdout)

            summary = rss(
                access_token,
                "ai",
                "summarize",
                str(report_path),
                "--config",
                str(config),
                "--format",
                "json",
            )
            assert summary.returncode == 0, (summary.returncode, summary.stderr)
            summary_json = json.loads(summary.stdout)

            text = rss(
                access_token,
                "ai",
                "explain",
                str(report_path),
                "--finding-id",
                finding_id,
                "--config",
                str(config),
            )
            assert text.returncode == 0, (text.returncode, text.stderr)
            assert "AI-assisted output" in text.stdout

            all_output = json.dumps(
                [explain_json, risk_json, summary_json, text.stdout]
            )
            assert FAKE_TOKEN not in all_output, "raw secret leaked into AI output"
            assert explain_json["finding_id"] == finding_id
            assert explain_json["risk_level"] == "high", explain_json
            assert explain_json["confidence"] == "high", explain_json
            assert explain_json["explanation"] and explain_json["remediation"]
            assert risk_json["overall_risk"] == "critical", risk_json
            assert risk_json["confidence"] == "high", risk_json
            assert risk_json["contributing_factors"], risk_json
            assert summary_json["total_findings"] == 1, summary_json
            assert summary_json["critical_count"] == 1, summary_json
            assert summary_json["high_count"] == 0, summary_json
            assert summary_json["summary_paragraph"], summary_json

            serialized_requests = "\n".join(recorded)
            assert FAKE_TOKEN not in serialized_requests, (
                "raw secret leaked to Cyber Core"
            )
            tool_calls: list[tuple[str, dict[str, Any]]] = []
            for raw in recorded:
                rpc = json.loads(raw)
                if rpc.get("method") == "tools/call":
                    params = rpc["params"]
                    tool_calls.append((params["name"], params["arguments"]))
            names = [name for name, _ in tool_calls]
            assert names == [
                "ai_explain_finding",
                "ai_interpret_risk",
                "ai_summarize_report",
                "ai_explain_finding",
            ], names
            for name, arguments in tool_calls:
                if name == "ai_summarize_report":
                    findings = arguments["findings"]
                    assert findings and all(
                        item["evidence"]["snippets"] == [] for item in findings
                    )
                else:
                    assert arguments["finding"]["evidence"]["snippets"] == []

            paid_actions = sorted(
                event["action"] for event in app.audit.list(tenant, limit=50)
            )
            for action in REQUIRED_AUDIT_ACTIONS:
                assert action in paid_actions, paid_actions

            unpaid = rss(
                unpaid_token,
                "ai",
                "summarize",
                str(report_path),
                "--config",
                str(config),
                "--format",
                "json",
            )
            assert unpaid.returncode != 0, unpaid.stdout
            assert "subscription" in unpaid.stderr.lower() or "paid" in unpaid.stderr.lower(), (
                unpaid.stderr
            )
            unpaid_actions = sorted(
                event["action"] for event in app.audit.list(unpaid_tenant, limit=50)
            )
            assert unpaid_actions == ["auth.login"], unpaid_actions

            print(
                json.dumps(
                    {
                        "ok": True,
                        "finding_id": finding_id,
                        "tool_calls": names,
                        "audit_actions": paid_actions,
                        "unpaid_audit_actions": unpaid_actions,
                        "explain_risk_level": explain_json["risk_level"],
                        "overall_risk": risk_json["overall_risk"],
                        "summary": summary_json["summary_paragraph"],
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
