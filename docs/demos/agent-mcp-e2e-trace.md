# Agent Sandbox M4 Deterministic MCP Protocol E2E Self-Healing Trace

- **Scope**: Deterministic MCP protocol self-healing & Pause/Resume transcript (recorded via `scripts/demo-agent-mcp-loop.sh`)
- **Transport**: Native MCP Streamable HTTP (`/mcp`, `github.com/modelcontextprotocol/go-sdk`)
- **Recorded Environment**: Local macOS Docker Desktop (`runc`, `python:3.12-alpine`, ReadOnlyRootfs + NonRoot `65532:65532` + `NetworkMode=none`) + live MinIO (`tar.zst` streaming)
- **Linux gVisor (`runsc`) Note**: The exact same automated test (`TestM4DockerAgentSelfHealingMCPLoop`) also passed on real Linux + gVisor (`runsc release-20261226.0`, `sandbox-cp-node1`, `2.31s`, baseline commit `288cfdc`); the verbatim JSON transcript below is the deterministic local `runc` capture archived during M4.

---

## Step 1 — MCP `tools/list` Discovery

- Timestamp (UTC): `2026-12-27T10:29:13.487174Z`

```json
{
  "tools": [
    "sandbox_create",
    "sandbox_destroy",
    "sandbox_exec",
    "sandbox_read_file",
    "sandbox_write_file"
  ]
}
```

## Step 2 — MCP `sandbox_create` (Warm Pool Hit)

- Timestamp (UTC): `2026-12-27T10:29:13.495006Z`

```json
{
  "session_id": "sess-86065ef3-698e-4140-8c20-1cb6657c9e8a",
  "state": "ACTIVE",
  "source": "warm_pool",
  "cold_start_ms": 0,
  "expires_at": "2026-12-27T10:44:13Z"
}
```

## Step 3 — MCP `sandbox_write_file` + `sandbox_read_file` (Input Dataset)

- Timestamp (UTC): `2026-12-27T10:29:13.676331Z`

```json
{
  "path": "data/sales.csv",
  "size_bytes": 63,
  "sha256": "f5f9004badd8df72de16267ec81873d6761acd89acf16a870d5bd966782ad959"
}
```

## Step 4 — MCP `sandbox_exec` (Initial Run Fails with `ZeroDivisionError`)

- Timestamp (UTC): `2026-12-27T10:29:14.045476Z`

```json
{
  "exec_id": "exec-59a4a3c2-9012-45c9-a827-ddcd856742c5",
  "exit_code": 1,
  "stdout": "",
  "stderr": "Traceback (most recent call last):\n  File \"/workspace/scripts/analyze.py\", line 3, in \u003cmodule\u003e\n    metrics = [{\"sku\": r[\"sku\"], \"unit_price\": float(r[\"revenue\"]) / int(r[\"units\"])} for r in rows]\n                                               ~~~~~~~~~~~~~~~~~~~~^~~~~~~~~~~~~~~~~\nZeroDivisionError: float division by zero\n",
  "truncated": false,
  "duration_ms": 203,
  "status": "EXITED"
}
```

## Step 5 — MCP `sandbox_write_file` + `sandbox_exec` (Agent Self-Heals & Generates Artifact)

- Timestamp (UTC): `2026-12-27T10:29:14.244586Z`

```json
{
  "exec_id": "exec-46ca9fe9-12a0-47e4-ac3e-9baaf16dc54c",
  "exit_code": 0,
  "stdout": "{\"items\": [{\"sku\": \"A-100\", \"unit_price\": 120.0}, {\"sku\": \"C-300\", \"unit_price\": 60.0}], \"processed\": 2, \"skipped_zero_units\": [\"B-200\"]}\n",
  "stderr": "",
  "truncated": false,
  "duration_ms": 140,
  "status": "EXITED"
}
```

## Step 6 — HTTP `POST /v1/sessions/{id}/pause` (Snapshot to MinIO, Container Released)

- Timestamp (UTC): `2026-12-27T10:29:14.418642Z`

```json
{
  "archive_size_bytes": 652,
  "file_count": 3,
  "node_active_sessions_after_pause": 0,
  "session_id": "sess-86065ef3-698e-4140-8c20-1cb6657c9e8a",
  "snapshot_key": "snapshots/tenant-a/sess-86065ef3-698e-4140-8c20-1cb6657c9e8a/1798367354300509000.tar.zst",
  "snapshot_sha256": "681ff4dbe373d7369a696437159bdd4bcbd704bf38db5741926517c0f4c5d0f9",
  "state": "PAUSED"
}
```

## Step 7 — HTTP `POST /v1/sessions/{id}/resume` (Restored into Fresh Warm Container)

- Timestamp (UTC): `2026-12-27T10:29:14.477837Z`

```json
{
  "cold_start_ms": 0,
  "expires_at": "2026-12-27T10:44:14.476929Z",
  "file_count": 3,
  "restored_bytes": 839,
  "session_id": "sess-86065ef3-698e-4140-8c20-1cb6657c9e8a",
  "source": "warm_pool",
  "state": "ACTIVE",
  "template": "python3"
}
```

## Step 8 — MCP `sandbox_read_file` Post-Resume Verification (Exact SHA-256 Match)

- Timestamp (UTC): `2026-12-27T10:29:14.531456Z`

```json
{
  "content_utf8": "{\n  \"items\": [\n    {\n      \"sku\": \"A-100\",\n      \"unit_price\": 120.0\n    },\n    {\n      \"sku\": \"C-300\",\n      \"unit_price\": 60.0\n    }\n  ],\n  \"processed\": 2,\n  \"skipped_zero_units\": [\n    \"B-200\"\n  ]\n}",
  "path": "output/report.json",
  "post_resume_sha": "6617283f9bdd9b512e6765f179cc8528530ac3e24379e4c2759f68135d919340",
  "pre_pause_sha": "6617283f9bdd9b512e6765f179cc8528530ac3e24379e4c2759f68135d919340",
  "sha256_match": true,
  "size_bytes": 201
}
```

## Step 9 — MCP `sandbox_destroy` (Cleanup Complete)

- Timestamp (UTC): `2026-12-27T10:29:14.638107Z`

```json
{
  "session_id": "sess-86065ef3-698e-4140-8c20-1cb6657c9e8a",
  "state": "DESTROYED",
  "destroyed": true
}
```

