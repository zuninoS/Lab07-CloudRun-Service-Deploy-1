#!/usr/bin/env python3
"""Unit tests for verify_environment.py Goal 2 BQ IAM and Goal 3 mandatory Wiz Step 1."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest import mock

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import verify_environment as ve  # noqa: E402


def _make_goal3_http_router(*, wiz_oauth_ok: bool = False, connected_data_stores=None):
    """Returns fake (_http_request, _http_json) handlers for Goal 3 checks."""
    oauth_calls = []
    if connected_data_stores is None:
        connected_data_stores = [
            "wiz-connector_1_mcp_data",
            "codemender-connector_2_mcp_data",
            "logging-connector_3_mcp_data",
            "github-connector_4_mcp_data",
        ]

    def fake_http_json(url: str, method: str = "GET", headers=None, body=None, timeout: int = 20):
        if "/serviceAccounts" in url:
            return 200, {"accounts": []}, ""
        if url.endswith("/engines"):
            return 200, {
                "engines": [
                    {
                        "name": "projects/1/locations/global/collections/default_collection/engines/sec-agent",
                        "displayName": "Security Operations Agent",
                        "dataStoreIds": list(connected_data_stores),
                    }
                ]
            }, ""
        if "entries:list" in url:
            return 200, {
                "entries": [
                    {"jsonPayload": {"event_type": "CODEMENDER_SCAN_STARTED", "finding_id": "CM-0001"}},
                    {"jsonPayload": {"event_type": "CODEMENDER_FINDING", "finding_id": "CM-0001"}},
                    {"jsonPayload": {"event_type": "CODEMENDER_SANDBOX_ERROR", "finding_id": "CM-0001"}},
                ]
            }, ""
        return 404, {}, ""

    def fake_http_request(url: str, method: str = "GET", headers=None, body=None, raw_bytes=None, timeout: int = 20):
        if "auth.app.wiz.io/oauth/token" in url:
            oauth_calls.append(url)
            if wiz_oauth_ok:
                return 200, {}, {"access_token": "tok"}, '{"access_token":"tok"}'
            return 401, {}, {}, "unauthorized"
        if url == "https://logging.googleapis.com/mcp":
            m = (body or {}).get("method")
            if m == "initialize":
                return 200, {"mcp-session-id": "sess-1"}, {"result": {"protocolVersion": "2024-11-05"}}, "{}"
            if m == "tools/list":
                return 200, {}, {
                    "result": {
                        "tools": [
                            {"name": "list_log_entries", "inputSchema": {"properties": {"resourceNames": {}, "pageSize": {}, "filter": {}}}},
                            {"name": "list_log_names", "inputSchema": {}},
                        ]
                    }
                }, "{}"
            if m == "tools/call":
                return 200, {}, {"result": {"content": [{"type": "text", "text": '{"entries": []}'}]}}, "{}"
        return 404, {}, {}, ""

    return fake_http_json, fake_http_request, oauth_calls


class TestGoal2DatasetScopedBigQueryIAM(unittest.TestCase):
    """Covers Goal 2 Check 1.2 dataset-scoped access bindings + project jobUser."""

    def test_dataset_scoped_writer_plus_project_job_user_verifies_bq_roles(self):
        project_id = "demo-proj"
        sa_email = f"codemender-mcp-sa@{project_id}.iam.gserviceaccount.com"

        def fake_http_json(url: str, method: str = "GET", headers=None, body=None, timeout: int = 20):
            if url.endswith(f"/datasets/codemender"):
                return 200, {
                    "access": [
                        {"role": "WRITER", "userByEmail": sa_email},
                    ]
                }, ""
            if f"/serviceAccounts/{sa_email}" in url:
                return 200, {"email": sa_email, "disabled": False}, ""
            if "/storage/v1/b/" in url:
                return 200, {"name": f"codemender-reports-{project_id}", "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}}}, ""
            if "/queries" in url:
                return 200, {"schema": {"fields": []}, "rows": []}, ""
            return 200, {}, ""

        with mock.patch.object(ve, "_http_json", side_effect=fake_http_json), \
             mock.patch.object(ve, "_list_cloud_run_services", return_value={}), \
             mock.patch.object(ve, "_get_project_iam_bindings", return_value=(
                 200,
                 [{"role": "roles/bigquery.jobUser", "members": [f"serviceAccount:{sa_email}"]}],
             )):
            checks = ve.run_goal_2_checks(project_id, "us-central1", {}, {})

        c12 = next(c for c in checks if c["check_id"] == "1.2")
        self.assertTrue(c12["passed"])
        self.assertEqual(c12["earned_points"], 1)
        self.assertEqual(c12["max_points"], 1)
        self.assertTrue(c12["evidence"]["bigquery_roles_verified"])
        self.assertEqual(c12["evidence"]["dataset_iam_roles"], ["WRITER"])
        self.assertEqual(c12["evidence"]["project_iam_roles"], ["roles/bigquery.jobUser"])

    def test_dataset_scoped_iam_member_role_also_verifies_bq_roles(self):
        project_id = "demo-proj"
        sa_email = f"codemender-mcp-sa@{project_id}.iam.gserviceaccount.com"

        def fake_http_json(url: str, method: str = "GET", headers=None, body=None, timeout: int = 20):
            if url.endswith("/datasets/codemender"):
                return 200, {
                    "access": [
                        {"role": "roles/bigquery.dataEditor", "iamMember": f"serviceAccount:{sa_email}"},
                    ]
                }, ""
            if f"/serviceAccounts/{sa_email}" in url:
                return 200, {"email": sa_email, "disabled": False}, ""
            if "/storage/v1/b/" in url:
                return 200, {"name": f"codemender-reports-{project_id}", "iamConfiguration": {}}, ""
            return 200, {}, ""

        with mock.patch.object(ve, "_http_json", side_effect=fake_http_json), \
             mock.patch.object(ve, "_list_cloud_run_services", return_value={}), \
             mock.patch.object(ve, "_get_project_iam_bindings", return_value=(
                 200,
                 [{"role": "roles/bigquery.jobUser", "members": [f"serviceAccount:{sa_email}"]}],
             )):
            checks = ve.run_goal_2_checks(project_id, "us-central1", {}, {})

        c12 = next(c for c in checks if c["check_id"] == "1.2")
        self.assertTrue(c12["evidence"]["bigquery_roles_verified"])
        self.assertEqual(c12["evidence"]["dataset_iam_roles"], ["roles/bigquery.dataEditor"])

    def test_missing_dataset_role_with_only_job_user_does_not_verify_bq_roles(self):
        project_id = "demo-proj"
        sa_email = f"codemender-mcp-sa@{project_id}.iam.gserviceaccount.com"

        def fake_http_json(url: str, method: str = "GET", headers=None, body=None, timeout: int = 20):
            if url.endswith("/datasets/codemender"):
                return 200, {"access": [{"role": "WRITER", "userByEmail": "other@proj.iam.gserviceaccount.com"}]}, ""
            if f"/serviceAccounts/{sa_email}" in url:
                return 200, {"email": sa_email, "disabled": False}, ""
            if "/storage/v1/b/" in url:
                return 200, {"name": f"codemender-reports-{project_id}", "iamConfiguration": {}}, ""
            return 200, {}, ""

        with mock.patch.object(ve, "_http_json", side_effect=fake_http_json), \
             mock.patch.object(ve, "_list_cloud_run_services", return_value={}), \
             mock.patch.object(ve, "_get_project_iam_bindings", return_value=(
                 200,
                 [{"role": "roles/bigquery.jobUser", "members": [f"serviceAccount:{sa_email}"]}],
             )):
            checks = ve.run_goal_2_checks(project_id, "us-central1", {}, {})

        c12 = next(c for c in checks if c["check_id"] == "1.2")
        self.assertFalse(c12["evidence"]["bigquery_roles_verified"])
        self.assertEqual(c12["evidence"]["dataset_iam_roles"], [])


class TestGoal3ConnectedDataStores(unittest.TestCase):
    """Covers Goal 3 single-step 50-point Gemini Enterprise Connected MCP Data Stores check."""

    def test_lab_goal_registry_sums_to_100_with_90_passing(self):
        self.assertEqual(ve.LAB_METADATA["max_points"], 100)
        self.assertEqual(ve.LAB_METADATA["passing_score"], 90)
        self.assertEqual(ve.LAB_METADATA["passing_percentage"], 90)
        self.assertEqual(
            sum(g["max_points"] for g in ve.GOAL_REGISTRY.values()),
            100,
        )

    def test_all_4_connected_data_stores_pass_50_points(self):
        fake_json, _, _ = _make_goal3_http_router()
        with mock.patch.object(ve, "_http_json", side_effect=fake_json):
            checks = ve.run_goal_3_checks("demo-proj", "us-central1", "tok", {})

        self.assertEqual(len(checks), 1)
        c11 = checks[0]
        self.assertEqual(c11["check_id"], "1.1")
        self.assertEqual(c11["status"], "PASS")
        self.assertTrue(c11["passed"])
        self.assertEqual((c11["earned_points"], c11["max_points"]), (50, 50))
        self.assertEqual(c11["evidence"]["missing_connectors"], [])

    def test_partial_connected_data_stores_award_12_each(self):
        fake_json, _, _ = _make_goal3_http_router(
            connected_data_stores=["codemender-connector_1", "github-connector_2"]
        )
        with mock.patch.object(ve, "_http_json", side_effect=fake_json):
            checks = ve.run_goal_3_checks("demo-proj", "us-central1", "tok", {})

        self.assertEqual(len(checks), 1)
        c11 = checks[0]
        self.assertEqual(c11["status"], "FAIL")
        self.assertFalse(c11["passed"])
        self.assertEqual((c11["earned_points"], c11["max_points"]), (24, 50))
        self.assertEqual(c11["evidence"]["missing_connectors"], ["logging", "wiz"])

    def test_no_connected_data_stores_scores_0(self):
        fake_json, _, _ = _make_goal3_http_router(connected_data_stores=[])
        with mock.patch.object(ve, "_http_json", side_effect=fake_json):
            checks = ve.run_goal_3_checks("demo-proj", "us-central1", "tok", {})

        self.assertEqual(len(checks), 1)
        c11 = checks[0]
        self.assertEqual(c11["status"], "FAIL")
        self.assertFalse(c11["passed"])
        self.assertEqual((c11["earned_points"], c11["max_points"]), (0, 50))
        self.assertEqual(c11["evidence"]["missing_connectors"], ["codemender", "github", "logging", "wiz"])

    def test_render_markdown_report_renders_skipped_badge(self):
        payload = {
            "metadata": {
                "lab_id": "lab_7",
                "lab_number": 7,
                "lab_title": "Lab 7",
                "goal_id": "goal-3-enterprise-mcp-connectors",
                "goal_number": 3,
                "goal_title": "Goal 3",
                "submission_id": "sub-1",
                "generated_at_utc": "2026-12-01T00:00:00Z",
            },
            "student_identity": {
                "student_id": "stu@example.com",
                "authenticated_principal_email": "stu@example.com",
                "authenticated_principal_sub": "123",
            },
            "project": {"project_id": "demo-proj", "project_number": "1"},
            "summary": {
                "earned_points": 20,
                "max_points": 20,
                "percentage": 100.0,
                "passed_checks": 8,
                "total_checks": 8,
                "overall_status": "PASS",
                "step_breakdown": [
                    {
                        "step_id": "step-1",
                        "step_title": "Step 1: Wiz",
                        "passed_checks": 2,
                        "total_checks": 2,
                        "earned_points": 0,
                        "max_points": 0,
                    },
                    {
                        "step_id": "step-2",
                        "step_title": "Step 2: GitHub",
                        "passed_checks": 2,
                        "total_checks": 2,
                        "earned_points": 6,
                        "max_points": 6,
                    },
                ],
            },
            "checks": [
                ve.make_check(
                    check_id="1.1",
                    pillar="Pillar 1: Wiz",
                    title="Wiz Optional",
                    passed=True,
                    max_points=0,
                    earned_points=0,
                    status_override="SKIPPED",
                    summary="Skipped",
                    evidence={"wiz_configured": False},
                )
            ],
        }
        md = ve.render_markdown_report(payload, "{}", "abc123", {"status": "OK"})
        self.assertIn("| `step-1` | **Step 1: Wiz** | 2/2 | **0 / 0** | `SKIPPED` |", md)
        self.assertIn("| `step-2` | **Step 2: GitHub** | 2/2 | **6 / 6** | `PASS` |", md)
        self.assertIn("**20 / 100 lab pts**", md)
        self.assertIn("**SKIPPED**", md)


class TestRound2BlufFixes(unittest.TestCase):
    """Covers Round 2 BLUF fixes: Goal 2 /healthz fallback, Goal 4 branch-only pass, and WAA URL normalization."""

    def test_goal2_healthz_404_falls_back_to_mcp_options(self):
        def fake_svc_req(uri, path, project_id, auth_headers, method="GET", **kwargs):
            if path in ("/healthz", "/health") and method == "GET":
                return 404, {}, None, "Not Found", "none"
            if path == "/mcp" and method == "OPTIONS":
                return 204, {}, None, "", "none"
            return 404, {}, None, "", "none"

        with mock.patch.object(ve, "_http_json", return_value=(200, {}, "")), \
             mock.patch.object(ve, "_get_project_iam_bindings", return_value=(200, [])), \
             mock.patch.object(ve, "_list_cloud_run_services", return_value={
                 "codemender-mcp": {"uri": "https://cm.run.app", "latestReadyRevision": "cm-00001"}
             }), \
             mock.patch.object(ve, "_request_codemender_service", side_effect=fake_svc_req):
            checks = ve.run_goal_2_checks("demo-proj", "us-central1", {}, {})

        c21 = next(c for c in checks if c["check_id"] == "2.1")
        self.assertTrue(c21["passed"])
        self.assertEqual((c21["earned_points"], c21["max_points"]), (2, 2))

    def test_goal4_passes_with_remediation_branch_without_pr(self):
        import base64
        fixed_db_py = (
            "def _connect():\n    pass\n\n"
            "def search_items(conn, source):\n"
            "    query = 'SELECT * FROM items WHERE source = ? ORDER BY id'\n"
            "    return _run(conn, query, (source,))\n"
        )
        encoded_db = base64.b64encode(fixed_db_py.encode("utf-8")).decode("ascii")

        def fake_gh(path: str, token: str):
            if "/pulls?" in path:
                return 200, [], ""
            if "/branches?" in path:
                return 200, [{"name": "codemender/fix-CM-0001", "commit": {"sha": "abc123"}}], ""
            if "/commits/abc123" in path:
                return 200, {"commit": {"message": "Fix CM-0001 parameterized SQL"}}, ""
            if "/contents/app/db.py" in path:
                return 200, {"content": encoded_db}, ""
            return 404, {}, ""

        with mock.patch.object(ve, "_github_api_json", side_effect=fake_gh):
            checks = ve.run_goal_4_checks(
                "demo-proj", "us-central1", "hgdg7", "Lab07-CloudRun-Service-Deploy-1", "tok", Path("."), {}
            )

        by_id = {c["check_id"]: c for c in checks}
        self.assertEqual((by_id["1.1"]["earned_points"], by_id["1.1"]["max_points"]), (12, 12))
        self.assertEqual((by_id["1.2"]["earned_points"], by_id["1.2"]["max_points"]), (8, 8))
        self.assertEqual((by_id["2.1"]["earned_points"], by_id["2.1"]["max_points"]), (10, 10))
        self.assertEqual(sum(c["earned_points"] for c in checks), 30)

    def test_submit_report_appends_submissions_path_to_bare_url(self):
        seen_urls = []

        def fake_http_json(url, method="GET", headers=None, body=None, timeout=20):
            seen_urls.append(url)
            return 200, {"accepted": True}, '{"accepted": true}'

        with mock.patch.object(ve, "_http_json", side_effect=fake_http_json):
            res = ve.submit_report_to_assessor(
                submit_url="https://136-68-23-29.nip.io",
                enrollment_key="KEY",
                canonical_payload={"metadata": {"goal_id": "goal-1-target-app-deployment"}},
                payload_sha256="deadbeef",
                attestation={"id_token": "jwt"},
                md_content="# Report",
            )

        self.assertEqual(seen_urls, ["https://136-68-23-29.nip.io/api/v1/submissions"])
        self.assertTrue(res["accepted"])


if __name__ == "__main__":
    unittest.main()
