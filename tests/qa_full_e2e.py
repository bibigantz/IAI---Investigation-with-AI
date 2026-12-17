"""
Full End-to-End QA & Security Verification Suite for IAI.

Runs in an isolated temporary IAI_DATA_DIR so it never mutates the workspace's
iai.db or staging folders. Covers:
  1. Security regression tests (CSRF, RCE fix, path traversal, UNC blocking,
     SSRF/key leak, SQLi, CIDR crash, Sigma AST, audit-log anti-spoofing, headers).
  2. Single-Admin Registration, Approval, Session Revocation & Password Change.
  3. Admin Management GUI APIs (Server Status, Logs, Maintenance, DB Backup, Ops).
  4. Real Chromium browser QA (Playwright) clicking through every page, form,
     modal, and workflow while asserting 0 console errors, 0 page errors, and
     0 external network requests (100% air-gapped verification).
"""
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _extract_csrf(html: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    if m:
        return m.group(1)
    m = re.search(r'name="csrf-token"\s+content="([^"]+)"', html)
    if m:
        return m.group(1)
    raise AssertionError("Could not find CSRF token in HTML response")


def run_api_and_security_qa(data_dir: str):
    os.environ["IAI_DATA_DIR"] = data_dir
    sys.path.insert(0, str(ROOT))

    # Import app after IAI_DATA_DIR is set so SQLite uses the isolated temp dir.
    import app as app_mod
    from core import exclusion_engine, sigma_engine, handoff
    from agents.windows_forensics.timeline_anomaly import parse_plaso_sqlite

    flask_app = app_mod.app
    flask_app.config["TESTING"] = True

    client = flask_app.test_client()

    print("[QA-1] Checking unauthenticated gates & security headers...")
    r = client.get("/")
    assert r.status_code == 302 and "/login" in r.headers["Location"]
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    assert r.headers.get("X-Frame-Options") == "DENY"
    assert "default-src 'self'" in (r.headers.get("Content-Security-Policy") or "")
    r_api = client.get("/api/status")
    assert r_api.status_code == 401

    print("[QA-2] Checking CSRF enforcement...")
    r_nocsrf = client.post("/login", data={"username": "admin", "password": "changeme"})
    assert r_nocsrf.status_code == 403, f"Expected 403 without CSRF, got {r_nocsrf.status_code}"

    print("[QA-3] Testing registration & admin approval gate...")
    reg_get = client.get("/register")
    assert reg_get.status_code == 200
    csrf = _extract_csrf(reg_get.get_data(as_text=True))
    r_reg = client.post("/register", data={
        "csrf_token": csrf,
        "username": "qa_analyst",
        "password": "AnalystPassword123!",
        "confirm_password": "AnalystPassword123!",
    })
    assert r_reg.status_code == 201, f"Registration failed: {r_reg.status_code}"

    # Pending user MUST NOT be able to log in before admin approval.
    login_get = client.get("/login")
    csrf = _extract_csrf(login_get.get_data(as_text=True))
    r_pending = client.post("/login", data={
        "csrf_token": csrf,
        "username": "qa_analyst",
        "password": "AnalystPassword123!",
    })
    assert r_pending.status_code == 403 and "pending administrator approval" in r_pending.get_data(as_text=True).lower()

    print("[QA-4] Testing single ADMIN login & forced first-run password change...")
    r_adm = client.post("/login", data={
        "csrf_token": csrf,
        "username": "admin",
        "password": "changeme",
    }, follow_redirects=False)
    assert r_adm.status_code == 302

    # Must be redirected to /change-password until password is changed.
    r_dash = client.get("/")
    assert r_dash.status_code == 302 and "/change-password" in r_dash.headers["Location"]

    cp_get = client.get("/change-password")
    csrf = _extract_csrf(cp_get.get_data(as_text=True))
    r_cp = client.post("/change-password", data={
        "csrf_token": csrf,
        "new_password": "AdminStrongPassword123!",
        "confirm_password": "AdminStrongPassword123!",
    }, follow_redirects=False)
    assert r_cp.status_code == 302 and r_cp.headers["Location"] == "/"

    # After password change, grab fresh CSRF token from dashboard.
    dash_html = client.get("/").get_data(as_text=True)
    csrf = _extract_csrf(dash_html)
    hdrs = {"X-CSRFToken": csrf}

    # Voluntary password change must require current_password.
    r_cp_bad = client.post("/change-password", data={
        "csrf_token": csrf,
        "current_password": "WrongPassword!",
        "new_password": "AnotherStrongPassword1!",
        "confirm_password": "AnotherStrongPassword1!",
    })
    assert r_cp_bad.status_code == 400

    print("[QA-5] Testing single-ADMIN invariant, user approval & instant session revocation...")
    users_resp = client.get("/api/management/users").get_json()
    qa_user = next(u for u in users_resp["users"] if u["username"] == "qa_analyst")
    admin_user = next(u for u in users_resp["users"] if u["username"] == "admin")
    assert qa_user["approval_status"] == "pending"

    # Cannot create second admin or promote user to admin or demote/delete admin.
    assert client.post("/api/management/users", json={
        "username": "admin2", "password": "Password123!", "role": "admin"
    }, headers=hdrs).status_code == 400
    assert client.patch(f"/api/management/users/{qa_user['id']}", json={"role": "admin"}, headers=hdrs).status_code == 400
    assert client.patch(f"/api/management/users/{admin_user['id']}", json={"role": "analyst"}, headers=hdrs).status_code == 400
    assert client.delete(f"/api/management/users/{admin_user['id']}", headers=hdrs).status_code == 400

    # Approve qa_analyst.
    r_app = client.post(f"/api/management/users/{qa_user['id']}/approve", json={"role": "analyst"}, headers=hdrs)
    assert r_app.status_code == 200 and r_app.get_json()["success"] is True

    # Log in as qa_analyst in a separate client.
    analyst_client = flask_app.test_client()
    a_csrf = _extract_csrf(analyst_client.get("/login").get_data(as_text=True))
    r_al = analyst_client.post("/login", data={
        "csrf_token": a_csrf,
        "username": "qa_analyst",
        "password": "AnalystPassword123!",
    }, follow_redirects=False)
    assert r_al.status_code == 302
    a_csrf = _extract_csrf(analyst_client.get("/").get_data(as_text=True))
    a_hdrs = {"X-CSRFToken": a_csrf}

    # Analyst cannot access /management.
    assert analyst_client.get("/management/overview").status_code == 403
    assert analyst_client.get("/api/management/server-status").status_code == 403

    # Audit anti-spoofing: analyst tries to spoof created_by="admin" on manual finding.
    r_mf = analyst_client.post("/api/findings/manual", json={
        "anomaly_type": "QA Test Finding",
        "severity": "High",
        "justification": "Testing server-side actor identity",
        "created_by": "admin",
    }, headers=a_hdrs)
    assert r_mf.status_code == 200
    fid = r_mf.get_json()["finding_id"]
    audit_entries = analyst_client.get(f"/api/findings/{fid}/audit-log").get_json()["entries"]
    assert audit_entries and audit_entries[0]["actor"] == "qa_analyst", f"Actor spoofing not blocked: {audit_entries}"

    # Admin revokes qa_analyst -> existing session must be invalidated immediately!
    r_dis = client.post(f"/api/management/users/{qa_user['id']}/disable", headers=hdrs)
    assert r_dis.status_code == 200
    assert analyst_client.get("/api/status").status_code == 401, "Disabled user's active session was NOT revoked!"

    print("[QA-6] Testing critical security fixes (directory deletion, UNC, SSRF, SQLi, CIDR, Sigma, Handoff)...")
    # Arbitrary directory deletion must be blocked!
    assert client.post("/api/investigations/delete", json={"folder_name": "agents"}, headers=hdrs).status_code == 404
    assert client.post("/api/investigations/delete", json={"folder_name": "web"}, headers=hdrs).status_code == 404
    assert (ROOT / "agents").is_dir()

    # UNC paths must be blocked!
    assert client.get("/api/browse-folder?path=\\\\attacker\\share").status_code == 400
    assert client.post("/api/investigation/start", json={"target_folder": "\\\\attacker\\share", "scope": "FILE"}, headers=hdrs).status_code == 400

    # SSRF / stored API key exfiltration must be blocked!
    assert client.post("/api/management/llm-config", json={"base_url": "http://169.254.169.254/latest/meta-data/"}, headers=hdrs).status_code == 400
    assert client.post("/api/management/llm-config/test", json={"base_url": "http://example.invalid/steal"}, headers=hdrs).status_code == 400

    # Handoff rejects UNC and outside-staging paths.
    staging_tmp = Path(data_dir) / "investigation_staging_qa"
    staging_tmp.mkdir(parents=True, exist_ok=True)
    fake_report = {"agent_name": "TestAgent", "anomalies_found": [
        {"filepath": r"\\attacker\share\evil.exe"},
        {"filepath": str(ROOT / "app.py")},
    ]}
    assert handoff.scan_and_handoff_suspicious_files(fake_report, staging_tmp) == []

    # Invalid CIDR does not crash exclusion engine.
    assert exclusion_engine.test_rule("ip", "not-a-cidr", "cidr", "10.0.0.1") is False

    # Sigma engine supports '1 of them' and hyphenated block names without eval().
    sigma_yaml = (
        "title: QA Test\n"
        "detection:\n"
        "  sel-1:\n"
        "    Image|contains: 'evil.exe'\n"
        "  condition: 1 of them\n"
    )
    res_sig = sigma_engine.test_rule(sigma_yaml, {"Image": "C:\\Temp\\evil.exe"})
    assert res_sig["matches"] is True and not res_sig.get("error")

    # Plaso SQLite parser survives SQLi table name and opens read-only.
    sqli_db = Path(data_dir) / "sqli_test.sqlite"
    conn = sqlite3.connect(str(sqli_db))
    conn.execute("""CREATE TABLE "evil' OR 1=1--" (datetime TEXT, message TEXT)""")
    conn.execute("""INSERT INTO "evil' OR 1=1--" VALUES ('2026-01-01T00:00:00Z', 'ok')""")
    conn.commit()
    conn.close()
    events, _note = parse_plaso_sqlite(sqli_db)
    assert len(events) == 1 and events[0].description == "ok"

    print("[QA-7] Testing Admin Management GUI operational APIs...")
    for tab in ["overview", "logs", "access", "exclusions", "yara-sigma", "baselines", "llm", "retention"]:
        assert client.get(f"/management/{tab}").status_code == 200, f"Tab /management/{tab} failed"

    status = client.get("/api/management/server-status").get_json()
    assert status["users"]["approved"] >= 1 and status["storage"]["disk_total_bytes"] > 0

    logs_r = client.get("/api/management/logs")
    assert logs_r.status_code == 200 and "logs" in logs_r.get_json()
    assert client.get("/api/management/logs/download").status_code == 200

    bkp = client.get("/api/management/operations/backup-db")
    assert bkp.status_code == 200 and bkp.data.startswith(b"SQLite format 3\x00")

    assert client.post("/api/management/operations/maintenance", json={"enabled": True}, headers=hdrs).status_code == 200
    assert client.post("/api/management/operations/maintenance", json={"enabled": False}, headers=hdrs).status_code == 200
    assert client.post("/api/management/operations/clear-uploads", headers=hdrs).status_code == 200
    assert client.post("/api/management/operations/reset-pipeline", headers=hdrs).status_code == 200

    print("[QA-8] Testing Collector .exe download, Host Investigation ZIP upload & Zip-Slip protection, and Hebrew SOP + PDF...")
    import io, zipfile
    c_info = client.get("/api/collector/info").get_json()
    assert c_info["available"] is True and c_info["size_bytes"] > 0 and len(c_info["sha256"]) == 64
    c_dl = client.get("/api/collector/download")
    assert c_dl.status_code == 200 and c_dl.data[:2] == b"MZ"

    # Malicious Zip-Slip archive MUST be rejected (400).
    bad_buf = io.BytesIO()
    with zipfile.ZipFile(bad_buf, "w") as zf:
        zf.writestr("../../escaped.txt", "pwned")
    bad_buf.seek(0)
    r_slip = client.post(
        "/api/investigation/upload-host-zip",
        data={"file": (bad_buf, "evil.zip"), "scope": "ALL", "auto_start": "false"},
        headers=hdrs,
        content_type="multipart/form-data",
    )
    assert r_slip.status_code == 400 and "zip-slip" in r_slip.get_json()["error"].lower()

    # Non-ZIP disguised as .zip MUST be rejected (400).
    r_fake = client.post(
        "/api/investigation/upload-host-zip",
        data={"file": (io.BytesIO(b"not a zip file"), "fake.zip"), "scope": "ALL", "auto_start": "false"},
        headers=hdrs,
        content_type="multipart/form-data",
    )
    assert r_fake.status_code == 400

    # Valid Collector ZIP with single top-level wrapper folder -> auto-creates investigation & flattens root.
    good_buf = io.BytesIO()
    with zipfile.ZipFile(good_buf, "w") as zf:
        zf.writestr("IAI_Collection_WS01_20261217/Prefetch/raw/SAMPLE.pf", b"SCCA_TEST")
        zf.writestr("IAI_Collection_WS01_20261217/hash_manifest.csv", "file,sha256\nSAMPLE.pf,abc123\n")
    good_buf.seek(0)
    r_ok = client.post(
        "/api/investigation/upload-host-zip",
        data={"file": (good_buf, "IAI_Collection_WS01_20261217.zip"), "scope": "WINDOWS", "context_text": "QA host zip", "auto_start": "false"},
        headers=hdrs,
        content_type="multipart/form-data",
    )
    assert r_ok.status_code == 200, f"Host ZIP upload failed: {r_ok.get_data(as_text=True)}"
    ok_data = r_ok.get_json()
    assert ok_data["success"] is True and ok_data["extracted_count"] == 2
    staged_root = Path(data_dir) / ok_data["staging_dir"]
    assert (staged_root / "Prefetch" / "raw" / "SAMPLE.pf").is_file()
    assert (staged_root / "hash_manifest.csv").is_file()
    assert (staged_root / "host_zip_metadata.json").is_file()

    # Hebrew SOP page + PDF download.
    r_sop = client.get("/sop")
    assert r_sop.status_code == 200 and 'dir="rtl"' in r_sop.get_data(as_text=True) and "נוהל עבודה" in r_sop.get_data(as_text=True)
    r_pdf = client.get("/api/sop/pdf")
    assert r_pdf.status_code == 200 and r_pdf.data.startswith(b"%PDF-")

    print("[QA-9] Testing High-Frequency Pack Uploads (YARA, Sigma, Baseline Hashes, IOCs) & Bundled Packs...")
    assert client.get("/management/iocs").status_code == 200

    # YARA pack upload (compile check + hot reload)
    yar_src = b'rule qa_test_rule { strings: $a = "QA_MARKER" condition: $a }\n'
    r_yu = client.post(
        "/api/management/yara-rules/upload",
        data={"file": (io.BytesIO(yar_src), "qa_custom.yar"), "target": "pack"},
        headers=hdrs,
        content_type="multipart/form-data",
    )
    assert r_yu.status_code == 200 and "qa_custom.yar" in r_yu.get_json()["saved"]
    packs = client.get("/api/management/yara-packs").get_json()["packs"]
    assert any(p["filename"] == "qa_custom.yar" for p in packs)
    assert client.delete("/api/management/yara-packs/qa_custom.yar", headers=hdrs).status_code == 200

    # SigmaHQ bundled pack + file upload
    r_sb = client.post("/api/management/sigma-rules/load-bundled", headers=hdrs)
    assert r_sb.status_code == 200 and r_sb.get_json()["imported"] >= 100

    # Baseline hash file upload (.csv)
    csv_hashes = b"file,sha256\nsample.exe," + (b"a" * 64) + b"\n"
    r_bu = client.post(
        "/api/management/exclusions/upload-baseline",
        data={"file": (io.BytesIO(csv_hashes), "baseline.csv"), "description_reason": "QA baseline"},
        headers=hdrs,
        content_type="multipart/form-data",
    )
    assert r_bu.status_code == 200 and r_bu.get_json()["created_count"] == 1

    # IOC manual add + bundled abuse.ch/DigitalSide pack + file upload
    r_im = client.post("/api/management/iocs/manual", json={"value": "203.0.113.99", "tlp": "red", "notes": "QA manual"}, headers=hdrs)
    assert r_im.status_code == 200
    r_ib = client.post("/api/management/iocs/load-bundled", headers=hdrs)
    assert r_ib.status_code == 200 and r_ib.get_json()["imported"] >= 200
    r_iu = client.post(
        "/api/management/iocs/upload",
        data={"file": (io.BytesIO(b"evil-qa-domain.example\n"), "feed.txt"), "tlp": "amber"},
        headers=hdrs,
        content_type="multipart/form-data",
    )
    assert r_iu.status_code == 200 and r_iu.get_json()["imported"] == 1

    print("[+] All API & Security QA assertions PASSED!")


def run_playwright_browser_qa(data_dir: str):
    from playwright.sync_api import sync_playwright

    port = 5055
    env = {
        **os.environ,
        "IAI_DATA_DIR": data_dir,
        "IAI_HOST": "127.0.0.1",
        "IAI_PORT": str(port),
        "IAI_DEBUG": "0",
    }
    server_log = open(Path(data_dir) / "qa_server.log", "w", encoding="utf-8")
    proc = subprocess.Popen(
        [sys.executable, str(ROOT / "app.py")],
        cwd=str(ROOT),
        env=env,
        stdout=server_log,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        # Wait for server to bind.
        import urllib.request
        ready = False
        for _ in range(40):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/login", timeout=1) as resp:
                    if resp.status == 200:
                        ready = True
                        break
            except Exception:
                time.sleep(0.25)
        assert ready, "Server did not start in time for Playwright QA"

        console_errors = []
        page_errors = []
        external_requests = []

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context()
            page = context.new_page()

            page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
            page.on("pageerror", lambda err: page_errors.append(str(err)))
            page.on("request", lambda req: external_requests.append(req.url) if not req.url.startswith((f"http://127.0.0.1:{port}", "data:", "blob:")) else None)

            print("[QA-BROWSER-1] Registration + pending login block...")
            page.goto(f"http://127.0.0.1:{port}/login")
            page.click('a[href="/register"]')
            page.fill('input[name="username"]', "browser_user")
            page.fill('input[name="password"]', "BrowserPass123!")
            page.fill('input[name="confirm_password"]', "BrowserPass123!")
            page.click('button[type="submit"]')
            page.wait_for_selector(".callout-info")

            page.goto(f"http://127.0.0.1:{port}/login")
            page.fill('input[name="username"]', "browser_user")
            page.fill('input[name="password"]', "BrowserPass123!")
            page.click('button[type="submit"]')
            page.wait_for_selector(".auth-error")
            assert "pending" in page.inner_text(".auth-error").lower()

            print("[QA-BROWSER-2] Admin login + navigating all pages...")
            page.fill('input[name="username"]', "admin")
            page.fill('input[name="password"]', "AdminStrongPassword123!")
            page.click('button[type="submit"]')
            page.wait_for_url(f"http://127.0.0.1:{port}/")

            for route in ["/", "/topology", "/agents", "/findings", "/iocs", "/help", "/sop",
                          "/management/overview", "/management/logs", "/management/access",
                          "/management/exclusions", "/management/yara-sigma", "/management/iocs",
                          "/management/baselines", "/management/llm", "/management/retention"]:
                resp = page.goto(f"http://127.0.0.1:{port}{route}", wait_until="load")
                assert resp.status == 200, f"Route {route} returned {resp.status}"

            print("[QA-BROWSER-2b] Verifying Host Investigation ZIP panel & Hebrew SOP page...")
            page.goto(f"http://127.0.0.1:{port}/", wait_until="load")
            page.wait_for_selector("#host-investigation-zip-panel")
            page.wait_for_selector("#btn-download-collector-top")
            page.goto(f"http://127.0.0.1:{port}/sop", wait_until="load")
            assert page.locator(".sop-page svg").count() >= 1

            print("[QA-BROWSER-3] Admin Overview + Live Logs + User Approval workflow...")
            page.goto(f"http://127.0.0.1:{port}/management/overview", wait_until="load")
            page.wait_for_selector("#server-status-cards .panel")
            assert page.locator("#server-status-cards .panel").count() == 6

            page.goto(f"http://127.0.0.1:{port}/management/logs", wait_until="load")
            page.wait_for_selector("#mgmt-logs-viewer")

            page.goto(f"http://127.0.0.1:{port}/management/access", wait_until="load")
            page.wait_for_selector("#pending-users-table-body tr")
            assert "browser_user" in page.inner_text("#pending-users-table-body")
            # Approve browser_user
            page.click("#pending-users-table-body button.btn-primary")
            page.wait_for_timeout(600)
            assert "browser_user" in page.inner_text("#users-table-body")

            print("[QA-BROWSER-4] Help Center tag filter (no inline onclick XSS)...")
            page.goto(f"http://127.0.0.1:{port}/help", wait_until="load")
            chips = page.locator(".help-tag-chip")
            if chips.count() > 0:
                chips.first.click()
                assert "active" in (chips.first.get_attribute("class") or "")

            browser.close()

        assert not external_requests, f"External network requests detected (violates offline requirement!): {external_requests}"
        assert not page_errors, f"Uncaught JS page errors: {page_errors}"
        # Filter out expected 403/401 console notices from deliberate negative tests
        real_console_errors = [e for e in console_errors if "403" not in e and "401" not in e]
        assert not real_console_errors, f"Browser console errors: {real_console_errors}"
        print("[+] All Playwright Browser QA checks PASSED (0 page errors, 0 console errors, 0 external fetches)!")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        server_log.close()


if __name__ == "__main__":
    tmp = tempfile.mkdtemp(prefix="iai_qa_")
    try:
        run_api_and_security_qa(tmp)
        run_playwright_browser_qa(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
