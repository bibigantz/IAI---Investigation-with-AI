"""
Starts the live IAI server in an isolated temporary IAI_DATA_DIR, seeds realistic
demo data (pending/active users, sample findings, IOCs, rules), and captures
high-resolution PNG screenshots of every major page into static/docs/images/
for embedding in both the in-app Hebrew HTML manual (/sop) and the Hebrew PDF.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent
IMG_DIR = ROOT / "static" / "docs" / "images"


def _seed_demo_db(data_dir: Path):
    os.environ["IAI_DATA_DIR"] = str(data_dir)
    sys.path.insert(0, str(ROOT))
    from werkzeug.security import generate_password_hash
    from db.database import init_db, get_session
    from db.models import User, ManualFinding, LocalIOC, ExclusionRule, YaraRule, SigmaRule

    init_db()
    now = datetime.now(timezone.utc).isoformat()
    with get_session() as s:
        admin = s.query(User).filter(User.username == "admin").first()
        admin.password_hash = generate_password_hash("AdminDemoPass123!")
        admin.must_change_password = False
        admin.last_login_at = now

        s.add(User(
            username="dana_soc",
            password_hash=generate_password_hash("AnalystPass123!"),
            role="analyst",
            approval_status="approved",
            session_version=1,
            created_at=now,
            approved_by="admin",
            approved_at=now,
            last_login_at=now,
            must_change_password=False,
        ))
        s.add(User(
            username="yossi_tier1",
            password_hash=generate_password_hash("PendingPass123!"),
            role="analyst",
            approval_status="pending",
            session_version=1,
            created_at=now,
            must_change_password=False,
        ))
        s.add(User(
            username="audit_viewer",
            password_hash=generate_password_hash("ViewerPass123!"),
            role="viewer",
            approval_status="approved",
            session_version=1,
            created_at=now,
            approved_by="admin",
            approved_at=now,
            must_change_password=False,
        ))

        s.add(ManualFinding(
            finding_id="manual-demo-001",
            case_staging_dir="investigation_staging_20261217_WS_FINANCE01",
            agent_label="EVTX / Sysmon Correlator",
            filepath=r"C:\Users\Public\svch0st.exe",
            anomaly_type="Suspicious PowerShell EncodedCommand + Masqueraded Binary",
            severity="CRITICAL",
            justification="Encoded PowerShell launched svch0st.exe from C:\\Users\\Public with outbound C2 beacon.",
            recommended_action="Isolate host WS-FINANCE01, capture volatile memory, and block C2 IP.",
            created_by="dana_soc",
            created_at=now,
        ))
        s.add(ManualFinding(
            finding_id="manual-demo-002",
            case_staging_dir="investigation_staging_20261217_WS_FINANCE01",
            agent_label="Registry Persistence Miner",
            filepath=r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\WinUpdateSvc",
            anomaly_type="Unauthorized HKLM Run Key Persistence",
            severity="HIGH",
            justification="Unsigned executable registered in HKLM Run key pointing to AppData\\Local\\Temp\\upd.exe.",
            recommended_action="Remove persistence key and analyze upd.exe in File Analysis pipeline.",
            created_by="dana_soc",
            created_at=now,
        ))
        s.add(ManualFinding(
            finding_id="manual-demo-003",
            case_staging_dir="investigation_staging_20261217_WS_FINANCE01",
            agent_label="MalFind Injected Code Analyzer",
            filepath="PID 4188 (explorer.exe) @ 0x7ff610000",
            anomaly_type="Unbacked RWX Memory Region with MZ Header",
            severity="HIGH",
            justification="Volatility3 malfind detected private PAGE_EXECUTE_READWRITE region with injected PE header.",
            recommended_action="Review dumped VAD binary in Binary Analysis Master.",
            created_by="admin",
            created_at=now,
        ))

        s.add(LocalIOC(
            ioc_id="ioc-demo-001",
            ioc_type="file_hash",
            value="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            source_finding_id="manual-demo-001",
            case_staging_dir="investigation_staging_20261217_WS_FINANCE01",
            tlp="amber",
            added_by="dana_soc",
            added_at=now,
            notes="SHA-256 of masqueraded svch0st.exe payload",
        ))
        s.add(LocalIOC(
            ioc_id="ioc-demo-002",
            ioc_type="ip",
            value="198.51.100.42",
            source_finding_id="manual-demo-001",
            case_staging_dir="investigation_staging_20261217_WS_FINANCE01",
            tlp="red",
            added_by="dana_soc",
            added_at=now,
            notes="Suspected C2 callback server observed in NetScan",
        ))

        s.add(ExclusionRule(
            rule_id="excl-demo-001",
            rule_type="file_path",
            pattern_value=r"C:\Program Files\CorporateEDR\*",
            pattern_mode="glob",
            matching_action="mark_excluded",
            description_reason="Approved enterprise EDR agent binaries",
            created_by="admin",
            created_at=now,
            is_active=True,
        ))

    # Seed a realistic demo missing Volatility 3 symbol alert so 11_admin_symbols.png
    # illustrates the exact missing-symbol + 1-click Microsoft URL + drag-and-drop UI.
    from core.vol_symbols import record_missing_symbol, build_msdl_url
    record_missing_symbol({
        "image_name": "WS-FINANCE01_20261222.raw",
        "plugin": "windows.info",
        "detected_at": now,
        "pdb_name": "ntkrnlmp.pdb",
        "guid": "15B12C74F0E177581B6B27DD4C5022C2",
        "age": "1",
        "age_hex": "1",
        "guid_age": "15B12C74F0E177581B6B27DD4C5022C21",
        "download_url": build_msdl_url("ntkrnlmp.pdb", "15B12C74F0E177581B6B27DD4C5022C2", "1"),
        "pdbconv_cmd": "python -m volatility3.framework.symbols.windows.pdbconv -p ntkrnlmp.pdb -g 15B12C74F0E177581B6B27DD4C5022C21",
        "error_excerpt": "Unsatisfied requirement plugins.Info.kernel.symbol_table_name",
    })

    # Create a realistic sample staging directory so Launch Hub lists an existing session.
    demo_stage = data_dir / "investigation_staging_20261217_WS_FINANCE01"
    (demo_stage / "Prefetch" / "raw").mkdir(parents=True, exist_ok=True)
    (demo_stage / "EVTX" / "raw").mkdir(parents=True, exist_ok=True)
    (demo_stage / "Prefetch" / "raw" / "SVCH0ST.EXE-A1B2C3D4.pf").write_bytes(b"SCCA_DEMO")


def capture_all():
    IMG_DIR.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="iai_shots_"))
    port = 5059
    log_fh = None
    proc = None
    try:
        _seed_demo_db(tmp)
        log_fh = open(tmp / "server.log", "w", encoding="utf-8")
        env = {
            **os.environ,
            "IAI_DATA_DIR": str(tmp),
            "IAI_HOST": "127.0.0.1",
            "IAI_PORT": str(port),
            "IAI_DEBUG": "0",
        }
        proc = subprocess.Popen(
            [sys.executable, str(ROOT / "app.py")],
            cwd=str(ROOT),
            env=env,
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            text=True,
        )
        ready = False
        for _ in range(40):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/login", timeout=1) as r:
                    if r.status == 200:
                        ready = True
                        break
            except Exception:
                time.sleep(0.25)
        assert ready, "Demo server did not start"

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1360, "height": 820}, device_scale_factor=1.5)
            page = context.new_page()

            # 1. Login page
            page.goto(f"http://127.0.0.1:{port}/login", wait_until="load")
            page.wait_for_timeout(400)
            page.screenshot(path=str(IMG_DIR / "01_login.png"), full_page=False)

            # Log in as admin
            page.fill('input[name="username"]', "admin")
            page.fill('input[name="password"]', "AdminDemoPass123!")
            page.click('button[type="submit"]')
            page.wait_for_url(f"http://127.0.0.1:{port}/")
            page.wait_for_timeout(800)

            # 2. Launch Hub + Host Investigation ZIP Upload
            page.screenshot(path=str(IMG_DIR / "02_launch_hub.png"), full_page=False)

            # These three pages gate their real content behind a "no active
            # investigation" banner -- the demo staging folder above is only
            # staged, not activated, and actually activating it would kick
            # off a real AI swarm run (far too slow/heavy just for a
            # screenshot). Reveal the real page chrome underneath instead,
            # same bypass used throughout manual testing this session.
            reveal_page_body = """() => {
                const banner = document.getElementById('no-investigation-banner');
                if (banner) banner.style.display = 'none';
                const body = document.getElementById('page-body');
                if (body) body.style.display = '';
            }"""

            # 3. Dynamic Topology
            page.goto(f"http://127.0.0.1:{port}/topology", wait_until="load")
            page.wait_for_timeout(900)
            page.evaluate(reveal_page_body)
            page.wait_for_timeout(200)
            page.screenshot(path=str(IMG_DIR / "03_topology.png"), full_page=False)

            # 4. Agent Control Center
            page.goto(f"http://127.0.0.1:{port}/agents", wait_until="load")
            page.wait_for_timeout(900)
            page.evaluate(reveal_page_body)
            page.wait_for_timeout(200)
            page.screenshot(path=str(IMG_DIR / "04_agents.png"), full_page=False)

            # 5. Findings Triage
            page.goto(f"http://127.0.0.1:{port}/findings", wait_until="load")
            page.wait_for_timeout(900)
            page.evaluate(reveal_page_body)
            page.wait_for_timeout(200)
            page.screenshot(path=str(IMG_DIR / "05_findings.png"), full_page=False)

            # 6. IOCs Library
            page.goto(f"http://127.0.0.1:{port}/iocs", wait_until="load")
            page.wait_for_timeout(700)
            page.screenshot(path=str(IMG_DIR / "06_iocs.png"), full_page=False)

            # 7. Admin Server Overview & Controls
            page.goto(f"http://127.0.0.1:{port}/management/overview", wait_until="load")
            page.wait_for_timeout(900)
            page.screenshot(path=str(IMG_DIR / "07_admin_overview.png"), full_page=False)

            # 8. Admin User Access & Pending Approvals
            page.goto(f"http://127.0.0.1:{port}/management/access", wait_until="load")
            page.wait_for_timeout(900)
            page.screenshot(path=str(IMG_DIR / "08_admin_users.png"), full_page=False)

            # 9. Admin Live Logs Viewer
            page.goto(f"http://127.0.0.1:{port}/management/logs", wait_until="load")
            page.wait_for_timeout(900)
            page.screenshot(path=str(IMG_DIR / "09_admin_logs.png"), full_page=False)

            # 10. Admin LLM Provider Config
            page.goto(f"http://127.0.0.1:{port}/management/llm", wait_until="load")
            page.wait_for_timeout(700)
            page.screenshot(path=str(IMG_DIR / "10_admin_llm.png"), full_page=False)

            # 11. Admin Volatility 3 Offline Symbols
            page.goto(f"http://127.0.0.1:{port}/management/symbols", wait_until="load")
            page.wait_for_timeout(800)
            page.screenshot(path=str(IMG_DIR / "11_admin_symbols.png"), full_page=False)

            browser.close()
        print(f"[+] Captured 11 high-resolution screenshots into {IMG_DIR}")
    finally:
        if proc:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if log_fh:
            log_fh.close()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    capture_all()
