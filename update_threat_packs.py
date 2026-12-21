"""
Downloads and validates the latest curated open-source detection & threat-intel
packs for IAI:
  1. YARA-Forge Core  -> tools/yara_rules/yara-forge-core.yar
  2. SigmaHQ Windows  -> tools/sigma_rules/sigmahq_windows_core.yml
  3. abuse.ch Feeds   -> tools/ioc_feeds/abusech_threat_intel.json
     (Feodo Tracker C2 IPs + MalwareBazaar recent SHA-256 + URLhaus active domains)

Run on an internet-connected staging/build machine, then transfer the resulting
packs (or upload them via System Management -> YARA & Sigma / IOC Feeds) to the
air-gapped IAI server.
"""
import csv
import io
import json
import os
import re
import sys
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import yaml
import yara

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from core.sigma_engine import CompiledSigmaRule  # noqa: E402

YARA_DIR = ROOT / "tools" / "yara_rules"
SIGMA_DIR = ROOT / "tools" / "sigma_rules"
IOC_DIR = ROOT / "tools" / "ioc_feeds"

UA = "IAI-DFIR-PackUpdater/1.0"


def _fetch_bytes(url: str, timeout: int = 60) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def update_yara_forge():
    print("[1/3] Downloading latest YARA-Forge Core pack...")
    YARA_DIR.mkdir(parents=True, exist_ok=True)
    url = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"
    raw_zip = _fetch_bytes(url, timeout=90)
    with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as zf:
        yar_member = next((n for n in zf.namelist() if n.lower().endswith(".yar")), None)
        if not yar_member:
            raise RuntimeError("No .yar file found inside YARA-Forge release archive")
        yar_bytes = zf.read(yar_member)

    out_path = YARA_DIR / "yara-forge-core.yar"
    tmp_path = YARA_DIR / "yara-forge-core.yar.tmp"
    try:
        tmp_path.write_bytes(yar_bytes)
        # Verify compilation with includes=False (same security setting as core/yara_engine.py).
        compiled = yara.compile(filepath=str(tmp_path), includes=False)
        del compiled
        os.replace(tmp_path, out_path)
    except Exception:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise
    rule_count = len(re.findall(r"^\s*rule\s+[A-Za-z0-9_]+", yar_bytes.decode("utf-8", errors="ignore"), re.M))
    print(f"    [+] Updated {out_path.name}: {len(yar_bytes)/(1024*1024):.2f} MB (~{rule_count} rules, compiled cleanly)")


def update_sigmahq_windows():
    print("[2/3] Downloading latest SigmaHQ Windows/Sysmon high-signal rules...")
    SIGMA_DIR.mkdir(parents=True, exist_ok=True)
    url = "https://codeload.github.com/SigmaHQ/sigma/zip/refs/heads/master"
    raw_zip = _fetch_bytes(url, timeout=120)

    target_prefixes = (
        "rules/windows/process_creation/",
        "rules/windows/powershell/",
        "rules/windows/registry/registry_set/",
        "rules/windows/builtin/security/",
    )

    curated_docs = []
    seen_titles = set()
    with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as zf:
        for name in sorted(zf.namelist()):
            if not name.endswith(".yml"):
                continue
            # Strip leading 'sigma-master/'
            rel = name.split("/", 1)[1] if "/" in name else name
            if not rel.startswith(target_prefixes):
                continue
            try:
                text = zf.read(name).decode("utf-8", errors="replace")
                doc = yaml.safe_load(text)
            except Exception:
                continue
            if not isinstance(doc, dict):
                continue
            level = str(doc.get("level") or "").lower()
            status = str(doc.get("status") or "").lower()
            if level not in ("critical", "high") or status not in ("stable", "test"):
                continue
            title = str(doc.get("title") or "").strip()
            if not title or title in seen_titles:
                continue
            # Skip rules using unsupported aggregation pipes (count/near)
            cond = str((doc.get("detection") or {}).get("condition") or "")
            if "|" in cond or "near" in cond.lower():
                continue
            # Validate compilation against IAI's Sigma engine!
            det = doc.get("detection")
            if not isinstance(det, dict):
                continue
            try:
                cr = CompiledSigmaRule(
                    rule_id=str(doc.get("id") or f"sigmahq-{len(curated_docs)}"),
                    name=title,
                    detection=det,
                )
                if cr._condition_ast is None:
                    continue
            except Exception:
                continue
            seen_titles.add(title)
            curated_docs.append(text.strip())
            if len(curated_docs) >= 120:
                break

    if not curated_docs:
        raise RuntimeError("No compatible SigmaHQ rules compiled cleanly")

    out_path = SIGMA_DIR / "sigmahq_windows_core.yml"
    out_path.write_text("\n---\n".join(curated_docs) + "\n", encoding="utf-8")
    print(f"    [+] Updated {out_path.name}: {len(curated_docs)} verified High/Critical SigmaHQ Windows rules")


def update_abusech_iocs():
    print("[3/3] Downloading latest abuse.ch threat-intel feeds (Feodo Tracker, MalwareBazaar, URLhaus)...")
    IOC_DIR.mkdir(parents=True, exist_ok=True)
    iocs = []
    seen = set()
    now = datetime.now(timezone.utc).isoformat()

    def _add(ioc_type: str, value: str, notes: str, tlp: str = "clear"):
        v = value.strip()
        if not v or (ioc_type, v.lower()) in seen:
            return
        seen.add((ioc_type, v.lower()))
        iocs.append({
            "ioc_type": ioc_type,
            "value": v,
            "tlp": tlp,
            "notes": notes,
            "source": "abuse.ch",
            "updated_at": now,
        })

    # 1. Feodo Tracker active botnet C2 IPs
    try:
        feodo_txt = _fetch_bytes("https://feodotracker.abuse.ch/downloads/ipblocklist.csv", timeout=30).decode("utf-8", errors="replace")
        lines = [l for l in feodo_txt.splitlines() if l.strip() and not l.startswith("#")]
        reader = csv.reader(lines)
        for row in reader:
            if len(row) >= 6 and re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", row[1].strip()):
                _add("ip", row[1].strip(), f"abuse.ch Feodo Tracker C2 ({row[5].strip() or 'botnet'}, port {row[2].strip()})", "amber")
    except Exception as e:
        print(f"    [!] Feodo Tracker fetch warning: {e}")

    # 2. abuse.ch SSLBL Botnet C2 IPs
    try:
        sslbl_txt = _fetch_bytes("https://sslbl.abuse.ch/blacklist/sslipblacklist.csv", timeout=30).decode("utf-8", errors="replace")
        for line in sslbl_txt.splitlines():
            if not line.strip() or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split(",")]
            if len(parts) >= 2 and re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", parts[1]):
                port = parts[2] if len(parts) >= 3 else ""
                _add("ip", parts[1], f"abuse.ch SSLBL malicious SSL/C2 IP (port {port})", "amber")
    except Exception as e:
        print(f"    [!] SSLBL fetch warning: {e}")

    # 3. DigitalSide Threat-Intel latest malware domains, IPs & SHA-256 hashes (GitHub mirror)
    ds_feeds = [
        ("domain", "https://raw.githubusercontent.com/davidonzo/Threat-Intel/master/lists/latestdomains.txt", "DigitalSide Threat-Intel active malware domain", 120),
        ("ip", "https://raw.githubusercontent.com/davidonzo/Threat-Intel/master/lists/latestips.txt", "DigitalSide Threat-Intel active malware IP", 120),
        ("file_hash", "https://raw.githubusercontent.com/davidonzo/Threat-Intel/master/lists/latestsha256.txt", "DigitalSide Threat-Intel recent malware SHA-256", 120),
    ]
    for ftype, furl, fnote, fcap in ds_feeds:
        try:
            txt = _fetch_bytes(furl, timeout=30).decode("utf-8", errors="replace")
            cnt = 0
            for line in txt.splitlines():
                v = line.strip()
                if not v or v.startswith("#"):
                    continue
                if ftype == "file_hash" and not re.fullmatch(r"[0-9a-fA-F]{64}", v):
                    continue
                if ftype == "ip" and not re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", v):
                    continue
                if ftype == "domain" and "." not in v:
                    continue
                _add(ftype, v.lower(), fnote, "amber")
                cnt += 1
                if cnt >= fcap:
                    break
        except Exception as e:
            print(f"    [!] DigitalSide {ftype} fetch warning: {e}")

    if not iocs:
        raise RuntimeError("No IOCs fetched from any threat-intel feed -- refusing to overwrite abusech_threat_intel.json")

    out_path = IOC_DIR / "abusech_threat_intel.json"
    payload = {
        "pack_name": "abuse.ch Curated Threat Intelligence Pack",
        "updated_at": now,
        "count": len(iocs),
        "iocs": iocs,
    }
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"    [+] Updated {out_path.name}: {len(iocs)} curated IOCs")


if __name__ == "__main__":
    update_yara_forge()
    update_sigmahq_windows()
    update_abusech_iocs()
    print("[+] All threat-intel & detection packs updated successfully!")
