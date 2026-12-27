"""
Generates the comprehensive, print-ready, native RTL Hebrew User Manual & SOP
PDF (with real embedded high-resolution application screenshots and inline SVG
workflow diagrams) using Playwright Chromium.

Outputs:
  static/docs/IAI_Comprehensive_User_Guide_HE.pdf
  static/docs/IAI_Host_Investigation_SOP_HE.pdf  (kept synced for compatibility)
"""
import base64
import shutil
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent
IMG_DIR = ROOT / "static" / "docs" / "images"
OUT_PDF = ROOT / "static" / "docs" / "IAI_Comprehensive_User_Guide_HE.pdf"
LEGACY_PDF = ROOT / "static" / "docs" / "IAI_Host_Investigation_SOP_HE.pdf"


def _img_data_uri(name: str) -> str:
    p = IMG_DIR / name
    if not p.is_file():
        raise FileNotFoundError(f"Missing screenshot: {p} -- run capture_sop_screenshots.py first.")
    b64 = base64.b64encode(p.read_bytes()).decode("ascii")
    return f"data:image/png;base64,{b64}"


def _build_html() -> str:
    imgs = {
        f"img{i}": _img_data_uri(fname)
        for i, fname in enumerate([
            "01_login.png",
            "02_launch_hub.png",
            "03_topology.png",
            "04_agents.png",
            "05_findings.png",
            "06_iocs.png",
            "07_admin_overview.png",
            "08_admin_users.png",
            "09_admin_logs.png",
            "10_admin_llm.png",
            "11_admin_symbols.png",
        ], start=1)
    }

    return f"""<!DOCTYPE html>
<html lang="he" dir="rtl">
<head>
<meta charset="UTF-8">
<title>IAI v2.0.0-offline - נוהל ומדריך שימוש מקיף במערכת</title>
<style>
  @page {{
    size: A4;
    margin: 15mm 14mm 17mm 14mm;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    font-family: "Segoe UI", "Arial", "Tahoma", sans-serif;
    color: #0f172a;
    background: #ffffff;
    margin: 0;
    padding: 0;
    font-size: 10pt;
    line-height: 1.62;
    direction: rtl;
    text-align: right;
  }}
  .cover {{
    background: linear-gradient(135deg, #0b1220 0%, #1e293b 100%);
    color: #f8fafc;
    padding: 28px 28px 24px 28px;
    border-radius: 12px;
    border-right: 7px solid #14b8a6;
    margin-bottom: 16px;
  }}
  .cover-tag {{ font-size: 8.5pt; letter-spacing: 0.08em; color: #5eead4; font-weight: 700; margin-bottom: 6px; }}
  .cover-title {{ font-size: 20pt; font-weight: 800; margin: 0 0 8px 0; }}
  .cover-sub {{ font-size: 10pt; color: #cbd5e1; margin: 0; }}
  .meta-bar {{
    display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px;
    background: #f1f5f9; border: 1px solid #cbd5e1; border-radius: 8px;
    padding: 8px 14px; font-size: 8.8pt; color: #334155; margin-bottom: 16px;
  }}
  .toc-box {{
    border: 1px solid #cbd5e1; border-radius: 10px; background: #f8fafc;
    padding: 12px 18px; margin-bottom: 16px;
  }}
  .toc-box h2 {{ margin: 0 0 8px 0; font-size: 11.5pt; color: #0f766e; }}
  .toc-cols {{ display: grid; grid-template-columns: 1fr 1fr; gap: 4px 18px; font-size: 9.2pt; }}
  .chapter {{
    border: 1px solid #e2e8f0; border-right: 4px solid #14b8a6;
    border-radius: 9px; padding: 12px 16px; margin-bottom: 14px; background: #fff;
  }}
  .chapter-break {{ page-break-before: always; }}
  .ch-title {{
    font-size: 12.2pt; font-weight: 800; color: #0f766e;
    margin: 0 0 8px 0; display: flex; align-items: center; gap: 8px;
  }}
  .ch-num {{
    display: inline-block; background: #0f766e; color: #fff; font-size: 8.8pt;
    padding: 2px 9px; border-radius: 999px; font-weight: 700;
  }}
  p {{ margin: 0 0 7px 0; }}
  ol, ul {{ margin: 5px 0 7px 0; padding-right: 20px; }}
  li {{ margin-bottom: 3.5px; }}
  code {{
    font-family: "Consolas", "Courier New", monospace; background: #f1f5f9;
    color: #0f172a; padding: 1px 5px; border-radius: 4px; font-size: 8.8pt;
    direction: ltr; unicode-bidi: isolate;
  }}
  .terminal {{
    background: #0b1220; color: #e2e8f0; font-family: "Consolas", "Courier New", monospace;
    font-size: 8.2pt; line-height: 1.48; padding: 9px 12px; border-radius: 6px;
    direction: ltr; text-align: left; margin: 8px 0; white-space: pre-wrap;
  }}
  .terminal .hl {{ color: #5eead4; font-weight: 700; }}
  .figure {{
    margin: 10px 0 4px 0; border: 1px solid #cbd5e1; border-radius: 8px;
    overflow: hidden; background: #0b1220; page-break-inside: avoid;
  }}
  .figure img {{ width: 100%; display: block; height: auto; }}
  .figcaption {{
    background: #f1f5f9; color: #334155; font-size: 8.4pt; padding: 5px 10px;
    border-top: 1px solid #cbd5e1;
  }}
  table {{
    width: 100%; border-collapse: collapse; font-size: 8.8pt; margin: 8px 0;
    page-break-inside: avoid;
  }}
  th, td {{ border: 1px solid #cbd5e1; padding: 6px 9px; text-align: right; vertical-align: top; }}
  th {{ background: #f1f5f9; font-weight: 700; color: #0f172a; }}
  .callout {{
    background: #f0fdfa; border: 1px solid #99f6e4; border-radius: 6px;
    padding: 8px 12px; font-size: 9pt; color: #115e59; margin: 8px 0;
  }}
  .state-row {{ display: flex; flex-wrap: wrap; gap: 6px; margin: 6px 0 8px 0; }}
  .pill {{ font-size: 8.2pt; font-weight: 700; padding: 2px 9px; border-radius: 999px; border: 1px solid #cbd5e1; background: #f8fafc; }}
  .footer {{
    margin-top: 14px; padding-top: 8px; border-top: 1px solid #e2e8f0;
    font-size: 8.2pt; color: #64748b; text-align: center;
  }}
</style>
</head>
<body>

<div class="cover">
  <div class="cover-tag">IAI &middot; INVESTIGATE WITH AI &middot; COMPREHENSIVE SYSTEM MANUAL &amp; SOP</div>
  <h1 class="cover-title">נוהל ומדריך שימוש מקיף במערכת IAI</h1>
  <p class="cover-sub">המדריך המבצעי המלא לאנליסטי SOC / DFIR ומנהלי אבטחה: התקנה מנותקת, הרשאות, איסוף פורנזי מרוחק עם IAI_Collector.exe, הרצת חקירה מקצה-לקצה, ניהול סוכני AI, תחקור ממצאים, IOCs וניהול השרת.</p>
</div>

<div class="meta-bar">
  <span><strong>גרסת מערכת:</strong> IAI v2.0.0-offline (Air-Gapped Offline)</span>
  <span><strong>קהל יעד:</strong> צוותי SOC, חוקרי DFIR ומנהלי שרת</span>
  <span><strong>סיווג:</strong> פנימי &mdash; לשימוש מבצעי</span>
</div>

<div class="toc-box">
  <h2>תוכן עניינים</h2>
  <div class="toc-cols">
    <div>1. מבוא, ארכיטקטורה ועבודה מנותקת</div>
    <div>6. טופולוגיה דינמית ובקרת סוכנים (HITL)</div>
    <div>2. התחברות, הרשמה, אישור Admin ותפקידים</div>
    <div>7. שלושת מנועי החקירה וכיסוי פורנזי</div>
    <div>3. איסוף מרוחק וצילום RAM (3 מצבים)</div>
    <div>8. תחקור ממצאים (Findings) וספריית IOCs</div>
    <div>4. פתיחת חקירה ב-Launch Hub המשודרג</div>
    <div>9. ממשק ניהול השרת, מגבלות ZIP ו-LLM אופליין</div>
    <div>5. שליטה בזמן אמת, סרגלי התקדמות ו-HITL</div>
    <div>10. אבטחת מידע, שרשרת ראיות ופתרון תקלות</div>
  </div>
</div>

<!-- CH 1 -->
<div class="chapter">
  <div class="ch-title"><span class="ch-num">פרק 1</span> מבוא, ארכיטקטורת Multi-Agent Swarm ועבודה מנותקת (Air-Gapped)</div>
  <p>פלטפורמת <strong>IAI (Investigate with AI)</strong> היא מערכת DFIR מרובת-סוכנים לחקירת אירועי סייבר בעמדות Windows, קבצי זיכרון (RAM) וקבצים חשודים. המערכת ארוזה להפעלה מלאה בשרת <strong>מנותק אינטרנט (Air-Gapped)</strong> ללא CDN או התקנות חיצוניות &mdash; התקשורת היחידה היא קריאת API אל מודל ה-LLM הארגוני או המקומי.</p>
  <svg viewBox="0 0 980 135" width="100%" xmlns="http://www.w3.org/2000/svg" style="margin-top:6px;">
    <defs><marker id="a" markerWidth="9" markerHeight="9" refX="1" refY="4.5" orient="auto"><path d="M8,1 L1,4.5 L8,8 Z" fill="#0f766e"/></marker></defs>
    <rect x="800" y="12" width="168" height="106" rx="10" fill="#f0fdfa" stroke="#14b8a6" stroke-width="1.5"/>
    <circle cx="944" cy="33" r="13" fill="#0f766e"/><text x="944" y="37" text-anchor="middle" fill="#fff" font-weight="700" font-size="12">1</text>
    <text x="884" y="63" text-anchor="middle" fill="#0f172a" font-weight="700" font-size="13">איסוף בעמדה</text>
    <text x="884" y="83" text-anchor="middle" fill="#475569" font-size="11">IAI_Collector.exe</text>
    <text x="884" y="100" text-anchor="middle" fill="#475569" font-size="11">אריזת ZIP אוטומטית</text>
    <line x1="798" y1="65" x2="772" y2="65" stroke="#0f766e" stroke-width="2" marker-end="url(#a)"/>

    <rect x="602" y="12" width="168" height="106" rx="10" fill="#eef2ff" stroke="#6366f1" stroke-width="1.5"/>
    <circle cx="746" cy="33" r="13" fill="#4f46e5"/><text x="746" y="37" text-anchor="middle" fill="#fff" font-weight="700" font-size="12">2</text>
    <text x="686" y="63" text-anchor="middle" fill="#0f172a" font-weight="700" font-size="13">קליטה מאובטחת</text>
    <text x="686" y="83" text-anchor="middle" fill="#475569" font-size="11">העלאת ZIP / כונן</text>
    <text x="686" y="100" text-anchor="middle" fill="#475569" font-size="11">הגנת Zip-Slip ו-SHA256</text>
    <line x1="600" y1="65" x2="574" y2="65" stroke="#0f766e" stroke-width="2" marker-end="url(#a)"/>

    <rect x="404" y="12" width="168" height="106" rx="10" fill="#fffbeb" stroke="#f59e0b" stroke-width="1.5"/>
    <circle cx="548" cy="33" r="13" fill="#d97706"/><text x="548" y="37" text-anchor="middle" fill="#fff" font-weight="700" font-size="12">3</text>
    <text x="488" y="63" text-anchor="middle" fill="#0f172a" font-weight="700" font-size="13">ניתוח AI Swarm</text>
    <text x="488" y="83" text-anchor="middle" fill="#475569" font-size="11">Windows / Memory / File</text>
    <text x="488" y="100" text-anchor="middle" fill="#475569" font-size="11">YARA + Sigma + LLM</text>
    <line x1="402" y1="65" x2="376" y2="65" stroke="#0f766e" stroke-width="2" marker-end="url(#a)"/>

    <rect x="206" y="12" width="168" height="106" rx="10" fill="#f0f9ff" stroke="#0ea5e9" stroke-width="1.5"/>
    <circle cx="350" cy="33" r="13" fill="#0284c7"/><text x="350" y="37" text-anchor="middle" fill="#fff" font-weight="700" font-size="12">4</text>
    <text x="290" y="63" text-anchor="middle" fill="#0f172a" font-weight="700" font-size="13">בקרת HITL וטריאז'</text>
    <text x="290" y="83" text-anchor="middle" fill="#475569" font-size="11">אישור / משוב לסוכנים</text>
    <text x="290" y="100" text-anchor="middle" fill="#475569" font-size="11">MITRE + תגיות + IOCs</text>
    <line x1="204" y1="65" x2="178" y2="65" stroke="#0f766e" stroke-width="2" marker-end="url(#a)"/>

    <rect x="8" y="12" width="168" height="106" rx="10" fill="#ecfdf5" stroke="#10b981" stroke-width="1.5"/>
    <circle cx="152" cy="33" r="13" fill="#059669"/><text x="152" y="37" text-anchor="middle" fill="#fff" font-weight="700" font-size="12">5</text>
    <text x="92" y="63" text-anchor="middle" fill="#0f172a" font-weight="700" font-size="13">דוחות וייצוא</text>
    <text x="92" y="83" text-anchor="middle" fill="#475569" font-size="11">Markdown / CSV / JSON</text>
    <text x="92" y="100" text-anchor="middle" fill="#475569" font-size="11">STIX 2.1 / MISP</text>
  </svg>
</div>

<!-- CH 2 -->
<div class="chapter">
  <div class="ch-title"><span class="ch-num">פרק 2</span> התחברות, הרשמה, אישור Admin וניהול תפקידים</div>
  <ol>
    <li><strong>חשבון Admin יחיד:</strong> המערכת כוללת חשבון מנהל ראשי יחיד (<code>admin</code>). בכניסה הראשונה (<code>admin / changeme</code>) נדרשת החלפת סיסמה מיידית.</li>
    <li><strong>הרשמה עצמית (<code>/register</code>):</strong> משתמשים חדשים נרשמים דרך <strong>Request access</strong> ונשארים חסומים (<code>Pending</code>) עד לאישור מפורש של ה-Admin.</li>
    <li><strong>תפקידים:</strong> <code>admin</code> (ניהול מלא + אישור/ביטול משתמשים), <code>analyst</code> (הרצת חקירות, הורדת Collector, טריאז' ממצאים ו-IOCs), <code>viewer</code> (צפייה וייצוא דוחות בלבד).</li>
  </ol>
  <div class="figure">
    <img src="{imgs['img1']}" alt="מסך התחברות">
    <div class="figcaption">איור 1: מסך ההתחברות (<code dir="ltr">/login</code>) עם גישה להרשמה עצמית הממתינה לאישור Admin.</div>
  </div>
</div>

<!-- CH 3 -->
<div class="chapter chapter-break">
  <div class="ch-title"><span class="ch-num">פרק 3</span> איסוף פורנזי מרוחק וצילום זיכרון RAM עם IAI_Collector.exe</div>
  <p>את <code>IAI_Collector.exe</code> מריצים <strong>ישירות על עמדת היעד</strong> כ-<strong>Local Administrator</strong>, ורצוי מתוך <strong>כונן USB חיצוני</strong> עם נפח פנוי של לפחות <code dir="ltr">Target RAM + 3 GB</code> כדי לא לדרוס ראיות על דיסק העמדה.</p>
  <ol>
    <li>הורד את <code>IAI_Collector.exe</code> ישירות מהשרת והעתק אותו לכונן ה-USB (או ל-<code dir="ltr">C:\\IAI_Triage\\</code>). ניתן לאמת SHA-256 עם <code>certutil</code>.</li>
    <li><strong>צילום RAM חי (Order of Volatility):</strong> הנח כלי צילום זיכרון חתום (<code>winpmem_mini_x64_rc2.exe</code>, <code>DumpIt.exe</code>, <code>MagnetRAMCapture.exe</code> או <code>RamCapture64.exe</code>) ליד <code>IAI_Collector.exe</code> או בתיקיית משנה <code dir="ltr">tools\\</code>. הכלי מבצע את צילום ה-RAM <strong>ראשון</strong> ל-<code dir="ltr">MemoryDumps\\raw\\</code> וכן אוסף קבצי <code>MEMORY.DMP</code> ו-<code>Minidump</code> קיימים.</li>
    <li><strong>הרצה ובחירת מצב (3 מצבים):</strong> לחיצה ימנית &larr; <strong>Run as administrator</strong> (או <code dir="ltr">--mode</code> בשורת הפקודה):
      <ul>
        <li><strong>[1] Machine Only</strong> (<code dir="ltr">--mode machine</code>) &mdash; איסוף ראיות Windows ודיסק בלבד ללא RAM.</li>
        <li><strong>[2] Machine + Memory</strong> (<code dir="ltr">--mode full</code>) &mdash; צילום RAM חי תחילה + כלל ראיות העמדה.</li>
        <li><strong>[3] Memory Only</strong> (<code dir="ltr">--mode memory</code>) &mdash; צילום RAM חי וקבצי Crash Dump בלבד לניתוח Volatility3 מהיר.</li>
      </ul>
    </li>
    <li>הכלי אורז אוטומטית לקובץ <code>.zip</code> יחיד בתקן <strong>ZIP64</strong> (עם <code>ZIP_STORED</code> ללא דחיסה איטית לקבצי זיכרון <code>&gt;= 256 MB</code>) ומציג SHA-256. העתק את ה-<code>.zip</code> לתחנת האנליסט &mdash; <strong>אין צורך לחלץ מקומית!</strong></li>
  </ol>
  <div class="terminal">========================================================================
  IAI FORENSIC COLLECTOR -- SELECT MODE
  [1] Machine Only       (--mode machine)
  [2] Machine + Memory   (--mode full)
  [3] Memory Only        (--mode memory)
========================================================================
  COLLECTION COMPLETE
  Output folder       : E:\\IAI_Triage\\IAI_Collection_WS-FINANCE01_20261222_141022
  <span class="hl">READY-TO-UPLOAD ZIP : E:\\IAI_Triage\\IAI_Collection_WS-FINANCE01_20261222_141022.zip</span>
  Files archived      : 419 (incl. MemoryDumps\\raw\\WS-FINANCE01.raw)  |  ZIP64
  Archive SHA-256     : 8f9c2a...e41b
========================================================================</div>
</div>

<!-- CH 4 -->
<div class="chapter">
  <div class="ch-title"><span class="ch-num">פרק 4</span> פתיחת חקירה ב-Launch Hub המשודרג</div>
  <ol>
    <li><strong>טאב Remote Host ZIP (מומלץ):</strong> העלאת קובץ ה-<code>.zip</code> מ-<code>IAI_Collector.exe</code> עם <strong>סרגל התקדמות חי</strong> (אחוזי העלאה &larr; חילוץ) והגנת Zip-Slip. ברירת המחדל היא <strong>ללא מגבלת קבצים או נפח (Unlimited)</strong> (ניתנת לשינוי בממשק ה-Admin). ארכיוני <code>Memory Only</code> מזוהים אוטומטית ל-Scope של <code>MEMORY</code>, וקבצי <code>.raw</code>/<code>.dmp</code>/<code>.vmem</code> בשורש מנותבים אוטומטית ל-<code>MemoryDumps/raw/</code>.</li>
    <li><strong>טאב Local Drive, Folder &amp; Files:</strong> בחירת כונן מחובר או תיקייה (<strong>Browse&hellip;</strong> + <strong>Clear</strong>), ואזור <strong>Evidence Attachments</strong> מתקפל לצירוף קבצים חשודים (כולל ZIP בסיסמת <code>infected</code>) ודאמפים של זיכרון.</li>
    <li><strong>המשך חקירה קיימת:</strong> בחירה מ-<strong>Existing Staging Sessions</strong> ולחיצה על <strong>Resume Selected Session</strong>.</li>
  </ol>
  <div class="figure">
    <img src="{imgs['img2']}" alt="מסך Launch Hub">
    <div class="figcaption">איור 2: מסך ה-Launch Hub המשודרג &mdash; טאב העלאת Remote Host ZIP, טאב כונן/תיקייה/קבצים מקומיים והמשך חקירות קיימות.</div>
  </div>
</div>

<!-- CH 5 & 6 -->
<div class="chapter chapter-break">
  <div class="ch-title"><span class="ch-num">פרק 5</span> שליטה בחקירה בזמן אמת, IAI Copilot, סרגלי התקדמות ו-HITL</div>
  <ul>
    <li><strong>SUPERVISED (ברירת מחדל):</strong> כל סוכן עוצר במצב <strong>YELLOW</strong> וממתין לאישור האנליסט (<code>Approve</code> / <code>Revise</code>).</li>
    <li><strong>AUTOMATIC:</strong> ריצה רציפה ללא עצירות עד להפקת הדוח הניהולי המסכם (<code>Master_Executive_Intelligence_Report.json</code>).</li>
    <li><strong>סרגלי התקדמות חיים ו-IAI Copilot כולל:</strong> סרגל התקדמות מונפש לכל תהליך + הזרמת לוגים חיה בצבעי חומרה, ולצדו <strong>IAI Copilot</strong> (ניתן למזעור עם <strong>&minus; Minimize</strong>, והשיחה נשמרת גם בין מעברי דף) המכיר את כל המדריך ולשוניות ה-Management, קורא את הלוגים החיים ושולף פרטי ממצאים וסוכנים ספציפיים.</li>
    <li><strong>בקרי ריצה:</strong> Pause / Resume, Stop / Continue Collecting, Stop Swarm, Quick Context Injection, <strong>Add File to Investigate</strong> (מפעיל אוטומטית את סוכן ה-File &amp; Malware Analysis) ו-Download Report (גולמי או סיכום AI מעוצב כ-HTML/PDF).</li>
  </ul>
</div>

<div class="chapter">
  <div class="ch-title"><span class="ch-num">פרק 6</span> טופולוגיה דינמית ומרכז בקרת הסוכנים</div>
  <div class="state-row">
    <span class="pill">GRAY: ממתין</span>
    <span class="pill" style="color:#059669;">GREEN: מנתח</span>
    <span class="pill" style="color:#d97706;">YELLOW: ממתין לאישור HITL</span>
    <span class="pill" style="color:#0284c7;">BLUE: אושר והושלם</span>
    <span class="pill" style="color:#dc2626;">RED: שגיאה</span>
  </div>
  <div class="figure">
    <img src="{imgs['img3']}" alt="טופולוגיה דינמית">
    <div class="figcaption">איור 3: מסך Dynamic AI Agent Topology (<code dir="ltr">/topology</code>) &mdash; תצוגה חיה ואינטראקטיבית (כולל מסך מלא ו-<code>Esc</code>) של היררכיית 38 סוכני החקירה, עם כפתור למעבר למרכז בקרת הסוכנים.</div>
  </div>
  <div class="figure" style="margin-top:8px;">
    <img src="{imgs['img4']}" alt="מרכז בקרת סוכנים">
    <div class="figcaption">איור 4: מסך Agent Control Center (<code dir="ltr">/agents</code>) &mdash; השוואת ראיות גולמיות מול ניתוח AI, אישור/משוב HITL ועריכת System Prompt.</div>
  </div>
</div>

<!-- CH 7 -->
<div class="chapter chapter-break">
  <div class="ch-title"><span class="ch-num">פרק 7</span> ארבעת מנועי החקירה וכיסוי פורנזי</div>
  <table>
    <thead><tr><th style="width:24%;">עץ חקירה</th><th>סוכנים ויכולות מרכזיות</th></tr></thead>
    <tbody>
      <tr><td><strong>Adaptive Evidence Router &amp; Generic Cyber Expert</strong></td><td><strong>Stage 0 Router:</strong> מזהה תיקיות לא-סטנדרטיות ומנתב ב-AI לסוכנים הקיימים; <strong>Generic Cyber Expert:</strong> חוקר עומק אוטומטי לכל פורמט לא מוכר (Linux, Firewall, Web, SIEM, Cloud).</td></tr>
      <tr><td><strong>Windows Forensics Master</strong></td><td>Prefetch (<code>PECmd</code>), Amcache, Shimcache; EVTX/Sysmon + <strong>120 חוקי SigmaHQ אופליין</strong> נטענים אוטומטית; Registry Persistence; Timeline/<code>$MFT</code>; סריקת Downloads, Temp, AppData, ProgramData, Autoruns, Scheduled Tasks, Services ו-Drivers.</td></tr>
      <tr><td><strong>Memory Analysis Master</strong></td><td><strong>Volatility3:</strong> Malfind Correlator &amp; Injected Code (אזורי RWX מוזרקים + שליפת VAD dumps), Process Tree Mapper (PsTree), ו-Network Socket Correlator (NetScan).</td></tr>
      <tr><td><strong>File &amp; Malware Analysis Master</strong></td><td>File Intake; Binary Analysis (PE/ELF Static Triage, <strong>YARA-Forge Core 7.8 MB</strong> אוטומטי, <strong>CAPA</strong>, <strong>FLOSS</strong>, ו-<strong>Built-in Offline PE Reverse Engineering</strong> עם זיהוי RWX/TLS/Exports/XOR + אופציה ל-Ghidra MCP); Document &amp; Script Analysis + Add File אוטומטי ושאלת Yes/No ממסך הממצאים.</td></tr>
    </tbody>
  </table>
</div>

<!-- CH 8 -->
<div class="chapter">
  <div class="ch-title"><span class="ch-num">פרק 8</span> תחקור ממצאים (Findings), חיפוש חכם וספריית IOCs</div>
  <p>במסך <strong>Findings</strong> (<code dir="ltr">/findings</code>) מתבצע כל הטריאז': <strong>חיפוש חכם (Smart Search)</strong> אופליין עם אופרטורים (<code>sev:</code>, <code>agent:</code>, <code>mitre:</code>, <code>ext:</code>, <code>conf&gt;=</code>, <code>has:</code>, <code>-negation</code>, <code>OR</code>), סובלנות לשגיאות כתיב, מילים נרדפות DFIR ו-8 כפתורי Quick Hunts; שאלת <strong>Yes / No</strong> לשליחת קבצים חשודים ל-File Analysis; Saved Views, קיצורי מקלדת (<code>/</code> חיפוש, <code>j</code>/<code>k</code>/<code>a</code>/<code>d</code>), מגירת פרטים עם שיוך, תיוג, <strong>MITRE ATT&amp;CK</strong>, נעילת ממצא, <strong>Deep Analyze</strong> וייצוא עם <strong>PII Redaction</strong>.</p>
  <div class="figure">
    <img src="{imgs['img5']}" alt="מסך ממצאים">
    <div class="figcaption">איור 5: מסך Findings (<code dir="ltr">/findings</code>) &mdash; טריאז' ממצאים, סינון, שיוך, MITRE ATT&amp;CK וייצוא דוחות.</div>
  </div>
  <p style="margin-top:8px;">שמירת ממצא כ-IOC מעבירה אותו לספריית <strong>IOCs</strong> (<code dir="ltr">/iocs</code>) עם תיוג <strong>TLP</strong> וייצוא ל-<strong>STIX 2.1</strong>, <strong>MISP JSON</strong> ו-<strong>CSV</strong>.</p>
  <div class="figure">
    <img src="{imgs['img6']}" alt="ספריית IOCs">
    <div class="figcaption">איור 6: מסך IOCs (<code dir="ltr">/iocs</code>) &mdash; ניהול מזהי תקיפה מקומי וייצוא בפורמטי Threat Intel תקניים.</div>
  </div>
</div>

<!-- CH 9 -->
<div class="chapter chapter-break">
  <div class="ch-title"><span class="ch-num">פרק 9</span> ממשק ניהול השרת (System Management &mdash; Admin GUI)</div>
  <p>נגיש לחשבון ה-<strong>Admin</strong> בלבד ב-<code dir="ltr">/management</code> ומרכז את כלל כלי התפעול והאבטחה: סטטוס שרת (Uptime, RAM, דיסק, DB), Maintenance Mode, Force Reset Pipeline, גיבוי SQLite מקוון, ניקוי העלאות זמניות, <strong>Upload &amp; Archive Limits</strong> (<code>0</code> = ללא הגבלת קבצים או נפח ל-ZIP), Live Logs Viewer, אישור/ביטול משתמשים, חוקי Exclusion/Baselines/YARA/Sigma, ניהול <strong>Volatility 3 Offline Symbols</strong> (גרירת <code>.pdb</code> עם המרה אוטומטית ל-ISF אופליין), הגדרת ספק LLM אופליין ומדיניות Retention.</p>
  <div class="figure">
    <img src="{imgs['img7']}" alt="סטטוס שרת">
    <div class="figcaption">איור 7: לשונית Server Status &amp; Controls &mdash; מדדי שרת חיים, מצב תחזוקה, גיבוי DB והורדת Collector.</div>
  </div>
  <div class="figure" style="margin-top:8px;">
    <img src="{imgs['img8']}" alt="ניהול משתמשים ואישורים">
    <div class="figcaption">איור 8: לשונית User Access &amp; Approvals &mdash; תור הרשמות ממתינות, אישור/דחייה וביטול גישה מיידי.</div>
  </div>
</div>

<div class="chapter chapter-break">
  <div class="ch-title"><span class="ch-num">פרק 9 (המשך)</span> צפייה ביומנים חיים והגדרת מודל ה-LLM</div>
  <div class="figure">
    <img src="{imgs['img9']}" alt="יומנים חיים">
    <div class="figcaption">איור 9: לשונית Live Logs Viewer &mdash; סינון לפי רמת חומרה ומקור, חיפוש וייצוא קובץ <code>.log</code>.</div>
  </div>
  <div class="figure" style="margin-top:8px;">
    <img src="{imgs['img10']}" alt="הגדרת LLM">
    <div class="figcaption">איור 10: לשונית LLM Provider Configuration &mdash; מצב Custom (Base URL + API Key אופציונלי + כפתור <strong>Fetch Models</strong> + תעודת HTTPS פנימית/Self-Signed ועקיפת Proxy ל-LAN).</div>
  </div>
</div>

<div class="chapter chapter-break">
  <div class="ch-title"><span class="ch-num">פרק 9 (המשך)</span> ניהול טבלאות Symbols אופליין ל-Volatility 3 (תיקון שגיאות ניתוח זיכרון)</div>
  <p>כאשר Volatility 3 נתקל ברשת מנותקת בגרסת Windows שאין לה Symbol מובנה, המערכת מזהה אוטומטית את שם ה-PDB וה-GUID מהדאמפ ומציגה קישור הורדה ישיר ממיקרוסופט. מורידים את ה-<code>.pdb</code> בעמדה מחוברת, מעבירים ב-USB ו<strong>גוררים</strong> ללשונית <strong>Volatility 3 Symbols</strong> &mdash; המערכת ממירה אותו אוטומטית ל-<code>.json.xz</code> אופליין.</p>
  <div class="figure">
    <img src="{imgs['img11']}" alt="ניהול Volatility 3 Offline Symbols">
    <div class="figcaption">איור 11: לשונית Volatility 3 Symbols (<code dir="ltr">/management/symbols</code>) &mdash; התראת Symbol חסר עם קישור מיקרוסופט ישיר וגרירת <code>.pdb</code> / <code>.json.xz</code> / <code>.zip</code>.</div>
  </div>
</div>

<!-- CH 10 -->
<div class="chapter">
  <div class="ch-title"><span class="ch-num">פרק 10</span> אבטחת מידע, שרשרת ראיות ופתרון תקלות נפוצות</div>
  <table>
    <thead><tr><th style="width:28%;">נושא / תקלה</th><th>פתרון והנחיה מבצעית</th></tr></thead>
    <tbody>
      <tr><td><strong>שגיאת CSRF (403)</strong></td><td>כל הטפסים והבקשות מוגנים ב-CSRF Token. אם הסשן פג או השרת אותחל, רענן את הדף (<code>F5</code>).</td></tr>
      <tr><td><strong>אזהרת Admin ב-Collector</strong></td><td>הפעל מחדש דרך לחיצה ימנית &larr; <strong>Run as administrator</strong> על עמדת היעד לאיסוף RAM, <code>$MFT</code>, <code>SAM/SYSTEM</code> ו-<code>VSS</code>.</td></tr>
      <tr><td><strong>צילום RAM לא התבצע</strong></td><td>הנח כלי חתום (<code>winpmem_mini_x64_rc2.exe</code> / <code>DumpIt.exe</code> / <code>MagnetRAMCapture.exe</code> / <code>RamCapture64.exe</code>) ליד <code>IAI_Collector.exe</code> או ב-<code>tools\\</code>, והרץ מ-USB עם <code>RAM + 3 GB</code> פנויים.</td></tr>
      <tr><td><strong>תקלת Volatility 3: חסר Windows Symbol (<code>symbol_table_name</code>)</strong></td><td>1) פתח את הבאנר הצהוב או <strong>System Management &rarr; Volatility 3 Symbols</strong> ולחץ <strong>Copy Download URL</strong>.<br>2) פתח את הקישור בדפדפן במחשב עם אינטרנט והורד את <code>ntkrnlmp.pdb</code> (ללא צורך ב-Python).<br>3) העבר ב-USB ו<strong>גרור</strong> את ה-<code>.pdb</code> (או <code>.json.xz</code> / <code>windows.zip</code>) לאזור הגרירה במסך &mdash; IAI ממירה ל-ISF אופליין ומנקה Cache אוטומטית.</td></tr>
      <tr><td><strong>שליטה במגבלות העלאת ZIP</strong></td><td>ברירת המחדל היא <strong>Unlimited</strong> (<code>0</code>). לשינוי המגבלות: <strong>System Management &rarr; Server Status &rarr; Upload &amp; Archive Limits</strong> (ללא צורך בבנייה מחדש).</td></tr>
      <tr><td><strong>חיבור LLM אופליין / שגיאת SSL</strong></td><td>ב-<code>/management/llm</code> בחר <strong>Custom</strong>, הזן Base URL ו-API Key, סמן <strong>Allow self-signed / internal HTTPS certificate</strong> ולחץ <strong>Fetch Models</strong> (עקיפת Proxy ל-LAN וגילוי <code>/v1</code> אוטומטי).</td></tr>
      <tr><td><strong>דחיית קובץ ZIP (Zip-Slip)</strong></td><td>העלה אך ורק את ה-<code>.zip</code> שנוצר ע"י <code>IAI_Collector.exe</code>; השרת חוסם <code>..</code> ו-Symlinks מסוכנים.</td></tr>
      <tr><td><strong>שרשרת ראיות (Chain of Custody)</strong></td><td>תעד את ה-SHA-256 של ה-<code>.zip</code> ואת <code>hash_manifest.csv</code>. המערכת רושמת את זהות המשתמש המאומתת בכל Audit Log.</td></tr>
      <tr><td><strong>הפעלה בסביבה מנותקת</strong></td><td>חלץ את <code>IAI_Offline_Server.zip</code> והרץ <code>start_server.bat</code> &mdash; 100% אופליין ללא Python/pip/CDN.</td></tr>
      <tr><td><strong>Pipeline תקוע</strong></td><td>בממשק ה-Admin &larr; <strong>Server Status</strong> לחץ על <strong>Force Reset Pipeline</strong>.</td></tr>
    </tbody>
  </table>
</div>

<div class="footer">
  IAI (Investigate with AI) v2.0.0-offline &mdash; נוהל ומדריך שימוש מקיף במערכת &middot; הופק מקומית לשימוש בסביבה מאובטחת ומנותקת
</div>
</body>
</html>"""


def generate_pdf() -> Path:
    OUT_PDF.parent.mkdir(parents=True, exist_ok=True)
    html = _build_html()
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page()
        page.set_content(html, wait_until="load")
        page.pdf(
            path=str(OUT_PDF),
            format="A4",
            print_background=True,
            display_header_footer=False,
        )
        browser.close()
    shutil.copy2(OUT_PDF, LEGACY_PDF)
    size_kb = OUT_PDF.stat().st_size / 1024
    print(f"[+] Generated Comprehensive Hebrew PDF Guide: {OUT_PDF} ({size_kb:.1f} KB)")
    return OUT_PDF


if __name__ == "__main__":
    generate_pdf()
