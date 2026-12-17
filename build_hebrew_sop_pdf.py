"""
Generates a clean, print-ready, native RTL Hebrew PDF guide for the IAI Host
Investigation SOP using Playwright Chromium (zero external fonts/CDNs).

Output:
  static/docs/IAI_Host_Investigation_SOP_HE.pdf
"""
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent
OUT_PDF = ROOT / "static" / "docs" / "IAI_Host_Investigation_SOP_HE.pdf"

PDF_HTML = r"""<!DOCTYPE html>
<html lang="he" dir="rtl">
<head>
<meta charset="UTF-8">
<title>IAI - נוהל עבודה: איסוף פורנזי והעלאת חקירת עמדה</title>
<style>
  @page {
    size: A4;
    margin: 16mm 15mm 18mm 15mm;
  }
  * { box-sizing: border-box; }
  body {
    font-family: "Segoe UI", "Arial", "Tahoma", sans-serif;
    color: #0f172a;
    background: #ffffff;
    margin: 0;
    padding: 0;
    font-size: 10.5pt;
    line-height: 1.65;
    direction: rtl;
    text-align: right;
  }
  .header-banner {
    background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
    color: #f8fafc;
    padding: 20px 24px;
    border-radius: 10px;
    margin-bottom: 18px;
    border-right: 6px solid #14b8a6;
  }
  .header-tag {
    font-size: 8.5pt;
    letter-spacing: 0.06em;
    color: #5eead4;
    font-weight: 700;
    margin-bottom: 4px;
  }
  .header-title {
    font-size: 18pt;
    font-weight: 800;
    margin: 0 0 6px 0;
  }
  .header-sub {
    font-size: 9.8pt;
    color: #cbd5e1;
    margin: 0;
  }
  .meta-bar {
    display: flex;
    justify-content: space-between;
    background: #f1f5f9;
    border: 1px solid #cbd5e1;
    border-radius: 8px;
    padding: 8px 14px;
    font-size: 9pt;
    color: #334155;
    margin-bottom: 16px;
  }
  .diagram-box {
    border: 1px solid #cbd5e1;
    border-radius: 10px;
    padding: 12px;
    background: #f8fafc;
    margin-bottom: 16px;
    page-break-inside: avoid;
  }
  .section-title {
    font-size: 12pt;
    font-weight: 700;
    color: #0f766e;
    margin: 0 0 8px 0;
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .step-card {
    border: 1px solid #e2e8f0;
    border-right: 4px solid #14b8a6;
    border-radius: 8px;
    padding: 12px 16px;
    margin-bottom: 12px;
    background: #ffffff;
    page-break-inside: avoid;
  }
  .step-badge {
    display: inline-block;
    background: #0f766e;
    color: #ffffff;
    font-weight: 700;
    font-size: 9pt;
    padding: 2px 9px;
    border-radius: 999px;
    margin-left: 6px;
  }
  ol, ul {
    margin: 6px 0 4px 0;
    padding-right: 20px;
  }
  li { margin-bottom: 4px; }
  code {
    font-family: "Consolas", "Courier New", monospace;
    background: #f1f5f9;
    color: #0f172a;
    padding: 1px 5px;
    border-radius: 4px;
    font-size: 9.2pt;
    direction: ltr;
    unicode-bidi: isolate;
  }
  .terminal {
    background: #0f172a;
    color: #e2e8f0;
    font-family: "Consolas", "Courier New", monospace;
    font-size: 8.5pt;
    line-height: 1.5;
    padding: 10px 12px;
    border-radius: 6px;
    direction: ltr;
    text-align: left;
    margin-top: 8px;
    white-space: pre-wrap;
  }
  .terminal .hl { color: #5eead4; font-weight: 700; }
  .callout {
    background: #f0fdfa;
    border: 1px solid #99f6e4;
    border-radius: 6px;
    padding: 8px 12px;
    font-size: 9.3pt;
    color: #115e59;
    margin-top: 8px;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 9.2pt;
    margin-top: 8px;
    page-break-inside: avoid;
  }
  th, td {
    border: 1px solid #cbd5e1;
    padding: 7px 10px;
    text-align: right;
    vertical-align: top;
  }
  th {
    background: #f1f5f9;
    color: #0f172a;
    font-weight: 700;
  }
  .footer-note {
    margin-top: 14px;
    font-size: 8.5pt;
    color: #64748b;
    text-align: center;
    border-top: 1px solid #e2e8f0;
    padding-top: 8px;
  }
</style>
</head>
<body>

<div class="header-banner">
  <div class="header-tag">IAI &middot; INVESTIGATE WITH AI &middot; SOC STANDARD OPERATING PROCEDURE</div>
  <h1 class="header-title">נוהל עבודה (SOP): איסוף פורנזי מרוחק והעלאת חקירת עמדה</h1>
  <p class="header-sub">מדריך מעשי מקצה-לקצה להורדת IAI_Collector.exe, איסוף אוטומטי לקובץ ZIP והעלאה לשרת ה-IAI בסביבה מנותקת (Air-Gapped).</p>
</div>

<div class="meta-bar">
  <span><strong>קהל יעד:</strong> אנליסטי SOC / DFIR ומנהלי אבטחת מידע</span>
  <span><strong>גרסת מערכת:</strong> IAI 2.0 Offline</span>
  <span><strong>סיווג:</strong> פנימי &mdash; לשימוש מבצעי</span>
</div>

<div class="diagram-box">
  <div class="section-title">תרשים זרימה &mdash; תהליך חקירת עמדה מקצה-לקצה</div>
  <svg viewBox="0 0 980 140" width="100%" xmlns="http://www.w3.org/2000/svg">
    <defs>
      <marker id="arr" markerWidth="9" markerHeight="9" refX="1" refY="4.5" orient="auto">
        <path d="M8,1 L1,4.5 L8,8 Z" fill="#0f766e"/>
      </marker>
    </defs>
    <rect x="800" y="15" width="168" height="108" rx="10" fill="#f0fdfa" stroke="#14b8a6" stroke-width="1.5"/>
    <circle cx="944" cy="36" r="13" fill="#0f766e"/>
    <text x="944" y="40" text-anchor="middle" fill="#fff" font-weight="700" font-size="12">1</text>
    <text x="884" y="66" text-anchor="middle" fill="#0f172a" font-weight="700" font-size="13">התחברות לעמדה</text>
    <text x="884" y="86" text-anchor="middle" fill="#475569" font-size="11">RDP / WinRM / PSExec</text>
    <text x="884" y="103" text-anchor="middle" fill="#475569" font-size="11">הרשאות Local Admin</text>

    <line x1="798" y1="69" x2="772" y2="69" stroke="#0f766e" stroke-width="2" marker-end="url(#arr)"/>

    <rect x="602" y="15" width="168" height="108" rx="10" fill="#eef2ff" stroke="#6366f1" stroke-width="1.5"/>
    <circle cx="746" cy="36" r="13" fill="#4f46e5"/>
    <text x="746" y="40" text-anchor="middle" fill="#fff" font-weight="700" font-size="12">2</text>
    <text x="686" y="66" text-anchor="middle" fill="#0f172a" font-weight="700" font-size="13">הורדת Collector.exe</text>
    <text x="686" y="86" text-anchor="middle" fill="#475569" font-size="11">הורדה מממשק ה-IAI</text>
    <text x="686" y="103" text-anchor="middle" fill="#475569" font-size="11">העתקה ל-C:\IAI_Triage</text>

    <line x1="600" y1="69" x2="574" y2="69" stroke="#0f766e" stroke-width="2" marker-end="url(#arr)"/>

    <rect x="404" y="15" width="168" height="108" rx="10" fill="#fffbeb" stroke="#f59e0b" stroke-width="1.5"/>
    <circle cx="548" cy="36" r="13" fill="#d97706"/>
    <text x="548" y="40" text-anchor="middle" fill="#fff" font-weight="700" font-size="12">3</text>
    <text x="488" y="66" text-anchor="middle" fill="#0f172a" font-weight="700" font-size="13">הרצה כ-Admin + ZIP</text>
    <text x="488" y="86" text-anchor="middle" fill="#475569" font-size="11">איסוף ממצאים אוטומטי</text>
    <text x="488" y="103" text-anchor="middle" fill="#475569" font-size="11">ודחיסה ל-.zip יחיד</text>

    <line x1="402" y1="69" x2="376" y2="69" stroke="#0f766e" stroke-width="2" marker-end="url(#arr)"/>

    <rect x="206" y="15" width="168" height="108" rx="10" fill="#f0f9ff" stroke="#0ea5e9" stroke-width="1.5"/>
    <circle cx="350" cy="36" r="13" fill="#0284c7"/>
    <text x="350" y="40" text-anchor="middle" fill="#fff" font-weight="700" font-size="12">4</text>
    <text x="290" y="66" text-anchor="middle" fill="#0f172a" font-weight="700" font-size="13">העתקת ה-ZIP</text>
    <text x="290" y="86" text-anchor="middle" fill="#475569" font-size="11">Copy-Paste מהעמדה</text>
    <text x="290" y="103" text-anchor="middle" fill="#475569" font-size="11">לתחנת האנליסט</text>

    <line x1="204" y1="69" x2="178" y2="69" stroke="#0f766e" stroke-width="2" marker-end="url(#arr)"/>

    <rect x="8" y="15" width="168" height="108" rx="10" fill="#ecfdf5" stroke="#10b981" stroke-width="1.5"/>
    <circle cx="152" cy="36" r="13" fill="#059669"/>
    <text x="152" y="40" text-anchor="middle" fill="#fff" font-weight="700" font-size="12">5</text>
    <text x="92" y="66" text-anchor="middle" fill="#0f172a" font-weight="700" font-size="13">העלאה וניתוח AI</text>
    <text x="92" y="86" text-anchor="middle" fill="#475569" font-size="11">חילוץ מאובטח בשרת</text>
    <text x="92" y="103" text-anchor="middle" fill="#475569" font-size="11">ופתיחת חקירה חדשה</text>
  </svg>
</div>

<div class="step-card">
  <div class="section-title"><span class="step-badge">שלב 1</span> התחברות לעמדת היעד המרוחקת</div>
  <ol>
    <li>התחבר אל העמדה החשודה באמצעות כלי הגישה המאושרים (<strong>RDP</strong>, <strong>WinRM</strong>, <strong>PSExec</strong> או עמדה פיזית).</li>
    <li>ודא עבודה בחשבון <strong>Local Administrator</strong> &mdash; נדרש לקריאת <code>$MFT</code>, קבצי Registry מוגנים (<code>SAM</code>/<code>SYSTEM</code>/<code>SOFTWARE</code>), יומני <code>EVTX</code> ו-Shadow Copies.</li>
    <li>צור תיקיית עבודה נקייה: <code>C:\IAI_Triage\</code> וודא מקום פנוי של לפחות 2GB בדיסק.</li>
  </ol>
</div>

<div class="step-card">
  <div class="section-title"><span class="step-badge">שלב 2</span> הורדת IAI_Collector.exe מממשק השרת</div>
  <ol>
    <li>התחבר לשרת ה-IAI בדפדפן. במסך הראשי (<strong>Launch Hub</strong>), בכרטיס <strong>Host Investigation (חקירת עמדה)</strong> או במסך הניהול, לחץ על <strong>Download Collector (.exe)</strong>.</li>
    <li>העתק את הקובץ <code>IAI_Collector.exe</code> אל תיקיית <code>C:\IAI_Triage\</code> בעמדת היעד.</li>
    <li><strong>אימות שלמות (מומלץ):</strong> השווה את ערך ה-SHA-256 המוצג בשרת באמצעות <code>certutil -hashfile IAI_Collector.exe SHA256</code>.</li>
  </ol>
</div>

<div class="step-card">
  <div class="section-title"><span class="step-badge">שלב 3</span> הרצה כמנהל מערכת וקבלת קובץ ה-ZIP האוטומטי</div>
  <ol>
    <li>לחץ לחיצה ימנית על <code>IAI_Collector.exe</code> &larr; <strong>Run as administrator</strong> (או הרץ משורת פקודה מוגבהת: <code>IAI_Collector.exe --drive C: --scope ALL --no-pause</code>).</li>
    <li>הכלי אוסף אוטומטית את כל הראיות לתיקייה <code>IAI_Collection_&lt;HOST&gt;_&lt;TIMESTAMP&gt;\</code> ודוחס אותה מיד לקובץ <code>.zip</code> יחיד באותה התיקייה:</li>
  </ol>
  <div class="terminal">========================================================================
  COLLECTION COMPLETE
========================================================================
  Output folder       : C:\IAI_Triage\IAI_Collection_WS-FINANCE01_20261217_141022
  <span class="hl">READY-TO-UPLOAD ZIP : C:\IAI_Triage\IAI_Collection_WS-FINANCE01_20261217_141022.zip</span>
  Files archived      : 418
  Archive size        : 42.65 MB
  Archive SHA-256     : 8f9c2a...e41b
========================================================================</div>
</div>

<div class="step-card">
  <div class="section-title"><span class="step-badge">שלב 4</span> העתקת קובץ ה-ZIP אל תחנת האנליסט</div>
  <ol>
    <li>בצע <strong>Copy-Paste</strong> של קובץ ה-<code>.zip</code> היחיד שנוצר (למשל <code>IAI_Collection_WS-FINANCE01_20261217_141022.zip</code>) אל תחנת העבודה שלך.</li>
    <li><strong>אל תחלץ את הקובץ בתחנת האנליסט!</strong> העלאת הארכיון ישירות לשרת שומרת על שלמות הראיות ומונעת הרצה/הסגר לא רצוי של ממצאים חשודים.</li>
  </ol>
</div>

<div class="step-card">
  <div class="section-title"><span class="step-badge">שלב 5</span> העלאת ה-ZIP ב-"חקירת עמדה" (Host Investigation) וחילוץ מאובטח בשרת</div>
  <ol>
    <li>במסך הראשי (<strong>Launch Hub</strong>), אתר את כרטיס <strong>Host Investigation (חקירת עמדה) &mdash; Remote Collector ZIP Upload</strong>.</li>
    <li>בחר את קובץ ה-<code>.zip</code>, בחר את היקף הניתוח (<code>ALL</code> / <code>WINDOWS</code> / <code>FILE</code> / <code>MEMORY</code>), והזן הקשר אירוע (מספר קריאה / IOCs).</li>
    <li>לחץ על <strong>Upload ZIP &amp; Create Investigation</strong>.</li>
  </ol>
  <div class="callout">
    <strong>אבטחה אוטומטית בצד השרת:</strong> השרת מאמת שהקובץ הוא ZIP תקין, מפעיל הגנת <strong>Zip-Slip / Path Traversal</strong> (חסימת <code>..</code>, נתיבים מוחלטים, Symlinks ושמות שמורים ב-Windows), אוכף תקרת נפח נגד Zip-Bomb, פותח חקירה חדשה בתיקיית <code>investigation_staging_*</code> ומפעיל אוטומטית את מערך סוכני ה-AI.
  </div>
</div>

<div class="step-card">
  <div class="section-title">נספח: דגשי אבטחה ופתרון תקלות</div>
  <table>
    <thead>
      <tr>
        <th style="width: 30%;">נושא / תקלה</th>
        <th>פתרון והנחיה מבצעית</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td><strong>אזהרת "Not running as Administrator"</strong></td>
        <td>הפעל מחדש דרך לחיצה ימנית &larr; <strong>Run as administrator</strong> כדי לאסוף <code>$MFT</code>, <code>SAM/SYSTEM</code> ו-<code>VSS</code>.</td>
      </tr>
      <tr>
        <td><strong>דחיית קובץ עקב Zip-Slip / פורמט לא תקין</strong></td>
        <td>העלה אך ורק את קובץ ה-<code>.zip</code> שיוצר על ידי <code>IAI_Collector.exe</code> (השרת חוסם אוטומטית ארכיונים חשודים).</td>
      </tr>
      <tr>
        <td><strong>שרשרת ראיות (Chain of Custody)</strong></td>
        <td>שמור בתיק החקירה את ערך ה-SHA-256 של ה-<code>.zip</code> ואת <code>hash_manifest.csv</code> שנארז אוטומטית בפנים.</td>
      </tr>
      <tr>
        <td><strong>עבודה בסביבה מנותקת (Air-Gapped)</strong></td>
        <td>המערכת פועלת 100% אופליין ללא תלות באינטרנט או CDN חיצוני, מלבד מפתח ה-API למודל ה-LLM.</td>
      </tr>
    </tbody>
  </table>
</div>

<div class="footer-note">
  IAI (Investigate with AI) &mdash; מדריך נוהל עבודה רשמי לחקירת עמדה &middot; נוצר באופן מקומי לשימוש בסביבה מאובטחת ומנותקת
</div>

</body>
</html>
"""


def generate_pdf() -> Path:
    OUT_PDF.parent.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page()
        page.set_content(PDF_HTML, wait_until="load")
        page.pdf(
            path=str(OUT_PDF),
            format="A4",
            print_background=True,
            display_header_footer=False,
        )
        browser.close()
    size_kb = OUT_PDF.stat().st_size / 1024
    print(f"[+] Generated Hebrew SOP PDF: {OUT_PDF} ({size_kb:.1f} KB)")
    return OUT_PDF


if __name__ == "__main__":
    generate_pdf()
