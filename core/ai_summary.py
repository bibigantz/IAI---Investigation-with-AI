"""
AI-generated investigative summary, grounded strictly in the current
investigation's findings + recent log activity (never invents evidence).

Shared by two surfaces:
  - Findings page "Generate Summary" action (POST /api/findings/ai-summary)
  - Dashboard "Download Report" AI-Prettified HTML/PDF export
    (GET /api/investigation/report/ai-summary)
"""
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

from core import finding_utils

_SUMMARY_SYSTEM_PROMPT = """You are a senior DFIR analyst writing a clear, polished investigative summary for a stakeholder, grounded STRICTLY in the structured findings and log excerpts provided below -- never invent facts, filenames, IPs, or evidence not present in the input.

Write in Markdown with this exact structure:
# Investigation Summary
## Executive Overview
(2-4 sentences: what happened, how severe, current status)
## Key Findings
(bulleted, most severe first, plain language -- cite exact filepaths/severities from the input)
## Errors & Warnings Observed
(summarize any pipeline errors/warnings cleanly in plain language -- explain what each one means, don't just repeat the raw log lines verbatim)
## Recommended Next Steps
(concrete, actionable)

If there are no findings yet, say so plainly in the Executive Overview instead of inventing any."""


def _format_log_errors(logs: List[Dict[str, Any]], max_entries: int = 40) -> Tuple[str, int]:
    """Pull out ERROR/WARN log lines and format them cleanly (level,
    timestamp, human-readable source label, message) instead of dumping the
    raw log buffer. Returns (formatted_text, notable_entry_count)."""
    notable = [l for l in logs if (l.get("level") or "").upper() in ("ERROR", "WARN")]
    notable = notable[-max_entries:]
    if not notable:
        return "(No errors or warnings in the live log.)", 0
    lines = []
    for entry in notable:
        source = entry.get("source_label") or entry.get("source") or "SYSTEM"
        lines.append(f"- [{entry.get('level')}] {entry.get('timestamp', '')} {source}: {entry.get('message', '')}")
    return "\n".join(lines), len(notable)


def build_ai_summary_context(bridge, max_findings: int = 150) -> Tuple[str, int, int]:
    """Returns (grounding_markdown, findings_count, log_issue_count)."""
    findings = bridge.get_all_findings()[:max_findings]
    with bridge._lock:
        logs_snapshot = list(bridge.logs)

    findings_md = (
        finding_utils.render_report_markdown(
            findings, "technical_forensic",
            case_label=bridge.active_investigation_id or "Unknown",
            include_chain_of_custody=False,
        )
        if findings else "No findings have been produced yet."
    )
    errors_md, issue_count = _format_log_errors(logs_snapshot)
    context = (
        f"## Structured Findings Data\n{findings_md}\n\n"
        f"## Recent Errors & Warnings (live log)\n{errors_md}\n"
    )
    return context, len(findings), issue_count


async def generate_ai_summary_markdown(bridge) -> str:
    """Calls the configured LLM to turn the current findings/log state into
    a polished markdown summary. Raises on missing config/LLM failure --
    callers decide how to surface that to the analyst."""
    from core.llm_config import create_offline_openai_client, get_active_llm_config

    context, findings_count, issue_count = build_ai_summary_context(bridge)
    cfg = get_active_llm_config()
    base_url = str(cfg.get("base_url") or "").strip()
    model_name = str(cfg.get("model_name") or "").strip()
    if not base_url or not model_name:
        raise RuntimeError(
            "No LLM provider configured. Configure one in System Management -> LLM Provider Configuration."
        )

    user_msg = (
        f"Investigation: {bridge.active_investigation_id or 'Unknown'}\n"
        f"Findings count: {findings_count}\n"
        f"Log errors/warnings: {issue_count}\n\n{context}"
    )
    async with create_offline_openai_client(
        base_url, cfg.get("api_key"), timeout=90.0, verify_ssl=cfg.get("verify_ssl"),
    ) as client:
        resp = await client.chat.completions.create(
            model=model_name,
            messages=[
                {"role": "system", "content": _SUMMARY_SYSTEM_PROMPT},
                {"role": "user", "content": user_msg},
            ],
            temperature=0.2,
        )
    raw = (resp.choices[0].message.content or "").strip()
    clean = re.sub(r"<think>.*?</think>", "", raw, flags=re.DOTALL | re.IGNORECASE).strip() or raw
    return clean


_HTML_TEMPLATE = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>{title}</title>
<style>
body {{ font-family: Georgia, 'Times New Roman', serif; max-width: 860px; margin: 2.5rem auto; color: #1a1a1a; line-height: 1.6; padding: 0 1.5rem; }}
h1 {{ border-bottom: 3px solid #0d9488; padding-bottom: 0.4rem; }}
h2 {{ color: #0d9488; margin-top: 2rem; }}
code {{ background: #f1f3f6; padding: 0.1rem 0.3rem; border-radius: 3px; font-family: monospace; }}
pre {{ background: #f1f3f6; padding: 0.75rem; border-radius: 6px; overflow-x: auto; }}
li {{ margin-bottom: 0.35rem; }}
.meta {{ color: #666; font-size: 0.85rem; margin-bottom: 2rem; }}
</style></head>
<body>
<div class="meta">Generated {generated} &middot; IAI (Investigate with AI)</div>
{body}
</body></html>"""


def render_summary_html(summary_markdown: str, title: str = "AI Investigation Summary") -> str:
    import markdown as md
    body = md.markdown(summary_markdown, extensions=["fenced_code", "tables"])
    return _HTML_TEMPLATE.format(title=title, body=body, generated=datetime.now(timezone.utc).isoformat())


def render_summary_pdf(html_str: str) -> bytes:
    from io import BytesIO
    from xhtml2pdf import pisa
    buf = BytesIO()
    result = pisa.CreatePDF(html_str, dest=buf)
    if result.err:
        raise RuntimeError("Failed to render PDF from the HTML summary.")
    return buf.getvalue()
