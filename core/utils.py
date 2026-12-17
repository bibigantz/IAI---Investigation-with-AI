import os
import re
import glob
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Optional, Set, Union

try:
    import defusedxml.ElementTree as _DEFUSED_ET
except ImportError:
    _DEFUSED_ET = None


DEFAULT_EVENT_CONTEXT_FILENAME = "event_context.txt"
DEFAULT_IOC_LIST_FILENAME = "ioc_list.txt"
_SCRIPT_DIR = Path(__file__).resolve().parent.parent
_MAX_EVENT_CONTEXT_CHARS = 4000
_MAX_XML_BYTES = 10 * 1024 * 1024  # 10 MB
_DISALLOWED_XML_RE = re.compile(rb"<!\s*(?:doctype|entity)\b", re.IGNORECASE)


def _validate_xml_bytes(raw: bytes, max_bytes: int = _MAX_XML_BYTES) -> None:
    if len(raw) > max_bytes:
        raise ValueError(f"XML payload exceeds maximum allowed size ({max_bytes} bytes)")
    if _DEFUSED_ET is None and _DISALLOWED_XML_RE.search(raw):
        raise ValueError("XML contains disallowed DOCTYPE or ENTITY declaration")


def safe_xml_fromstring(data: Union[str, bytes], max_bytes: int = _MAX_XML_BYTES) -> ET.Element:
    """Safely parse an XML string/bytes payload, preventing XXE/billion-laughs."""
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    _validate_xml_bytes(raw, max_bytes=max_bytes)
    parser_mod = _DEFUSED_ET if _DEFUSED_ET is not None else ET
    return parser_mod.fromstring(raw)


def safe_xml_parse(path: Union[str, Path], max_bytes: int = _MAX_XML_BYTES) -> ET.ElementTree:
    """Safely parse an XML file from disk, enforcing a size limit and blocking XXE."""
    p = Path(path)
    size = p.stat().st_size
    if size > max_bytes:
        raise ValueError(f"XML file '{p.name}' exceeds maximum allowed size ({max_bytes} bytes)")
    raw = p.read_bytes()
    _validate_xml_bytes(raw, max_bytes=max_bytes)
    parser_mod = _DEFUSED_ET if _DEFUSED_ET is not None else ET
    root = parser_mod.fromstring(raw)
    return ET.ElementTree(root)


def _resolve_within_script_dir(filename: str) -> Optional[Path]:
    if not filename:
        return None
    base = _SCRIPT_DIR.resolve()
    try:
        candidate = (base / filename).resolve()
        candidate.relative_to(base)
    except (OSError, ValueError):
        return None
    return candidate


def locate_staging_directory(search_root: str = ".", explicit_path: Optional[str] = None) -> Path:
    if explicit_path:
        p = Path(explicit_path)
        if not p.exists() or not p.is_dir():
            raise FileNotFoundError(f"Provided staging path does not exist or is not a directory: {p}")
        return p

    candidates = [Path(c) for c in glob.glob(os.path.join(search_root, "investigation_staging_*"))]
    candidates = [c for c in candidates if c.is_dir()]

    if not candidates:
        raise FileNotFoundError(
            f"No 'investigation_staging_*' folder found under '{search_root}'. "
            "Run collector_agent.py first to produce one."
        )

    candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return candidates[0]


def load_event_context(filename: str = None) -> Optional[str]:
    resolved_name = filename or os.getenv("EVENT_CONTEXT_FILE", DEFAULT_EVENT_CONTEXT_FILENAME)
    context_path = _resolve_within_script_dir(resolved_name)

    if context_path is None or not context_path.is_file():
        return None

    try:
        with open(context_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read().strip()
    except Exception:
        return None

    if not content:
        return None

    if len(content) > _MAX_EVENT_CONTEXT_CHARS:
        content = content[:_MAX_EVENT_CONTEXT_CHARS] + "\n[TRUNCATED -- event_context.txt too long]"

    return content


def load_ioc_list(filename: str = None) -> Set[str]:
    """Optional analyst-supplied IOC list for cheap deterministic cross-
    referencing (e.g. by the Network Socket Correlator) -- one IP/domain per
    line, '#' comments and blank lines ignored. Lives at the repo root next to
    event_context.txt; absent by default, never required."""
    resolved_name = filename or os.getenv("IOC_LIST_FILE", DEFAULT_IOC_LIST_FILENAME)
    ioc_path = _resolve_within_script_dir(resolved_name)

    if ioc_path is None or not ioc_path.is_file():
        return set()

    try:
        with open(ioc_path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except Exception:
        return set()

    iocs: Set[str] = set()
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        iocs.add(stripped.lower())
    return iocs
