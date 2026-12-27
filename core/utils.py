import os
import re
import sys
import glob
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Optional, Set, Union

try:
    import defusedxml.ElementTree as _DEFUSED_ET
except ImportError:
    _DEFUSED_ET = None

try:
    import regex as _REGEX_MOD  # type: ignore
except ImportError:
    _REGEX_MOD = None


_BRACE_QUANT_RE = re.compile(r"\{(\d+)(?:,(\d*))?\}")


def _is_repeating_brace(pattern: str, idx: int) -> bool:
    m = _BRACE_QUANT_RE.match(pattern, idx)
    if not m:
        return False
    low = int(m.group(1))
    high_str = m.group(2)
    if high_str is None:
        return low > 1
    if high_str == "":
        return True
    return int(high_str) > 1


def has_nested_quantifiers(pattern: str) -> bool:
    """Static ReDoS guard: reject obvious nested quantifiers such as
    (a+)+, (.*)*, ([^x]+)+, (\\w+)*, (a+){2,} and alternation inside
    quantified groups such as (a|a)+ while ignoring escaped characters
    and character classes."""
    stack: List[bool] = []
    in_char_class = False
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if in_char_class:
            if ch == "]":
                in_char_class = False
            i += 1
            continue
        if ch == "[":
            in_char_class = True
            i += 1
            continue
        if ch == "(":
            stack.append(False)
            i += 1
            continue
        if ch == ")":
            group_has_q = stack.pop() if stack else False
            nxt = pattern[i + 1] if i + 1 < n else ""
            outer_is_q = nxt in ("+", "*") or (nxt == "{" and _is_repeating_brace(pattern, i + 1))
            if group_has_q and outer_is_q:
                return True
            if stack and (group_has_q or outer_is_q):
                stack[-1] = True
            i += 1
            continue
        if ch in ("+", "*", "|") or (ch == "{" and _is_repeating_brace(pattern, i)):
            if stack:
                stack[-1] = True
        i += 1
    return False


class SafeRegex:
    """Thin wrapper around a compiled regex that enforces a per-call timeout
    when the optional `regex` package is installed."""

    def __init__(self, compiled, use_timeout: bool = False, timeout: float = 0.1):
        self._compiled = compiled
        self._use_timeout = use_timeout
        self._timeout = timeout

    def search(self, text: str):
        if self._use_timeout:
            try:
                return self._compiled.search(text, timeout=self._timeout)
            except TimeoutError:
                return None
        return self._compiled.search(text)

    def match(self, text: str):
        if self._use_timeout:
            try:
                return self._compiled.match(text, timeout=self._timeout)
            except TimeoutError:
                return None
        return self._compiled.match(text)


def compile_untrusted_regex(
    pattern: str,
    flags: int = 0,
    max_len: int = 500,
    timeout: float = 0.1,
) -> Optional[SafeRegex]:
    """Validate and compile an untrusted user-supplied regex. Returns None if
    the pattern exceeds max_len, contains nested quantifiers (ReDoS risk), or
    fails to compile."""
    if not isinstance(pattern, str) or len(pattern) > max_len or has_nested_quantifiers(pattern):
        return None
    if _REGEX_MOD is not None:
        try:
            compiled = _REGEX_MOD.compile(pattern, flags)
            return SafeRegex(compiled, use_timeout=True, timeout=timeout)
        except Exception:
            return None
    try:
        compiled = re.compile(pattern, flags)
        return SafeRegex(compiled, use_timeout=False, timeout=timeout)
    except re.error:
        return None


DEFAULT_EVENT_CONTEXT_FILENAME = "event_context.txt"
DEFAULT_IOC_LIST_FILENAME = "ioc_list.txt"
_SCRIPT_DIR = Path(__file__).resolve().parent.parent
_MAX_EVENT_CONTEXT_CHARS = 4000
_MAX_XML_BYTES = 10 * 1024 * 1024  # 10 MB
_DISALLOWED_XML_RE = re.compile(rb"<!\s*(?:doctype|entity)\b", re.IGNORECASE)


def _validate_xml_bytes(raw: bytes, max_bytes: int = _MAX_XML_BYTES) -> None:
    if len(raw) > max_bytes:
        raise ValueError(f"XML payload exceeds maximum allowed size ({max_bytes} bytes)")
    if _DEFUSED_ET is None:
        if _DISALLOWED_XML_RE.search(raw):
            raise ValueError("XML contains disallowed DOCTYPE or ENTITY declaration")
        if raw.startswith((b"\xff\xfe", b"\xfe\xff")) or b"\x00" in raw:
            if _DISALLOWED_XML_RE.search(raw.replace(b"\x00", b"")):
                raise ValueError("XML contains disallowed DOCTYPE or ENTITY declaration")
            if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
                try:
                    decoded = raw.decode("utf-16", errors="ignore").encode("utf-8", errors="ignore")
                    if _DISALLOWED_XML_RE.search(decoded):
                        raise ValueError("XML contains disallowed DOCTYPE or ENTITY declaration")
                except UnicodeError:
                    pass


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


def _get_data_root() -> Path:
    try:
        from db.database import get_project_root
        return Path(get_project_root())
    except Exception:
        return _SCRIPT_DIR


def _candidate_tools_dirs(subdir: str = "") -> List[Path]:
    rel = Path("tools") / subdir if subdir else Path("tools")
    data_root = _get_data_root()
    raw: List[Path] = [data_root / rel]
    if getattr(sys, "frozen", False):
        raw.append(Path(sys.executable).resolve().parent / rel)
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        raw.append(Path(meipass) / rel)
    raw.append(_SCRIPT_DIR / rel)
    seen: Set[str] = set()
    out: List[Path] = []
    for c in raw:
        try:
            key = os.path.normcase(str(c.resolve()))
        except OSError:
            key = os.path.normcase(str(c))
        if key not in seen:
            seen.add(key)
            out.append(c)
    return out


def get_all_tools_dirs(subdir: str = "") -> List[Path]:
    """Return every existing tools/ (or tools/<subdir>/) directory across
    IAI_DATA_DIR, frozen executable dir, _MEIPASS, and repo root, deduplicated."""
    return [c for c in _candidate_tools_dirs(subdir) if c.is_dir()]


def get_tools_dir(subdir: str = "") -> Path:
    """Resolve the forensic tools/ directory (or a subdirectory inside it)
    across custom IAI_DATA_DIR, frozen PyInstaller bundles, and dev checkouts.
    Prefers a directory that actually contains at least one file so an empty
    user-writable folder never shadows bundled offline rules or binaries."""
    candidates = _candidate_tools_dirs(subdir)
    first_existing: Optional[Path] = None
    for candidate in candidates:
        if not candidate.is_dir():
            continue
        if first_existing is None:
            first_existing = candidate
        try:
            if any(p.is_file() for p in candidate.iterdir()):
                return candidate
        except OSError:
            pass
    if first_existing is not None:
        return first_existing
    return candidates[0]


def find_tool_binary(*names: str) -> Optional[Path]:
    """Locate a bundled forensic binary (e.g. capa.exe, floss.exe) across all
    candidate tools/ directories."""
    for d in get_all_tools_dirs():
        for name in names:
            cand = d / name
            if cand.is_file():
                return cand
    return None


def get_upload_limits() -> dict:
    """Return admin-configured ZIP archive extraction limits from SystemSetting.
    A value of 0 means unlimited (no cap enforced). Zip-Slip path traversal and
    symlink protections are always enforced regardless of these limits."""
    max_files = 0
    max_gb = 0.0
    try:
        env_files = os.environ.get("IAI_MAX_HOST_ZIP_FILES")
        if env_files is not None and env_files.strip() != "":
            max_files = max(0, int(env_files))
    except ValueError:
        pass
    try:
        env_gb = os.environ.get("IAI_MAX_HOST_ZIP_GB")
        if env_gb is not None and env_gb.strip() != "":
            max_gb = max(0.0, float(env_gb))
    except ValueError:
        pass
    try:
        from db.database import get_session
        from db.models import SystemSetting
        with get_session() as session:
            rf = session.get(SystemSetting, "max_host_zip_files")
            if rf is not None:
                max_files = max(0, int(rf.value))
            rg = session.get(SystemSetting, "max_host_zip_gb")
            if rg is not None:
                max_gb = max(0.0, float(rg.value))
    except Exception:
        pass
    return {
        "max_host_zip_files": max_files,
        "max_host_zip_gb": max_gb,
        "max_host_zip_bytes": int(max_gb * 1024 * 1024 * 1024) if max_gb > 0 else 0,
    }


_UNSAFE_FILENAME_CHARS_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def safe_unicode_filename(name: str, fallback: str = "file") -> str:
    """Sanitize a filename for safe on-disk use while PRESERVING non-ASCII
    characters (Hebrew, etc.). Unlike werkzeug.secure_filename() -- which is
    ASCII-only by design and silently destroys non-Latin names, leaving only
    the extension -- this keeps the real name intact and only strips what's
    actually unsafe: path separators (so an embedded '/' or '\\' can't smuggle
    directory traversal), NUL/control bytes, and Windows-reserved characters.
    Always use this instead of secure_filename() wherever the analyst-visible
    original filename matters (ZIP members, uploads, generated reports)."""
    if not isinstance(name, str):
        return fallback
    # Keep only the final path component regardless of which OS's separator
    # convention the input uses.
    candidate = name.replace("\\", "/").split("/")[-1]
    candidate = _UNSAFE_FILENAME_CHARS_RE.sub("_", candidate)
    candidate = candidate.strip(" .")
    if not candidate or candidate in (".", ".."):
        return fallback
    return candidate[:255]


def get_allowed_unc_roots() -> List[str]:
    """Admin-configured allow-list of trusted UNC roots (e.g. \\\\nas01\\evidence)
    analysts may point folder-browse/investigation-start/collection-resume at.
    Empty by default -- UNC paths are blocked entirely until an admin
    explicitly trusts a specific root (System Management -> Upload & Archive
    Limits). This is intentionally narrower than "any UNC path": the
    SSRF/exfiltration-style protection that blocks an arbitrary network share
    stays in force for anything not on this list."""
    roots: List[str] = []
    try:
        from db.database import get_session
        from db.models import SystemSetting
        with get_session() as session:
            row = session.get(SystemSetting, "allowed_unc_roots")
            if row and row.value:
                roots = [r.strip() for r in row.value.splitlines() if r.strip()]
    except Exception:
        pass
    return roots


def is_unc_root_allowed(path: str) -> bool:
    """True only if `path` is a UNC path that lives under one of the
    admin-configured trusted roots from get_allowed_unc_roots(). Callers must
    still block the raw path if this returns False -- it never vouches for a
    non-UNC path or an untrusted UNC path."""
    if not path or not isinstance(path, str):
        return False
    try:
        norm_path = os.path.normcase(os.path.abspath(path.replace("/", "\\")))
    except Exception:
        return False
    for root in get_allowed_unc_roots():
        try:
            norm_root = os.path.normcase(os.path.abspath(root.replace("/", "\\")).rstrip("\\"))
        except Exception:
            continue
        if not norm_root.startswith("\\\\"):
            continue  # ignore a misconfigured non-UNC entry
        if norm_path == norm_root or norm_path.startswith(norm_root + "\\"):
            return True
    return False


DEFAULT_VOLATILITY_TIMEOUT_SECONDS = 300

# Every admin-configurable runtime timeout (seconds), keyed by its
# SystemSetting row name, with the pre-existing hardcoded value as the
# default so nothing changes behavior until an admin actually edits it in
# System Management -> Runtime Timeouts & Limits. Each value feeds a single
# specific operation that scales with evidence size (a large memory image,
# a huge $MFT/registry hive, a slow USB RAM capture, ...), unlike network
# timeouts (LLM calls, MCP handshakes, DB connections), which stay
# hardcoded/env-only since they're tuned for responsiveness, not evidence
# size, and don't belong on this admin-facing surface.
_RUNTIME_TIMEOUT_DEFAULTS: Dict[str, int] = {
    "volatility_timeout_seconds": DEFAULT_VOLATILITY_TIMEOUT_SECONDS,
    "yara_scan_timeout_seconds": 20,
    "authenticode_timeout_seconds": 8,
    "autoruns_timeout_seconds": 120,
    "ez_tool_parse_timeout_seconds": 300,
    "regripper_timeout_seconds": 60,
    "ram_acquisition_timeout_seconds": 3600,
    "collector_overall_timeout_seconds": 1800,
}

# Maps each key to the env-var override collectors/collector.py reads
# directly (that module stays import-light on purpose -- it's also bundled
# standalone into the Field Collection Kit executable, which must not pull
# in core/db/sqlalchemy -- see build_field_kit.py). web/routes.py injects
# the Management-configured value into the collector subprocess's own
# environment instead of collector.py importing this module.
_RUNTIME_TIMEOUT_ENV_VARS: Dict[str, str] = {
    "volatility_timeout_seconds": "IAI_VOLATILITY_TIMEOUT_SECONDS",
    "autoruns_timeout_seconds": "IAI_AUTORUNS_TIMEOUT_SECONDS",
    "ez_tool_parse_timeout_seconds": "IAI_EZ_TOOL_PARSE_TIMEOUT_SECONDS",
    "regripper_timeout_seconds": "IAI_REGRIPPER_TIMEOUT_SECONDS",
    "ram_acquisition_timeout_seconds": "IAI_RAM_ACQUISITION_TIMEOUT_SECONDS",
}


def get_runtime_timeout(key: str) -> int:
    """Admin-configurable runtime timeout (seconds), backed by a
    SystemSetting row of the same name, with an optional env-var override
    (see _RUNTIME_TIMEOUT_ENV_VARS) checked first, falling back to the
    built-in default in _RUNTIME_TIMEOUT_DEFAULTS if neither is set."""
    if key not in _RUNTIME_TIMEOUT_DEFAULTS:
        raise KeyError(f"Unknown runtime timeout key: {key!r}")
    timeout = _RUNTIME_TIMEOUT_DEFAULTS[key]
    env_var = _RUNTIME_TIMEOUT_ENV_VARS.get(key)
    if env_var:
        try:
            env_timeout = os.environ.get(env_var)
            if env_timeout is not None and env_timeout.strip() != "":
                timeout = max(1, int(env_timeout))
        except ValueError:
            pass
    try:
        from db.database import get_session
        from db.models import SystemSetting
        with get_session() as session:
            row = session.get(SystemSetting, key)
            if row is not None:
                timeout = max(1, int(row.value))
    except Exception:
        pass
    return timeout


def get_runtime_timeouts() -> Dict[str, int]:
    """Every configurable runtime timeout + its current effective value,
    for the Management UI panel."""
    return {key: get_runtime_timeout(key) for key in _RUNTIME_TIMEOUT_DEFAULTS}


def get_volatility_timeout() -> int:
    """Return the admin-configured Volatility 3 plugin timeout (seconds).
    Falls back to DEFAULT_VOLATILITY_TIMEOUT_SECONDS if unset/invalid."""
    return get_runtime_timeout("volatility_timeout_seconds")


def _resolve_within_script_dir(filename: str) -> Optional[Path]:
    if not filename:
        return None
    base = _get_data_root().resolve()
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
