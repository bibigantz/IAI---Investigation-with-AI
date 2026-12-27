"""
Shared Volatility3 automation layer for the Memory Analysis Father Agent and
its four sub-modules. Runs Volatility3 plugins against a staged memory image
and returns their output as plain Python data -- every sub-module builds on
top of run_plugin() instead of re-implementing subprocess plumbing.

The backend is pluggable (VolatilityBackend) so a Model Context Protocol
transport can be dropped in later without touching a single sub-module: the
default (SubprocessVolatilityBackend) shells out to the `vol` CLI with
`-r json`, which is Volatility3's own supported automation surface -- the
same subprocess-based automation pattern collectors/collector.py already
uses for every other forensic tool in this project.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

_PLUGIN_NAME_RE = re.compile(r"^[a-zA-Z0-9_.]+$")
_MAX_VOL_STDOUT_BYTES = 100 * 1024 * 1024  # 100 MiB cap to avoid OOM

MEMORY_IMAGE_EXTENSIONS = (".raw", ".dmp", ".vmem", ".mem", ".lime")


def locate_memory_image(staging_root: Path) -> Optional[Path]:
    """Finds the memory dump staged into MemoryDumps/raw/ (see
    collectors/collector.py's scope=MEMORY handling, and the field kit's
    README -- the analyst drops the image there manually since it isn't
    something the collector can acquire itself). If more than one file
    matches, returns the largest -- a stray small file alongside it is more
    likely a notes/checksum sidecar than a second full image."""
    raw_dir = Path(staging_root) / "MemoryDumps" / "raw"
    if not raw_dir.is_dir():
        return None
    candidates = [
        p for p in raw_dir.iterdir()
        if p.is_file() and p.suffix.lower() in MEMORY_IMAGE_EXTENSIONS
    ]
    if not candidates:
        return None
    return max(candidates, key=lambda p: p.stat().st_size)


def sha256_of_file(path: Path, chunk_size: int = 4 * 1024 * 1024) -> Optional[str]:
    try:
        hasher = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(chunk_size), b""):
                hasher.update(chunk)
        return hasher.hexdigest()
    except Exception:
        return None


def md5_of_file(path: Path, chunk_size: int = 4 * 1024 * 1024) -> Optional[str]:
    try:
        hasher = hashlib.md5()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(chunk_size), b""):
                hasher.update(chunk)
        return hasher.hexdigest()
    except Exception:
        return None


_MALFIND_DUMP_RE = re.compile(r"pid\.(\d+)\..*?(0x)?([0-9a-fA-F]{4,16})\.dmp$")


def find_malfind_dump(output_dir: Path, pid: int, virtual_address: str) -> Optional[Path]:
    """windows.malfind.Malfind --dump writes files named like
    pid.<pid>.vad.<hex-start>-<hex-end>.dmp into the -o output directory.
    Matches by PID first (cheap, always present in the filename) then by the
    hex VA appearing anywhere in the name, since Volatility3 JSON may report
    Start VPN as a decimal integer while dump filenames always use hex."""
    if not output_dir.is_dir():
        return None
    pid_matches = sorted(output_dir.glob(f"pid.{pid}.*.dmp"))
    if not pid_matches:
        return None
    try:
        va_int = int(str(virtual_address).strip(), 0)
        va_hex = f"{va_int:x}"
    except (ValueError, TypeError):
        va_hex = str(virtual_address).strip().lower().replace("0x", "")
    if va_hex:
        for candidate in pid_matches:
            if va_hex in candidate.name.lower():
                return candidate
    # Fall back to PID-only match only when unambiguous (a single dump for this PID).
    return pid_matches[0] if len(pid_matches) == 1 else None


def sniff_pe_header(path: Path, sniff_bytes: int = 64) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(sniff_bytes).startswith(b"MZ")
    except Exception:
        return False


class VolatilityError(RuntimeError):
    """A plugin invocation failed outright (binary missing, bad image, plugin
    crashed). Callers of the module-level run_plugin() never see this -- it's
    caught and degraded to a logged warning + an empty PluginResult whose
    tool_error is set, mirroring how collectors/collector.py treats a
    missing/failing external tool: a warning, never a fatal crash of the
    whole investigation."""


class PluginResult(list):
    """The rows a plugin returned -- a plain list, so every existing caller
    can keep iterating/len()-ing it unchanged -- plus `tool_error`, which is
    set (to the failure message) when Volatility3 itself failed or timed out.
    That's the only way to tell "plugin ran and genuinely found nothing"
    (empty, tool_error None) apart from "plugin never produced output"
    (empty, tool_error set): callers must check `.succeeded` before
    reporting an empty result as Clean."""

    def __init__(self, rows=None, tool_error: Optional[str] = None):
        super().__init__(rows or [])
        self.tool_error = tool_error

    @property
    def succeeded(self) -> bool:
        return self.tool_error is None


def tool_error_of(rows) -> Optional[str]:
    """The failure message behind a run_plugin() result, or None if the
    plugin ran -- tolerant of a plain list (e.g. a test double that patches
    run_plugin directly)."""
    return getattr(rows, "tool_error", None)


class VolatilityBackend:
    """Interface every backend implements: run one plugin, get back parsed rows."""

    def run_plugin(self, image_path: Path, plugin: str, args: Optional[List[str]] = None,
                    output_dir: Optional[Path] = None, timeout: Optional[int] = None) -> List[Dict[str, Any]]:
        raise NotImplementedError


class SubprocessVolatilityBackend(VolatilityBackend):
    """Shells out to the `vol` CLI (pip install volatility3) with the JSON
    renderer. This is today's implementation of the "API automation" half of
    the brief; an MCPVolatilityBackend can be added later purely as another
    VolatilityBackend and swapped in via set_backend() -- no sub-module code
    changes, since they only ever call the module-level run_plugin()."""

    def __init__(self, vol_binary: Optional[str] = None):
        self.vol_binary = vol_binary or self._detect_vol_binary()

    @staticmethod
    def _detect_vol_binary() -> str:
        for candidate in ("vol", "vol.py", "volatility3"):
            if shutil.which(candidate):
                return candidate
        # `vol`'s console-script entry point can be installed but still
        # missing from PATH -- e.g. `pip install --user` on Windows puts it
        # under %APPDATA%\Python\PythonXY\Scripts, which is routinely never
        # added to PATH. Check that well-known location directly before
        # falling back to the `-c` sentinel below: a live test against the
        # installed volatility3 (2.28.2) confirmed that invocation is broken
        # -- its own argument parser errors on "-c/--config: expected one
        # argument" for every single call regardless of the real arguments
        # passed, because `python -c "..."` sets sys.argv[0] to the literal
        # string "-c" and something in volatility3's CLI setup trips on it.
        try:
            exe_name = "vol.exe" if os.name == "nt" else "vol"
            scheme = "nt_user" if os.name == "nt" else "posix_user"
            for scripts_dir in (sysconfig.get_path("scripts", scheme=scheme), sysconfig.get_path("scripts")):
                candidate_path = os.path.join(scripts_dir, exe_name)
                if os.path.isfile(candidate_path):
                    return candidate_path
        except Exception:
            pass
        # Sentinel: invoke volatility3.cli.main() directly via `python -c`
        # instead of a console script, for environments where only the
        # package (not its entry point) made it onto PATH. volatility3.cli
        # is a package with no __main__.py, so `python -m volatility3.cli`
        # does NOT work (raises "No module named volatility3.cli.__main__") --
        # importing and calling main() directly is the best-effort fallback
        # left when no console script can be found at all (see the
        # docstring note above -- confirmed broken against 2.28.2, kept only
        # so a plugin call fails loudly instead of silently never running).
        return "__module__"

    @staticmethod
    def _detect_symbols_dir() -> Optional[str]:
        """Locate both the writable custom symbols directory (<PROJECT_ROOT>/volatility_symbols)
        and the bundled offline Volatility3 ISF symbol directory (tools/volatility_symbols/)."""
        try:
            from core.vol_symbols import get_symbol_dirs_arg
            return get_symbol_dirs_arg()
        except Exception:
            import os
            from core.utils import get_tools_dir
            env_dir = os.environ.get("VOLATILITY_SYMBOLS_DIR")
            if env_dir and Path(env_dir).is_dir():
                return str(Path(env_dir).resolve())
            sym_dir = get_tools_dir("volatility_symbols")
            if sym_dir.is_dir():
                return str(sym_dir.resolve())
            return None

    def run_plugin(self, image_path: Path, plugin: str, args: Optional[List[str]] = None,
                    output_dir: Optional[Path] = None, timeout: Optional[int] = None) -> List[Dict[str, Any]]:
        if timeout is None:
            from core.utils import get_volatility_timeout
            timeout = get_volatility_timeout()
        if not isinstance(plugin, str) or not _PLUGIN_NAME_RE.match(plugin):
            raise VolatilityError(f"Invalid Volatility3 plugin name: {plugin!r}")
        if self.vol_binary == "__module__":
            if getattr(sys, "frozen", False):
                cmd = [sys.executable, "--run-vol3"]
            else:
                cmd = [sys.executable, "-c", "from volatility3.cli import main; main()"]
        else:
            cmd = [self.vol_binary]
        # --offline: Volatility3 otherwise tries to fetch missing ISF symbol
        # tables from downloads.volatilityfoundation.org on an unrecognized
        # OS build -- this platform is designed to run fully offline, so
        # that reach-out should never happen (it would just hang/fail slowly
        # on an air-gapped analyst machine). Falls back to whatever symbols
        # are already cached locally, same as every other external tool in
        # this codebase degrading gracefully instead of calling out.
        cmd += ["-q", "-r", "json", "--offline"]
        sym_dir = self._detect_symbols_dir()
        if sym_dir:
            cmd += ["-s", sym_dir]
        cmd += ["-f", str(image_path.resolve())]
        if output_dir:
            output_dir.mkdir(parents=True, exist_ok=True)
            cmd += ["-o", str(output_dir.resolve())]
        cmd.append(plugin)
        if args:
            cmd += args

        timed_out = False
        stdout_chunks: List[bytes] = []
        total_bytes = 0
        try:
            with tempfile.TemporaryFile() as stderr_file:
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=stderr_file)

                def _kill_on_timeout():
                    nonlocal timed_out
                    timed_out = True
                    try:
                        proc.kill()
                    except Exception:
                        pass

                timer = threading.Timer(timeout, _kill_on_timeout)
                timer.daemon = True
                timer.start()
                try:
                    assert proc.stdout is not None
                    while True:
                        chunk = proc.stdout.read(65536)
                        if not chunk:
                            break
                        total_bytes += len(chunk)
                        if total_bytes > _MAX_VOL_STDOUT_BYTES:
                            proc.kill()
                            proc.wait()
                            raise VolatilityError(
                                f"{plugin} stdout exceeded {_MAX_VOL_STDOUT_BYTES // (1024 * 1024)} MiB safety cap"
                            )
                        stdout_chunks.append(chunk)
                    proc.wait()
                finally:
                    timer.cancel()
                    if proc.stdout is not None:
                        try:
                            proc.stdout.close()
                        except Exception:
                            pass
                    if proc.poll() is None:
                        try:
                            proc.kill()
                            proc.wait()
                        except Exception:
                            pass

                if timed_out:
                    raise VolatilityError(f"{plugin} timed out after {timeout}s")

                stderr_file.seek(0)
                stderr_text = stderr_file.read().decode("utf-8", errors="replace")
        except FileNotFoundError as e:
            raise VolatilityError(f"Volatility3 binary not found ({self.vol_binary}): {e}") from e

        if proc.returncode != 0:
            try:
                from core.vol_symbols import detect_missing_symbol, record_missing_symbol
                missing = detect_missing_symbol(stderr_text, image_path=image_path, plugin=plugin)
                if missing:
                    record_missing_symbol(missing)
                    try:
                        from bridge.hitl_bridge import bridge
                        if missing.get("download_url"):
                            bridge.log_event(
                                "Volatility",
                                f"MISSING OFFLINE SYMBOL for '{image_path.name}': {missing['pdb_name']} "
                                f"(GUID: {missing['guid']}, Age: {missing['age']}). "
                                f"Download from {missing['download_url']} on an internet-connected PC and "
                                f"drag-and-drop it into System Management -> Volatility 3 Symbols.",
                                level="ERROR",
                            )
                        else:
                            bridge.log_event(
                                "Volatility",
                                f"MISSING OFFLINE SYMBOL for '{image_path.name}': Volatility 3 could not match "
                                f"an offline Windows symbol table. Upload the matching .pdb / .json.xz / windows.zip "
                                f"in System Management -> Volatility 3 Symbols.",
                                level="ERROR",
                            )
                    except Exception:
                        pass
            except Exception:
                pass
            raise VolatilityError(f"{plugin} exited {proc.returncode}: {stderr_text[-2000:]}")

        stdout = b"".join(stdout_chunks).decode("utf-8", errors="replace").strip()
        if not stdout:
            return []
        try:
            return json.loads(stdout)
        except json.JSONDecodeError as e:
            raise VolatilityError(f"{plugin} produced non-JSON output: {e}") from e


_backend: VolatilityBackend = SubprocessVolatilityBackend()


def set_backend(backend: VolatilityBackend) -> None:
    """Swap the module-level backend -- e.g. for an MCP transport in
    production, or a canned-rows test double in unit tests."""
    global _backend
    _backend = backend


def run_plugin(image_path: Path, plugin: str, args: Optional[List[str]] = None,
                output_dir: Optional[Path] = None, timeout: Optional[int] = None) -> PluginResult:
    """Every sub-module's one entry point into Volatility3. Never raises for
    an ordinary tool failure (missing binary, bad image, plugin crash,
    timeout) -- logs a warning through the bridge if one is running, and
    returns an empty PluginResult with tool_error set, so the calling agent
    can still submit a partial/degraded report instead of taking the whole
    investigation down -- but must NOT report that empty result as Clean
    (check result.succeeded / result.tool_error).

    timeout defaults to the admin-configured value (Management -> Volatility
    3 Settings), itself falling back to 300s if never configured -- see
    core.utils.get_volatility_timeout()."""
    if timeout is None:
        from core.utils import get_volatility_timeout
        timeout = get_volatility_timeout()
    try:
        rows = _backend.run_plugin(image_path, plugin, args=args, output_dir=output_dir, timeout=timeout)
        if rows is not None and not isinstance(rows, list):
            raise VolatilityError(f"{plugin} returned unexpected output type {type(rows).__name__} (expected a list of rows)")
        return PluginResult(rows)
    except VolatilityError as e:
        message = f"{plugin} failed against {image_path.name}: {e}"
        try:
            from bridge.hitl_bridge import bridge
            bridge.log_event("Volatility", message, level="WARN")
        except Exception:
            print(f"[Volatility][WARN] {message}")
        return PluginResult([], tool_error=message)
