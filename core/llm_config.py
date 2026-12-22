"""Central place every agent (and the Findings-page enrichment helper) reads
its LLM endpoint from, backed by the Management page's LLM Provider config
(db.models.LlmProviderConfig, a singleton row). Defaults to a local Open
WebUI instance's OpenAI-compatible API so a fresh install works with zero
external network access -- this platform is expected to run fully offline
against the offline AI stack Open WebUI provides. The fallback below only
matters if the DB row is somehow missing (e.g. a hand-rolled DB not created
via db.database.init_db()) -- the real, admin-editable defaults live on the
LlmProviderConfig model itself."""
import ipaddress
import json
import os
import re
import socket
import sys
import urllib.parse
from contextlib import asynccontextmanager
from typing import Any, Dict, Optional

_BLOCKED_METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal", "metadata.goog"}
_LINK_LOCAL_V4 = ipaddress.ip_network("169.254.0.0/16")
_LINK_LOCAL_V6 = ipaddress.ip_network("fe80::/10")
_THINK_TAG_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)
_CODE_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.DOTALL | re.IGNORECASE)


def _is_local_or_private_host(host: str) -> bool:
    """True for localhost, private RFC1918/ULA IPs, or local-only hostnames
    (single-label, .local, .internal, .lan) so corporate HTTP_PROXY env vars
    never hijack air-gapped LAN LLM traffic."""
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return False
    if h in ("localhost", "127.0.0.1", "::1") or "." not in h or h.endswith((".local", ".internal", ".lan", ".corp", ".home")):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return bool(ip.is_private or ip.is_loopback)
    except ValueError:
        return False


def normalize_llm_base_url(url: str) -> str:
    """Clean common user paste mistakes (whitespace, trailing /chat/completions
    or /models suffix) so OpenAI-compatible SDK calls always hit the right path."""
    cleaned = (url or "").strip()
    for suffix in ("/chat/completions", "/chat/completions/", "/models", "/models/"):
        if cleaned.lower().endswith(suffix):
            cleaned = cleaned[: -len(suffix)]
            break
    return cleaned.rstrip("/")


def parse_llm_json_response(raw_text: Optional[str]) -> Any:
    """Parse JSON from an LLM response, tolerating DeepSeek-R1/reasoning
    <think>...</think> blocks, markdown ```json ... ``` fences, and leading/
    trailing prose that local offline models frequently emit."""
    if not raw_text or not isinstance(raw_text, str):
        raise ValueError("LLM returned empty response content")
    text = _THINK_TAG_RE.sub("", raw_text).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    m = _CODE_FENCE_RE.search(text)
    if m:
        try:
            return json.loads(m.group(1).strip())
        except json.JSONDecodeError:
            pass
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1 and end > start:
        return json.loads(text[start : end + 1])
    raise ValueError("LLM response did not contain a valid JSON object")


def candidate_openai_base_urls(url: str) -> list:
    """Return ordered candidate OpenAI-compatible base URLs to probe when
    auto-discovering an offline server (e.g. user pastes http://10.0.0.5:11434
    or http://10.0.0.5:3000 without /v1 or /api)."""
    base = normalize_llm_base_url(url)
    if not base:
        return []
    candidates = [base]
    lower = base.lower()
    if not lower.endswith(("/v1", "/api", "/api/v1", "/openai")):
        candidates.extend([f"{base}/v1", f"{base}/api", f"{base}/api/v1"])
    return candidates


@asynccontextmanager
async def create_offline_openai_client(
    base_url: str,
    api_key: Optional[str],
    *,
    timeout: float = 120.0,
    follow_redirects: bool = False,
    verify_ssl: Optional[bool] = None,
):
    """Create an AsyncOpenAI client hardened for offline / air-gapped LAN
    deployments:
    - Uses openai.DefaultAsyncHttpxClient (works with both httpx and httpx2).
    - Supplies 'not-required' when api_key is blank (Ollama/vLLM/LM Studio).
    - Disables corporate HTTP_PROXY env vars for localhost/LAN hosts.
    - Honors per-config verify_ssl=False, IAI_LLM_VERIFY_SSL=0 (self-signed
      offline HTTPS certificates), and IAI_LLM_CA_BUNDLE (internal CA .pem)."""
    from openai import AsyncOpenAI, DefaultAsyncHttpxClient

    clean_url = normalize_llm_base_url(base_url)
    effective_key = (api_key or "").strip() or "not-required"
    parsed = urllib.parse.urlparse(clean_url)
    host = (parsed.hostname or "").strip().lower()

    ignore_proxy = (
        os.environ.get("IAI_LLM_IGNORE_PROXY", "").strip() == "1"
        or _is_local_or_private_host(host)
    )
    verify: Any = True
    ca_bundle = (os.environ.get("IAI_LLM_CA_BUNDLE") or "").strip()
    if verify_ssl is False or os.environ.get("IAI_LLM_VERIFY_SSL", "1").strip().lower() in ("0", "false", "no"):
        verify = False
    elif ca_bundle and os.path.isfile(ca_bundle):
        verify = ca_bundle

    http_kwargs: Dict[str, Any] = {
        "follow_redirects": follow_redirects,
        "timeout": timeout,
        "trust_env": not ignore_proxy,
        "verify": verify,
    }
    async with DefaultAsyncHttpxClient(**http_kwargs) as http_client:
        async with AsyncOpenAI(
            api_key=effective_key,
            base_url=clean_url,
            http_client=http_client,
        ) as client:
            yield client


def _is_blocked_ip(ip: ipaddress._BaseAddress) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or (isinstance(ip, ipaddress.IPv4Address) and ip in _LINK_LOCAL_V4)
        or (isinstance(ip, ipaddress.IPv6Address) and ip in _LINK_LOCAL_V6)
    )


def validate_llm_base_url(url: str) -> str:
    """Validate an LLM provider base URL: require http/https scheme and a
    hostname, and block cloud link-local metadata, multicast, and unspecified
    IPs (including non-canonical IPv4 literals and DNS-resolved addresses)
    while still allowing localhost/LAN endpoints for offline Open WebUI
    deployments."""
    if not url or not isinstance(url, str):
        raise ValueError("LLM base_url must be a non-empty string.")
    cleaned = url.strip()
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported LLM base_url scheme '{parsed.scheme}': only http and https are allowed.")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("LLM base_url must include a hostname.")
    if host in _BLOCKED_METADATA_HOSTS:
        raise ValueError(f"LLM base_url host '{host}' is blocked (link-local/metadata endpoint).")

    parsed_as_ip = False
    try:
        ip = ipaddress.ip_address(host)
        parsed_as_ip = True
        if _is_blocked_ip(ip):
            raise ValueError(f"LLM base_url IP '{host}' is blocked (link-local/multicast/unspecified range).")
    except ValueError as exc:
        if "is blocked" in str(exc):
            raise

    if not parsed_as_ip:
        try:
            packed = socket.inet_aton(host)
            ip = ipaddress.IPv4Address(packed)
            parsed_as_ip = True
            if _is_blocked_ip(ip):
                raise ValueError(f"LLM base_url IP '{host}' is blocked (link-local/multicast/unspecified range).")
        except OSError:
            pass

    if not parsed_as_ip:
        try:
            addr_infos = socket.getaddrinfo(host, None)
        except (socket.gaierror, OSError):
            addr_infos = []
        for info in addr_infos:
            sockaddr = info[4]
            if not sockaddr:
                continue
            try:
                resolved_ip = ipaddress.ip_address(sockaddr[0])
            except ValueError:
                continue
            if _is_blocked_ip(resolved_ip):
                raise ValueError(
                    f"LLM base_url host '{host}' resolves to blocked IP '{resolved_ip}' "
                    "(link-local/multicast/unspecified range)."
                )

    return cleaned


def get_active_llm_config() -> Dict[str, object]:
    try:
        from db.database import get_session
        from db.models import LlmProviderConfig
        with get_session() as session:
            row = session.get(LlmProviderConfig, 1)
            if row:
                base_url = validate_llm_base_url(row.base_url)
                return {
                    "provider_label": row.provider_label,
                    "base_url": base_url,
                    "api_key": row.api_key,
                    "model_name": row.model_name,
                    "context_limit": row.context_limit,
                    "verify_ssl": bool(row.verify_ssl if row.verify_ssl is not None else True),
                }
    except Exception as exc:
        print(
            f"[LLM_CONFIG][WARN] Falling back to default LLM config ({type(exc).__name__}: {exc})",
            file=sys.stderr,
            flush=True,
        )
    return {
        "provider_label": "Open WebUI (offline)",
        "base_url": "http://localhost:3000/api",
        "api_key": "replace-with-your-openwebui-api-key",
        "model_name": "llama3.1",
        "context_limit": 30000,
        "verify_ssl": True,
    }
