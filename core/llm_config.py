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
import socket
import sys
import urllib.parse
from typing import Dict

_BLOCKED_METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal", "metadata.goog"}
_LINK_LOCAL_V4 = ipaddress.ip_network("169.254.0.0/16")
_LINK_LOCAL_V6 = ipaddress.ip_network("fe80::/10")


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
    }
