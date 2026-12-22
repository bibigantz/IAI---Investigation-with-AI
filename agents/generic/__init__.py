"""Adaptive generic triage & investigation agents for non-standard evidence folders."""
from .evidence_router import GenericEvidenceRouterAgent
from .cyber_expert import GenericCyberExpertAgent

__all__ = ["GenericEvidenceRouterAgent", "GenericCyberExpertAgent"]
