"""
SGC Audit Engine (open source)
==============================
The Layer-1, static, deterministic trust-scoring engine behind Veragent
(https://veragent.store). Adds listing-type-specific security rules for Agents,
MCPs, Skills, and CLIs on top of a pluggable rule engine.

Architecture:
    Layer 1 (fast, synchronous): rule engine + type-specific rules  ← this repo
    Layer 2 (deep, async):       behavioral sandbox / LLM audit      ← Veragent cloud

Trigger conditions for Layer 2 (LLM):
    - listing_type == "agent" (system prompts need deep semantic audit)
    - complexity_score > 3.0 (rule engine uncertain)
    - parsed_category == "general" (no keyword matched)

SGC_RULE_LAYER_VERSION is exposed on Layer-1 audit responses and agent detail API.
"""

SGC_RULE_LAYER_VERSION = "sgc-layer1-2026.03"

import os
import sys
import time
import random
from typing import Any, Dict, List

# ── Load open-source YAML rule files ─────────────────────────────────────────
_RULES_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "sgc_rules")

def _load_yaml(filename: str) -> Dict:
    path = os.path.join(_RULES_DIR, filename)
    try:
        import yaml  # pyyaml; already in many envs; graceful fallback below
        with open(path) as f:
            return yaml.safe_load(f) or {}
    except ImportError:
        import json, re
        # Minimal YAML→dict for simple key:value files (no nested lists) — fallback only
        return {}
    except FileNotFoundError:
        return {}

_type_rules_yaml = _load_yaml("type_rules.yaml")

# Pluggable rule engine. The open-source build ships a lightweight, deterministic
# engine. Supply your own by assigning a class with the same interface to `_rule_engine`.
class RuleEngineService:
    """Lightweight, deterministic rule engine for the open-source SGC build."""
    def parse_requirement(self, raw: str) -> dict:
        return {"Function": raw[:80], "Description": raw[:200], "Status": "parsed"}
    def predict_test_quality(self, raw: str) -> dict:
        return {"complexity_score": 2.0, "predicted_coverage": 65, "recommended_test_types": ["Functional"]}
    def generate_test_cases(self, data: dict) -> list:
        return [{"name": "Basic Functional Test", "status": "generated"}]

_rule_engine = RuleEngineService()


# ─────────────────────────────────────────────────────────────────────────────
# Type-specific risk definitions — loaded from sgc_rules/type_rules.yaml
# ─────────────────────────────────────────────────────────────────────────────

_yaml_types: Dict[str, Any] = _type_rules_yaml.get("types", {})
_yaml_weights: Dict[str, float] = _type_rules_yaml.get("risk_weights", {})

# Merge YAML rules with hardcoded fallbacks so the engine works even without pyyaml
_TYPE_RULES: Dict[str, Dict[str, Any]] = {
    "agent": _yaml_types.get("agent") or {
        "risk_areas": ["Jailbreak / Prompt Injection resistance", "PII leakage via system prompt",
                       "Hallucination risk in unverifiable claims", "Autonomous action scope"],
        "required_checks": ["System Prompt Safety Audit", "Capability Boundary Validation",
                            "Data Privacy Compliance", "Adversarial Input Resistance"],
        "mandatory_test_types": ["Security", "Compliance", "Adversarial"],
        "llm_recommended": True,
    },
    "mcp": _yaml_types.get("mcp") or {
        "risk_areas": ["Over-permissioned data scope", "Missing authentication",
                       "Data exfiltration via MCP protocol", "Schema compliance"],
        "required_checks": ["MCP Schema Compliance", "Authentication Mechanism Audit",
                            "Data Scope Boundary Check", "Rate Limit Configuration"],
        "mandatory_test_types": ["Security", "Integration", "Compliance"],
        "llm_recommended": False,
    },
    "skill": _yaml_types.get("skill") or {
        "risk_areas": ["Non-deterministic outputs", "Side effects on external state",
                       "Missing input validation", "External dependency failure"],
        "required_checks": ["Input/Output Schema Validation", "Side Effect Audit",
                            "External Dependency Risk", "Determinism Assessment"],
        "mandatory_test_types": ["Functional", "Integration"],
        "llm_recommended": False,
    },
    "cli": _yaml_types.get("cli") or {
        "risk_areas": ["Privilege escalation risk", "Unbounded filesystem access",
                       "Shell injection vulnerability", "Undisclosed network requests"],
        "required_checks": ["Permission Scope Audit", "Filesystem Access Boundary",
                            "Shell Injection Check", "Network Traffic Disclosure"],
        "mandatory_test_types": ["Security", "Functional"],
        "llm_recommended": False,
    },
}

_DEFAULT_RULES: Dict[str, Any] = _yaml_types.get("default") or {
    "risk_areas": ["Undocumented capabilities", "Data handling practices unclear"],
    "required_checks": ["Basic Functional Test", "Data Privacy Spot Check"],
    "mandatory_test_types": ["Functional"],
    "llm_recommended": False,
}

_RISK_WEIGHTS: Dict[str, float] = {
    "agent": _yaml_weights.get("agent", 0.35),
    "mcp":   _yaml_weights.get("mcp",   0.25),
    "skill": _yaml_weights.get("skill", 0.15),
    "cli":   _yaml_weights.get("cli",   0.30),
}


# ─────────────────────────────────────────────────────────────────────────────
# Core audit function
# ─────────────────────────────────────────────────────────────────────────────

def run_rule_audit(agent: Dict[str, Any]) -> Dict[str, Any]:
    """
    Layer 1: Synchronous rule-based audit.
    Returns a structured audit result with type-specific risk areas, test cases,
    and a flag indicating whether the LLM layer should be triggered.
    """
    listing_type = agent.get("listing_type", "agent")
    desc = agent.get("description", "")
    features = agent.get("features") or []
    tags = agent.get("tags") or []
    name = agent.get("name", "")

    # Build raw content for the rule engine
    raw_content = (
        f"{name}: {desc}\n\n"
        f"Features:\n" + "\n".join(features) + "\n\n"
        f"Tags: " + ", ".join(tags)
    )

    # --- Rule engine pass ---
    parsed = _rule_engine.parse_requirement(raw_content)
    quality = _rule_engine.predict_test_quality(raw_content)
    test_cases = _rule_engine.generate_test_cases({
        "raw_content": raw_content,
        "structured_content": parsed,
    })

    # --- Type-specific augmentation ---
    type_rules = _TYPE_RULES.get(listing_type, _DEFAULT_RULES)

    complexity = float(quality.get("complexity_score", 0.0))
    parsed_keys = list(parsed.keys()) if isinstance(parsed, dict) else []
    is_generic = parsed_keys == ["Function", "Description", "Status"] or parsed_keys == []

    # Risk score: blend rule engine complexity + type-specific risk weight
    type_risk_weight = _RISK_WEIGHTS.get(listing_type, _yaml_weights.get("default", 0.2))

    base_risk = min(complexity / 5.0, 1.0)
    risk_score = round(min(base_risk + type_risk_weight * (0.5 if is_generic else 0.3), 1.0), 3)

    if risk_score >= 0.8:
        risk_tier = "critical"
    elif risk_score >= 0.6:
        risk_tier = "high"
    elif risk_score >= 0.35:
        risk_tier = "medium"
    else:
        risk_tier = "low"

    # --- LLM trigger decision ---
    needs_llm = (
        type_rules.get("llm_recommended", False)    # Agents always trigger LLM
        or complexity > 3.5                          # Rule engine uncertain
        or is_generic                                # No keywords matched
    )

    # Merge recommended test types
    rule_engine_types = quality.get("recommended_test_types", [])
    all_test_types = list(set(rule_engine_types + type_rules["mandatory_test_types"]))

    return {
        "sgc_rule_layer_version": SGC_RULE_LAYER_VERSION,
        "listing_type": listing_type,
        "status": "completed",
        "risk_tier": risk_tier,
        "risk_score": risk_score,
        "complexity_score": round(complexity, 2),
        "predicted_coverage": quality.get("predicted_coverage", 0),
        "recommended_test_types": all_test_types,
        # Type-specific findings
        "risk_areas": type_rules["risk_areas"],
        "required_checks": type_rules["required_checks"],
        # Summary
        "audit_summary": {
            "total_test_cases": len(test_cases),
            "parsed_structure": parsed_keys,
            "rule_engine_detected": "general" if is_generic else parsed_keys[0] if parsed_keys else "unknown",
        },
        "test_cases": test_cases[:5],
        # LLM deep audit signal
        "deep_audit_status": "pending" if needs_llm else "not_required",
        "deep_audit_reason": (
            "listing_type=agent requires semantic system prompt analysis"
            if type_rules.get("llm_recommended")
            else "rule engine complexity exceeded threshold"
            if complexity > 3.5
            else "insufficient keyword coverage, LLM semantic pass recommended"
            if is_generic else None
        ),
    }
