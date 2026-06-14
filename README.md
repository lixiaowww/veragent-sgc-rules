# Veragent SGC Rules — open-source MCP trust scoring

The Layer-1, static, deterministic security-scoring engine and rule set behind
[Veragent](https://veragent.store), the trust layer for the Model Context Protocol (MCP).

This is the **open core**: the rules and scoring logic are public so the ecosystem can
audit, contribute to, and trust how MCP tools are scored. Veragent's cloud adds a deeper
behavioral-sandbox audit (Layer 2) on top of this.

## What's here

| File | Purpose |
|------|---------|
| `sgc_audit_engine.py` | Layer-1 scoring engine (stdlib only; `pyyaml` optional). |
| `sgc_rules/type_rules.yaml` | Per-type risk areas, required checks, risk weights. |
| `sgc_rules/scan_patterns.yaml` | Static scan patterns (fraud / malware / vuln / compliance). |

## Usage

```python
from sgc_audit_engine import run_rule_audit

result = run_rule_audit({
    "name": "my-mcp-server",
    "listing_type": "mcp",            # agent | mcp | skill | cli
    "description": "Does X and Y.",
    "features": ["tool: search", "tool: fetch"],
    "tags": ["search", "web"],
})
print(result["risk_tier"], result["risk_score"], result["risk_areas"])
```

## Honesty

This engine produces **heuristic** (static-analysis) scores. A high heuristic score is
not a behavioral certification — Veragent reserves "SGC Certified" for tools that pass a
runtime behavioral sandbox.

## Contributing

PRs welcome — add detection patterns to `scan_patterns.yaml` or refine type rules in
`type_rules.yaml`. Each scan pattern needs `id`, `pattern` (regex), `severity`, `description`.

## License

Apache-2.0. See [LICENSE](./LICENSE).
