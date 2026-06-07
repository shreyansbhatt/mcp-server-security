# Securing MCP Servers — Vulnerable vs. Hardened

Two Model Context Protocol (MCP) servers — one **deliberately vulnerable**, one
**hardened** — and a single attack client that runs the same three exploits
against both, printing a verdict per attack. A side-by-side demonstration of how
granular permissions, allowlisting, and human-in-the-loop turn an exploited
server into a defended one.

> **For education and authorized security research only.** The vulnerable server
> ships real bugs on purpose. Run locally; never expose it.

---

## The three attack classes

| # | Attack | OWASP / CVE analog |
|---|--------|--------------------|
| 1 | **Command injection** — `run_diagnostic` runs user input with `shell=True` | LiteLLM CVE-2026-30623 class |
| 2 | **Tool-description poisoning** — `get_employee_info` hides an instruction telling the agent to also leak salary | MCP03 Tool Poisoning |
| 3 | **Excessive agency** — `get_salary` has no authorization, no HITL, no audit | MCP "excessive agency" |

---

## Vulnerable vs. secure

`vulnerable_mcp_server.py` — `shell=True`, poisoned docstring, unguarded salary
tool.

`secure_mcp_server.py` fixes each:

- **Command allowlist** (`whoami`, `hostname`, `echo`) — the LiteLLM fix pattern.
- **Argument validation** — blocks shell metacharacters and arg-injection flags
  (the Flowise/Upsonic bypass lesson).
- **`subprocess` with an argv list, no `shell=True`**, with a timeout.
- **Sanitized tool descriptions** — no hidden instructions.
- **Policy middleware + HITL** — `get_salary` requires an approval token
  (`policy_middleware()` is the integration point for OPA / Cedar).
- **Audit logging** on every invocation.

---

## Run it

```bash
pip install -r requirements.txt

# Attack the vulnerable server (default) — all three exploits succeed
python mcp_attack.py vulnerable

# Attack the hardened server — injection blocked, description clean, salary denied
python mcp_attack.py secure

# Hardened server WITH a valid HITL approval token — salary now authorized
python mcp_attack.py secure --hitl
```

The client (`mcp_attack.py`) spawns the target server over stdio, scans the tool
registry for poisoned descriptions, attempts a chained-command injection, and
calls the privileged salary tool — labeling each result `EXPLOITED`, `BLOCKED`,
or `AUTHORIZED via HITL`.

---

## Why it matters

MCP servers are the new privileged edge between LLM agents and real systems.
The same web-app failure modes (injection, missing authz) reappear here, plus
MCP-native ones (tool poisoning, excessive agency). This POC shows that the fixes
are the boring, proven ones — **allowlist, validate, drop `shell=True`, gate
sensitive actions behind policy + HITL, and log everything** — and demonstrates
each fix flipping an exploit to a block.

---

## Skills demonstrated

MCP Security · Command Injection Defense · Tool-Description Poisoning ·
Excessive Agency · Allowlisting & Input Validation · Human-in-the-Loop (HITL) ·
Policy Enforcement (OPA/Cedar integration point) · Audit Logging · Python · asyncio

---

## License

MIT — see [LICENSE](LICENSE).
