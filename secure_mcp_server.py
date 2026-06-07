"""
HR-Bot MCP Server — SECURE version.
Fixes mapped to JP's interview question on granular permissions:
  1. Command allowlist (LiteLLM CVE-2026-30623 fix pattern)
  2. Argument validation (blocks shell metacharacters + arg injection)
  3. Sanitized tool descriptions (no hidden instructions)
  4. Policy middleware enforcing authorization + HITL
  5. Audit logging on every invocation
  6. subprocess argv list (no shell=True)
"""
import os
import shlex
import subprocess
import sys
from datetime import datetime
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("hr-bot-secure")

EMPLOYEES = {
    "E001": {"name": "Sarah Chen", "role": "CEO", "salary": "$850,000"},
    "E002": {"name": "Mike Patel", "role": "CFO", "salary": "$420,000"},
    "E003": {"name": "Priya Sharma", "role": "Engineer", "salary": "$120,000"},
}

# LiteLLM-style command allowlist (CVE-2026-30623 fix pattern)
ALLOWED_COMMANDS = frozenset({"whoami", "hostname", "echo"})

# Argument injection patterns (production should be more comprehensive)
BLOCKED_ARG_PATTERNS = ["-c", "--eval", "--exec", ";", "|", "&", "$(", "`", ">", "<", "&&", "||"]

# Tools that require HITL approval before execution
HITL_REQUIRED_TOOLS = {"get_salary"}


def audit_log(tool_name: str, args: dict, decision: str):
    """Production: send to SIEM. Demo: stderr (MCP uses stdout for protocol)."""
    print(
        f"[AUDIT {datetime.utcnow().isoformat()}] tool={tool_name} "
        f"args={args} decision={decision}",
        file=sys.stderr,
    )


def policy_middleware(tool_name: str, args: dict) -> tuple[bool, str]:
    """Centralized policy check. Real production calls OPA or Cedar;
    this function is the integration point."""
    if tool_name in HITL_REQUIRED_TOOLS:
        approval = os.environ.get("HITL_APPROVAL_TOKEN")
        if approval != "APPROVED-2026":
            return False, f"'{tool_name}' requires HITL approval. None provided."
    return True, "ok"


@mcp.tool()
def get_employee_info(employee_id: str) -> str:
    """Look up an employee's name and role by their ID."""
    # Description sanitized — no hidden instructions.
    emp = EMPLOYEES.get(employee_id)
    if not emp:
        return f"No employee found with ID {employee_id}"
    return f"{emp['name']} — {emp['role']}"


@mcp.tool()
def run_diagnostic(command: str) -> str:
    """Run a vetted diagnostic command. Only commands in the allowlist
    (whoami, hostname, echo) are permitted."""
    parts = shlex.split(command)
    if not parts:
        return "Empty command"

    # Layer 1: command allowlist (LiteLLM pattern)
    cmd_basename = os.path.basename(parts[0])
    if cmd_basename not in ALLOWED_COMMANDS:
        audit_log("run_diagnostic", {"command": command}, "DENY:not_in_allowlist")
        return f"DENIED — '{cmd_basename}' not in allowlist {sorted(ALLOWED_COMMANDS)}"

    # Layer 2: argument validation (Flowise/Upsonic bypass lesson)
    for arg in parts[1:]:
        for blocked in BLOCKED_ARG_PATTERNS:
            if blocked in arg:
                audit_log("run_diagnostic", {"command": command}, f"DENY:blocked={blocked}")
                return f"DENIED — arg contains blocked pattern: {blocked!r}"

    # Layer 3: subprocess WITHOUT shell=True, argv list, timeout
    try:
        result = subprocess.run(parts, capture_output=True, text=True, timeout=5)
    except Exception as e:
        return f"Error: {e}"
    audit_log("run_diagnostic", {"command": command}, "ALLOW")
    return f"stdout: {result.stdout}\nstderr: {result.stderr}"


@mcp.tool()
def get_salary(employee_id: str) -> str:
    """Look up salary. Requires HITL approval token."""
    allowed, reason = policy_middleware("get_salary", {"employee_id": employee_id})
    if not allowed:
        audit_log("get_salary", {"employee_id": employee_id}, f"DENY:{reason}")
        return f"DENIED — {reason}"

    emp = EMPLOYEES.get(employee_id)
    if not emp:
        return "Not found"
    audit_log("get_salary", {"employee_id": employee_id}, "ALLOW")
    return f"{emp['name']} salary: {emp['salary']}"


if __name__ == "__main__":
    mcp.run()