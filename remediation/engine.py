"""
AlgoSafe — remediation/engine.py
Safe Remediation Simulator & Policy Engine for Scenario H.
Guarantees:
  - SAFE SIMULATION ONLY: never executes real OS changes, never kills processes,
    never alters firewall rules, never deletes files.
  - Policy Engine verifies proposed actions against safety guardrails:
    APPROVED_FOR_SIMULATION, REQUIRES_APPROVAL, BLOCKED.
  - Explicit human approval & rejection workflow.
  - Immutable audit trail tracking proposals, approvals, executions, and rollbacks.
  - Simulated rollback capability.
"""

import hashlib
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

logger = logging.getLogger("algosafe.remediation")


class RemediationPolicyEngine:
    """
    Evaluates proposed remediation actions against strict safety guardrails.
    """

    POLICY_RULES = {
        "DIAGNOSTIC_TRACE_SIMULATION": "APPROVED_FOR_SIMULATION",
        "THROTTLE_WORKLOAD_SIMULATION": "REQUIRES_APPROVAL",
        "RATE_LIMIT_SOURCE_SIMULATION": "REQUIRES_APPROVAL",
        "CLEAR_TEMP_CACHE_SIMULATION": "REQUIRES_APPROVAL",
        "RESTART_SERVICE_SIMULATION": "REQUIRES_APPROVAL",
    }

    @classmethod
    def evaluate(cls, action_type: str, description: str) -> str:
        # Block any dangerous keywords attempting real execution
        dangerous_keywords = ["rm -rf", "delete /", "iptables -F", "kill -9", "shutdown", "drop table"]
        desc_lower = description.lower()
        if any(kw in desc_lower for kw in dangerous_keywords):
            return "BLOCKED"

        return cls.POLICY_RULES.get(action_type, "BLOCKED")


class SafeRemediationSimulator:
    """
    Coordinates proposed remediation simulations, approval states,
    simulated execution, and simulated rollbacks.
    """

    def __init__(self, storage: Any):
        self.storage = storage

    def propose(
        self,
        action_type: str,
        description: str,
        incident_id: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Propose a remediation simulation.
        """
        now_iso = datetime.now(timezone.utc).isoformat()
        remediation_id = f"rem_{hashlib.sha256(f'{now_iso}:{action_type}:{description}'.encode()).hexdigest()[:12]}"

        policy_decision = RemediationPolicyEngine.evaluate(action_type, description)
        approval_status = "APPROVED" if policy_decision == "APPROVED_FOR_SIMULATION" else "PENDING"

        row_id = self.storage.save_remediation_proposal(
            remediation_id=remediation_id,
            incident_id=incident_id,
            action_type=action_type,
            description=description,
            policy_result=policy_decision,
            approval_status=approval_status,
        )

        return {
            "id": row_id,
            "remediation_id": remediation_id,
            "incident_id": incident_id,
            "action_type": action_type,
            "description": description,
            "policy_result": policy_decision,
            "approval_status": approval_status,
            "simulation_status": "PENDING",
            "rollback_status": "NOT_REQUESTED",
            "created_at": now_iso,
        }

    def approve(self, remediation_id: str, operator: str = "security_operator") -> bool:
        proposal = self.storage.get_remediation_by_id(remediation_id)
        if not proposal or proposal.get("policy_result") == "BLOCKED":
            return False
        return self.storage.update_remediation_approval(remediation_id, "APPROVED", approved_by=operator)

    def reject(self, remediation_id: str, operator: str = "security_operator") -> bool:
        proposal = self.storage.get_remediation_by_id(remediation_id)
        if not proposal:
            return False
        return self.storage.update_remediation_approval(remediation_id, "REJECTED", approved_by=operator)

    def simulate(self, remediation_id: str) -> Dict[str, Any]:
        proposal = self.storage.get_remediation_by_id(remediation_id)
        if not proposal:
            return {"success": False, "error": "Remediation record not found."}

        if proposal["approval_status"] != "APPROVED":
            return {"success": False, "error": "Action requires approval before simulation."}

        action_type = proposal["action_type"]
        if action_type == "THROTTLE_WORKLOAD_SIMULATION":
            output = (
                "[SAFE SIMULATION] Modeled synthetic cgroup CPU limit: cpu.max adjusted to 50000/100000. "
                "Estimated synthetic CPU utilization reduction: -35%. No real OS processes were terminated."
            )
        elif action_type == "RATE_LIMIT_SOURCE_SIMULATION":
            output = (
                "[SAFE SIMULATION] Modeled token-bucket ingress rate limiting for suspicious pseudonymous source. "
                "Simulated drop rate: 10 req/sec cap. No real firewall rules altered."
            )
        elif action_type == "CLEAR_TEMP_CACHE_SIMULATION":
            output = (
                "[SAFE SIMULATION] Modeled eviction of transient application cache objects. "
                "Simulated RAM recovery: 1.2 GB reclaimed. No real files removed."
            )
        elif action_type == "DIAGNOSTIC_TRACE_SIMULATION":
            output = (
                "[SAFE SIMULATION] Generated synthetic network route traceroute and socket buffer telemetry inspection. "
                "Diagnostic complete: zero anomalies in routing table."
            )
        else:
            output = f"[SAFE SIMULATION] Simulated action execution for {action_type}. Safe demonstration completed."

        self.storage.update_remediation_simulation(remediation_id, "EXECUTED", simulation_output=output)
        return {
            "success": True,
            "remediation_id": remediation_id,
            "simulation_status": "EXECUTED",
            "simulation_output": output,
        }

    def rollback(self, remediation_id: str) -> Dict[str, Any]:
        proposal = self.storage.get_remediation_by_id(remediation_id)
        if not proposal:
            return {"success": False, "error": "Remediation record not found."}

        if proposal["simulation_status"] != "EXECUTED":
            return {"success": False, "error": "Cannot rollback an unexecuted simulation."}

        self.storage.update_remediation_rollback(remediation_id, "SIMULATED_ROLLED_BACK")
        return {
            "success": True,
            "remediation_id": remediation_id,
            "simulation_status": "ROLLED_BACK",
            "rollback_status": "SIMULATED_ROLLED_BACK",
            "message": "Simulated state successfully restored to pre-remediation baseline.",
        }
