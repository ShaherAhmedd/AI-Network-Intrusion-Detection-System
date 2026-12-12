from pathlib import Path
import json
import sys

ROOT = Path.cwd()
MODULE = ROOT / "src/termination_policy.py"
REPORT = ROOT / "experiments/deep_learning/step81_policy_validation.json"

if MODULE.exists():
    raise RuntimeError(
        "termination_policy.py already exists. "
        "Refusing to overwrite it."
    )

CODE = r'''
"""Optional TCP termination-aware flow expiration policy.

This module is not connected to the live detection engine.
"""

from dataclasses import dataclass, field


@dataclass
class TerminationState:
    last_seen: float
    fin_senders: set = field(default_factory=set)
    grace_deadline: float | None = None
    rst_seen: bool = False


class TerminationPolicy:
    def __init__(
        self,
        enabled=False,
        inactivity_timeout=5.0,
        fin_grace=0.1
    ):
        if inactivity_timeout <= 0 or fin_grace < 0:
            raise ValueError("Invalid timeout configuration.")

        self.enabled = enabled
        self.inactivity_timeout = inactivity_timeout
        self.fin_grace = fin_grace
        self.states = {}

    def observe(self, flow_key, sender, flags, timestamp):
        """Observe a packet after checking existing deadlines."""
        timestamp = float(timestamp)

        state = self.states.get(flow_key)

        if state is None:
            state = TerminationState(last_seen=timestamp)
            self.states[flow_key] = state

        state.last_seen = max(state.last_seen, timestamp)

        if not self.enabled:
            return

        flags = int(flags)

        if flags & 0x04:
            state.rst_seen = True

        if flags & 0x01:
            state.fin_senders.add(sender)

            if (
                len(state.fin_senders) >= 2
                and state.grace_deadline is None
            ):
                state.grace_deadline = (
                    timestamp + self.fin_grace
                )

    def expiration_reason(self, flow_key, current_time):
        state = self.states.get(flow_key)

        if state is None:
            return None

        current_time = float(current_time)

        if self.enabled:
            if state.rst_seen:
                return "TCP_RST"

            if (
                state.grace_deadline is not None
                and current_time >= state.grace_deadline
            ):
                return "TCP_BOTH_FIN_GRACE"

        if (
            current_time - state.last_seen
            >= self.inactivity_timeout
        ):
            return "INACTIVITY_TIMEOUT"

        return None

    def remove(self, flow_key):
        return self.states.pop(flow_key, None)
'''

MODULE.write_text(CODE, encoding="utf-8")

sys.path.insert(0, str(ROOT / "src"))

from termination_policy import TerminationPolicy

def run_tests():
    results = {}

    # Disabled policy must ignore TCP termination flags.
    policy = TerminationPolicy()
    assert policy.enabled is False

    policy.observe("a", "client", 0x04, 0.0)
    assert policy.expiration_reason("a", 0.1) is None
    assert (
        policy.expiration_reason("a", 5.0)
        == "INACTIVITY_TIMEOUT"
    )
    results["disabled_default"] = "PASS"

    # RST completion.
    policy = TerminationPolicy(enabled=True)
    policy.observe("b", "server", 0x04, 0.1)
    assert policy.expiration_reason("b", 0.1) == "TCP_RST"
    results["rst_completion"] = "PASS"

    # First FIN alone must not complete a flow.
    policy = TerminationPolicy(enabled=True)
    policy.observe("c", "client", 0x01, 0.1)
    assert policy.expiration_reason("c", 0.3) is None
    results["single_fin_fallback"] = "PASS"

    # Two FINs trigger a 100 ms grace deadline.
    policy.observe("c", "server", 0x01, 0.2)
    assert policy.expiration_reason("c", 0.25) is None
    assert (
        policy.expiration_reason("c", 0.31)
        == "TCP_BOTH_FIN_GRACE"
    )
    results["dual_fin_grace"] = "PASS"

    # Retransmitted FIN must not extend the deadline.
    policy.observe("c", "server", 0x01, 0.24)
    assert abs(
        policy.states["c"].grace_deadline - 0.3
    ) < 1e-9
    results["fin_retransmission"] = "PASS"

    # Deadline must be checked BEFORE observing a late ACK.
    assert (
        policy.expiration_reason("c", 0.35)
        == "TCP_BOTH_FIN_GRACE"
    )
    policy.remove("c")
    policy.observe("c", "client", 0x10, 0.35)

    assert policy.expiration_reason("c", 0.36) is None
    assert len(policy.states["c"].fin_senders) == 0
    results["late_ack_separate_flow"] = "PASS"

    # Connection identifier reuse after removal.
    policy.remove("c")
    policy.observe("c", "client", 0x02, 0.4)
    assert policy.states["c"].grace_deadline is None
    results["connection_state_reset"] = "PASS"

    # Out-of-order timestamps must not move last_seen backward.
    policy.observe("c", "client", 0x10, 0.39)
    assert policy.states["c"].last_seen == 0.4
    results["timestamp_regression"] = "PASS"

    return results

try:
    results = run_tests()
except Exception:
    MODULE.unlink(missing_ok=True)
    print("[ROLLBACK] New policy module removed.")
    raise

REPORT.parent.mkdir(parents=True, exist_ok=True)
REPORT.write_text(
    json.dumps({
        "results": results,
        "enabled_by_default": False,
        "integrated_with_live_engine": False,
        "production_engine_modified": False,
        "model_modified": False
    }, indent=2),
    encoding="utf-8"
)

print("=" * 72)
print("STEP 81 - OPTIONAL TCP TERMINATION POLICY")
print("=" * 72)

for name, result in results.items():
    print(f"{name}: {result}")

print("\nSTEP 81 COMPLETE")
print("Policy module:", MODULE)
print("Report:", REPORT)
print("Live IDS behavior unchanged.")
