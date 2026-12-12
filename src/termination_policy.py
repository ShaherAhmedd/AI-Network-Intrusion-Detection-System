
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
