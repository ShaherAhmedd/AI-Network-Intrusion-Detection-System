import ipaddress
from datetime import datetime, timezone


class PreventionEngine:
    def __init__(self, mode="DRY_RUN"):

        if mode not in ("DRY_RUN", "REAL"):
            raise ValueError(
                "Unsupported prevention mode."
            )

        self.allowed_sources = {
            "192.168.56.101",
            "192.168.56.102",
        }

        self.lab_destination = "192.168.56.1"

        self.block_duration = 60

        self.mode = mode

        self.actions = []

    def process_event(self, event):
        if event.get("event_type") != "BEHAVIORAL":
            return None

        attack_type = event.get("attack_type")
        if attack_type not in ("PORT_SCAN", "SYN_FLOOD", "ICMP_FLOOD", "UDP_FLOOD"):
            return None
        # Research flood rules can never authorize REAL enforcement.
        if attack_type != "PORT_SCAN" and self.mode != "DRY_RUN":
            return None

        if event.get("classification") != "ATTACK":
            return None

        source_ip = event.get("source_ip")
        destination_ip = event.get("destination_ip")

        try:
            source_ip = str(ipaddress.ip_address(source_ip))
            destination_ip = str(ipaddress.ip_address(destination_ip))
        except ValueError:
            return None

        if source_ip not in self.allowed_sources:
            return None

        if destination_ip != self.lab_destination:
            return None

        action = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": "PREVENTION",
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "attack_type": attack_type,
            "action": "WOULD_BLOCK",
            "duration_seconds": self.block_duration,
            "mode": self.mode,
            "status": (
                "SIMULATED"
                if self.mode == "DRY_RUN"
                else "PENDING_ENFORCEMENT"
            ),
        }

        self.actions.append(action)

        return action
