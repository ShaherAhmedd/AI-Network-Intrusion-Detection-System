import ipaddress
import subprocess
from datetime import datetime, timezone
from pathlib import Path


class FirewallEnforcer:

    LAB_SOURCE = "192.168.56.101"
    LAB_DESTINATION = "192.168.56.1"
    LAB_INTERFACE = "Ethernet 2"
    LAB_PORT = 8765

    RULE_NAME = "NIDPS-LAB-BLOCK-19216856101"

    def __init__(self, mode="DRY_RUN", block_duration=60):

        if mode not in ("DRY_RUN", "REAL"):
            raise ValueError("Unsupported firewall enforcement mode.")

        if (
            not isinstance(block_duration, int)
            or isinstance(block_duration, bool)
            or block_duration != 60
        ):
            raise ValueError(
                "Lab enforcement currently supports exactly 60 seconds."
            )

        self.mode = mode
        self.block_duration = block_duration

        project_root = Path(__file__).resolve().parent.parent

        self.script_path = (
            project_root / "scripts" / "enforce_lab_block.ps1"
        )

    def validate_target(self, source_ip, destination_ip):

        try:
            source = str(ipaddress.ip_address(source_ip))
            destination = str(ipaddress.ip_address(destination_ip))
        except (ValueError, TypeError):
            return False

        return (
            source == self.LAB_SOURCE
            and destination == self.LAB_DESTINATION
        )

    def enforce(self, prevention_event):

        if not isinstance(prevention_event, dict):
            return None

        if prevention_event.get("event_type") != "PREVENTION":
            return None

        if prevention_event.get("attack_type") != "PORT_SCAN":
            return None

        if prevention_event.get("action") != "WOULD_BLOCK":
            return None

        if prevention_event.get("mode") != self.mode:
            return None

        if prevention_event.get("duration_seconds") != 60:
            return None

        source_ip = prevention_event.get("source_ip")
        destination_ip = prevention_event.get("destination_ip")

        if not self.validate_target(source_ip, destination_ip):
            return None

        result = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": "FIREWALL",
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "attack_type": "PORT_SCAN",
            "rule_name": self.RULE_NAME,
            "interface": self.LAB_INTERFACE,
            "destination_port": self.LAB_PORT,
            "duration_seconds": self.block_duration,
            "mode": self.mode,
            "enforced": False,
        }

        if self.mode == "DRY_RUN":
            result.update({
                "action": "WOULD_BLOCK",
                "status": "SIMULATED",
            })
            return result

        if not self.script_path.is_file():
            result.update({
                "action": "BLOCK_FAILED",
                "status": "ERROR",
                "error": "Enforcement script not found.",
            })
            return result

        try:
            completed = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(self.script_path),
                ],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )

            if completed.returncode != 0:
                result.update({
                    "action": "BLOCK_FAILED",
                    "status": "ERROR",
                    "error": (
                        completed.stderr.strip()
                        or completed.stdout.strip()
                        or f"PowerShell exit code {completed.returncode}"
                    ),
                })
                return result

            result.update({
                "action": "BLOCK",
                "status": "ACTIVE_PENDING_CLEANUP",
                "enforced": True,
                "details": completed.stdout.strip(),
            })

            return result

        except subprocess.TimeoutExpired:
            result.update({
                "action": "BLOCK_STATUS_UNKNOWN",
                "status": "VERIFY_REQUIRED",
                "error": (
                    "Enforcement timed out; rule and cleanup "
                    "task must be checked."
                ),
            })
            return result

        except OSError as exc:
            result.update({
                "action": "BLOCK_FAILED",
                "status": "ERROR",
                "error": str(exc),
            })
            return result
