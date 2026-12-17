import queue
import threading
import time
from datetime import datetime, timezone

from firewall_enforcement import FirewallEnforcer


class FirewallWorker:
    """
    Executes firewall enforcement outside packet-processing threads.

    A single worker serializes enforcement requests and rejects
    duplicate pending requests.
    """

    def __init__(self, mode="DRY_RUN", on_result=None):
        self.enforcer = FirewallEnforcer(mode=mode)

        self.on_result = on_result

        self.requests = queue.Queue(maxsize=32)

        self.pending_sources = set()
        self.pending_lock = threading.Lock()

        self.cooldown_seconds = 60
        self.cooldown_until = {}

        self.stop_event = threading.Event()
        self.thread = None

        self.started = False

    def start(self):
        if self.started:
            return

        self.stop_event.clear()

        self.thread = threading.Thread(
            target=self._run,
            name="NIDPS-Firewall-Worker",
            daemon=False,
        )

        self.started = True
        self.thread.start()

    def submit(self, event):
        if not self.started or self.stop_event.is_set():
            return False

        if not isinstance(event, dict):
            return False

        source = event.get("source_ip")
        destination = event.get("destination_ip")

        if not self.enforcer.validate_target(source, destination):
            return False

        if (
            event.get("event_type") != "PREVENTION"
            or event.get("attack_type") != "PORT_SCAN"
            or event.get("action") != "WOULD_BLOCK"
            or event.get("mode") != self.enforcer.mode
            or event.get("duration_seconds") != 60
        ):
            return False

        with self.pending_lock:
            now = time.monotonic()

            if source in self.pending_sources:
                return False

            if now < self.cooldown_until.get(source, 0):
                return False

            self.pending_sources.add(source)

            try:
                self.requests.put_nowait(dict(event))
            except queue.Full:
                self.pending_sources.discard(source)
                return False

        return True

    def _publish(self, result):
        if self.on_result is not None:
            self.on_result(result)

    def _run(self):
        while True:
            try:
                event = self.requests.get(timeout=0.2)
            except queue.Empty:
                if self.stop_event.is_set():
                    break
                continue

            source = event["source_ip"]

            try:
                result = self.enforcer.enforce(event)

                if result is not None:
                    if (
                        result.get("status") in (
                            "SIMULATED",
                            "ACTIVE_PENDING_CLEANUP",
                        )
                    ):
                        with self.pending_lock:
                            self.cooldown_until[source] = (
                                time.monotonic()
                                + self.cooldown_seconds
                            )

                    self._publish(result)

            except Exception as exc:
                self._publish({
                    "timestamp": datetime.now(
                        timezone.utc
                    ).isoformat(),
                    "event_type": "FIREWALL",
                    "source_ip": source,
                    "destination_ip": event.get("destination_ip"),
                    "attack_type": "PORT_SCAN",
                    "action": "BLOCK_FAILED",
                    "mode": self.enforcer.mode,
                    "status": "ERROR",
                    "enforced": False,
                    "error": str(exc),
                })

            finally:
                with self.pending_lock:
                    self.pending_sources.discard(source)

                self.requests.task_done()

    def wait_until_idle(self):
        self.requests.join()

    def stop(self):
        if not self.started:
            return

        self.stop_event.set()
        self.thread.join()
        self.started = False
