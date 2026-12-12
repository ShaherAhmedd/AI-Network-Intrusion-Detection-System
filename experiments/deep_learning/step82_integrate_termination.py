from pathlib import Path
from datetime import datetime
import ast
import importlib
import json
import shutil
import sys
import time
import traceback

ROOT = Path.cwd()
SOURCE = ROOT / "src/live_detection.py"
REPORT = ROOT / "experiments/deep_learning/step82_integration.json"
BACKUP = ROOT / "src" / (
    "live_detection_step82_backup_"
    + datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    + ".py"
)

sys.path.insert(0, str(ROOT / "src"))

METHODS = {
("AutoDetectionFlowManager", "__init__"): '''
    def __init__(
        self,
        inactivity_timeout=5.0,
        termination_aware=False,
        fin_grace=0.1
    ):
        super().__init__()
        self.inactivity_timeout = inactivity_timeout
        self.last_seen = {}
        self.termination_aware = termination_aware
        self.termination_policy = TerminationPolicy(
            enabled=termination_aware,
            inactivity_timeout=inactivity_timeout,
            fin_grace=fin_grace
        )
        self.ready_flows = deque()
''',

("AutoDetectionFlowManager", "add_packet"): '''
    def add_packet(self, packet):
        """
        Check the old flow deadline before accepting this packet.

        Caller holds engine.lock. Never perform inference here.
        """
        if not self.termination_aware:
            return super_add_packet_compat(self, packet)

        from scapy.layers.inet import TCP

        data = packet_to_tracker_input_v2(packet)
        if data is None:
            return None

        key = self.get_flow_key(data)
        timestamp = float(packet.time)

        # A late packet must not extend an expired flow.
        if key in self.flows:
            reason = self.termination_policy.expiration_reason(
                key, timestamp
            )
            if reason:
                self._detach_one(key, reason)

        # Use the parent implementation to append the packet.
        key = NetworkFlowManager.add_packet(self, packet)
        if key is None:
            return None

        self.last_seen[key] = max(
            self.last_seen.get(key, timestamp),
            timestamp
        )

        flags = 0
        if packet.haslayer(TCP):
            flags = int(packet[TCP].flags)

        sender = (data["src_ip"], data["src_port"])

        self.termination_policy.observe(
            key, sender, flags, timestamp
        )

        # RST completes the current flow immediately, but
        # its inference remains deferred to check_expired_flows.
        if flags & 0x04:
            self._detach_one(key, "TCP_RST")

        return key
''',

("AutoDetectionFlowManager", "detach_expired_flows"): '''
    def detach_expired_flows(self, current_time):
        """
        Return (flow_key, packets, expiration_reason) records.
        Caller holds engine.lock.
        """
        if self.termination_aware:
            for key in list(self.flows):
                reason = self.termination_policy.expiration_reason(
                    key, current_time
                )
                if reason:
                    self._detach_one(key, reason)
        else:
            for key in list(self.flows):
                last = self.last_seen.get(key)
                if last is None:
                    continue
                if current_time - last >= self.inactivity_timeout:
                    self._detach_one(key, "INACTIVITY_TIMEOUT")

        ready = list(self.ready_flows)
        self.ready_flows.clear()
        return ready
''',

("LiveDetectionEngine", "__init__"): '''
    def __init__(
        self,
        inactivity_timeout=5.0,
        check_interval=1.0,
        termination_aware=False,
        fin_grace=0.1
    ):
        self.flow_manager = AutoDetectionFlowManager(
            inactivity_timeout=inactivity_timeout,
            termination_aware=termination_aware,
            fin_grace=fin_grace
        )
        self.behavioral_detector = PortScanDetector(
            port_threshold=50,
            time_window=5.0
        )
        self.check_interval = check_interval
        self.detection_results = deque()
        self.running = False
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.worker = None
        self._expiration_analysis_lock = threading.Lock()
        self._pending_expired_flows = deque()
''',

("LiveDetectionEngine", "check_expired_flows"): '''
    def check_expired_flows(self):
        """
        Detach under the shared lock, analyze outside it.

        Failed and unprocessed records remain queued for retry.
        """
        with self._expiration_analysis_lock:
            with self.lock:
                newly_expired = self.flow_manager.detach_expired_flows(
                    current_time=time.time()
                )
                self._pending_expired_flows.extend(newly_expired)
                work = list(self._pending_expired_flows)
                self._pending_expired_flows.clear()

            results = []

            for index, (key, packets, reason) in enumerate(work):
                try:
                    detection = analyze_packet_flow(packets)
                except Exception:
                    with self.lock:
                        self._pending_expired_flows.extendleft(
                            reversed(work[index:])
                        )
                        self.detection_results.extend(results)
                    raise

                results.append({
                    "flow_id": str(key),
                    **detection,
                    "expiration_reason": reason
                })

            with self.lock:
                self.detection_results.extend(results)

            return results
''',

("LoggedDetectionEngine", "__init__"): '''
    def __init__(
        self,
        log_path,
        inactivity_timeout=5.0,
        check_interval=1.0,
        termination_aware=False,
        fin_grace=0.1
    ):
        super().__init__(
            inactivity_timeout=inactivity_timeout,
            check_interval=check_interval,
            termination_aware=termination_aware,
            fin_grace=fin_grace
        )
        self.logger = DetectionEventLogger(log_path)
        self._flush_lock = threading.Lock()
'''
}

HELPER = '''
    def _detach_one(self, key, reason):
        packets = self.flows.pop(key, None)
        if packets is None:
            return
        self.last_seen.pop(key, None)
        self.termination_policy.remove(key)
        self.ready_flows.append((key, packets, reason))
'''

# Preserve the old parent behavior in disabled mode.
COMPAT = '''
def super_add_packet_compat(manager, packet):
    key = NetworkFlowManager.add_packet(manager, packet)
    if key is not None:
        manager.last_seen[key] = float(packet.time)
    return key

'''

def patch(source):
    tree = ast.parse(source)
    lines = source.splitlines(keepends=True)
    replacements = []
    found = set()

    for cls in tree.body:
        if not isinstance(cls, ast.ClassDef):
            continue
        for node in cls.body:
            if not isinstance(node, ast.FunctionDef):
                continue
            key = (cls.name, node.name)
            if key in METHODS:
                found.add(key)
                replacements.append((
                    node.lineno,
                    node.end_lineno,
                    METHODS[key].strip("\n") + "\n"
                ))

    if found != set(METHODS):
        raise RuntimeError(
            "Unexpected source structure. Missing: "
            + str(set(METHODS) - found)
        )

    for start, end, replacement in sorted(
        replacements, reverse=True
    ):
        lines[start - 1:end] = [replacement]

    updated = "".join(lines)

    # Insert the helper as a method of AutoDetectionFlowManager.
    tree2 = ast.parse(updated)
    cls = next(
        c for c in tree2.body
        if isinstance(c, ast.ClassDef)
        and c.name == "AutoDetectionFlowManager"
    )

    lines2 = updated.splitlines(keepends=True)
    lines2.insert(
        cls.end_lineno,
        "\n" + HELPER.strip("\n") + "\n"
    )

    updated = "".join(lines2)

    updated = (
        "from termination_policy import TerminationPolicy\n"
        + COMPAT
        + updated
    )

    ast.parse(updated)
    return updated

def make_packet(flags, timestamp, reverse=False):
    from scapy.all import Ether, IP, TCP, Raw

    client = ("10.82.0.1", 38200)
    server = ("10.82.0.2", 443)

    src, dst = (
        (server, client) if reverse
        else (client, server)
    )

    pkt = (
        Ether()
        / IP(src=src[0], dst=dst[0])
        / TCP(
            sport=src[1],
            dport=dst[1],
            flags=flags,
            window=8192
        )
        / Raw(load=b"STEP82")
    )

    pkt = Ether(bytes(pkt))
    pkt.time = timestamp
    return pkt

def validate(module):
    original = module.analyze_packet_flow
    analyzed = []

    def fake_analysis(packets):
        analyzed.append(len(packets))
        return {
            "prediction": 0,
            "classification": "BENIGN",
            "attack_probability": 0.01,
            "benign_probability": 0.99,
            "model": "Step82Test",
            "packets_processed": len(packets),
            "flow_key": ("test",)
        }

    module.analyze_packet_flow = fake_analysis

    try:
        now = time.time()

        # Default behavior: RST must not cause early expiration.
        default = module.LiveDetectionEngine()
        assert not default.flow_manager.termination_aware

        default.process_packet(make_packet("RA", now))
        assert default.check_expired_flows() == []
        assert len(default.flow_manager.flows) == 1
        print("[PASS] Default mode unchanged")

        # Enabled mode: RST is detached immediately.
        rst = module.LiveDetectionEngine(
            termination_aware=True
        )
        rst.process_packet(make_packet("RA", now))
        assert len(rst.flow_manager.flows) == 0

        results = rst.check_expired_flows()
        assert len(results) == 1
        assert results[0]["expiration_reason"] == "TCP_RST"
        assert results[0]["packets_processed"] == 1
        assert rst.check_expired_flows() == []
        print("[PASS] RST completion without duplicates")

        # Both FINs + grace period; final ACK is retained.
        fin = module.LiveDetectionEngine(
            termination_aware=True,
            fin_grace=0.1
        )

        base = time.time() - 2

        fin.process_packet(make_packet("FA", base))
        fin.process_packet(
            make_packet("FA", base + 0.1, reverse=True)
        )
        fin.process_packet(make_packet("A", base + 0.15))

        results = fin.check_expired_flows()
        assert len(results) == 1
        assert results[0]["packets_processed"] == 3
        assert (
            results[0]["expiration_reason"]
            == "TCP_BOTH_FIN_GRACE"
        )
        print("[PASS] Dual-FIN grace retains final ACK")

        # Late ACK must start a separate flow.
        late = module.LiveDetectionEngine(
            termination_aware=True,
            fin_grace=0.1
        )

        base = time.time() - 2

        late.process_packet(make_packet("FA", base))
        late.process_packet(
            make_packet("FA", base + 0.1, reverse=True)
        )

        late.process_packet(make_packet("A", base + 0.35))

        results = late.check_expired_flows()
        assert len(results) == 1
        assert results[0]["packets_processed"] == 2
        assert len(late.flow_manager.flows) == 1
        assert len(next(iter(late.flow_manager.flows.values()))) == 1
        print("[PASS] Late ACK separated from completed flow")

        # Single FIN remains on the inactivity fallback.
        single = module.LiveDetectionEngine(
            termination_aware=True
        )
        single.process_packet(make_packet("FA", time.time()))
        assert single.check_expired_flows() == []
        assert len(single.flow_manager.flows) == 1
        print("[PASS] Single FIN does not expire early")

        # Failure must preserve the detached flow for retry.
        failure = module.LiveDetectionEngine(
            termination_aware=True
        )
        failure.process_packet(make_packet("RA", time.time()))

        def failing_analysis(packets):
            raise RuntimeError("Controlled inference failure")

        module.analyze_packet_flow = failing_analysis

        try:
            failure.check_expired_flows()
            raise AssertionError("Expected inference failure")
        except RuntimeError as exc:
            assert "Controlled inference failure" in str(exc)

        assert len(failure._pending_expired_flows) == 1

        module.analyze_packet_flow = fake_analysis

        recovered = failure.check_expired_flows()
        assert len(recovered) == 1
        assert recovered[0]["expiration_reason"] == "TCP_RST"
        assert failure.check_expired_flows() == []
        print("[PASS] Failed inference retained and retried")

        # Logged engine accepts the new configuration.
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as directory:
            logged = module.LoggedDetectionEngine(
                log_path=Path(directory) / "events.jsonl",
                termination_aware=True
            )
            assert logged.flow_manager.termination_aware
            assert hasattr(logged, "_flush_lock")

        print("[PASS] Logged engine compatibility")

        return {
            "default_mode_unchanged": True,
            "rst_completion": True,
            "dual_fin_grace": True,
            "late_ack_separation": True,
            "single_fin_fallback": True,
            "inference_retry": True,
            "logged_engine_compatible": True,
            "enabled_by_default": False
        }

    finally:
        module.analyze_packet_flow = original

def main():
    print("=" * 72)
    print("STEP 82 - OPTIONAL TERMINATION INTEGRATION")
    print("=" * 72)

    original = SOURCE.read_text(encoding="utf-8-sig")
    updated = patch(original)

    shutil.copy2(SOURCE, BACKUP)

    try:
        SOURCE.write_text(updated, encoding="utf-8")

        import live_detection
        importlib.invalidate_caches()
        importlib.reload(live_detection)

        results = validate(live_detection)

        REPORT.parent.mkdir(parents=True, exist_ok=True)
        REPORT.write_text(
            json.dumps({
                **results,
                "backup": str(BACKUP),
                "live_capture_configuration_changed": False,
                "trained_model_changed": False
            }, indent=2),
            encoding="utf-8"
        )

        print("\nSTEP 82 COMPLETE")
        print("Backup:", BACKUP)
        print("Report:", REPORT)
        print("Termination-aware mode remains disabled by default.")

    except Exception:
        shutil.copy2(BACKUP, SOURCE)
        print("[ROLLBACK] Original live_detection.py restored.")
        traceback.print_exc()
        raise

if __name__ == "__main__":
    main()
