from termination_policy import TerminationPolicy

def super_add_packet_compat(manager, packet):
    key = NetworkFlowManager.add_packet(manager, packet)
    if key is not None:
        manager.last_seen[key] = float(packet.time)
    return key

import json
import os
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from feature_extraction import (
    BinaryFlagCompatibilityTracker,
    TCPFlagStats,
    packet_to_tracker_input_v2,
)
from inference import IntrusionDetectionModel
from behavioral_detection import PortScanDetector
from prevention import PreventionEngine
from firewall_worker import FirewallWorker


_detection_model = None


def _detect_network_flow_hgb(features):
    global _detection_model
    if _detection_model is None:
        project_root = Path(__file__).resolve().parent.parent
        _detection_model = IntrusionDetectionModel(
            model_path=project_root / "models" / "intrusion_detection_hgb.joblib",
            schema_path=project_root / "models" / "feature_schema.json",
        )
    return _detection_model.predict(features)



# STEP 194: Opt-in Deep Learning inference.
# HGB remains the default production model.
_mlp_detection_model = None
_mlp_model_lock = threading.Lock()


def detect_network_flow(features):
    global _mlp_detection_model

    selected = os.environ.get(
        "NIDS_MODEL", "HGB"
    ).strip().upper()

    if selected == "HGB":
        return _detect_network_flow_hgb(features)

    if selected != "MLP":
        raise ValueError(
            f"Unsupported NIDS_MODEL: {selected}"
        )

    if _mlp_detection_model is None:
        with _mlp_model_lock:
            if _mlp_detection_model is None:
                from mlp_inference import MLPInferenceAdapter
                _mlp_detection_model = MLPInferenceAdapter(
                    threshold=0.5
                )

    result = _mlp_detection_model.predict_raw(features)[0]

    # Match the existing detection result contract.
    return {
        "prediction": int(result["prediction"]),
        "classification": result["label"],
        "attack_probability": float(
            result["attack_probability"]
        ),
        "model": "MLP",
    }


def analyze_packet_flow(packets):
    """
    Analyze a collection of packets belonging to one network flow.
    Returns a structured AI detection result.
    """
    if not packets:
        raise ValueError("Cannot analyze an empty packet list.")
    tracker = BinaryFlagCompatibilityTracker()
    flag_symbols = {
        "FIN": "F", "SYN": "S", "RST": "R",
        "PSH": "P", "ACK": "A", "URG": "U",
        "ECE": "E", "CWE": "C"
    }
    supported_flags = set(TCPFlagStats.FLAG_FEATURE_MAP)
    flow_key = None
    processed_packets = 0
    for pkt in packets:
        data = packet_to_tracker_input_v2(pkt)
        if data is None:
            continue
        current_key = (
            data["src_ip"],
            data["src_port"],
            data["dst_ip"],
            data["dst_port"],
            data["protocol"]
        )
        reverse_key = (
            data["dst_ip"],
            data["dst_port"],
            data["src_ip"],
            data["src_port"],
            data["protocol"]
        )
        if flow_key is None:
            flow_key = current_key
        if current_key == flow_key:
            direction = "Forward"
        elif reverse_key == flow_key:
            direction = "Backward"
        else:
            raise ValueError(
                "Packets belong to different network flows."
            )
        flag_string = data["tcp_flags"] or ""
        tcp_flags = {
            flag: symbol in flag_string
            for flag, symbol in flag_symbols.items()
            if flag in supported_flags
        }
        tracker.update(
            direction=direction,
            packet_length=data["packet_length"],
            timestamp=data["timestamp"],
            protocol=data["protocol"],
            tcp_flags=tcp_flags,
            header_length=data["header_length"],
            tcp_payload_length=data["tcp_payload_length"],
            tcp_window_size=data["tcp_window_size"]
        )
        processed_packets += 1
    if processed_packets == 0:
        raise ValueError("No supported TCP/UDP packets found.")
    # Extract the complete 63-feature vector
    flow_features = tracker.get_features()
    # Run the trained AI model
    detection = detect_network_flow(flow_features)
    if detection["prediction"] == 1:
        diagnostic_path = (
            Path(__file__).resolve().parent.parent
            / "outputs"
            / "attack_diagnostics.json"
        )
        diagnostic_record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "classification": detection["classification"],
            "attack_probability": float(
                detection["attack_probability"]
            ),
            "model": detection["model"],
            "feature_count": len(flow_features),
            "features": {
                name: float(value)
                for name, value in flow_features.items()
            }
        }
        diagnostic_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )
        if diagnostic_path.exists():
            existing_diagnostics = json.loads(
                diagnostic_path.read_text(encoding="utf-8")
            )
        else:
            existing_diagnostics = []
        existing_diagnostics.append(diagnostic_record)
        temporary_path = diagnostic_path.with_suffix(".tmp")
        temporary_path.write_text(
            json.dumps(existing_diagnostics, indent=2),
            encoding="utf-8"
        )
        temporary_path.replace(diagnostic_path)
    # Add flow metadata
    detection["flow_key"] = flow_key
    detection["packets_processed"] = processed_packets
    return detection


def detection_to_event(result):
    if result.get("event_type") in ("PREVENTION", "FIREWALL"):
        return dict(result)

    if result.get("event_type") == "BEHAVIORAL":
        return {
            "timestamp": result["timestamp"],
            "event_type": "BEHAVIORAL",
            "attack_type": result["attack_type"],
            "source_ip": result["source_ip"],
            "destination_ip": result["destination_ip"],
            "unique_ports": result["unique_ports"],
            "time_window": result["time_window"],
            "classification": "ATTACK",
            "detection_method": "BEHAVIORAL",
        }
    """
    Convert an AI detection result into a JSON-ready event.
    """
    flow_key = result["flow_key"]
    src_ip, src_port, dst_ip, dst_port, protocol = flow_key
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": src_ip,
        "source_port": int(src_port),
        "destination_ip": dst_ip,
        "destination_port": int(dst_port),
        "protocol": "TCP" if protocol == 6 else "UDP",
        "classification": result["classification"],
        "prediction": int(result["prediction"]),
        "attack_probability": round(
            float(result["attack_probability"]), 6
        ),
        "packets_processed": int(result["packets_processed"]),
        "model": result["model"],
        "expiration_reason": result["expiration_reason"]
    }


class NetworkFlowManager:
    def __init__(self):
        self.flows = defaultdict(list)
    def get_flow_key(self, packet_data):
        """
        Create a bidirectional flow identifier.
        Forward and backward packets share the same key.
        """
        source = (
            packet_data["src_ip"],
            packet_data["src_port"]
        )
        destination = (
            packet_data["dst_ip"],
            packet_data["dst_port"]
        )
        endpoints = tuple(sorted([source, destination]))
        return (
            packet_data["protocol"],
            endpoints
        )
    def add_packet(self, packet):
        """
        Add a TCP/UDP packet to its corresponding flow.
        """
        packet_data = packet_to_tracker_input_v2(packet)
        if packet_data is None:
            return None
        flow_key = self.get_flow_key(packet_data)
        self.flows[flow_key].append(packet)
        return flow_key
    def analyze_flows(self):
        """
        Run AI detection on all currently stored flows.
        """
        results = []
        for flow_key, packets in self.flows.items():
            detection = analyze_packet_flow(packets)
            results.append({
                "flow_id": str(flow_key),
                **detection
            })
        return results
    def get_flow_count(self):
        return len(self.flows)
    def clear_flows(self):
        self.flows.clear()


class AutoDetectionFlowManager(NetworkFlowManager):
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
    def expire_flows(self, current_time):
        """
        Legacy synchronous expiration API.

        The engine uses detach_expired_flows() instead so inference
        can run without holding the packet-ingestion lock.
        """
        expired = self.detach_expired_flows(current_time)
        results = []
        for flow_key, packets, expiration_reason in expired:
            detection = analyze_packet_flow(packets)
            results.append({
                "flow_id": str(flow_key),
                **detection,
                "expiration_reason": "INACTIVITY_TIMEOUT"
            })
        return results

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

    def _detach_one(self, key, reason):
        packets = self.flows.pop(key, None)
        if packets is None:
            return
        self.last_seen.pop(key, None)
        self.termination_policy.remove(key)
        self.ready_flows.append((key, packets, reason))


class CandidateFlowManagerV2(AutoDetectionFlowManager):

    def __init__(self, inactivity_timeout=5.0):
        super().__init__(
            inactivity_timeout=inactivity_timeout,
            termination_aware=False
        )
        self.initial_syn = {}

    def _detach_one(self, key, reason):
        super()._detach_one(key, reason)
        self.initial_syn.pop(key, None)

    def add_packet(self, packet):
        from feature_extraction import packet_to_tracker_input_v2
        data = packet_to_tracker_input_v2(packet)

        if data is None:
            return None

        key = self.get_flow_key(data)
        timestamp = float(packet.time)

        if key in self.flows:
            last = self.last_seen.get(key)

            if (
                last is not None
                and timestamp - last >= self.inactivity_timeout
            ):
                self._detach_one(
                    key,
                    "INACTIVITY_TIMEOUT_BEFORE_APPEND"
                )

        from scapy.layers.inet import TCP
        if TCP in packet:
            tcp = packet[TCP]
            flags = int(tcp.flags)

            is_initial_syn = (
                bool(flags & 0x02)
                and not bool(flags & 0x10)
            )

            if is_initial_syn:
                sender = (
                    data["src_ip"],
                    data["src_port"]
                )

                signature = (
                    sender,
                    int(tcp.seq)
                )

                previous = self.initial_syn.get(key)

                if key in self.flows:
                    if previous is None:
                        self._detach_one(
                            key,
                            "INITIAL_SYN_AFTER_MIDSTREAM"
                        )
                    elif signature != previous:
                        self._detach_one(
                            key,
                            "NEW_TCP_SYN_SEQUENCE"
                        )

                self.initial_syn.setdefault(
                    key,
                    signature
                )

        self.flows[key].append(packet)

        self.last_seen[key] = max(
            self.last_seen.get(key, timestamp),
            timestamp
        )

        return key



class LiveDetectionEngine:
    def __init__(
        self,
        inactivity_timeout=5.0,
        check_interval=1.0,
        termination_aware=False,
        fin_grace=0.1,
        lifecycle_v2=False
    ):
        if lifecycle_v2 and termination_aware:
            raise ValueError(
                "lifecycle_v2=True cannot currently be combined "
                "with termination_aware=True. Choose one policy."
            )

        if lifecycle_v2:
            self.flow_manager = CandidateFlowManagerV2(
                inactivity_timeout=inactivity_timeout
            )
        else:
            self.flow_manager = AutoDetectionFlowManager(
                inactivity_timeout=inactivity_timeout,
                termination_aware=termination_aware,
                fin_grace=fin_grace
            )
        self.behavioral_detector = PortScanDetector(
            port_threshold=50,
            time_window=5.0
        )
        self.prevention_engine = PreventionEngine()
        self.check_interval = check_interval
        self.detection_results = deque()
        self.running = False
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.worker = None
        self._expiration_analysis_lock = threading.Lock()
        self._pending_expired_flows = deque()
    def process_packet(self, packet):
        """
        Process incoming packets using ML flow tracking
        and behavioral port-scan detection.
        """

        with self.lock:
            flow_key = self.flow_manager.add_packet(packet)

            alert = self.behavioral_detector.process_packet(packet)

            if alert:
                behavioral_event = {
                    "event_type": "BEHAVIORAL",
                    **alert,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }

                self.detection_results.append(behavioral_event)

                prevention_event = self.prevention_engine.process_event(
                    {
                        **behavioral_event,
                        "classification": "ATTACK",
                    }
                )

                if prevention_event:
                    self.detection_results.append(prevention_event)

                    firewall_worker = getattr(
                        self, "firewall_worker", None
                    )

                    if firewall_worker is not None:
                        firewall_worker.submit(prevention_event)

            return flow_key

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
    def _expiration_loop(self):
        """
        Periodically check for expired network flows.
        """
        while not self.stop_event.wait(self.check_interval):
            try:
                self.check_expired_flows()
            except Exception:
                import logging
                logging.getLogger(__name__).exception(
                    "Flow expiration failed; retrying on next interval."
                )
    def start(self):
        """
        Start automatic flow expiration.
        """
        if self.running:
            return
        self.stop_event.clear()
        self.running = True
        self.worker = threading.Thread(
            target=self._expiration_loop,
            daemon=True
        )
        self.worker.start()
    def stop(self):
        """
        Stop the background expiration worker.
        """
        if not self.running:
            return
        self.stop_event.set()
        self.worker.join()
        self.running = False
    def get_results(self):
        """
        Retrieve and clear pending detection results.
        """
        with self.lock:
            results = list(self.detection_results)
            self.detection_results.clear()
        return results
    def get_active_flow_count(self):
        """
        Return the number of currently active flows.
        """
        with self.lock:
            return self.flow_manager.get_flow_count()


class DetectionEventLogger:
    def __init__(self, file_path):
        self.file_path = Path(file_path)
        self.file_path.parent.mkdir(parents=True, exist_ok=True)
    def save_results(self, detection_results):
        """Save JSON arrays or append-only JSONL events."""
        if not detection_results:
            return 0

        if self.file_path.suffix.lower() == ".jsonl":
            events = [
                detection_to_event(result)
                for result in detection_results
            ]

            payload = "".join(
                json.dumps(event, separators=(",", ":")) + "\n"
                for event in events
            )

            with self.file_path.open("a", encoding="utf-8") as file:
                file.write(payload)

            return len(events)

        if self.file_path.exists():
            with self.file_path.open("r", encoding="utf-8") as file:
                existing_events = json.load(file)
        else:
            existing_events = []

        if not isinstance(existing_events, list):
            raise ValueError("Detection log must contain a JSON list.")

        new_events = [
            detection_to_event(result)
            for result in detection_results
        ]

        existing_events.extend(new_events)

        temporary_file = self.file_path.with_suffix(".tmp")

        with temporary_file.open("w", encoding="utf-8") as file:
            json.dump(existing_events, file, indent=4)

        temporary_file.replace(self.file_path)
        return len(new_events)
    def load_events(self):
        """Load events from JSON or JSONL files."""
        if not self.file_path.exists():
            return []

        if self.file_path.suffix.lower() == ".jsonl":
            with self.file_path.open("r", encoding="utf-8") as file:
                return [
                    json.loads(line)
                    for line in file
                    if line.strip()
                ]

        with self.file_path.open("r", encoding="utf-8") as file:
            return json.load(file)


class LoggedDetectionEngine(LiveDetectionEngine):
    def __init__(
        self,
        log_path,
        inactivity_timeout=5.0,
        check_interval=1.0,
        termination_aware=False,
        fin_grace=0.1,
        prevention_mode="DRY_RUN",
    ):
        if prevention_mode not in ("DRY_RUN", "REAL"):
            raise ValueError("Unsupported prevention mode.")

        super().__init__(
            inactivity_timeout=inactivity_timeout,
            check_interval=check_interval,
            termination_aware=termination_aware,
            fin_grace=fin_grace
        )

        self.prevention_engine = PreventionEngine(
            mode=prevention_mode
        )

        self.logger = DetectionEventLogger(log_path)
        self._flush_lock = threading.Lock()

        self.firewall_worker = FirewallWorker(
            mode=prevention_mode,
            on_result=self._on_firewall_result,
        )

    def _on_firewall_result(self, event):
        with self.lock:
            self.detection_results.append(event)

    def start(self):
        self.firewall_worker.start()

        try:
            super().start()
        except Exception:
            self.firewall_worker.stop()
            raise
    def flush_detections(self):
        """
        Persist pending events without holding the packet-ingestion lock.

        Serialize flushes separately to prevent concurrent writes.
        On a raised write error, restore the pending queue.
        """
        with self._flush_lock:
            with self.lock:
                pending = list(self.detection_results)
                if not pending:
                    return 0
                self.detection_results.clear()

            try:
                saved_count = self.logger.save_results(pending)

                if saved_count != len(pending):
                    raise RuntimeError(
                        "Logger reported a partial save: "
                        f"{saved_count}/{len(pending)}"
                    )

                return saved_count

            except Exception:
                with self.lock:
                    self.detection_results.extendleft(
                        reversed(pending)
                    )
                raise
    def _expiration_loop(self):
        """
        Automatically detect expired flows and save their results.
        """
        while not self.stop_event.wait(self.check_interval):
            self.check_expired_flows()
            self.flush_detections()
    def stop(self):
        """
        Stop the worker and save any remaining queued results.
        """
        self.firewall_worker.stop()
        super().stop()
        self.flush_detections()
