import json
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


_detection_model = None


def detect_network_flow(features):
    global _detection_model
    if _detection_model is None:
        project_root = Path(__file__).resolve().parent.parent
        _detection_model = IntrusionDetectionModel(
            model_path=project_root / "models" / "intrusion_detection_hgb.joblib",
            schema_path=project_root / "models" / "feature_schema.json",
        )
    return _detection_model.predict(features)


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
    def __init__(self, inactivity_timeout=5.0):
        super().__init__()
        self.inactivity_timeout = inactivity_timeout
        self.last_seen = {}
    def add_packet(self, packet):
        """
        Add a packet and update its flow's last-seen timestamp.
        """
        flow_key = super().add_packet(packet)
        if flow_key is not None:
            self.last_seen[flow_key] = float(packet.time)
        return flow_key
    def expire_flows(self, current_time):
        """
        Analyze and remove flows inactive for the timeout period.
        """
        expired_results = []
        for flow_key in list(self.flows.keys()):
            last_packet_time = self.last_seen[flow_key]
            if current_time - last_packet_time < self.inactivity_timeout:
                continue
            packets = self.flows[flow_key]
            detection = analyze_packet_flow(packets)
            expired_results.append({
                "flow_id": str(flow_key),
                **detection,
                "expiration_reason": "INACTIVITY_TIMEOUT"
            })
            del self.flows[flow_key]
            del self.last_seen[flow_key]
        return expired_results


class LiveDetectionEngine:
    def __init__(self, inactivity_timeout=5.0, check_interval=1.0):
        self.flow_manager = AutoDetectionFlowManager(
            inactivity_timeout=inactivity_timeout
        )
        self.behavioral_detector = PortScanDetector(
            port_threshold=50,
            time_window=5.0,
        )
        self.check_interval = check_interval
        self.detection_results = deque()
        self.running = False
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.worker = None
    def process_packet(self, packet):
        """
        Process incoming packets using ML flow tracking
        and behavioral port-scan detection.
        """

        with self.lock:
            flow_key = self.flow_manager.add_packet(packet)

            alert = self.behavioral_detector.process_packet(packet)

            if alert:
                self.detection_results.append({
                    "event_type": "BEHAVIORAL",
                    **alert,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                })

            return flow_key

    def check_expired_flows(self):
        """
        Analyze expired flows and store their detection results.
        """
        with self.lock:
            results = self.flow_manager.expire_flows(
                current_time=time.time()
            )
            self.detection_results.extend(results)
        return results
    def _expiration_loop(self):
        """
        Periodically check for expired network flows.
        """
        while not self.stop_event.wait(self.check_interval):
            self.check_expired_flows()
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
        """
        Convert detection results into dashboard events
        and append them to the JSON file.
        """
        if not detection_results:
            return 0
        # Load previously saved events
        if self.file_path.exists():
            with open(self.file_path, "r", encoding="utf-8") as file:
                existing_events = json.load(file)
        else:
            existing_events = []
        if not isinstance(existing_events, list):
            raise ValueError("Detection log must contain a JSON list.")
        # Convert new detection results
        new_events = [
            detection_to_event(result)
            for result in detection_results
        ]
        existing_events.extend(new_events)
        # Write safely using a temporary file
        temporary_file = self.file_path.with_suffix(".tmp")
        with open(temporary_file, "w", encoding="utf-8") as file:
            json.dump(existing_events, file, indent=4)
        temporary_file.replace(self.file_path)
        return len(new_events)
    def load_events(self):
        """Read all saved detection events."""
        if not self.file_path.exists():
            return []
        with open(self.file_path, "r", encoding="utf-8") as file:
            return json.load(file)


class LoggedDetectionEngine(LiveDetectionEngine):
    def __init__(
        self,
        log_path,
        inactivity_timeout=5.0,
        check_interval=1.0
    ):
        super().__init__(
            inactivity_timeout=inactivity_timeout,
            check_interval=check_interval
        )
        self.logger = DetectionEventLogger(log_path)
    def flush_detections(self):
        """
        Transfer pending detection results to the JSON log.
        """
        with self.lock:
            pending = list(self.detection_results)
            if not pending:
                return 0
            # Clear the queue only after a successful save.
            saved_count = self.logger.save_results(pending)
            for _ in range(saved_count):
                self.detection_results.popleft()
            return saved_count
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
        super().stop()
        self.flush_detections()
