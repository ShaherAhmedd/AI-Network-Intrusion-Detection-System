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
from behavioral_extensions import FloodDetector  # NIDPS_MULTITHREAT_SUBMISSION_V1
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
        "NIDS_MODEL", "MLP"
    ).strip().upper()

    if selected == "HGB":
        return _detect_network_flow_hgb(features)

    if selected == "CICIOT2023_MLP":
        raise ValueError("CICIoT2023 MLP requires raw packets; use analyze_packet_flow")

    if selected != "MLP":
        raise ValueError(
            f"Unsupported NIDS_MODEL: {selected}"
        )

    if _mlp_detection_model is None:
        with _mlp_model_lock:
            if _mlp_detection_model is None:
                from mlp_inference import MLPInferenceAdapter
                _mlp_detection_model = MLPInferenceAdapter(
                    threshold=0.3630615472793579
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




# CICIOT_WINDOW_PACKET_TRACE_V1: bounded metadata-only research tracing.
_ciciot_trace_count = 0

def _record_ciciot_window_packet_trace(packets):
    """Log only packet headers/lengths; never log contents or secrets."""
    global _ciciot_trace_count
    if _ciciot_trace_count >= 100:
        return
    try:
        from scapy.layers.inet import IP, TCP, UDP
        from scapy.packet import Raw
        import os
        import json

        rows = []
        for index, pkt in enumerate(packets, 1):
            if IP not in pkt:
                rows.append({"index": index, "ip": False})
                continue
            ip = pkt[IP]
            tcp = pkt[TCP] if TCP in pkt else None
            udp = pkt[UDP] if UDP in pkt else None
            transport = tcp if tcp is not None else udp
            payload_length = (
                len(bytes(transport.payload))
                if transport is not None else 0
            )
            src_port = int(transport.sport) if transport is not None else None
            dst_port = int(transport.dport) if transport is not None else None
            rows.append({
                "index": index,
                "timestamp": float(pkt.time),
                "src_ip": str(ip.src),
                "dst_ip": str(ip.dst),
                "ip_protocol": int(ip.proto),
                "src_port": src_port,
                "dst_port": dst_port,
                "tcp_flags": str(tcp.flags) if tcp is not None else None,
                "ip_total_length": int(ip.len) if ip.len is not None else None,
                "captured_frame_length": len(bytes(pkt)),
                "transport_payload_bytes": payload_length,
                "lab_http_port": (src_port == 8765 or dst_port == 8765),
            })

        path = (Path(__file__).resolve().parent.parent / 'outputs'
                / 'ciciot_live_diagnostics'
                / ('packet_windows_' + str(os.getpid()) + '.jsonl'))
        path.parent.mkdir(parents=True, exist_ok=True)
        record = {
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'window_number': _ciciot_trace_count + 1,
            'packets': rows,
            'lab_http_packet_count': sum(r.get('lab_http_port', False) for r in rows),
            'application_payload_packet_count': sum(
                r.get('transport_payload_bytes', 0) > 0 for r in rows
            ),
        }
        with path.open('a', encoding='utf-8') as output:
            output.write(json.dumps(record) + chr(10))
        _ciciot_trace_count += 1
    except Exception as exc:
        print('CICIoT window trace warning:', exc)

_ciciot_detection_model = None
_ciciot_diagnostic_count = 0
_ciciot_model_lock = threading.Lock()


def _detect_ciciot2023_packets(packets, previous_packet_timestamp=None):
    """Experimental real PyTorch inference from provisional packet features."""
    global _ciciot_detection_model
    from ciciot2023_live_features import extract_ciciot2023_live_features
    import pandas as pd

    _record_ciciot_window_packet_trace(packets)
    features = extract_ciciot2023_live_features(
        packets, previous_packet_timestamp=previous_packet_timestamp
    )
    if _ciciot_detection_model is None:
        with _ciciot_model_lock:
            if _ciciot_detection_model is None:
                from ciciot2023_inference import CICIoT2023Inference
                _ciciot_detection_model = CICIoT2023Inference()

    expected = _ciciot_detection_model.feature_columns
    if set(features) != set(expected):
        raise ValueError("CICIoT2023 feature schema does not match checkpoint")
    prediction = _ciciot_detection_model.predict(
        pd.DataFrame([features], columns=expected)
    ).iloc[0]

    # CICIOT_LIVE_DIAGNOSTICS_V1
    # Record bounded experimental features without affecting inference.
    try:
        import math
        import os
        import json

        diagnostic_dir = (
            Path(__file__).resolve().parent.parent
            / "outputs"
            / "ciciot_live_diagnostics"
        )
        diagnostic_dir.mkdir(parents=True, exist_ok=True)

        diagnostic_file = diagnostic_dir / (
            f"live_features_{os.getpid()}.jsonl"
        )

        global _ciciot_diagnostic_count

        if _ciciot_diagnostic_count < 100:
            scaler = _ciciot_detection_model.scaler

            deviations = {}

            for i, name in enumerate(expected):
                mean = float(scaler.mean_[i])
                scale = float(scaler.scale_[i])
                value = float(features[name])

                if math.isfinite(value) and scale > 0:
                    deviations[name] = abs(
                        (value - mean) / scale
                    )

            record = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "model": "CICIoT2023_MLP_EXPERIMENTAL",
                "classification": (
                    "ATTACK"
                    if int(prediction["prediction"]) == 1
                    else "BENIGN"
                ),
                "attack_probability": float(
                    prediction["attack_probability"]
                ),
                "packet_count": len(packets),
                "features": {
                    name: float(features[name])
                    for name in expected
                },
                "top_training_deviations": dict(
                    sorted(
                        deviations.items(),
                        key=lambda item: item[1],
                        reverse=True
                    )[:10]
                ),
            }

            with diagnostic_file.open(
                "a", encoding="utf-8"
            ) as file:
                file.write(json.dumps(record) + chr(10))

            _ciciot_diagnostic_count += 1

    except Exception as diagnostic_error:
        print(
            "CICIoT diagnostic warning:",
            diagnostic_error
        )

    from feature_extraction import packet_to_tracker_input_v2
    data = next((packet_to_tracker_input_v2(p) for p in packets
                 if packet_to_tracker_input_v2(p) is not None), None)
    if data is None:
        raise ValueError("CICIoT2023 flow requires an IP TCP/UDP packet")
    flow_key = (data["src_ip"], data["src_port"], data["dst_ip"],
                data["dst_port"], data["protocol"])
    return {
        "prediction": int(prediction["prediction"]),
        "classification": "ATTACK" if prediction["prediction"] else "BENIGN",
        "attack_probability": float(prediction["attack_probability"]),
        "model": "CICIoT2023_MLP_EXPERIMENTAL",
        "feature_status": "UNVALIDATED_LIVE_EQUIVALENCE",
        "attribution_warning": "Window may contain multiple IP flows; first packet endpoint is NOT an identified attacker",
        "flow_key": flow_key,
        "packets_processed": len(packets),
    }


def analyze_packet_flow(packets):
    """
    Analyze a collection of packets belonging to one network flow.
    Returns a structured AI detection result.
    """
    if not packets:
        raise ValueError("Cannot analyze an empty packet list.")
    if os.environ.get("NIDS_MODEL", "CICIOT2023_MLP").strip().upper() == "CICIOT2023_MLP":
        return _detect_ciciot2023_packets(packets)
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
            "unique_ports": result.get("unique_ports"),
            "packet_count": result.get("packet_count"),
            "destination_port": result.get("destination_port"),
            "unique_source_ports": result.get("unique_source_ports"),
            "time_window": result["time_window"],
            "confidence_note": result.get("confidence_note"),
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
        "feature_status": result.get("feature_status", "LEGACY_63_FEATURES"),
        "window_scope": result.get("window_scope"),
        "attribution_warning": result.get("attribution_warning"),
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
        self.flood_detector = FloodDetector(syn_threshold=35, icmp_threshold=20, udp_threshold=35, time_window=5.0)
        self.prevention_engine = PreventionEngine()
        self.check_interval = check_interval
        self.detection_results = deque()
        self.running = False
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.worker = None
        self._expiration_analysis_lock = threading.Lock()
        self._pending_expired_flows = deque()
        # CICIOT_PAIR_GROUPED_LAB_WINDOWS_V1
        # Experimental windows grouped by undirected IP endpoint pair.
        # This prevents unrelated connections from being mixed globally.
        self._ciciot_packet_windows = defaultdict(list)
        # CICIOT_GLOBAL_IAT_CONTEXT_V1: per-backend, ordered eligible packet windows.
        self._ciciot_previous_packet_timestamp = None
    def process_packet(self, packet):
        """
        Process incoming packets using ML flow tracking
        and behavioral port-scan detection.
        """

        with self.lock:
            flow_key = self.flow_manager.add_packet(packet)
            if (os.environ.get("NIDS_MODEL", "").upper() == "CICIOT2023_MLP"
                    and flow_key is not None):
                # Keep SSH management traffic from contaminating the NIDPS
                # host-only lab's non-SSH test windows. Other IP pairs are
                # left untouched. This is lab isolation, not IDS coverage.
                _lab_pair = {"192.168.56.1", "192.168.56.101"}
                # Read endpoints from the packet, not the grouped flow key.
                _packet_data = packet_to_tracker_input_v2(packet)
                _src_ip = str(_packet_data["src_ip"])
                _dst_ip = str(_packet_data["dst_ip"])
                _src_port = int(_packet_data["src_port"])
                _dst_port = int(_packet_data["dst_port"])
                _skip_lab_ssh = (
                    {_src_ip, _dst_ip} == _lab_pair
                    and (_src_port == 22 or _dst_port == 22)
                )
                # CICIOT_LAB_HTTP_8765_ONLY_V1
                # Research-only: keep unrelated multicast/discovery packets out
                # of the ML windows. Behavioral detector still sees all packets.
                # Never interpret this as production intrusion coverage.
                _is_lab_http = (
                    {_src_ip, _dst_ip} == _lab_pair
                    and (_src_port == 8765 or _dst_port == 8765)
                    and int(_packet_data["protocol"]) == 6
                )
                if _is_lab_http and not _skip_lab_ssh:
                    _pair_key = ("CONSECUTIVE_NON_MANAGEMENT",)
                    self._ciciot_packet_windows[_pair_key].append(packet)


            scan_alert = self.behavioral_detector.process_packet(packet)
            flood_alert = self.flood_detector.process_packet(packet)

            # Independent behavioral detectors; original model is unchanged.
            for alert in (scan_alert, flood_alert):
                if alert is None:
                    continue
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

                    if firewall_worker is not None and alert["attack_type"] == "PORT_SCAN":
                        firewall_worker.submit(prevention_event)

            # CICIOT_PACKET_WINDOW_V1: complete 10-packet research windows.
            # No ML-derived prevention action is generated from this window.
            if os.environ.get("NIDS_MODEL", "").upper() == "CICIOT2023_MLP":
                for _pair_key in list(self._ciciot_packet_windows):
                    _queue = self._ciciot_packet_windows[_pair_key]
                    while len(_queue) >= 10:
                        window = _queue[:10]
                        del _queue[:10]
                        try:
                            result = _detect_ciciot2023_packets(
                                window, previous_packet_timestamp=self._ciciot_previous_packet_timestamp
                            )
                            self._ciciot_previous_packet_timestamp = float(window[-1].time)
                            result["expiration_reason"] = "PACKET_WINDOW_10"
                            result["feature_status"] = "UNVALIDATED_WINDOW_EQUIVALENCE"
                            result["window_scope"] = "CONSECUTIVE_FILTERED_WINDOW_10"
                            result["attribution_warning"] = (
                                "Filtered research window may combine multiple hosts, ports and "
                                "connections; first packet is not a proven attacker"
                            )
                            self.detection_results.append(result)
                        except Exception:
                            import logging
                            logging.getLogger(__name__).exception(
                                "Experimental CICIoT2023 grouped-window inference failed"
                            )
                    if not _queue:
                        del self._ciciot_packet_windows[_pair_key]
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
                # CICIOT_PACKET_WINDOW_V1: expire bookkeeping only.
                # Don't infer from single-packet legacy flow fragments.
                if os.environ.get("NIDS_MODEL", "").upper() == "CICIOT2023_MLP":
                    continue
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
