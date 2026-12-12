from pathlib import Path
from scapy.layers.inet import IP
from scapy.layers.inet import TCP
from scapy.layers.inet import UDP
from scapy.layers.inet6 import IPv6
import json
import math
import numpy as np

class DirectionalPacketStats:
    """
    Track packet lengths separately for forward and backward
    directions within a network flow.

    Current implementation uses synthetic packet lengths.
    """

    def __init__(self):
        self.forward_lengths = []
        self.backward_lengths = []

    def update(self, direction, packet_length):

        packet_length = int(packet_length)

        if packet_length < 0:
            raise ValueError("Packet length cannot be negative.")

        if direction == "Forward":
            self.forward_lengths.append(packet_length)

        elif direction == "Backward":
            self.backward_lengths.append(packet_length)

        else:
            raise ValueError(
                f"Invalid packet direction: {direction}"
            )

    @staticmethod
    def calculate_stats(lengths):

        if not lengths:
            return {
                "Count": 0,
                "Total": 0,
                "Min": 0,
                "Max": 0,
                "Mean": 0.0,
                "Std": 0.0
            }

        values = np.asarray(lengths, dtype=np.float64)

        return {
            "Count": len(values),
            "Total": int(values.sum()),
            "Min": int(values.min()),
            "Max": int(values.max()),
            "Mean": float(values.mean()),
            "Std": float(values.std(ddof=0))
        }

    def get_features(self):

        fwd = self.calculate_stats(self.forward_lengths)
        bwd = self.calculate_stats(self.backward_lengths)

        return {
            "Total Fwd Packets": fwd["Count"],
            "Total Backward Packets": bwd["Count"],

            "Fwd Packets Length Total": fwd["Total"],
            "Bwd Packets Length Total": bwd["Total"],

            "Fwd Packet Length Min": fwd["Min"],
            "Fwd Packet Length Max": fwd["Max"],
            "Fwd Packet Length Mean": fwd["Mean"],
            "Fwd Packet Length Std": fwd["Std"],

            "Bwd Packet Length Min": bwd["Min"],
            "Bwd Packet Length Max": bwd["Max"],
            "Bwd Packet Length Mean": bwd["Mean"],
            "Bwd Packet Length Std": bwd["Std"]
        }


class FlowTimingStats:
    """
    Track packet timestamps and calculate flow,
    forward, and backward inter-arrival statistics.

    Input timestamps: seconds
    Output timing features: microseconds

    Assumes packets arrive in chronological order.
    """

    def __init__(self):
        self.flow_timestamps = []
        self.forward_timestamps = []
        self.backward_timestamps = []

    def update(self, direction, timestamp):

        timestamp = float(timestamp)

        if not np.isfinite(timestamp):
            raise ValueError("Timestamp must be finite.")

        if (
            self.flow_timestamps
            and timestamp < self.flow_timestamps[-1]
        ):
            raise ValueError(
                "Out-of-order packet timestamp detected."
            )

        if direction not in ("Forward", "Backward"):
            raise ValueError(
                f"Invalid packet direction: {direction}"
            )

        self.flow_timestamps.append(timestamp)

        if direction == "Forward":
            self.forward_timestamps.append(timestamp)
        else:
            self.backward_timestamps.append(timestamp)

    @staticmethod
    def calculate_iat_stats(timestamps):

        if len(timestamps) < 2:
            return {
                "Total": 0.0,
                "Min": 0.0,
                "Max": 0.0,
                "Mean": 0.0,
                "Std": 0.0
            }

        values = np.asarray(
            timestamps,
            dtype=np.float64
        )

        iats = np.diff(values) * 1_000_000

        return {
            "Total": float(iats.sum()),
            "Min": float(iats.min()),
            "Max": float(iats.max()),
            "Mean": float(iats.mean()),
            "Std": float(iats.std(ddof=0))
        }

    def get_features(self):

        flow = self.calculate_iat_stats(
            self.flow_timestamps
        )

        fwd = self.calculate_iat_stats(
            self.forward_timestamps
        )

        bwd = self.calculate_iat_stats(
            self.backward_timestamps
        )

        duration = 0.0

        if len(self.flow_timestamps) >= 2:
            duration = (
                self.flow_timestamps[-1]
                - self.flow_timestamps[0]
            ) * 1_000_000

        return {
            "Flow Duration": duration,

            "Flow IAT Min": flow["Min"],
            "Flow IAT Max": flow["Max"],
            "Flow IAT Mean": flow["Mean"],
            "Flow IAT Std": flow["Std"],

            "Fwd IAT Total": fwd["Total"],
            "Fwd IAT Min": fwd["Min"],
            "Fwd IAT Max": fwd["Max"],
            "Fwd IAT Mean": fwd["Mean"],
            "Fwd IAT Std": fwd["Std"],

            "Bwd IAT Total": bwd["Total"],
            "Bwd IAT Min": bwd["Min"],
            "Bwd IAT Max": bwd["Max"],
            "Bwd IAT Mean": bwd["Mean"],
            "Bwd IAT Std": bwd["Std"]
        }


class ForwardTCPFlagStats:
    """
    Provisional binary presence indicators for forward TCP flags.

    IMPORTANT:
    CICFlowMeter compatibility is not yet verified.
    """

    def __init__(self):
        self.forward_psh_seen = False
        self.forward_urg_seen = False

    def update(self, protocol, direction, tcp_flags=None):

        protocol = int(protocol)

        if direction not in ("Forward", "Backward"):
            raise ValueError(
                "Direction must be 'Forward' or 'Backward'."
            )

        if protocol != 6 or direction != "Forward":
            return

        if tcp_flags is None:
            tcp_flags = {}

        if not isinstance(tcp_flags, dict):
            raise ValueError(
                "tcp_flags must be a dictionary."
            )

        for flag in ("PSH", "URG"):
            value = tcp_flags.get(flag, False)

            if not isinstance(value, (bool, np.bool_)):
                raise ValueError(
                    f"{flag} must have a Boolean value."
                )

        if tcp_flags.get("PSH", False):
            self.forward_psh_seen = True

        if tcp_flags.get("URG", False):
            self.forward_urg_seen = True

    def get_features(self):
        return {
            "Fwd PSH Flags": int(self.forward_psh_seen),
            "Fwd URG Flags": int(self.forward_urg_seen)
        }


class TCPFlagStats:
    """
    Tracks conventional per-packet TCP flag counts.

    IMPORTANT:
    These calculations are not yet validated against
    the original CICFlowMeter implementation.
    """

    FLAG_FEATURE_MAP = {
        "FIN": "FIN Flag Count",
        "SYN": "SYN Flag Count",
        "RST": "RST Flag Count",
        "PSH": "PSH Flag Count",
        "ACK": "ACK Flag Count",
        "URG": "URG Flag Count",
        "CWE": "CWE Flag Count",
        "ECE": "ECE Flag Count"
    }

    def __init__(self):
        self.counts = {
            flag: 0
            for flag in self.FLAG_FEATURE_MAP
        }

    def update(self, protocol, tcp_flags=None):

        protocol = int(protocol)

        # Non-TCP packets do not contribute to TCP flag counts.
        if protocol != 6:
            return

        if tcp_flags is None:
            tcp_flags = {}

        if not isinstance(tcp_flags, dict):
            raise ValueError(
                "tcp_flags must be a dictionary."
            )

        unknown_flags = (
            set(tcp_flags)
            - set(self.FLAG_FEATURE_MAP)
        )

        if unknown_flags:
            raise ValueError(
                f"Unsupported TCP flags: {sorted(unknown_flags)}"
            )

        for flag, value in tcp_flags.items():

            if not isinstance(value, (bool, np.bool_)):
                raise ValueError(
                    f"{flag} must have a Boolean value."
                )

            if value:
                self.counts[flag] += 1

    def get_features(self):
        return {
            feature_name: self.counts[flag]
            for flag, feature_name
            in self.FLAG_FEATURE_MAP.items()
        }


feature_columns = json.loads((Path(__file__).resolve().parent.parent / "models" / "feature_schema.json").read_text(encoding="utf-8"))["feature_names"]


flag_features = [
    feature for feature in feature_columns
    if "Flag Count" in feature
]


def segment_active_idle(timestamps, activity_timeout=5.0):
    """
    Segment ordered packet timestamps into active and idle periods.

    Input timestamps: seconds
    Output durations: microseconds

    This is a provisional implementation pending
    CICFlowMeter compatibility verification.
    """

    if activity_timeout <= 0:
        raise ValueError("activity_timeout must be positive.")

    if not timestamps:
        return [], []

    timestamps = [float(t) for t in timestamps]

    if any(
        timestamps[i] < timestamps[i - 1]
        for i in range(1, len(timestamps))
    ):
        raise ValueError("Timestamps must be chronological.")

    active_periods = []
    idle_periods = []

    active_start = timestamps[0]
    previous_timestamp = timestamps[0]

    for timestamp in timestamps[1:]:

        gap = timestamp - previous_timestamp

        if gap > activity_timeout:

            active_duration = (
                previous_timestamp - active_start
            ) * 1_000_000

            active_periods.append(active_duration)

            idle_periods.append(gap * 1_000_000)

            active_start = timestamp

        previous_timestamp = timestamp

    # Final active period
    final_active_duration = (
        previous_timestamp - active_start
    ) * 1_000_000

    active_periods.append(final_active_duration)

    return active_periods, idle_periods


def segment_active_idle_experimental(
    timestamps,
    activity_timeout=5.0
):
    """
    Experimental Active/Idle segmentation.

    Rules:
    1. No qualifying idle gap -> no recorded Active/Idle periods.
    2. Idle gaps > activity_timeout are recorded.
    3. Positive active periods are recorded.
    4. Zero-duration active periods are excluded.

    This is a hypothesis, NOT verified CICFlowMeter behavior.

    Input: seconds
    Output: microseconds
    """

    if not np.isfinite(activity_timeout) or activity_timeout <= 0:
        raise ValueError("activity_timeout must be finite and positive.")

    timestamps = np.asarray(timestamps, dtype=float)

    if timestamps.size == 0:
        return [], []

    if not np.isfinite(timestamps).all():
        raise ValueError("Timestamps must be finite.")

    if np.any(np.diff(timestamps) < 0):
        raise ValueError("Timestamps must be chronological.")

    gaps = np.diff(timestamps)

    # No qualifying idle gap:
    # hypothesize that no Active/Idle statistics are recorded.
    if not np.any(gaps > activity_timeout):
        return [], []

    active_periods = []
    idle_periods = []

    active_start = timestamps[0]
    previous_timestamp = timestamps[0]

    for timestamp in timestamps[1:]:

        gap = timestamp - previous_timestamp

        if gap > activity_timeout:

            active_duration = (
                previous_timestamp - active_start
            ) * 1_000_000

            if active_duration > 0:
                active_periods.append(float(active_duration))

            idle_periods.append(float(gap * 1_000_000))

            active_start = timestamp

        previous_timestamp = timestamp

    final_active_duration = (
        previous_timestamp - active_start
    ) * 1_000_000

    if final_active_duration > 0:
        active_periods.append(float(final_active_duration))

    return active_periods, idle_periods


class FlowFeatureTracker:
    """
    Combines directional packet-length statistics and timing statistics.

    Current scope:
    - Synthetic packet inputs
    - Directional packet counts and lengths
    - Flow duration
    - Flow and directional IAT statistics

    Not yet included:
    - TCP flags
    - Header lengths
    - Activity/idle features
    - Subflow features
    - Live packet capture
    """

    def __init__(self):
        self.length_stats = DirectionalPacketStats()
        self.timing_stats = FlowTimingStats()
        self.packet_count = 0

    def update(self, direction, packet_length, timestamp):
        if direction not in ("Forward", "Backward"):
            raise ValueError(
                "Direction must be 'Forward' or 'Backward'."
            )

        packet_length = int(packet_length)
        timestamp = float(timestamp)

        if packet_length < 0:
            raise ValueError("Packet length cannot be negative.")

        if not np.isfinite(timestamp):
            raise ValueError("Timestamp must be finite.")

        # Validate chronological order before updating either component.
        if (
            self.timing_stats.flow_timestamps
            and timestamp < self.timing_stats.flow_timestamps[-1]
        ):
            raise ValueError(
                "Packet timestamps must be nondecreasing."
            )

        self.length_stats.update(
            direction,
            packet_length
        )

        self.timing_stats.update(
            direction,
            timestamp
        )

        self.packet_count += 1

    def get_features(self):
        features = {}

        features.update(
            self.length_stats.get_features()
        )

        features.update(
            self.timing_stats.get_features()
        )

        return features


class ExtendedFlowFeatureTracker(FlowFeatureTracker):
    """
    Extends the existing 27-feature tracker with:
    - Six model-compatible general TCP flag counts
    - Two forward-direction TCP flag indicators

    All calculations remain provisional until reference validation.
    """

    def __init__(self):
        super().__init__()

        self.tcp_flag_stats = TCPFlagStats()
        self.forward_flag_stats = ForwardTCPFlagStats()

    def update(
        self,
        direction,
        packet_length,
        timestamp,
        protocol=6,
        tcp_flags=None
    ):
        # Validate flag inputs before updating any statistics.
        protocol = int(protocol)

        if tcp_flags is None:
            tcp_flags = {}

        if not isinstance(tcp_flags, dict):
            raise ValueError("tcp_flags must be a dictionary.")

        if protocol == 6:
            unknown_flags = (
                set(tcp_flags)
                - set(TCPFlagStats.FLAG_FEATURE_MAP)
            )

            if unknown_flags:
                raise ValueError(
                    f"Unsupported TCP flags: {sorted(unknown_flags)}"
                )

            for flag, value in tcp_flags.items():
                if not isinstance(value, (bool, np.bool_)):
                    raise ValueError(
                        f"{flag} must have a Boolean value."
                    )

        # Update the original 27 features.
        super().update(
            direction,
            packet_length,
            timestamp
        )

        # Update general TCP flag counters.
        self.tcp_flag_stats.update(
            protocol=protocol,
            tcp_flags=tcp_flags
        )

        # Update forward-direction flag indicators.
        self.forward_flag_stats.update(
            protocol=protocol,
            direction=direction,
            tcp_flags=tcp_flags
        )

    def get_features(self):
        features = super().get_features()

        # Keep only general flag counts expected by our model.
        general_flags = self.tcp_flag_stats.get_features()

        features.update({
            name: value
            for name, value in general_flags.items()
            if name in feature_columns
        })

        # Add forward-direction flag indicators.
        features.update(
            self.forward_flag_stats.get_features()
        )

        return features


class PacketLengthExtendedTracker(ExtendedFlowFeatureTracker):

    def get_features(self):

        # Preserve all existing 35 features
        features = super().get_features()

        # Retrieve stored packet lengths
        fwd_lengths = self.length_stats.forward_lengths
        bwd_lengths = self.length_stats.backward_lengths

        all_lengths = np.asarray(
            fwd_lengths + bwd_lengths,
            dtype=float
        )

        packet_count = len(all_lengths)

        if packet_count > 0:

            features["Packet Length Min"] = float(
                np.min(all_lengths)
            )

            features["Packet Length Max"] = float(
                np.max(all_lengths)
            )

            features["Packet Length Mean"] = float(
                np.mean(all_lengths)
            )

            features["Packet Length Std"] = float(
                np.std(all_lengths, ddof=0)
            )

            features["Packet Length Variance"] = float(
                np.var(all_lengths, ddof=0)
            )

            features["Avg Packet Size"] = float(
                np.sum(all_lengths) / (packet_count + 1)
            )

        else:

            for name in [
                "Packet Length Min",
                "Packet Length Max",
                "Packet Length Mean",
                "Packet Length Std",
                "Packet Length Variance",
                "Avg Packet Size",
            ]:
                features[name] = 0.0

        return features


class FlowRateExtendedTracker(PacketLengthExtendedTracker):

    def get_features(self):

        # Preserve all existing 41 features
        features = super().get_features()

        fwd_count = int(features["Total Fwd Packets"])
        bwd_count = int(features["Total Backward Packets"])

        fwd_bytes = float(features["Fwd Packets Length Total"])
        bwd_bytes = float(features["Bwd Packets Length Total"])

        duration_us = float(features["Flow Duration"])
        duration_seconds = duration_us / 1_000_000.0

        total_packets = fwd_count + bwd_count
        total_bytes = fwd_bytes + bwd_bytes

        if duration_seconds > 0:

            features["Flow Bytes/s"] = total_bytes / duration_seconds

            features["Flow Packets/s"] = total_packets / duration_seconds

            features["Fwd Packets/s"] = fwd_count / duration_seconds

            features["Bwd Packets/s"] = bwd_count / duration_seconds

        else:

            features["Flow Bytes/s"] = 0.0
            features["Flow Packets/s"] = 0.0
            features["Fwd Packets/s"] = 0.0
            features["Bwd Packets/s"] = 0.0

        features["Down/Up Ratio"] = (
            bwd_count / fwd_count
            if fwd_count > 0
            else 0.0
        )

        return features


class ProtocolExtendedTracker(FlowRateExtendedTracker):

    def __init__(self):
        super().__init__()
        self.flow_protocol = None

    def update(
        self,
        direction,
        packet_length,
        timestamp,
        protocol=6,
        tcp_flags=None
    ):
        protocol = int(protocol)

        if not 0 <= protocol <= 255:
            raise ValueError("Protocol must be between 0 and 255.")

        # A single flow must use one protocol.
        if (
            self.flow_protocol is not None
            and protocol != self.flow_protocol
        ):
            raise ValueError(
                "Protocol changed within the same flow."
            )

        # Update existing statistics first.
        super().update(
            direction=direction,
            packet_length=packet_length,
            timestamp=timestamp,
            protocol=protocol,
            tcp_flags=tcp_flags
        )

        self.flow_protocol = protocol

    def get_features(self):
        features = super().get_features()

        features["Protocol"] = (
            float(self.flow_protocol)
            if self.flow_protocol is not None
            else 0.0
        )

        return features


class HeaderLengthExtendedTracker(ProtocolExtendedTracker):

    def __init__(self):
        super().__init__()

        self.forward_header_lengths = []
        self.backward_header_lengths = []

    def update(
        self,
        direction,
        packet_length,
        timestamp,
        protocol=6,
        tcp_flags=None,
        header_length=None
    ):

        # Validate header length before modifying tracker state.
        if header_length is not None:

            if not isinstance(header_length, (int, float)):
                raise TypeError(
                    "header_length must be numeric or None."
                )

            if not math.isfinite(header_length) or header_length < 0:
                raise ValueError(
                    "header_length must be finite and non-negative."
                )

        # Preserve the original 47-feature update logic.
        super().update(
            direction=direction,
            packet_length=packet_length,
            timestamp=timestamp,
            protocol=protocol,
            tcp_flags=tcp_flags
        )

        # Store validated header lengths by direction.
        if header_length is not None:

            if direction == "Forward":
                self.forward_header_lengths.append(float(header_length))

            elif direction == "Backward":
                self.backward_header_lengths.append(float(header_length))


class HeaderFeatureTracker(HeaderLengthExtendedTracker):

    def get_features(self):

        # Preserve all existing 47 features
        features = super().get_features()

        # Calculate directional header length totals
        features["Fwd Header Length"] = float(
            sum(self.forward_header_lengths)
        )

        features["Bwd Header Length"] = float(
            sum(self.backward_header_lengths)
        )

        return features


class SegmentSizeExtendedTracker(HeaderFeatureTracker):

    def get_features(self):

        # Preserve existing 49 features
        features = super().get_features()

        # Minimum forward TCP header length
        if self.forward_header_lengths:
            features["Fwd Seg Size Min"] = float(
                min(self.forward_header_lengths)
            )
        else:
            features["Fwd Seg Size Min"] = 0.0

        return features


class SubflowExtendedTracker(SegmentSizeExtendedTracker):

    def get_features(self):

        # Preserve existing 50 features
        features = super().get_features()

        features["Subflow Fwd Bytes"] = float(
            sum(self.length_stats.forward_lengths)
        )

        features["Subflow Bwd Bytes"] = float(
            sum(self.length_stats.backward_lengths)
        )

        return features


class ActiveIdleExtendedTracker(SubflowExtendedTracker):

    def __init__(self, activity_timeout=5.0):
        super().__init__()

        if not isinstance(activity_timeout, (int, float)):
            raise TypeError("activity_timeout must be numeric.")

        if not math.isfinite(activity_timeout) or activity_timeout <= 0:
            raise ValueError(
                "activity_timeout must be finite and positive."
            )

        self.activity_timeout = float(activity_timeout)

    def get_active_idle_periods(self):
        """
        Calculate active and idle periods from stored timestamps.

        Input: seconds
        Output: microseconds
        """

        timestamps = self.timing_stats.flow_timestamps

        return segment_active_idle(
            timestamps,
            activity_timeout=self.activity_timeout
        )


class ActiveIdleFeatureTracker(ActiveIdleExtendedTracker):

    @staticmethod
    def calculate_period_stats(periods, prefix):
        """
        Calculate statistical features for active/idle periods.

        Durations are in microseconds.
        Uses population standard deviation (ddof=0).
        """

        values = np.asarray(periods, dtype=float)

        if len(values) == 0:
            return {
                f"{prefix} Mean": 0.0,
                f"{prefix} Std": 0.0,
                f"{prefix} Max": 0.0,
                f"{prefix} Min": 0.0,
            }

        return {
            f"{prefix} Mean": float(np.mean(values)),
            f"{prefix} Std": float(np.std(values, ddof=0)),
            f"{prefix} Max": float(np.max(values)),
            f"{prefix} Min": float(np.min(values)),
        }

    def get_features(self):

        # Preserve existing 52 features
        features = super().get_features()

        active_periods, idle_periods = (
            self.get_active_idle_periods()
        )

        # Add 4 Active features
        features.update(
            self.calculate_period_stats(active_periods, "Active")
        )

        # Add 4 Idle features
        features.update(
            self.calculate_period_stats(idle_periods, "Idle")
        )

        return features


class ForwardDataPacketTracker(ActiveIdleFeatureTracker):

    def __init__(self, activity_timeout=5.0):
        super().__init__(activity_timeout=activity_timeout)

        self.forward_data_packet_count = 0
        self.forward_payload_observations = 0

    def update(
        self,
        direction,
        packet_length,
        timestamp,
        protocol=6,
        tcp_flags=None,
        header_length=None,
        tcp_payload_length=None
    ):

        # Validate payload information before updating state.
        if tcp_payload_length is not None:

            if isinstance(tcp_payload_length, bool) or not isinstance(
                tcp_payload_length, (int, float)
            ):
                raise TypeError(
                    "tcp_payload_length must be numeric or None."
                )

            if (
                not math.isfinite(tcp_payload_length)
                or tcp_payload_length < 0
                or not float(tcp_payload_length).is_integer()
            ):
                raise ValueError(
                    "tcp_payload_length must be a non-negative integer."
                )

            if int(protocol) != 6:
                raise ValueError(
                    "tcp_payload_length is only supported for TCP."
                )

        # Preserve the existing 60-feature update logic.
        super().update(
            direction=direction,
            packet_length=packet_length,
            timestamp=timestamp,
            protocol=protocol,
            tcp_flags=tcp_flags,
            header_length=header_length
        )

        # Track TCP payload observations.
        if tcp_payload_length is not None:

            self.forward_payload_observations += (
                direction == "Forward"
            )

            if (
                direction == "Forward"
                and tcp_payload_length > 0
            ):
                self.forward_data_packet_count += 1


class ForwardDataFeatureTracker(ForwardDataPacketTracker):

    def get_features(self):

        # Preserve all existing 60 features
        features = super().get_features()

        features["Fwd Act Data Packets"] = float(
            self.forward_data_packet_count
        )

        return features


class TCPWindowTrackingTracker(ForwardDataFeatureTracker):

    def __init__(self, activity_timeout=5.0):
        super().__init__(activity_timeout=activity_timeout)

        self.initial_forward_window = None
        self.initial_backward_window = None

        self.forward_window_observations = 0
        self.backward_window_observations = 0

    def update(
        self,
        direction,
        packet_length,
        timestamp,
        protocol=6,
        tcp_flags=None,
        header_length=None,
        tcp_payload_length=None,
        tcp_window_size=None
    ):

        # Validate TCP window size before modifying state.
        if tcp_window_size is not None:

            if isinstance(tcp_window_size, bool) or not isinstance(
                tcp_window_size, int
            ):
                raise TypeError(
                    "tcp_window_size must be an integer or None."
                )

            if not 0 <= tcp_window_size <= 65535:
                raise ValueError(
                    "tcp_window_size must be between 0 and 65535."
                )

            if int(protocol) != 6:
                raise ValueError(
                    "tcp_window_size is only supported for TCP."
                )

        # Preserve existing 61-feature update logic.
        super().update(
            direction=direction,
            packet_length=packet_length,
            timestamp=timestamp,
            protocol=protocol,
            tcp_flags=tcp_flags,
            header_length=header_length,
            tcp_payload_length=tcp_payload_length
        )

        # Store first observed window size per direction.
        if tcp_window_size is not None:

            if direction == "Forward":

                self.forward_window_observations += 1

                if self.initial_forward_window is None:
                    self.initial_forward_window = tcp_window_size

            elif direction == "Backward":

                self.backward_window_observations += 1

                if self.initial_backward_window is None:
                    self.initial_backward_window = tcp_window_size


class CompleteFlowFeatureTracker(TCPWindowTrackingTracker):

    def get_features(self):

        # Preserve the existing 61 features
        features = super().get_features()

        # Initial forward TCP window
        features["Init Fwd Win Bytes"] = float(
            self.initial_forward_window
            if self.initial_forward_window is not None
            else -1
        )

        # Initial backward TCP window
        features["Init Bwd Win Bytes"] = float(
            self.initial_backward_window
            if self.initial_backward_window is not None
            else -1
        )

        return features


class ActiveIdleCompatibilityTracker(CompleteFlowFeatureTracker):

    def get_active_idle_periods(self):
        return segment_active_idle_experimental(
            self.timing_stats.flow_timestamps,
            activity_timeout=5.0
        )


class SampleStdCompatibilityTracker(ActiveIdleCompatibilityTracker):

    def get_features(self):

        features = super().get_features()

        active_periods, idle_periods = self.get_active_idle_periods()

        features["Active Std"] = (
            float(np.std(active_periods, ddof=1))
            if len(active_periods) > 1
            else 0.0
        )

        features["Idle Std"] = (
            float(np.std(idle_periods, ddof=1))
            if len(idle_periods) > 1
            else 0.0
        )

        return features


class BinaryFlagCompatibilityTracker(SampleStdCompatibilityTracker):

    def get_features(self):

        features = super().get_features()

        for feature in flag_features:
            features[feature] = float(features[feature] > 0)

        return features


def packet_to_tracker_input_v2(pkt):
    """
    Convert Scapy TCP/UDP packets into tracker-compatible fields.

    Packet length uses transport payload length for the
    CIC-IDS2017-style packet-length features.

    The original adapter remains unchanged.
    """

    if IP in pkt:
        ip = pkt[IP]
        protocol = int(ip.proto)
        ip_version = 4

    elif IPv6 in pkt:
        ip = pkt[IPv6]
        protocol = 6 if TCP in pkt else 17 if UDP in pkt else None
        ip_version = 6

    else:
        return None

    if TCP in pkt:
        transport = pkt[TCP]

        packet_length = len(bytes(transport.payload))

        # Exclude bytes outside the declared IPv4 packet length.
        # Scapy may expose trailing capture bytes as Padding.
        if ip_version == 4:
            declared_payload_length = (
                int(ip.len)
                - int(ip.ihl) * 4
                - int(transport.dataofs) * 4
            )
            packet_length = max(
                0,
                min(packet_length, declared_payload_length)
            )

        tcp_payload_length = packet_length

        tcp_flags = str(transport.flags)
        header_length = int(transport.dataofs) * 4
        tcp_window_size = int(transport.window)

    elif UDP in pkt:
        transport = pkt[UDP]

        packet_length = len(bytes(transport.payload))
        tcp_payload_length = None

        tcp_flags = None
        header_length = 8
        tcp_window_size = None

    else:
        return None

    return {
        "timestamp": float(pkt.time),
        "src_ip": ip.src,
        "dst_ip": ip.dst,
        "src_port": int(transport.sport),
        "dst_port": int(transport.dport),
        "protocol": protocol,
        "packet_length": packet_length,
        "header_length": header_length,
        "tcp_flags": tcp_flags,
        "tcp_payload_length": tcp_payload_length,
        "tcp_window_size": tcp_window_size,
        "ip_version": ip_version,
    }
