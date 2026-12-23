import json
import subprocess
import sys
import time
import uuid
from datetime import datetime
from pathlib import Path

import pandas as pd
import plotly.express as px
import psutil
import streamlit as st


ROOT = Path(__file__).resolve().parent.parent
OUTPUTS = ROOT / "outputs"
RUNTIME = ROOT / ".nidps_dashboard_runtime"
STATE_FILE = RUNTIME / "session.json"
PYTHON = ROOT / ".venv" / "Scripts" / "python.exe"

RUNTIME.mkdir(exist_ok=True)
OUTPUTS.mkdir(exist_ok=True)

st.set_page_config(
    page_title="NIDPS | Security Operations",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
    .stApp {
        background: #080f1e;
        color: #e7eefb;
    }
    [data-testid="stSidebar"] {
        background: #101c30;
        border-right: 1px solid #23334c;
    }
    .block-container {
        padding-top: 1.6rem;
        max-width: 1550px;
    }
    h1, h2, h3 {
        letter-spacing: -0.035em;
    }
    h1 {
        font-size: 2.1rem !important;
        font-weight: 800 !important;
    }
    [data-testid="stMetric"] {
        background: #111e33;
        border: 1px solid #263750;
        border-radius: 13px;
        padding: 17px;
    }
    [data-testid="stMetricLabel"] {
        color: #91a5c1;
    }
    [data-testid="stMetricValue"] {
        color: #f4f8ff;
    }
    div.stButton > button {
        border-radius: 9px;
        font-weight: 650;
        min-height: 43px;
    }
    [data-testid="stTabs"] button {
        font-weight: 600;
    }
    .nidps-eyebrow {
        color: #56dfc6;
        font-size: 0.8rem;
        font-weight: 750;
        letter-spacing: 0.18em;
    }
    .nidps-subtitle {
        color: #95a9c5;
        margin-bottom: 1.2rem;
    }
    .nidps-panel {
        background: #111e33;
        border: 1px solid #263750;
        border-radius: 12px;
        padding: 16px 20px;
    }

/* NIDPS SOC UI POLISH */
.block-container {
    max-width: 1550px;
    padding-top: 1rem;
    padding-bottom: 2rem;
}
.stApp {
    background: #080f1e;
}
[data-testid="stSidebar"] {
    background: #0c1829;
    border-right: 1px solid #233850;
}
[data-testid="stMetric"] {
    background: linear-gradient(145deg, #15263c, #0d192b);
    border: 1px solid #2a4059;
    border-radius: 14px;
    padding: 16px 19px;
    min-height: 110px;
}
[data-testid="stMetricValue"] {
    color: #f5f9ff;
    font-weight: 750;
}
[data-testid="stMetricLabel"] {
    color: #9eb3cb;
}
div.stButton > button {
    border-radius: 10px;
    min-height: 44px;
}
[data-testid="stDataFrame"] {
    border: 1px solid #263b54;
    border-radius: 10px;
}
h1, h2, h3 {
    letter-spacing: -0.035em;
}
.nidps-subtitle {
    margin-bottom: 0.6rem;
}


/* NIDPS CONTROL COLORS */
div.stButton > button[kind="primary"] {
    background: #147d73 !important;
    border-color: #219e90 !important;
    color: #ffffff !important;
}
div.stButton > button[kind="primary"]:hover {
    background: #19978a !important;
    border-color: #2ac4af !important;
}

</style>
""", unsafe_allow_html=True)


def load_state():
    if not STATE_FILE.exists():
        return {}
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_state(data):
    temporary = STATE_FILE.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, indent=2), encoding="utf-8")
    temporary.replace(STATE_FILE)


def running_process(state):
    pid = state.get("pid")
    created = state.get("process_created")
    if not pid or not created:
        return False

    try:
        process = psutil.Process(int(pid))
        if abs(process.create_time() - float(created)) > 2:
            return False
        if not process.is_running():
            return False
        if process.status() == psutil.STATUS_ZOMBIE:
            return False
        command = " ".join(process.cmdline()).lower()
        return "run_detection.py" in command
    except (psutil.Error, OSError, ValueError, TypeError):
        return False


def start_capture(interface, mode):
    if not PYTHON.exists():
        raise RuntimeError("Virtual environment Python not found.")

    if not (ROOT / "src" / "run_detection.py").exists():
        raise RuntimeError("Detection backend not found.")

    if mode == "REAL":
        import ctypes
        if not bool(ctypes.windll.shell32.IsUserAnAdmin()):
            raise RuntimeError(
                "REAL mode requires running Streamlit as Administrator."
            )
        if interface != "Ethernet 2":
            raise RuntimeError("REAL mode is restricted to Ethernet 2.")

    existing = []
    for proc in psutil.process_iter(["pid", "cmdline"]):
        try:
            command = " ".join(proc.info["cmdline"] or []).lower()
            if "run_detection.py" in command:
                existing.append(proc.info["pid"])
        except (psutil.Error, OSError):
            continue

    if existing:
        raise RuntimeError(
            "Detection is already running (PID: "
            + ", ".join(map(str, existing))
            + "). Stop it before starting a new session."
        )

    run_id = uuid.uuid4().hex[:12]
    stop_file = RUNTIME / f"stop_{run_id}.signal"
    console_file = RUNTIME / f"capture_{run_id}.log"
    telemetry_file = RUNTIME / f"telemetry_{run_id}.json"

    command = [
        str(PYTHON),
        "-u",
        str(ROOT / "src" / "run_detection.py"),
        "--interface", interface,
        "--prevention-mode", mode,
        "--stop-file", str(stop_file),
        "--telemetry-file", str(telemetry_file),
    ]

    if mode == "REAL":
        command.append("--confirm-lab-block")

    with console_file.open("wb") as output:
        process = subprocess.Popen(
            command,
            cwd=str(ROOT),
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.STDOUT,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )

    created = psutil.Process(process.pid).create_time()

    save_state({
        "pid": process.pid,
        "process_created": created,
        "started_at": time.time(),
        "interface": interface,
        "mode": mode,
        "stop_file": str(stop_file),
        "console_file": str(console_file),
        "telemetry_file": str(telemetry_file),
        "run_id": run_id,
    })


def stop_capture(state):
    if not running_process(state):
        return False

    path = Path(state["stop_file"])
    if path.parent.resolve() != RUNTIME.resolve():
        raise ValueError("Invalid stop-file path.")

    path.touch()
    return True


def load_events(path):
    if not path or not path.exists():
        return []

    content = path.read_text(encoding="utf-8-sig").strip()
    if not content:
        return []

    if path.suffix.lower() == ".jsonl":
        data = [json.loads(line) for line in content.splitlines() if line.strip()]
    else:
        data = json.loads(content)

    if isinstance(data, dict):
        data = data.get("events", [])

    if not isinstance(data, list):
        return []

    return [item for item in data if isinstance(item, dict)]



def session_log(state):
    """Find the exact event log announced by this backend session."""
    console = state.get("console_file")
    if not console:
        return None

    import re

    path = Path(console)
    if not path.is_file():
        return None

    try:
        content = path.read_text(
            encoding="utf-8",
            errors="replace"
        )
    except OSError:
        return None

    matches = re.findall(
        r"^Event log:\s*(.+?\.json)\s*$",
        content,
        flags=re.MULTILINE
    )

    if not matches:
        return None

    candidate = Path(matches[0].strip())

    if candidate.parent.resolve() != OUTPUTS.resolve():
        return None

    return candidate



def load_live_telemetry(state):
    path_value = state.get("telemetry_file")

    if not path_value:
        return None

    path = Path(path_value)

    if path.parent.resolve() != RUNTIME.resolve():
        return None

    if not path.is_file():
        return None

    try:
        data = json.loads(
            path.read_text(encoding="utf-8")
        )
        return data if isinstance(data, dict) else None

    except (OSError, ValueError):
        return None


def packet_capture_status(telemetry, is_running):
    if not telemetry:
        return "WAITING FOR TELEMETRY" if is_running else "STOPPED"

    if not is_running:
        return "STOPPED"

    if telemetry.get("status") != "RUNNING":
        return "CAPTURE STATUS UNKNOWN"

    last_packet = pd.to_datetime(
        telemetry.get("last_packet_at"),
        utc=True,
        errors="coerce",
    )

    if pd.isna(last_packet):
        return "WAITING FOR TRAFFIC"

    age = (
        pd.Timestamp.now(tz="UTC") - last_packet
    ).total_seconds()

    if age < 0:
        return "CLOCK CHECK REQUIRED"

    if age <= 10:
        return "RECENT PACKET ACTIVITY"

    return "IDLE - NO RECENT PACKETS"


def recent_logs():
    files = list(OUTPUTS.glob("detection_*.json"))
    files += list(OUTPUTS.glob("detection_*.jsonl"))
    return sorted(files, key=lambda p: p.stat().st_mtime, reverse=True)


def event_frame(events):
    frame = pd.DataFrame(events)
    if frame.empty:
        return pd.DataFrame(columns=["event_type"])

    if "event_type" not in frame.columns:
        frame["event_type"] = "ML"
    else:
        frame["event_type"] = frame["event_type"].fillna("ML")
        frame.loc[frame["event_type"] == "", "event_type"] = "ML"

    return frame


def plot_defaults(fig):
    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="#111e33",
        plot_bgcolor="#111e33",
        font_color="#cbd8ec",
        margin=dict(l=15, r=15, t=45, b=15),
        height=285,
    )
    return fig


state = load_state()
running = running_process(state)
stopping = running and Path(state["stop_file"]).exists()

st.sidebar.markdown("## NIDPS")
st.sidebar.caption("SECURITY OPERATIONS CENTER")
st.sidebar.divider()

st.sidebar.markdown("### Detection Controls")

interface = st.sidebar.selectbox(
    "Network Interface",
    ["Ethernet 2"],
    help="VirtualBox Host-Only laboratory interface.",
    disabled=running,
)

mode = st.sidebar.selectbox(
    "Prevention Mode",
    ["DRY_RUN", "REAL"],
    disabled=running,
)

confirmed = True
if mode == "REAL" and not running:
    confirmed = st.sidebar.checkbox(
        "I authorize temporary blocking in the isolated lab"
    )
    st.sidebar.warning(
        "REAL mode requires Administrator privileges and the "
        "installed scheduled cleanup script."
    )

start_col, stop_col = st.sidebar.columns(2)

with start_col:
    if st.button(
        "▶ Start",
        type="primary",
        disabled=running or not confirmed,
        width="stretch",
    ):
        try:
            start_capture(interface, mode)
            st.rerun()
        except Exception as exc:
            st.sidebar.error(f"Start failed: {exc}")

with stop_col:
    if st.button(
        "■ Stop",
        disabled=not running or stopping,
        width="stretch",
    ):
        try:
            stop_capture(state)
            st.rerun()
        except Exception as exc:
            st.sidebar.error(f"Stop failed: {exc}")

st.sidebar.divider()
st.sidebar.caption(
    "Detection uses the existing Scapy/Npcap backend. "
    "The dashboard does not generate simulated packets."
)

st.markdown(
    '<div class="nidps-eyebrow">SECURITY OPERATIONS / NETWORK DEFENSE</div>',
    unsafe_allow_html=True,
)
st.title("Network Intrusion Detection & Prevention")
st.markdown(
    '<div class="nidps-subtitle">'
    'Real-time security monitoring, AI inference and automated response.'
    '</div>',
    unsafe_allow_html=True,
)


@st.fragment(run_every="2s")
def live_dashboard():
    current = load_state()
    is_running = running_process(current)

    previous = st.session_state.get(
        "_previous_backend_running", is_running
    )

    if previous and not is_running:
        st.session_state["_previous_backend_running"] = False
        st.rerun(scope="app")

    st.session_state["_previous_backend_running"] = is_running

    is_stopping = (
        is_running
        and Path(current["stop_file"]).exists()
    )

    status_col, session_col = st.columns([1, 2])

    with status_col:
        if is_stopping:
            st.warning("● STOPPING — Saving detection results")
        elif is_running:
            st.success("● LIVE MONITORING ACTIVE")
        else:
            st.info("● MONITORING STOPPED")

    with session_col:
        if is_running:
            st.caption(
                f"Interface: {current.get('interface')}  |  "
                f"Prevention: {current.get('mode')}  |  "
                f"Process ID: {current.get('pid')}"
            )
        else:
            st.caption("Start Detection from the left sidebar.")

    if is_running:
        elapsed = max(
            0,
            int(time.time() - current.get("started_at", time.time()))
        )
        hours, remainder = divmod(elapsed, 3600)
        minutes, seconds = divmod(remainder, 60)

        st.caption(
            f"Session uptime: {hours:02d}:{minutes:02d}:{seconds:02d}"
        )

    files = recent_logs()

    exact_log = session_log(current)
    selected = exact_log if is_running else None

    if not is_running:
        if files:
            default_index = (
                files.index(exact_log)
                if exact_log in files
                else 0
            )

            selected = st.selectbox(
                "Recorded Detection Session",
                files,
                index=default_index,
                format_func=lambda p: p.name,
                key="history_session",
            )

            if exact_log == selected:
                st.caption("Last dashboard-controlled session")
            else:
                st.caption("Historical session")

        else:
            st.info("No recorded sessions yet.")

    elif selected is None:
        st.info(
            "Detection process is running. "
            "Waiting for its event log to be announced..."
        )

    if is_running and selected is not None:
        st.caption(f"Current session: {selected.name}")

    try:
        events = load_events(selected)
    except (OSError, ValueError) as exc:
        st.warning(f"Could not load detection log yet: {exc}")
        events = []

    df = event_frame(events)

    behavioral = df[df["event_type"] == "BEHAVIORAL"]
    prevention = df[df["event_type"] == "PREVENTION"]
    firewall = df[df["event_type"] == "FIREWALL"]
    ml = df[df["event_type"] == "ML"]

    attack_count = (
        int((pd.to_numeric(ml["prediction"], errors="coerce") == 1).sum())
        if "prediction" in ml.columns else 0
    )

    benign_count = (
        int((pd.to_numeric(ml["prediction"], errors="coerce") == 0).sum())
        if "prediction" in ml.columns else 0
    )

    block_count = (
        int(
            firewall["enforced"]
            .fillna(False)
            .astype(str)
            .str.lower()
            .eq("true")
            .sum()
        )
        if "enforced" in firewall.columns else 0
    )

    if is_running:
        if selected is None or not selected.exists():
            st.caption(
                "Capture process active | "
                "No persisted events for this session yet"
            )
        elif events:
            st.caption(
                f"Session events loaded: {len(events)} | "
                "Capture process active"
            )
        else:
            st.caption(
                "Capture process active | "
                "Waiting for recorded events"
            )

    if is_running:
        if selected is None or not selected.exists():
            st.warning(
                "Capture health: Process running ? "
                "waiting for event log."
            )
        elif df.empty:
            st.warning(
                "Capture health: Process running ? "
                "no recorded events yet."
            )
        else:
            latest_time = "Unknown"

            if "timestamp" in df.columns:
                timestamps = pd.to_datetime(
                    df["timestamp"], utc=True, errors="coerce"
                ).dropna()

                if not timestamps.empty:
                    latest_time = str(timestamps.max())

            st.success(
                f"Event activity confirmed | "
                f"Recorded events: {len(df)} | "
                f"Last event: {latest_time}"
            )


    telemetry = load_live_telemetry(current)

    if is_running:
        st.markdown("### Live Packet Monitoring")

        health = packet_capture_status(
            telemetry, is_running
        )

        packet_total = (
            telemetry.get("packets_captured", 0)
            if telemetry else 0
        )

        flow_total = (
            telemetry.get("flows_analyzed", 0)
            if telemetry else 0
        )

        last_packet = (
            telemetry.get("last_packet_at")
            if telemetry else None
        )

        p1, p2, p3 = st.columns(3)

        p1.metric(
            "Packets Captured",
            packet_total,
        )

        p2.metric(
            "Recorded ML Flows",
            flow_total,
        )

        p3.metric(
            "Session Events",
            telemetry.get("total_events", 0)
            if telemetry else 0,
        )

        st.caption(f"Capture Activity: {health}")

        if last_packet:
            st.caption(
                "Last packet received (UTC): "
                + str(last_packet)
            )

        if telemetry:
            st.caption(
                "Telemetry updated (UTC): "
                + str(telemetry.get("updated_at", "N/A"))
            )

    st.markdown("### Security Overview")
    m1, m2, m3, m4 = st.columns(4)

    m1.metric("Analyzed Flows", len(ml))
    m2.metric("ML Attack Predictions", attack_count)
    m3.metric("Behavioral Alerts", len(behavioral))
    m4.metric("Actual Firewall Blocks", block_count)

    overview, detection, response, explorer = st.tabs([
        "◈ Overview",
        "◎ Threat Detection",
        "◇ Prevention Center",
        "≡ Event Explorer",
    ])



    with overview:

        # SESSION DETAILS - NO DUPLICATE KPI CARDS
        st.caption(
            f"SESSION SUMMARY  |  "
            f"{len(df)} recorded events  |  "
            f"{len(prevention)} prevention decisions  |  "
            f"{len(firewall)} firewall events"
        )

        # SECURITY ALERTS FIRST
        st.markdown("#### Threat Intelligence")

        if behavioral.empty:
            st.info("No behavioral intrusion alerts in this session.")
        else:
            for _, alert in behavioral.head(5).iterrows():
                source = alert.get("source_ip", "Unknown")
                destination = alert.get("destination_ip", "Unknown")
                attack = alert.get("attack_type", "Threat")
                ports = alert.get("unique_ports", "N/A")

                with st.container(border=True):
                    a, b = st.columns([3, 1])

                    with a:
                        st.markdown(f"**Detected: {attack}**")
                        st.caption(f"Source: {source}  |  Target: {destination}")

                    with b:
                        st.metric("Unique Ports", ports)

                    st.caption(
                        "Behavioral detection confirmed. "
                        "See Prevention Center for the response."
                    )

        st.markdown("#### Detection Analytics")

        left, right = st.columns(2, gap="medium")

        with left:
            st.markdown("##### ML Classification")

            if ml.empty:
                st.info("No ML flow classifications recorded.")
            else:
                chart = pd.DataFrame({
                    "Classification": ["Benign", "Attack"],
                    "Flows": [benign_count, attack_count],
                })

                fig = px.bar(
                    chart,
                    x="Classification",
                    y="Flows",
                    color="Classification",
                    color_discrete_map={
                        "Benign": "#26c6aa",
                        "Attack": "#ff647b",
                    },
                    text="Flows",
                )

                fig.update_traces(
                    textposition="outside",
                    cliponaxis=False,
                )

                fig.update_layout(
                    showlegend=False,
                    xaxis_title=None,
                    yaxis_title="Flows",
                    yaxis_range=[0, max(1, benign_count, attack_count) * 1.25],
                )

                st.plotly_chart(
                    plot_defaults(fig),
                    width="stretch",
                )

        with right:
            st.markdown("##### Event Distribution")

            if df.empty:
                st.info("No recorded events.")
            else:
                counts = (
                    df["event_type"]
                    .value_counts()
                    .rename_axis("Event")
                    .reset_index(name="Count")
                )

                fig = px.pie(
                    counts,
                    names="Event",
                    values="Count",
                    hole=0.65,
                    color="Event",
                    color_discrete_map={
                        "ML": "#448cf0",
                        "BEHAVIORAL": "#f5ab51",
                        "PREVENTION": "#26c6aa",
                        "FIREWALL": "#a78bfa",
                    },
                )

                fig.update_traces(
                    textinfo="label+value",
                    textposition="outside",
                )

                fig.update_layout(
                    showlegend=False,
                )

                st.plotly_chart(
                    plot_defaults(fig),
                    width="stretch",
                )

        # EVENT TIMELINE
        st.markdown("#### Event Activity Timeline")

        if df.empty or "timestamp" not in df.columns:
            st.info("Event timeline will appear when data is recorded.")
        else:
            timeline = df[["timestamp", "event_type"]].copy()

            timeline["timestamp"] = pd.to_datetime(
                timeline["timestamp"],
                utc=True,
                errors="coerce",
            )

            timeline = timeline.dropna(subset=["timestamp"])

            if timeline.empty:
                st.info("No valid event timestamps.")
            else:
                timeline["Time"] = timeline["timestamp"].dt.floor("5s")

                timeline = (
                    timeline.groupby(
                        ["Time", "event_type"]
                    )
                    .size()
                    .reset_index(name="Events")
                )

                fig = px.bar(
                    timeline,
                    x="Time",
                    y="Events",
                    color="event_type",
                    barmode="stack",
                    color_discrete_map={
                        "ML": "#448cf0",
                        "BEHAVIORAL": "#f5ab51",
                        "PREVENTION": "#26c6aa",
                        "FIREWALL": "#a78bfa",
                    },
                )

                fig.update_layout(
                    xaxis_title=None,
                    yaxis_title="Events per 5 seconds",
                    legend_title=None,
                )

                st.plotly_chart(
                    plot_defaults(fig),
                    width="stretch",
                )

        # RECENT SECURITY ACTIVITY
        st.markdown("#### Recent Security Activity")

        recent = df[
            df["event_type"].isin(
                ["BEHAVIORAL", "PREVENTION", "FIREWALL"]
            )
        ].copy()

        if recent.empty:
            st.info("No security alerts or prevention actions.")
        else:
            columns = [
                "timestamp",
                "event_type",
                "attack_type",
                "source_ip",
                "destination_ip",
                "action",
                "status",
                "mode",
                "enforced",
            ]

            available = [c for c in columns if c in recent.columns]

            if "timestamp" in recent.columns:
                recent = recent.sort_values(
                    "timestamp",
                    ascending=False,
                )

            st.dataframe(
                recent[available].head(15),
                width="stretch",
                hide_index=True,
            )

        st.caption(
            "Metrics reflect recorded detection events. "
            "DRY_RUN responses do not enforce firewall blocks."
        )

    with detection:
        st.markdown("#### Behavioral Intrusion Alerts")
        if behavioral.empty:
            st.info("No behavioral alerts in this session.")
        else:
            st.dataframe(
                behavioral.iloc[::-1],
                width="stretch",
                hide_index=True,
            )

        st.markdown("#### AI Flow Classification")
        if ml.empty:
            st.info("No analyzed ML flows yet.")
        else:
            st.dataframe(
                ml.iloc[::-1],
                width="stretch",
                hide_index=True,
            )



    with response:
        verification_file = RUNTIME / "firewall_verifications.json"

        def load_verifications():
            if not verification_file.exists():
                return {}
            try:
                data = json.loads(
                    verification_file.read_text(encoding="utf-8")
                )
                return data if isinstance(data, dict) else {}
            except (OSError, ValueError):
                return {}

        def save_verification(rule, result):
            records = load_verifications()
            records[rule] = result

            temporary = verification_file.with_suffix(".tmp")
            temporary.write_text(
                json.dumps(records, indent=2),
                encoding="utf-8",
            )
            temporary.replace(verification_file)

        st.markdown("### Prevention Operations")
        st.caption(
            "Incident response lifecycle based on recorded "
            "detection and firewall events."
        )

        def clean_value(record, key, default="N/A"):
            if record is None:
                return default

            value = record.get(key, default)

            if value is None:
                return default

            if isinstance(value, (list, dict)):
                return value

            try:
                if pd.isna(value):
                    return default
            except (TypeError, ValueError):
                pass

            return value

        def is_enforced(record):
            value = clean_value(record, "enforced", False)
            return str(value).strip().lower() == "true"

        def find_matching(frame, alert):
            if frame.empty:
                return None

            matches = frame.copy()

            for field_name in ["source_ip", "destination_ip"]:
                value = clean_value(alert, field_name)

                if (
                    value != "N/A"
                    and field_name in matches.columns
                ):
                    matches = matches[
                        matches[field_name] == value
                    ]

            if matches.empty:
                return None

            if "timestamp" in matches.columns:
                matches = matches.sort_values(
                    "timestamp", ascending=True
                )

            return matches.iloc[0]


        def recovery_evidence(fw_event):
            """Read cleanup and subsequent firewall verification evidence."""

            if fw_event is None:
                return {}

            rule_name = str(clean_value(fw_event, "rule_name"))

            if rule_name != "NIDPS-LAB-BLOCK-19216856101":
                return {}

            enforced_at = pd.to_datetime(
                clean_value(fw_event, "timestamp"),
                utc=True,
                errors="coerce",
            )

            if pd.isna(enforced_at):
                return {}

            cleanup_file = Path(
                r"C:\ProgramData\NIDPSLab\cleanup.log"
            )

            cleanup_at = None

            if cleanup_file.is_file():
                for line in cleanup_file.read_text(
                    encoding="utf-8-sig",
                    errors="replace",
                ).splitlines():

                    parts = line.split(" | ", 2)

                    if len(parts) != 3:
                        continue

                    timestamp_text, status, message = parts

                    if (
                        status.strip() != "SUCCESS"
                        or "rule absent" not in message.lower()
                    ):
                        continue

                    timestamp = pd.to_datetime(
                        timestamp_text,
                        utc=True,
                        errors="coerce",
                    )

                    if pd.isna(timestamp):
                        continue

                    if (
                        enforced_at <= timestamp
                        <= enforced_at + pd.Timedelta(minutes=5)
                    ):
                        if cleanup_at is None or timestamp > cleanup_at:
                            cleanup_at = timestamp

            verification_file = (
                RUNTIME / "firewall_verifications.json"
            )

            verification = {}

            if verification_file.is_file():
                try:
                    records = json.loads(
                        verification_file.read_text(
                            encoding="utf-8"
                        )
                    )
                    verification = records.get(rule_name, {})
                except (OSError, ValueError, AttributeError):
                    pass

            verified_at = pd.to_datetime(
                verification.get("checked_at"),
                utc=True,
                errors="coerce",
            )

            absent_after_cleanup = (
                verification.get("state") == "ABSENT"
                and cleanup_at is not None
                and not pd.isna(verified_at)
                and verified_at >= cleanup_at
            )

            return {
                "cleanup_at": cleanup_at,
                "verified_at": verified_at,
                "cleanup_recorded": cleanup_at is not None,
                "recovery_verified": bool(absent_after_cleanup),
            }

        if behavioral.empty:
            st.info("No behavioral incidents in this session.")

        else:
            for incident_number, (_, alert) in enumerate(
                behavioral.iterrows(), start=1
            ):
                decision = find_matching(prevention, alert)
                fw_event = find_matching(firewall, alert)

                attack = clean_value(alert, "attack_type")
                source = clean_value(alert, "source_ip")
                destination = clean_value(
                    alert, "destination_ip"
                )
                ports = clean_value(alert, "unique_ports")
                window = clean_value(alert, "time_window")

                mode_value = str(
                    clean_value(
                        decision, "mode",
                        clean_value(fw_event, "mode", "UNKNOWN")
                    )
                ).upper()

                action = clean_value(
                    decision, "action", "NOT_RECORDED"
                )

                enforced = is_enforced(fw_event)

                with st.container(border=True):
                    top_left, top_right = st.columns([3, 1])

                    with top_left:
                        st.markdown(
                            f"#### Incident {incident_number}: {attack}"
                        )
                        st.caption(
                            f"Source: {source} | Target: {destination}"
                        )

                    with top_right:
                        st.metric("Unique Ports", ports)

                    cols = st.columns(4)

                    with cols[0]:
                        st.markdown("**DETECTION**")
                        st.error("THREAT DETECTED")

                    with cols[1]:
                        st.markdown("**DECISION**")

                        if decision is None:
                            st.warning("NOT RECORDED")
                        elif mode_value == "DRY_RUN":
                            st.info("SIMULATED")
                        else:
                            st.write(str(action))

                    with cols[2]:
                        st.markdown("**ENFORCEMENT**")

                        if enforced:
                            st.success("BLOCK REPORTED")
                        elif mode_value == "DRY_RUN":
                            st.info("NOT APPLIED")
                        else:
                            st.warning("UNCONFIRMED")


                    with cols[3]:
                        st.markdown("**RECOVERY**")

                        evidence = (
                            recovery_evidence(fw_event)
                            if enforced else {}
                        )

                        if mode_value == "DRY_RUN":
                            st.info("NOT REQUIRED")

                        elif evidence.get("recovery_verified"):
                            st.success("RECOVERY VERIFIED")
                            st.caption(
                                "Cleanup: "
                                + str(evidence["cleanup_at"])
                            )
                            st.caption(
                                "Firewall checked: "
                                + str(evidence["verified_at"])
                            )

                        elif evidence.get("cleanup_recorded"):
                            st.warning("CLEANUP RECORDED")
                            st.caption(
                                "Verify Windows Firewall again."
                            )

                        elif enforced:
                            st.warning("RECOVERY NOT VERIFIED")

                        else:
                            st.caption("NO VERIFIED BLOCK")

                    with st.expander("Technical incident details"):
                        details = {
                            "Attack type": attack,
                            "Source IP": source,
                            "Destination IP": destination,
                            "Unique destination ports": ports,
                            "Detection window (s)": window,
                            "Detection timestamp": clean_value(
                                alert, "timestamp"
                            ),
                            "Prevention mode": mode_value,
                            "Prevention action": action,
                            "Prevention status": clean_value(
                                decision, "status"
                            ),
                            "Configured duration (s)": clean_value(
                                decision, "duration_seconds"
                            ),
                            "Firewall rule": clean_value(
                                fw_event, "rule_name"
                            ),
                            "Firewall action": clean_value(
                                fw_event, "action"
                            ),
                            "Firewall enforced": enforced,
                        }

                        for label, value in details.items():
                            st.write(f"**{label}:** {value}")

        st.markdown("#### Prevention Event History")

        if prevention.empty:
            st.info("No prevention decisions recorded.")
        else:
            fields = [
                "timestamp",
                "source_ip",
                "destination_ip",
                "attack_type",
                "action",
                "status",
                "mode",
                "duration_seconds",
            ]

            available = [
                col for col in fields
                if col in prevention.columns
            ]

            st.dataframe(
                prevention[available],
                width="stretch",
                hide_index=True,
            )

        st.markdown("#### Firewall Event History")

        if firewall.empty:
            st.info("No firewall events recorded.")
        else:
            fields = [
                "timestamp",
                "source_ip",
                "destination_ip",
                "rule_name",
                "action",
                "status",
                "enforced",
                "mode",
            ]

            available = [
                col for col in fields
                if col in firewall.columns
            ]

            st.dataframe(
                firewall[available],
                width="stretch",
                hide_index=True,
            )

        st.caption(
            "DRY_RUN does not change firewall rules. "
            "A recorded block is not proof that the rule "
            "is still active or that recovery is complete."
        )


        st.divider()
        st.markdown("#### Live Windows Firewall Verification")

        st.caption(
            "Read-only verification against the current Windows host. "
            "Historical enforcement events are not proof that a rule "
            "is still active."
        )

        import os
        import re
        from datetime import datetime, timezone

        rule_names = []

        if "rule_name" in firewall.columns:
            rule_names = [
                str(value)
                for value in firewall["rule_name"].dropna().unique()
                if re.fullmatch(
                    r"NIDPS-LAB-BLOCK-[0-9]{8,12}",
                    str(value),
                )
            ]

        if not rule_names:
            st.info(
                "No matching NIDPS lab firewall rule "
                "was recorded in this session."
            )
        else:
            rule_name = st.selectbox(
                "Firewall Rule",
                rule_names,
                key="nidps_live_rule",
            )

            if st.button(
                "Verify Windows Firewall",
                key="nidps_verify_firewall",
                type="secondary",
            ):
                if os.name != "nt":
                    st.session_state["nidps_firewall_check"] = {
                        "rule": rule_name,
                        "error": "Verification requires Windows.",
                    }
                else:
                    powershell = (
                        "$ErrorActionPreference='Stop'; "
                        "$r = @(Get-NetFirewallRule -ErrorAction Stop "
                        "| Where-Object { "
                        "$_.Name -eq '" + rule_name + "' "
                        "-or $_.DisplayName -eq '" + rule_name + "' "
                        "}); "
                        "if ($r.Count -eq 0) { "
                        "Write-Output 'RULE_NOT_FOUND' "
                        "} else { "
                        "$r | Select-Object "
                        "Name,DisplayName,Enabled,Direction,Action "
                        "| ConvertTo-Json -Compress "
                        "}"
                    )

                    try:
                        result = subprocess.run(
                            [
                                "powershell.exe",
                                "-NoProfile",
                                "-NonInteractive",
                                "-Command",
                                powershell,
                            ],
                            capture_output=True,
                            text=True,
                            timeout=20,
                            check=False,
                        )

                        st.session_state["nidps_firewall_check"] = {
                            "rule": rule_name,
                            "returncode": result.returncode,
                            "stdout": result.stdout.strip(),
                            "stderr": result.stderr.strip(),
                            "checked_at": datetime.now(
                                timezone.utc
                            ).isoformat(),
                        }

                    except (OSError, subprocess.TimeoutExpired) as exc:
                        st.session_state["nidps_firewall_check"] = {
                            "rule": rule_name,
                            "error": str(exc),
                        }

            check = st.session_state.get(
                "nidps_firewall_check", {}
            )

            if check.get("rule") == rule_name:

                if (
                    check.get("returncode") == 0
                    and check.get("checked_at")
                ):
                    output = check.get("stdout", "")

                    verified_state = None

                    if output == "RULE_NOT_FOUND":
                        verified_state = "ABSENT"

                    elif output:
                        try:
                            parsed = json.loads(output)
                            rules = (
                                parsed
                                if isinstance(parsed, list)
                                else [parsed]
                            )

                            if (
                                rules
                                and all(
                                    isinstance(r, dict)
                                    for r in rules
                                )
                            ):
                                active = any(
                                    str(r.get("Enabled")).lower()
                                    == "true"
                                    and str(r.get("Action")).lower()
                                    == "block"
                                    for r in rules
                                )

                                verified_state = (
                                    "ACTIVE_BLOCK"
                                    if active
                                    else "PRESENT_OTHER"
                                )

                        except (ValueError, TypeError):
                            pass

                    if verified_state is not None:
                        existing = load_verifications().get(
                            rule_name, {}
                        )

                        if (
                            existing.get("checked_at")
                            != check["checked_at"]
                        ):
                            try:
                                save_verification(
                                    rule_name,
                                    {
                                        "state": verified_state,
                                        "checked_at": check["checked_at"],
                                        "rule_name": rule_name,
                                        "source": "Windows Firewall",
                                    },
                                )
                            except OSError as exc:
                                st.warning(
                                    "Verification succeeded but "
                                    f"could not be saved: {exc}"
                                )

                if check.get("error"):
                    st.error(check["error"])

                elif check.get("returncode") != 0:
                    st.error(
                        "Windows Firewall query failed: "
                        + check.get("stderr", "Unknown error")
                    )

                elif check.get("stdout") == "RULE_NOT_FOUND":
                    st.success(
                        "NO MATCHING RULE FOUND on the current host."
                    )
                    st.caption(
                        "This is a current-state check. It does "
                        "not independently prove how or when "
                        "a previous rule was removed."
                    )

                elif check.get("stdout"):
                    try:
                        rules = json.loads(check["stdout"])

                        if isinstance(rules, dict):
                            rules = [rules]

                        active = [
                            rule for rule in rules
                            if str(rule.get("Enabled")).lower()
                            == "true"
                            and str(rule.get("Action")).lower()
                            == "block"
                        ]

                        if active:
                            st.warning(
                                "ENABLED BLOCK RULE FOUND "
                                "on the current Windows host."
                            )
                        else:
                            st.info(
                                "Matching rule found, but no "
                                "enabled BLOCK action confirmed."
                            )

                        st.dataframe(
                            pd.DataFrame(rules),
                            width="stretch",
                            hide_index=True,
                        )

                    except (ValueError, TypeError):
                        st.error(
                            "Could not interpret Windows Firewall output."
                        )

                if check.get("checked_at"):
                    st.caption(
                        "Verified at (UTC): "
                        + check["checked_at"]
                    )

    with explorer:
        types = sorted(df["event_type"].dropna().unique().tolist())

        chosen = st.multiselect(
            "Event Types",
            types,
            default=types,
        )

        filtered = df[df["event_type"].isin(chosen)]

        st.dataframe(
            filtered.iloc[::-1],
            width="stretch",
            hide_index=True,
        )

        st.download_button(
            "Download Events as CSV",
            filtered.to_csv(index=False).encode("utf-8"),
            file_name="nidps_events.csv",
            mime="text/csv",
        )

    if is_running:
        log_file = Path(current.get("console_file", ""))
        if log_file.is_file():
            content = log_file.read_text(
                encoding="utf-8",
                errors="replace",
            )
            if content:
                with st.expander("Detection Engine Console"):
                    st.code(content[-5000:], language="text")


live_dashboard()

st.divider()
st.caption(
    "NIDPS Security Operations Dashboard  |  "
    "Real backend events  |  "
    "Lab-restricted prevention"
)
