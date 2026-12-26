"""NIDPS SOC | complete Streamlit UI rebuild. Event-sourced; DRY_RUN controls."""
import json
import os
import subprocess
import sys
import time
import uuid
from base64 import b64encode
from datetime import datetime, timezone
from pathlib import Path
from importlib.util import spec_from_file_location, module_from_spec

import pandas as pd
import psutil
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
OUTPUTS = ROOT / 'outputs'
RUNTIME = ROOT / '.nidps_dashboard_runtime'
STATE_FILE = RUNTIME / 'session.json'
PYTHON = ROOT / '.venv' / 'Scripts' / 'python.exe'
if not PYTHON.exists():
    PYTHON = Path(sys.executable)
RUNTIME.mkdir(exist_ok=True)
OUTPUTS.mkdir(exist_ok=True)
st.set_page_config(page_title='NIDPS | Security Operations', page_icon='🛡️', layout='wide',initial_sidebar_state='expanded')

st.markdown('''<style>
:root { color-scheme: dark; }
html,body,.stApp,[data-testid="stAppViewContainer"] { background:#0c121d!important;color:#e6ebf3!important; font-family:Inter,'Segoe UI',Arial,sans-serif!important; }
[data-testid="stSidebar"],[data-testid="stSidebar"]>div {background:#111b29!important; border-right:1px solid #263344!important;}
[data-testid="stHeader"] {background:transparent!important; height:1.8rem!important;}
#MainMenu,footer,[data-testid="stToolbar"], [data-testid="stDecoration"] { visibility:hidden!important; }
.block-container {padding-top:1.3rem!important; padding-bottom:2rem!important; max-width:1550px!important;}
h1 {font-size:1.6rem!important; letter-spacing:-.035em; font-weight:680!important;}
h2 {font-size:1.15rem!important; letter-spacing:-.02em;}
h3 {font-size:1rem!important;}
[data-testid="stMetric"] {background:#162233!important;border:1px solid #2a3a4e!important;border-radius:9px!important;padding:16px!important;}
[data-testid="stMetricLabel"] {color:#a6b7ca!important;font-size:.8rem!important;}
[data-testid="stMetricValue"] {color:#f0f5fb!important;font-size:1.9rem!important;}
[data-testid="stDataFrame"], [data-testid="stTable"] {border:1px solid #2a3a4e!important;border-radius:8px!important;}
.stButton>button {border-radius:7px!important;font-weight:560!important;min-height:39px!important;}
.stButton>button[kind="primary"] {background:#237766!important;border-color:#237766!important;}
[data-baseweb="select"]>div,[data-baseweb="input"]>div {background:#182638!important;border-color:#314257!important;}
[data-testid="stSidebarNav"] { display:none!important; }
[data-testid="stSidebar"] hr{margin:.65rem 0!important;}
.soc-brand{font-size:1.35rem;color:#f4f6fb;font-weight:760;letter-spacing:-.04em; padding-top:.4rem;}
.soc-subbrand{font-size:.7rem;color:#93a6bc;letter-spacing:.11em; padding-bottom:1rem;}
.soc-kicker{color:#8fa7bf;font-size:.69rem;text-transform:uppercase;letter-spacing:.12em;font-weight:720;margin-bottom:.3rem;}
.soc-sub{color:#9eafc2;font-size:.85rem;margin-bottom:.7rem;}
.soc-header{border-bottom:1px solid #27364a;padding-bottom:1rem;margin-bottom:1rem;}
.soc-status{display:inline-block;background:#1c2c40;border:1px solid #3a536f;padding:6px 11px;border-radius:5px;color:#c5d7eb;font-size:.8rem;font-weight:600;}
.soc-tag{font-size:.76rem;color:#b9cadd;background:#1b2a3c;border:1px solid #31445b;border-radius:4px;padding:3px 7px;}

/* NIDPS_SIDEBAR_TOGGLE_RESTORE_V1 */
/* Keep the native Streamlit expand/collapse button accessible even if older
   dashboard styling suppressed the toolbar/header. Multiple selectors support
   Streamlit's version-dependent sidebar control test IDs. */
[data-testid="stHeader"] {
    visibility: visible !important;
    display: flex !important;
    height: 3rem !important;
    min-height: 3rem !important;
    background: #0c121d !important;
    z-index: 100000 !important;
}
[data-testid="stSidebarCollapsedControl"],
[data-testid="collapsedControl"],
[data-testid="stSidebarCollapseButton"] {
    display: flex !important;
    visibility: visible !important;
    opacity: 1 !important;
    pointer-events: auto !important;
    z-index: 100001 !important;
}
/* The expand button is usually part of the app header when sidebar is closed. */
[data-testid="stHeader"] button,
[data-testid="stHeader"] [role="button"] {
    visibility: visible !important;
    opacity: 1 !important;
    pointer-events: auto !important;
}

</style>''',unsafe_allow_html=True)
st.markdown('''<style>

/* NIDPS_HEADER_OVERLAP_FIX_V1 */
/* Native Streamlit header is fixed and 3rem tall after sidebar-toggle repair.
   Reserve enough vertical room for the page title on desktop and mobile. */
[data-testid="stAppViewContainer"] .block-container,
[data-testid="stMainBlockContainer"],
section.main .block-container {
    padding-top: 4.5rem !important;
    scroll-margin-top: 4rem !important;
}
[data-testid="stHeader"] {
    height: 3rem !important;
    min-height: 3rem !important;
    background: #0c121d !important;
}
[data-testid="stSidebarCollapsedControl"],
[data-testid="collapsedControl"],
[data-testid="stSidebarCollapseButton"] {
    visibility: visible !important;
    opacity: 1 !important;
    pointer-events: auto !important;
}
@media (max-width: 720px) {
    [data-testid="stAppViewContainer"] .block-container,
    [data-testid="stMainBlockContainer"],
    section.main .block-container { padding-top: 4.75rem !important; }
}

</style>''', unsafe_allow_html=True)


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

def start_capture(interface, mode, model):
    if not PYTHON.exists():
        raise RuntimeError("Virtual environment Python not found.")

    if not (ROOT / "src" / "run_detection.py").exists():
        raise RuntimeError("Detection backend not found.")

    if mode != "DRY_RUN":
        raise RuntimeError("This console supports DRY_RUN only.")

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
        "--model", model,
        "--stop-file", str(stop_file),
        "--telemetry-file", str(telemetry_file),
    ]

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
        "model": model,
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
        data = []
        lines = content.splitlines()
        for index, raw in enumerate(lines):
            if not raw.strip():
                continue
            try:
                data.append(json.loads(raw))
            except ValueError:
                # A concurrent append can leave the final record incomplete.
                if index == len(lines) - 1:
                    break
                raise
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
        r"^Event log:\s*(.+?\.jsonl?)\s*$",
        content,
        flags=re.MULTILINE
    )

    if not matches:
        return None

    candidate = Path(matches[0].strip())
    if not candidate.is_absolute():
        candidate = ROOT / candidate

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

ssh_key = Path.home() / ".ssh" / "nidps_lab_ed25519"
target_host="192.168.56.101"
destination_host="192.168.56.1"

def execute_lab_test(test_name):
            if os.name != "nt":
                raise RuntimeError(
                    "Lab control requires the Windows host."
                )

            if not ssh_key.is_file():
                raise RuntimeError(
                    "NIDPS SSH key not found: " + str(ssh_key)
                )

            active = load_state()

            if not running_process(active):
                raise RuntimeError(
                    "Start Detection before running a lab test."
                )

            if active.get("mode") != "DRY_RUN":
                raise RuntimeError(
                    "Lab Test Center is restricted to DRY_RUN."
                )

            if active.get("interface") != "Ethernet 2":
                raise RuntimeError(
                    "Unexpected network interface."
                )

            if test_name == "normal":
                # Safe, payload-bearing HTTP-style lab traffic. The runner
                # owns a short-lived server and always closes it.
                lab_runner = ROOT / "scripts" / "nidps_normal_http_lab.py"
                if not lab_runner.is_file():
                    raise RuntimeError(
                        "Normal Traffic helper is missing: " + str(lab_runner)
                    )
                result = subprocess.run(
                    [str(PYTHON), str(lab_runner)],
                    capture_output=True,
                    text=True,
                    timeout=65,
                    check=False,
                )
                if result.returncode != 0:
                    raise RuntimeError(
                        result.stderr.strip()
                        or result.stdout.strip()
                        or "Normal HTTP lab test failed."
                    )
                return result.stdout.strip()
            elif test_name == "syn_flood":
                remote_code = """
import socket
import time
for i in range(45):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.03)
        try:
            sock.connect(("192.168.56.1", 8766))
        except OSError:
            pass
    time.sleep(0.015)
print("LAB SYN BURST COMPLETE: 45 connections to lab port 8766")
"""
            elif test_name == "icmp_flood":
                remote_code = """
import subprocess
result = subprocess.run(["ping", "-n", "-c", "30", "-i", "0.2", "-W", "1", "192.168.56.1"], capture_output=True, text=True, timeout=15)
if "transmitted" not in result.stdout:
    raise RuntimeError(result.stderr.strip() or "ICMP test could not run")
print("LAB ICMP BURST COMPLETE: 30 ICMP requests")
"""
            elif test_name == "udp_flood":
                remote_code = """
import socket
import time
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    for i in range(45):
        payload = ("NIDPS-UDP-LAB-%03d" % i).encode("ascii")
        sock.sendto(payload, ("192.168.56.1", 8767))
        time.sleep(0.02)
print("LAB UDP BURST COMPLETE: 45 bounded datagrams to lab port 8767")
"""
            elif test_name == "portscan":
                remote_code = """
import socket
import random

target = "192.168.56.1"

ports = random.sample(range(10000, 20000), 70)

for port in ports:
    with socket.socket(
        socket.AF_INET, socket.SOCK_STREAM
    ) as sock:
        sock.settimeout(0.05)
        try:
            sock.connect((target, port))
        except OSError:
            pass

print("LAB PORTSCAN COMPLETED")
"""
            else:
                raise ValueError("Unsupported laboratory test.")

            payload = b64encode(
                remote_code.encode("utf-8")
            ).decode("ascii")

            remote_command = (
                "python3 -c "
                "'import base64;exec(base64.b64decode("
                + chr(34) + payload + chr(34)
                + "))'"
            )

            command = [
                "ssh",
                "-i", str(ssh_key),
                "-o", "IdentitiesOnly=yes",
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=5",
                "-o", "StrictHostKeyChecking=yes",
                "idsuser@" + target_host,
                remote_command,
            ]

            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )

            if result.returncode != 0:
                raise RuntimeError(
                    result.stderr.strip()
                    or "SSH laboratory test failed."
                )

            return result.stdout.strip()

PAGES = ['Overview','Monitoring','Threats','Prevention','Attack lab','Event logs','Model evaluation']
MODELS = {
 'CICIoT2023 Deep Learning MLP (39) · Research': 'CICIOT2023_MLP',
 'Legacy MLP (63)': 'MLP',
 'HGB Baseline (63)': 'HGB',
}


def safe_frame(frame, columns, limit=250):
    available=[c for c in columns if c in frame.columns]
    if frame.empty or not available:
        st.info('No records in this session.')
    else:
        data=frame.sort_values('timestamp',ascending=False) if 'timestamp' in frame.columns else frame.iloc[::-1]
        st.dataframe(data[available].head(limit),hide_index=True,width='stretch')


def get_session_data(current, is_running):
    files=recent_logs()
    active=session_log(current)
    selected = active if is_running and active is not None else None
    if not is_running:
        if files:
            opts = files
            index = files.index(active) if active in files else 0
            selected = st.selectbox('Recorded session', opts,index=index, format_func=lambda f:f.name, key='soc_session')
        else:
            st.caption('No saved sessions yet.')
    elif selected is None:
        st.caption('Waiting for current session log...')
    if selected:
        try: events=load_events(selected)
        except (OSError, ValueError, TypeError) as exc:
            st.warning(f'Cannot read this session yet: {exc}')
            events=[]
    else: events=[]
    return selected, event_frame(events)


def format_attack_label(name):
    return str(name or 'Unknown').replace('_',' ').title()


def section_title(title, subtitle=''):
    st.markdown(f'<div class="soc-header"><div class="soc-kicker">NIDPS / Security operations</div><h1>{title}</h1><div class="soc-sub">{subtitle}</div></div>',unsafe_allow_html=True)


def ssh_auth_audit():
    key=Path.home()/'.ssh'/'nidps_lab_ed25519'
    if not key.is_file(): raise RuntimeError('SSH lab key not found')
    module_path=ROOT/'src'/'ssh_auth_detection.py'
    if not module_path.is_file(): raise RuntimeError('SSH log analyzer missing')
    spec=spec_from_file_location('nidps_ssh_auth_detector',str(module_path))
    mod=module_from_spec(spec)
    spec.loader.exec_module(mod)
    result=subprocess.run(['ssh','-i',str(key),'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','ConnectTimeout=5',
        '-o','StrictHostKeyChecking=yes','idsuser@192.168.56.101',
        "journalctl -u ssh -u sshd --since '-10 minutes' --no-pager -o short-iso"],
        capture_output=True,text=True,timeout=22,check=False)
    if result.returncode: raise RuntimeError('SSH journal unavailable: '+result.stderr[:280])
    return mod.analyze_ssh_auth_logs(result.stdout)


st.sidebar.markdown('<div class="soc-brand">◈ NIDPS</div><div class="soc-subbrand">SECURITY OPERATIONS</div>',unsafe_allow_html=True)
page=st.sidebar.radio('Workspace',PAGES,key='soc_page')
st.sidebar.divider()
st.sidebar.caption('LAB CONTROLS')
st.sidebar.caption('Isolated VirtualBox network · 192.168.56.0/24')

current=load_state()
running=running_process(current)
stopping=bool(running and current.get('stop_file') and Path(current['stop_file']).exists())

section_title(page,{
'Overview':'System health, detected threats and response decisions in one place.',
'Monitoring':'Start capture, inspect packets, and switch between recorded sessions.',
'Threats':'Behavioral detection evidence and individual incident details.',
'Prevention':'Review recorded response decisions and firewall event history.',
'Attack lab':'Run bounded tests against your isolated Ubuntu lab.',
'Event logs':'Search, filter and export underlying detection events.',
'Model evaluation':'Offline model evaluation and experimental live limitations.'}[page])

# NIDPS_AUTO_REFRESH_V1
# Independently rerun only this UI fragment every 2 seconds.
# The subprocess owns capture; the UI NEVER starts another process on polling.
@st.fragment(run_every="2s")
def capture_toolbar():
    state = load_state()  # do not use the stale snapshot from the full-page render
    active = running_process(state)
    stop_requested = bool(
        active and state.get('stop_file')
        and Path(state['stop_file']).exists()
    )
    telemetry = load_live_telemetry(state)

    with st.container(border=True):
        top1,top2,top3,top4 = st.columns([1.15,1.15,1.4,1])
        with top1:
            if stop_requested:
                st.warning('● Stopping capture...')
            elif active:
                st.success('● Capture active')
            else:
                st.info('● Monitoring stopped')
        with top2:
            st.caption('Network interface')
            interface = st.selectbox(
                'Network interface',['Ethernet 2'],disabled=active,
                label_visibility='collapsed'
            )
        with top3:
            st.caption('Detection model')
            model_options = list(MODELS)
            selected_model = next(
                (label for label,value in MODELS.items()
                 if value == state.get('model')), model_options[0]
            )
            model_display = st.selectbox(
                'Detection model',model_options,
                index=model_options.index(selected_model),
                disabled=active,label_visibility='collapsed',
                key='soc_model_active' if active else 'soc_model'
            )
            selected_value = MODELS[model_display]
        with top4:
            st.caption('Prevention mode')
            st.markdown('<span class="soc-tag">DRY_RUN ONLY</span>',unsafe_allow_html=True)

        c_start,c_stop,c_hint = st.columns([1,1,4])
        with c_start:
            if st.button('Start monitoring',type='primary',disabled=active,width='stretch'):
                try:
                    start_capture(interface,'DRY_RUN',selected_value)
                    st.rerun()  # full rerun to synchronize session selection
                except Exception as exc:
                    st.error(f'Capture start failed: {exc}')
        with c_stop:
            if st.button('Stop',disabled=not active or stop_requested,width='stretch'):
                try:
                    stop_capture(state)
                    st.rerun()  # show Stopping... immediately
                except Exception as exc:
                    st.error(f'Capture stop failed: {exc}')
        with c_hint:
            st.caption('DRY_RUN only. Monitoring state updates automatically every 2 seconds.')
            if st.button('Refresh status',key='soc_refresh'):
                st.rerun()

        # Live counters are from telemetry, not the selected historical session.
        # Retain final counters after the capture process exits.
        if telemetry:
            packet_count = telemetry.get('packets_captured', 0)
            window_count = telemetry.get('flows_analyzed', 0)
            event_count = telemetry.get('total_events', 0)
            st.caption(
                f'Current capture · Packets: {packet_count}  |  '
                f'ML windows: {window_count}  |  Events: {event_count}  |  '
                f'Activity: {packet_capture_status(telemetry, active)}'
            )
            if telemetry.get('status') == 'STOPPED' and not active:
                st.caption('Capture shutdown confirmed by backend telemetry.')
        elif active:
            st.caption('Waiting for first backend telemetry update...')

        if state.get('console_file'):
            console = Path(state['console_file'])
            if console.parent.resolve() == RUNTIME.resolve() and console.is_file():
                with st.expander('Capture console / troubleshooting'):
                    st.code(console.read_text(encoding='utf-8',errors='replace')[-5000:],language='text')
    return selected_value

# The rest of the page retains its normal Streamlit interaction and navigation.
model = capture_toolbar()

# NIDPS_LIVE_PAGE_REFRESH_V2
# Only the selected operational page refreshes; not a full-browser reload.
# Model evaluation remains manual to avoid repeating expensive evaluation.
@st.fragment(run_every="2s" if page != 'Model evaluation' else None)
def render_live_page():
    current = load_state()
    running = running_process(current)
    stopping = bool(running and current.get('stop_file') and Path(current['stop_file']).exists())
    if page != 'Model evaluation':
        selected, df = get_session_data(current, running)
    else:
        selected = None
        df = pd.DataFrame(columns=['event_type'])
    behavioral = df[df['event_type'].eq('BEHAVIORAL')]
    prevention = df[df['event_type'].eq('PREVENTION')]
    firewall = df[df['event_type'].eq('FIREWALL')]
    ml = df[df['event_type'].eq('ML')]
    ml_attacks = (
        int(ml['prediction'].astype('string').str.strip().str.upper()
            .isin(['1', '1.0', 'ATTACK', 'MALICIOUS', 'TRUE']).sum())
        if 'prediction' in ml.columns else 0
    )
    real_blocks = (
        int(firewall['enforced'].fillna(False).astype(str).str.lower().eq('true').sum())
        if 'enforced' in firewall else 0
    )
    selected_model = current.get('model') if running else model
    if selected_model == 'CICIOT2023_MLP':
        st.caption('Operational policy: behavioral detection events are actionable alerts; CICIoT2023 model flags are unverified research warnings. Neither is proof of an intrusion without investigation.')

    if page=='Overview':
        cols=st.columns(4)
        for col,label,value in zip(cols,['Behavioral alerts','ML windows','Unverified ML flags','Actual firewall blocks'],[len(behavioral),len(ml),ml_attacks,real_blocks]):
            col.metric(label,value)
        # NIDPS_OPERATIONAL_ALERT_POLICY_V1: retain all model evidence without
        # converting unvalidated research predictions into incident assertions.
        if ml_attacks and behavioral.empty:
            st.warning(
                f'{ml_attacks} unverified ML attack flag(s); '
                'no behavioral alert recorded. Do not treat raw MLP flags as '
                'confirmed incidents or trigger automatic blocking from them.'
            )
        elif ml_attacks:
            st.info(
                f'{ml_attacks} separate experimental ML attack flag(s) recorded. '
                'Investigate behavioral events independently; ML scores are not corroboration by themselves.'
            )
        st.markdown('### Recent detected threats')
        safe_frame(behavioral,['timestamp','attack_type','source_ip','destination_ip','unique_ports','packet_count'],12)
        st.markdown('### Latest response decisions')
        safe_frame(prevention,['timestamp','attack_type','action','status','mode','duration_seconds'],10)
        st.info('Behavioral events, model predictions, and simulated prevention are separate types of evidence. DRY_RUN never installs a firewall rule.')

    elif page=='Monitoring':
        telemetry=load_live_telemetry(current) if running else None
        t1,t2,t3=st.columns(3)
        t1.metric('Packets captured',int(telemetry.get('packets_captured',0)) if telemetry else '—')
        t2.metric('Recorded ML windows',int(telemetry.get('flows_analyzed',0)) if telemetry else len(ml))
        t3.metric('Session events',int(telemetry.get('total_events',0)) if telemetry else len(df))
        if running:
            st.caption('Capture activity: '+packet_capture_status(telemetry,True))
            if telemetry: st.caption('Last packet UTC: '+str(telemetry.get('last_packet_at','—')))
        else: st.info('Capture is stopped. Choose a recorded session above to inspect historic activity, or use Start monitoring.')
        st.markdown('### Session activity')
        if not df.empty:
            counts=df['event_type'].value_counts().rename_axis('Event type').reset_index(name='Events')
            st.bar_chart(counts.set_index('Event type'),height=240)
        else: st.caption('No activity recorded for this session.')
        st.markdown('### Experimental model predictions (not confirmed incidents)')
        safe_frame(ml,['timestamp','source_ip','destination_ip','prediction','probability','confidence'],30)

    elif page=='Threats':
        st.caption('Operational incident list: independent behavioral detections only. ML classifications are shown separately under Monitoring and Event logs.')
        if behavioral.empty: st.info('No behavioral threats recorded in this session.')
        else:
            opts=['All types']+sorted(behavioral['attack_type'].dropna().astype(str).unique().tolist()) if 'attack_type' in behavioral else ['All types']
            chosen=st.selectbox('Threat type',opts)
            filtered=behavioral if chosen=='All types' else behavioral[behavioral['attack_type'].eq(chosen)]
            safe_frame(filtered,['timestamp','attack_type','source_ip','destination_ip','unique_ports','packet_count','time_window'])
            if len(filtered):
                labels=[f"{i+1} · {row.get('attack_type','Threat')} · {row.get('source_ip','?')}" for i,(_,row) in enumerate(filtered.iterrows())]
                choice=st.selectbox('Inspect an incident',range(len(labels)),format_func=lambda n:labels[n])
                incident=filtered.iloc[choice].dropna().to_dict()
                with st.expander('Incident evidence',expanded=True): st.json(incident)
        st.caption('Live-lab verified scenarios: PortScan, SYN burst, ICMP burst, UDP burst. This is not a population-level accuracy claim.')

    elif page=='Prevention':
        p1,p2,p3=st.columns(3)
        p1.metric('Response decisions',len(prevention))
        p2.metric('Simulated responses',int(prevention['status'].astype(str).eq('SIMULATED').sum()) if 'status' in prevention else 0)
        p3.metric('Recorded real blocks',real_blocks)
        st.markdown('### Response history')
        safe_frame(prevention,['timestamp','attack_type','source_ip','destination_ip','action','status','mode','duration_seconds'],300)
        st.markdown('### Firewall events')
        safe_frame(firewall,['timestamp','source_ip','destination_ip','rule_name','action','status','enforced'],100)
        st.caption('WOULD_BLOCK / SIMULATED means no firewall enforcement. Older REAL-mode evidence may exist in saved sessions; this console does not enable REAL mode.')

    elif page=='Attack lab':
        safe=running and not stopping and (load_live_telemetry(current) or {}).get("status")=="RUNNING" and current.get('mode')=='DRY_RUN' and current.get('interface')=='Ethernet 2'
        if not safe: st.warning('Start monitoring in DRY_RUN on Ethernet 2 to enable packet-based tests. SSH log audit can be used separately.')
        tests=[('Normal HTTP','normal','Payload-bearing HTTP request / response'),('Port scan','portscan','70 bounded TCP port probes'),('SYN burst','syn_flood','45 bounded TCP connection attempts'),('ICMP burst','icmp_flood','30 bounded ICMP echo requests'),('UDP burst','udp_flood','45 bounded UDP datagrams')]
        for start in (0,3):
            cols=st.columns(3)
            for col,item in zip(cols,tests[start:start+3]):
                label,code,help_text=item
                with col:
                    with st.container(border=True):
                        st.markdown(f'**{label}**')
                        st.caption(help_text)
                        if st.button('Run test',key='soc_lab_'+code,disabled=not safe,width='stretch'):
                            try:
                                before=load_live_telemetry(load_state()) or {}
                                started=pd.Timestamp.now(tz='UTC')
                                with st.spinner('Running authorized lab test...'):
                                    output=execute_lab_test(code)
                                st.session_state['soc_lab_result']={'test':label,'code':code,'output':output,'started':str(started),'finished':str(pd.Timestamp.now(tz='UTC')),'run_id':current.get('run_id'),'before_packets':before.get('packets_captured',0)}
                            except Exception as exc:
                                st.session_state['soc_lab_result']={'test':label,'error':str(exc)}
        res=st.session_state.get('soc_lab_result')
        if res:
            st.markdown('### Latest lab test')
            if 'error' in res: st.error(res['test']+': '+res['error'])
            else:
                st.success(res['test']+' traffic generator completed')
                st.code(res['output'],language='text')
                st.caption('Traffic generation alone does not prove detection. Match detection events to this test window.')
                if res.get('run_id')==current.get('run_id') and selected:
                    fresh=df.copy()
                    if 'timestamp' in fresh:
                        dates=pd.to_datetime(fresh['timestamp'],utc=True,errors='coerce')
                        s=pd.to_datetime(res['started'],utc=True,errors='coerce')-pd.Timedelta(seconds=2)
                        e=pd.to_datetime(res['finished'],utc=True,errors='coerce')+pd.Timedelta(seconds=30)
                        fresh=fresh[dates.between(s,e)]
                        if 'source_ip' in fresh: fresh=fresh[fresh['source_ip'].eq('192.168.56.101')]
                    expected={'portscan':'PORT_SCAN','syn_flood':'SYN_FLOOD','icmp_flood':'ICMP_FLOOD','udp_flood':'UDP_FLOOD'}.get(res.get('code'))
                    if expected and 'attack_type' in fresh:
                        fresh=fresh[fresh['attack_type'].eq(expected)]
                    st.markdown('#### Detection evidence in matching time window')
                    safe_frame(fresh,['timestamp','event_type','attack_type','source_ip','action','status','mode'],30)
        st.divider()
        st.markdown('### SSH authentication log audit')
        st.caption('Read-only: no password guessing, no generated login failures. Five actual failed authentications from a known source are required by the detector.')
        if st.button('Check SSH authentication logs',key='soc_ssh_audit'):
            try:
                with st.spinner('Reading Ubuntu SSH journal...'): st.session_state['soc_ssh_report']=ssh_auth_audit()
            except Exception as exc: st.session_state['soc_ssh_report']={'error':str(exc)}
        ssh=st.session_state.get('soc_ssh_report')
        if ssh:
            if 'error' in ssh: st.warning(ssh['error'])
            else:
                st.write('Failed authentication counts by source:',ssh.get('source_counts',{}))
                if ssh.get('alerts'): st.dataframe(pd.DataFrame(ssh['alerts']),hide_index=True,width='stretch')
                else: st.info('No qualifying evidence in the accessible recent SSH log.')

    elif page=='Event logs':
        types=sorted(df['event_type'].dropna().unique().tolist())
        selected_types=st.multiselect('Event type',types,default=types)
        filtered=df[df['event_type'].isin(selected_types)]
        if not filtered.empty:
            term=st.text_input('Search events','',placeholder='IP address, attack type, action...')
            if term:
                mask=filtered.astype(str).apply(lambda c:c.str.contains(term,case=False,regex=False)).any(axis=1)
                filtered=filtered.loc[mask]
        st.caption(f'{len(filtered)} matching events')
        if len(filtered): st.dataframe(filtered.iloc[::-1],hide_index=True,width='stretch')
        st.download_button('Export CSV',filtered.to_csv(index=False).encode('utf-8'),file_name='nidps_events.csv',mime='text/csv')

    elif page=='Model evaluation':
        st.warning('The original CICIoT2023 MLP produced 8/8 attack flags on a recorded normal HTTP lab session. Model-generalization repair has not been validated for deployment.')
        st.caption('The offline evaluation is separate from verified behavioral lab incidents.')
        try:
            from dl_evaluation_tab import render_evaluation
            render_evaluation()
        except Exception as exc:
            st.error(f'Cannot load Deep Learning Evaluation: {exc}')

render_live_page()
st.divider()
st.caption('NIDPS · Security Operations · Evidence from detection logs · Lab-only DRY_RUN console')
