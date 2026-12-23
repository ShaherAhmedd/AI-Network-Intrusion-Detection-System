import atexit
import subprocess
import sys
from pathlib import Path

import streamlit as st
from scapy.all import get_if_list

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from dashboard_data import get_dashboard_data

STOP_FILE = ROOT / "outputs" / "stop.flag"
STOP_FILE.parent.mkdir(exist_ok=True)

st.title("AI Network Intrusion Detection System")


@st.cache_resource
def capture():
    atexit.register(STOP_FILE.touch)
    return {"process": None}


state = capture()
process = state["process"]
running = process is not None and process.poll() is None

interfaces = get_if_list()
default = interfaces.index("en0") if "en0" in interfaces else 0
interface = st.selectbox("Network interface", interfaces, index=default, disabled=running)

if st.button("Start monitoring", disabled=running):
    STOP_FILE.unlink(missing_ok=True)
    state["process"] = subprocess.Popen([
        sys.executable, str(ROOT / "my_dashboard" / "runner.py"),
        "--interface", interface, "--stop-file", str(STOP_FILE)])
    st.rerun()

if st.button("Stop monitoring", disabled=not running):
    STOP_FILE.touch()
    process.wait(timeout=30)
    st.rerun()

if running:
    st.success("Monitoring is running (DRY_RUN)")
elif process is not None and process.returncode != 0:
    st.error("Capture failed. Check the Terminal.")

st.button("Refresh numbers")

logs = sorted((ROOT / "outputs").glob("detection_*.json"))
if logs:
    log_file = logs[-1]
    st.caption(f"Saved session: {log_file.name}")
else:
    log_file = ROOT / "outputs" / "none.json"
    st.info("No saved sessions yet.")

data = get_dashboard_data(log_file)
summary = data["summary"]

col1, col2, col3 = st.columns(3)
col1.metric("Flows", summary["total_flows"])
col2.metric("ML attacks", summary["attack_flows"])
col3.metric("Behavioral alerts", summary["behavioral_alerts"])


def show(title, table):
    st.subheader(title)
    if table.empty:
        st.info("Nothing yet.")
    else:
        st.dataframe(table.dropna(axis=1, how="all"), hide_index=True)


show("Behavioral alerts", data["behavioral_events"])
show("Prevention decisions (DRY_RUN, not a real block)", data["prevention_events"])
show("Machine learning results", data["ml_events"])