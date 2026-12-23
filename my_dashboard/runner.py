import runpy
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "src"
sys.path.insert(0, str(SRC))
import live_detection

original_stop = live_detection.LoggedDetectionEngine.stop


def stop_and_save_all(engine):
    live_detection.LiveDetectionEngine.stop(engine)
    engine.flow_manager.inactivity_timeout = float("-inf")
    engine.check_expired_flows()
    original_stop(engine)


live_detection.LoggedDetectionEngine.stop = stop_and_save_all
runpy.run_path(str(SRC / "run_detection.py"), run_name="__main__")