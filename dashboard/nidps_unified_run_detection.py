"""Single-capture research observer; original backend remains unmodified."""
import json
import queue
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'src'))
sys.path.insert(0, str(ROOT / 'dashboard'))


class Observer:
    def __init__(self, router, event_path, status_path):
        self.router = router
        self.event_path, self.status_path = Path(event_path), Path(status_path)
        self.q = queue.Queue(maxsize=4096)
        self.done = threading.Event()
        self.invalid = threading.Event()
        self.lock = threading.Lock()
        self.n = dict(received=0, scoped=0, eligible=0, windows=0, flags=0, distinct=0, drops=0)
        self.error = None
        self.telemetry_write_failures = 0
        self.status = 'RUNNING'
        self.thread = threading.Thread(target=self.work, daemon=True)

    def publish(self, required=False, final=False):
        # Windows readers may transiently deny atomic replacement. A status
        # publication is not an inference failure; keep the evidence stream alive.
        with self.lock:
            state = dict(self.n, status=self.status, error=self.error,
                         pending=self.q.qsize(), updated_at=time.time(),
                         telemetry_write_failures=self.telemetry_write_failures)
        tmp = self.status_path.with_suffix('.tmp')
        deadline = time.monotonic() + (3.0 if required or final else .15)
        delay = .01
        while True:
            try:
                tmp.write_text(json.dumps(state), encoding='utf-8')
                tmp.replace(self.status_path)
                return True
            except OSError as exc:
                transient = isinstance(exc, PermissionError) or getattr(exc, 'winerror', None) in (5, 32, 33)
                if transient and time.monotonic() < deadline:
                    time.sleep(delay)
                    delay = min(delay * 2, .05)
                    continue
                self.telemetry_write_failures += 1
                print('AI telemetry publish warning (evidence unaffected):', exc, flush=True)
                if required: raise
                return False

    def fail(self, message):
        with self.lock:
            self.error = str(message)
            self.status = 'ERROR'
        self.invalid.set()

    def start(self):
        self.publish(required=True)
        self.thread.start()

    def submit(self, packet):
        from scapy.all import IP
        with self.lock:
            self.n['received'] += 1
        if IP not in packet or {str(packet[IP].src), str(packet[IP].dst)} != {'192.168.56.1', '192.168.56.101'}:
            return
        with self.lock:
            self.n['scoped'] += 1
        if self.invalid.is_set():
            return
        try:
            self.q.put_nowait(packet.copy())
        except queue.Full:
            with self.lock:
                self.n['drops'] += 1
            self.fail('Analysis queue overflow; further AI scoring suspended.')

    def work(self):
        last = 0
        try:
            with self.event_path.open('x', encoding='utf-8') as log:
                while not self.done.is_set() or not self.q.empty():
                    if self.invalid.is_set():
                        break
                    try:
                        p = self.q.get(timeout=.15)
                    except queue.Empty:
                        p = None
                    if p is not None:
                        event = self.router.add(p)
                        with self.lock:
                            self.n['eligible'] = sum(v for k,v in self.router.counts.items() if k.startswith('accepted_'))
                            if event:
                                log.write(json.dumps(event, allow_nan=False)+'\n'); log.flush()
                                self.n['windows'] += 1
                                self.n['flags'] += int(event['prediction'])
                                self.n['distinct'] += int(event['first_occurrence_in_session'])
                    if time.monotonic() - last >= .5:
                        self.publish(); last = time.monotonic()
        except Exception as exc:
            self.fail(exc)
        finally:
            with self.lock:
                if not self.invalid.is_set(): self.status = 'STOPPED'
            if not self.publish(final=True):
                print('AI final status could not be persisted; assess the session using its evidence log.', flush=True)
            if self.error: print('AI observer error:', self.error, flush=True)

    def stop(self):
        self.done.set()
        self.thread.join(timeout=30)
        if self.thread.is_alive():
            self.fail('Analysis did not finish before shutdown; results incomplete.')
            print('AI observer shutdown incomplete', flush=True)


def main():
    from scapy.all import get_if_addr
    import run_detection as original
    from nidps_live_research_panel import verified_bundle, AuditedRouter
    import torch
    def arg(name): return sys.argv[sys.argv.index(name)+1]
    if arg('--interface') != 'Ethernet 2' or arg('--prevention-mode') != 'DRY_RUN' or arg('--model') != 'CICIOT2023_MLP':
        raise RuntimeError('Only the existing isolated DRY_RUN PyTorch configuration is allowed.')
    if get_if_addr('Ethernet 2') != '192.168.56.1': raise RuntimeError('Host-only adapter address mismatch.')
    telemetry = Path(arg('--telemetry-file')).resolve()
    if telemetry.parent != ROOT / '.nidps_dashboard_runtime': raise RuntimeError('Invalid telemetry path.')
    bundle = verified_bundle(ROOT)
    from nidps_step673_step668_inference import Step668ResearchInference
    from nidps_step675_protocol_window_adapter import ProtocolWindowAdapter
    torch.set_num_threads(2)
    pack = bundle/'checkpoints'
    model = Step668ResearchInference(ROOT, pack/'mlp_log_timing_residual_candidate_research_only.pt', pack/'nidps_step659_manifest_fpr_candidate_research_only.pt')
    from nidps_protocol_specialists import ProtocolResearchRouter
    router = ProtocolResearchRouter(AuditedRouter(model, ProtocolWindowAdapter), ROOT / "research_protocol_context")
    obs = Observer(router, telemetry.with_suffix('.ai.jsonl'), telemetry.with_suffix('.ai.status.json'))
    parent = original.LoggedDetectionEngine

    class ObservedEngine(parent):
        def start(self):
            super().start()
            try: obs.start()
            except Exception:
                super().stop(); raise

        def process_packet(self, packet):
            result = super().process_packet(packet)
            obs.submit(packet)
            return result

        def stop(self):
            try: super().stop()
            finally: obs.stop()

    original.LoggedDetectionEngine = ObservedEngine
    print('Unified capture: original engine + read-only AI observer, DRY_RUN.', flush=True)
    original.main()


if __name__ == '__main__': main()
