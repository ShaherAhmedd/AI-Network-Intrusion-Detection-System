"""Parse authoritative OpenSSH authentication failures; no password attempts.

Detection requires >= 5 failed-auth log entries from a single known lab source
in a bounded recent-log query. If logs cannot be read, report unavailable.
"""
import ipaddress
import re
from collections import Counter

FAILED = re.compile(r'\bFailed (?:password|publickey|keyboard-interactive/pam)\b', re.I)
SOURCE = re.compile(r'\bfrom\s+((?:\d{1,3}\.){3}\d{1,3})\b', re.I)
LAB_SOURCES = frozenset({'192.168.56.102', '192.168.56.1'})
TARGET = '192.168.56.101'

def analyze_ssh_auth_logs(text, minimum_failures=5, lab_sources=LAB_SOURCES):
    if not 3 <= int(minimum_failures) <= 30:
        raise ValueError('Unsupported threshold')
    counts = Counter()
    for line in text.splitlines():
        if not FAILED.search(line):
            continue
        match = SOURCE.search(line)
        if not match:
            continue
        ip = match.group(1)
        try:
            ipaddress.IPv4Address(ip)
        except ipaddress.AddressValueError:
            continue
        if ip in lab_sources:
            counts[ip] += 1
    return {
        'attack_type': 'SSH_BRUTE_FORCE',
        'detection_method': 'SSH_AUTH_LOG',
        'source_counts': dict(sorted(counts.items())),
        'minimum_failures': minimum_failures,
        'alerts': [
            {'source_ip': src, 'destination_ip': TARGET,
             'failed_authentications': count, 'attack_type': 'SSH_BRUTE_FORCE',
             'confidence_note': 'Failed OpenSSH authentications in the queried interval; could include benign mistakes.'}
            for src, count in sorted(counts.items()) if count >= minimum_failures
        ],
    }
