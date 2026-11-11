"""Chapter 28 domain computation; owned by this backend."""
import hashlib
import ipaddress
import json
import re
import statistics
import time
from collections import deque
from datetime import datetime, timezone
from urllib.parse import urlsplit
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jsonschema import Draft202012Validator

def result(summary, facts, allowed=True, patch=None):
    return {'allowed': bool(allowed), 'summary': summary, 'facts': facts, 'proposed_patch': patch or {}}

def evaluate(record, parameters):
    data = record['data']
    artifact = json.dumps(data['sbom'], sort_keys=True).encode()
    private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex('42' * 32))
    signature = private.sign(artifact)
    tampered = parameters.get('tampered', False)
    try:
        private.public_key().verify(signature, artifact + (b'tampered' if tampered else b''))
        verified = True
    except Exception:
        verified = False
    severe = [item for item in data['sbom'] if item['severity'] in {'critical', 'high'}]
    return result('Synthetic SBOM reviewed and demo Ed25519 signature actually verified.', {'sha256': hashlib.sha256(artifact).hexdigest(), 'signature_verified': verified, 'dependencies': data['sbom'], 'blocking_vulnerabilities': severe, 'trust_limit': 'Public deterministic lab key; not production artifact provenance', 'patch_sla_hours': 24 if severe else 168}, verified and (not severe), {'artifact_review': 'accepted'})
