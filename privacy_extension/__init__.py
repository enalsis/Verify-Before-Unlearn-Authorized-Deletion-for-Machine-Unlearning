"""Optional, backward-compatible requester-privacy relay for VBU V6.

Protects identity from downstream worker-facing credentials. This is not ZK.
"""
from .relay import PrivacyRelay, PrivacyError
