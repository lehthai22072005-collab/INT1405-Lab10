"""AES-256-GCM packets for multicast and LKH key wrapping."""
import base64
import hashlib
import json
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encode(raw):
    return base64.b64encode(raw).decode('ascii')


def decode(value):
    return base64.b64decode(value, validate=True)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()


def fresh(epoch=1):
    return {'epoch': epoch, 'key': encode(AESGCM.generate_key(bit_length=256))}


def fingerprint(entry):
    return hashlib.sha256(decode(entry['key'])).hexdigest()[:12]


def encrypt(entry, payload, header):
    nonce = os.urandom(12)
    ciphertext = AESGCM(decode(entry['key'])).encrypt(nonce, canonical(payload), canonical(header))
    return {'header': header, 'nonce': encode(nonce), 'ciphertext_and_tag': encode(ciphertext)}


def decrypt(entry, packet):
    raw = AESGCM(decode(entry['key'])).decrypt(
        decode(packet['nonce']), decode(packet['ciphertext_and_tag']), canonical(packet['header']))
    return json.loads(raw)
