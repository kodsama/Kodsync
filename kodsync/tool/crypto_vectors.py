#!/usr/bin/env python3
"""Writes test/vectors/crypto.json: known answers for the symmetric derivations.

The Dart tests replay these inputs through derive, sealSym's KEK and keyId and
the kit derivations, and compare with the output here. Asymmetric keys, CMS
containers and sizes are checked elsewhere: test/vectors/cms holds OpenSSL
3.5.9 output that test/cms_test.dart verifies and opens.

This script uses none of the package code. HKDF-SHA-512 comes from
cryptography, SHA-512 from hashlib.

Setup (once, outside the project tree):
  python3 -m venv /path/to/venv
  /path/to/venv/bin/pip install cryptography
Run:
  /path/to/venv/bin/python tool/crypto_vectors.py > test/vectors/crypto.json

The inputs come from fixed tags, so re-running reproduces the file byte for
byte. Regenerate it only when a label or a derivation changes, and say so in
the commit.
"""

import hashlib
import json
import struct
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTOCOL = 2


def fixed(tag, n):
    out = b""
    counter = 0
    while len(out) < n:
        out += hashlib.sha512(tag + struct.pack(">I", counter)).digest()
        counter += 1
    return out[:n]


def lp(b):
    return struct.pack(">H", len(b)) + b


def derive(ikm, label, parts, length=64):
    info = b"kodsync/%d/%s" % (PROTOCOL, label.encode()) + b"".join(
        lp(p.encode() if isinstance(p, str) else p) for p in parts
    )
    return HKDF(
        algorithm=hashes.SHA512(), length=length, salt=bytes(64), info=info
    ).derive(ikm)


def hx(b):
    return b.hex()


def build():
    derive_cases = [
        ("record", ["notes", "ABCDEFGHJKMNPQRS"], 64),
        ("keyword", ["notes", "ABCDEFGHJKMNPQRS"], 3),
        ("naming", ["app", "pool/1"], 64),
        ("epoch-auth", ["app", "pool/1"], 64),
        ("recovery-auth", ["app", "pool/1"], 64),
        ("blob-chunk", [b"app", b"pool/1", fixed(b"blob-id", 16)], 64),
        ("backup", ["notes"], 32),
        ("kit-kek", [], 32),
        ("kit-id", [], 32),
    ]
    derive_out = []
    for i, (label, parts, length) in enumerate(derive_cases):
        ikm = fixed(b"derive-ikm-%d" % i, 64)
        derive_out.append(
            {
                "ikm": hx(ikm),
                "label": label,
                "parts": [
                    {"hex": hx(p)} if isinstance(p, bytes) else {"text": p}
                    for p in parts
                ],
                "length": length,
                "out": hx(derive(ikm, label, parts, length)),
            }
        )

    # sealSym: KEK = derive(key, label, [context], 32), keyId = SHA-512(context)[0:32].
    seal_cases = [
        ("record", b"app" + b"pool/1" + fixed(b"record-id", 16), 64),
        ("backup", b"KSBK-prefix-bytes", 64),
        ("blob-chunk", fixed(b"chunk-context", 48), 64),
    ]
    seal_out = []
    for i, (label, context, key_len) in enumerate(seal_cases):
        key = fixed(b"seal-key-%d" % i, key_len)
        seal_out.append(
            {
                "key": hx(key),
                "label": label,
                "context": hx(context),
                "kek": hx(derive(key, label, [context], 32)),
                "keyId": hx(hashlib.sha512(context).digest()[:32]),
            }
        )

    # The kit: both values come from the words' entropy alone.
    entropy = fixed(b"kit-entropy", 32)
    kit_out = {
        "entropy": hx(entropy),
        "kitKek": hx(derive(entropy, "kit-kek", [], 32)),
        "kitId": hx(derive(entropy, "kit-id", [], 32)),
    }

    return {"derive": derive_out, "sealSym": seal_out, "kit": kit_out}


if __name__ == "__main__":
    json.dump(build(), sys.stdout, indent=1)
    sys.stdout.write("\n")
