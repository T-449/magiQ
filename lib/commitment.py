import hashlib
import hmac
import os

import oqs

from lib.common import sha256

KEM_ALGO = "ML-KEM-768"
OPENING_LEN = 32


def hash_task(task):
    return sha256(b"MAGIQ/task" + task.encode())


# MAGIQ-C (Appendix H): Com(x; r) = ct || x XOR SHAKE256(K), (ct, K) = Encaps(pk_crs; r).
# ct fixes K, so c binds x; the CRS trapdoor extracts x. Only the simulator
# holds the trapdoor, a real setup discards it. c reveals |x|.

class CRS:
    def __init__(self, pk, trapdoor=None):
        self.pk = pk
        self.trapdoor = trapdoor

    @classmethod
    def setup(cls, keep_trapdoor=False):
        with oqs.KeyEncapsulation(KEM_ALGO) as kem:
            pk = kem.generate_keypair()
            return cls(pk, kem.export_secret_key() if keep_trapdoor else None)


def _stream(key, n):
    return hashlib.shake_256(b"MAGIQ-C/dem" + key).digest(n)


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _ct_len():
    with oqs.KeyEncapsulation(KEM_ALGO) as kem:
        return kem.details["length_ciphertext"]


def commit(crs_pk, message, opening=None):
    opening = opening or os.urandom(OPENING_LEN)
    with oqs.KeyEncapsulation(KEM_ALGO) as kem:
        ct, key = kem.encap_secret_seed(crs_pk, opening)
    return ct + _xor(message, _stream(key, len(message))), opening


def verify(crs_pk, c, message, opening):
    expected, _ = commit(crs_pk, message, opening)
    return hmac.compare_digest(expected, c)


def extract(crs, c):
    n = _ct_len()
    ct, body = c[:n], c[n:]
    with oqs.KeyEncapsulation(KEM_ALGO, secret_key=crs.trapdoor) as kem:
        key = kem.decap_secret(ct)
    return _xor(body, _stream(key, len(body)))


def commit_task(task, variant, crs_pk=None):
    if variant == "magiq":
        return hash_task(task), None
    if crs_pk is None:
        raise RuntimeError("MAGIQ-C needs the CRS public key")
    return commit(crs_pk, task.encode())


COMMIT_COST_LABEL = {"magiq": "SHA-256 H(task)", "magiqc": "ML-KEM-768 Com(task)"}
