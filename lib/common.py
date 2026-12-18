import base64
import hashlib
import hmac
import json
import os
import threading
import time
from typing import Optional

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_config():
    with open(os.path.join(ROOT_DIR, "config.json")) as f:
        return json.load(f)


_CFG = load_config()
DEBUG = _CFG.get("debug", False)


def debug(tag, msg):
    if DEBUG:
        print(f"  [DEBUG][{tag}] {msg}")


def keys_dir(*parts):
    p = os.path.join(ROOT_DIR, _CFG["paths"]["keys"], *parts)
    os.makedirs(p, exist_ok=True)
    return p


def certs_dir(*parts):
    p = os.path.join(ROOT_DIR, _CFG["paths"]["certs"], *parts)
    os.makedirs(p, exist_ok=True)
    return p


def registries_dir():
    p = os.path.join(ROOT_DIR, _CFG["paths"]["registries"])
    os.makedirs(p, exist_ok=True)
    return p


def safe_name(s):
    return s.replace("@", "_at_").replace(":", "_")


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text)


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def create_key(length=32):
    return os.urandom(length)


def prf(key, *params):
    message = b""
    for p in params:
        if isinstance(p, int):
            message += p.to_bytes(4, "big")
        elif isinstance(p, str):
            message += p.encode("utf-8")
        elif isinstance(p, bytes):
            message += p
        else:
            message += str(p).encode("utf-8")
    return hmac.new(key, message, hashlib.sha256).digest()


def prf_verify(key: bytes, data: bytes, tag: bytes) -> bool:
    return hmac.compare_digest(prf(key, data), tag)


def canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def save_bytes(data, path):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    debug("IO", f"wrote {len(data)}B to {path}")


def save_json(obj, path):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w") as f:
        json.dump(obj, f, indent=2)
    debug("IO", f"json to {path}")


_TAG_BYTES = 0x01
_TAG_STR = 0x02
_TAG_INT = 0x03


# Typed and length-prefixed so distinct tuples never share an encoding: with
# plain concatenation (Q=20, Delta=3600) and (Q=203, Delta=600) collide.
def build_tuple_message(*fields):
    out = bytearray()
    for f in fields:
        if isinstance(f, bool):
            # bool is an int subclass and would silently encode as 0/1.
            raise TypeError("build_tuple_message: bool is ambiguous, pass int")
        elif isinstance(f, int):
            tag, value = _TAG_INT, f.to_bytes(8, "big", signed=True)
        elif isinstance(f, bytes):
            tag, value = _TAG_BYTES, f
        elif isinstance(f, bytearray):
            tag, value = _TAG_BYTES, bytes(f)
        elif isinstance(f, str):
            tag, value = _TAG_STR, f.encode()
        else:
            raise TypeError(
                f"build_tuple_message: unsupported field type "
                f"{type(f).__name__}, encode explicitly as bytes/str/int")
        out += bytes([tag])
        out += len(value).to_bytes(4, "big")
        out += value
    return bytes(out)


def personalized_hash_chain(seed, length, context):
    chain = [seed]
    value = seed
    for i in range(1, length + 1):
        value = hashlib.sha256(value + i.to_bytes(4, "big") + context).digest()
        chain.append(value)
    return chain


def verify_chain_element(element, position, chain_length, image, context):
    if position < 0 or position > chain_length:
        return False
    value = element
    for i in range(position + 1, chain_length + 1):
        value = hashlib.sha256(value + i.to_bytes(4, "big") + context).digest()
    return value == image


def verify_chain_step(current: bytes, step_idx: int,
                      context: bytes, expected: bytes) -> bool:
    return hashlib.sha256(
        current + step_idx.to_bytes(4, "big") + context
    ).digest() == expected


# sid = nonce || c_task. Chains hash H(sid) rather than sid so the
# per-message cost does not depend on the size of the task commitment.
SID_NONCE_LEN = 16
VARIANTS = ("magiq", "magiqc")


def protocol_variant():
    raw = os.environ.get("MAGIQ_VARIANT") or _CFG.get("variant", "magiq")
    variant = raw.lower().replace("-", "").replace("_", "")
    if variant not in VARIANTS:
        raise ValueError(f"unknown protocol variant {raw!r}, use one of {VARIANTS}")
    return variant


def make_sid(c_task):
    return os.urandom(SID_NONCE_LEN) + c_task


def sid_digest(sid):
    return hashlib.sha256(b"MAGIQ/sid" + sid).digest()


def chain_context(sid, peer_aid):
    return sid_digest(sid) + peer_aid.encode()


def chain_seed(eta, sid, aid_owner, aid_peer, addr):
    return prf(eta, build_tuple_message(sid_digest(sid), aid_owner,
                                        aid_peer, int(addr)))


class ReplayCache:
    def __init__(self):
        self._seen = {}
        self._lock = threading.Lock()

    def claim(self, entries):
        now = time.time()
        with self._lock:
            for key in [k for k, exp in self._seen.items()
                        if exp is not None and exp < now]:
                del self._seen[key]
            for key, _ in entries:
                if key in self._seen:
                    return key
            for key, expires_at in entries:
                self._seen[key] = expires_at
        return None


def _mt_leaf(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def _mt_node(a: bytes, b: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + a + b).digest()


def build_merkle_tree(leaves):
    if not leaves:
        raise ValueError("build_merkle_tree: empty leaves")
    level = [_mt_leaf(leaf) for leaf in leaves]
    levels = [level]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(_mt_node(left, right))
        levels.append(nxt)
        level = nxt
    return level[0], levels


def get_merkle_proof(levels, leaf_idx):
    proof = []
    idx = leaf_idx
    for lvl in levels[:-1]:
        sib = idx ^ 1
        if sib >= len(lvl):
            sib = idx
        proof.append(lvl[sib])
        idx >>= 1
    return proof


def merkle_depth(n_leaves: int) -> int:
    if n_leaves < 1:
        raise ValueError("merkle_depth: n_leaves must be >= 1")
    d, n = 0, n_leaves
    while n > 1:
        n = (n + 1) // 2
        d += 1
    return d


# n_leaves must be the signed leaf count: odd levels duplicate the last node,
# so without it a prover can open a phantom extra leaf.
def verify_merkle_proof(root: bytes, leaf: bytes, proof, leaf_idx: int,
                        n_leaves: Optional[int] = None) -> bool:
    if n_leaves is not None:
        if not (0 <= leaf_idx < n_leaves):
            return False
        if len(proof) != merkle_depth(n_leaves):
            return False
    h = _mt_leaf(leaf)
    idx = leaf_idx
    for sib in proof:
        h = _mt_node(sib, h) if idx & 1 else _mt_node(h, sib)
        idx >>= 1
    return h == root


def icp_time_leaf(idx: int, peer_aid: str, delta: int) -> bytes:
    return canonical_json([int(idx), str(peer_aid), int(delta)])
