"""
crypto/modern.py - modern authenticated encryption, STREAMING (chunked).

File layout of a .encx file. Nothing is readable: no magic bytes, no file
name, no algorithm name, no conditions - the whole file looks like random data.

    salt (16) | key slots (8 x 60) | header nonce (12) | encrypted header (4096 + 16)
    | chunk record 0 | chunk record 1 | ... | trailer record

    key slot       = nonce | AES-GCM( KEK , file key )         (unused slots are random)
    chunk record   = nonce | AEAD( chunk , AAD = H(prefix) + H(policy) + index + is_last )
    trailer record = nonce | AEAD( fixed 256-byte block , AAD = H(prefix) + H(policy) + "T" )

* ONE random file key opens the file. It is wrapped once per way of opening it:
  the password, a password + "binding" (values of the computer / key file, see
  core/binding.py) for every alternative of the conditions, and (optionally) a recovery
  key. Slot positions are random and unused slots are random bytes, so nobody can tell
  how many ways exist, or whether a recovery key exists.
* A bound slot needs the password AND the real values: no program change can skip that.
* The header (file name, algorithm, kind, compression, CONDITIONS) is encrypted.
* The canonical hash of the conditions H(policy) is mixed into the data key AND into
  the AAD of every record: editing / removing the conditions breaks every chunk.
* The trailer holds the checksum of the ORIGINAL data (see core/file_operations).
* Files written by EncryptX 2.0 (1 KiB header, no slots) are still readable.

Complexity:  time O(n)   memory O(chunk size) = ~1 MiB, whatever the file size.
"""

import base64
import hashlib
import json
import re
import secrets
import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives import hmac as crypto_hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import (
    AESCCM, AESGCM, AESOCB3, ChaCha20Poly1305)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

try:                                   # cryptography >= 43 moved Camellia (removed from the old place in 49)
    from cryptography.hazmat.decrepit.ciphers.algorithms import Camellia
except ImportError:                    # older cryptography
    Camellia = algorithms.Camellia

CHUNK_SIZE = 1 << 20          # 1 MiB of plaintext per chunk
HEADER_SIZE = 4096            # fixed size => neither the file name nor the conditions leak in size
TRAILER_SIZE = 256
SALT_LEN, HNONCE_LEN, TAG_LEN = 16, 12, 16
SLOT_COUNT = 8
SLOT_LEN = 12 + 32 + TAG_LEN                       # nonce + wrapped file key
SLOTS_LEN = SLOT_COUNT * SLOT_LEN
PREFIX_LEN = SALT_LEN + SLOTS_LEN + HNONCE_LEN + HEADER_SIZE + TAG_LEN

LEGACY_HEADER_SIZE = 1024                          # EncryptX 2.0 layout
LEGACY_PREFIX_LEN = SALT_LEN + HNONCE_LEN + LEGACY_HEADER_SIZE + TAG_LEN


class DecryptionFailed(ValueError):
    """EVERY reason to refuse a file looks the same: wrong password, unmet conditions,
    damaged or modified file. Nothing tells an attacker which one it was."""

    MESSAGE = "Wrong password, conditions not met, or the file is damaged."

    def __init__(self, *_args):
        super().__init__(self.MESSAGE)


# ----------------------------------------------------------------------------
# Algorithms. Every class has:  encrypt(nonce, data, aad) / decrypt(nonce, data, aad)
# ----------------------------------------------------------------------------
class EncryptThenMac:
    """Plain cipher + HMAC-SHA256. Needs a 64-byte key (32 encrypt + 32 MAC)."""

    algorithm = algorithms.AES
    mode = modes.CBC
    needs_padding = True            # CBC needs padding, CTR does not

    def __init__(self, key: bytes):
        self.enc_key, self.mac_key = key[:32], key[32:]

    def _mac(self, nonce, aad, ciphertext):
        h = crypto_hmac.HMAC(self.mac_key, hashes.SHA256())
        h.update(aad + nonce + ciphertext)
        return h

    def encrypt(self, nonce, data, aad):
        if self.needs_padding:
            padder = padding.PKCS7(128).padder()
            data = padder.update(data) + padder.finalize()
        encryptor = Cipher(self.algorithm(self.enc_key), self.mode(nonce)).encryptor()
        ciphertext = encryptor.update(data) + encryptor.finalize()
        return ciphertext + self._mac(nonce, aad, ciphertext).finalize()

    def decrypt(self, nonce, blob, aad):
        ciphertext, tag = blob[:-32], blob[-32:]
        self._mac(nonce, aad, ciphertext).verify(tag)        # raises InvalidSignature
        decryptor = Cipher(self.algorithm(self.enc_key), self.mode(nonce)).decryptor()
        data = decryptor.update(ciphertext) + decryptor.finalize()
        if self.needs_padding:
            unpadder = padding.PKCS7(128).unpadder()
            data = unpadder.update(data) + unpadder.finalize()
        return data


class AesCbcHmac(EncryptThenMac):
    pass


class AesCtrHmac(EncryptThenMac):
    mode = modes.CTR
    needs_padding = False


class CamelliaCbcHmac(EncryptThenMac):
    algorithm = Camellia


@dataclass(frozen=True)
class Algorithm:
    name: str
    factory: type
    key_len: int        # bytes
    nonce_len: int      # bytes
    overhead: int       # ciphertext bytes added to a chunk whose size is a multiple of 16


ALGORITHMS = {a.name: a for a in [
    Algorithm("AES-256-GCM", AESGCM, 32, 12, 16),
    Algorithm("AES-192-GCM", AESGCM, 24, 12, 16),
    Algorithm("AES-128-GCM", AESGCM, 16, 12, 16),
    Algorithm("ChaCha20-Poly1305", ChaCha20Poly1305, 32, 12, 16),
    Algorithm("AES-256-CCM", AESCCM, 32, 12, 16),
    Algorithm("AES-256-OCB3", AESOCB3, 32, 12, 16),
    Algorithm("AES-256-CBC + HMAC-SHA256", AesCbcHmac, 64, 16, 48),
    Algorithm("AES-256-CTR + HMAC-SHA256", AesCtrHmac, 64, 16, 32),
    Algorithm("Camellia-256-CBC + HMAC-SHA256", CamelliaCbcHmac, 64, 16, 48),
]}
DEFAULT_ALGORITHM = "AES-256-GCM"
KDFS = ("Scrypt", "PBKDF2-SHA256")


# ----------------------------------------------------------------------------
# Keys: password --(slow KDF, once)--> master --(HKDF)--> header key / body key
# ----------------------------------------------------------------------------
def derive_key(password: str, salt: bytes, kdf: str, length: int) -> bytes:
    data = password.encode("utf-8")
    if kdf == "Scrypt":
        return Scrypt(salt=salt, length=length, n=2**15, r=8, p=1).derive(data)
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=length,
                      salt=salt, iterations=600_000).derive(data)


def _hkdf(master: bytes, length: int, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info).derive(master)


def pack_block(data: dict, size: int) -> bytes:
    """dict -> fixed-size block: 2-byte length + JSON + random padding."""
    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(raw) > size - 2:
        raise ValueError("The file name or the conditions are too long.")
    return struct.pack(">H", len(raw)) + raw + secrets.token_bytes(size - 2 - len(raw))


def unpack_block(block: bytes) -> dict:
    (length,) = struct.unpack(">H", block[:2])
    return json.loads(block[2:2 + length].decode("utf-8"))


# ----------------------------------------------------------------------------
# Recovery key  (opens the file WITHOUT the conditions - keep it somewhere safe)
# ----------------------------------------------------------------------------
def generate_recovery_key() -> str:
    """160 random bits as 8 groups of 4 letters/digits:  ABCD-EFGH-..."""
    text = base64.b32encode(secrets.token_bytes(20)).decode()
    return "-".join(text[i:i + 4] for i in range(0, 32, 4))


def parse_recovery_key(text: str):
    """Recovery key text -> 20 bytes, or None if it is not a recovery key."""
    cleaned = re.sub(r"[\s-]", "", text or "").upper()
    if len(cleaned) != 32:
        return None
    try:
        raw = base64.b32decode(cleaned)
    except Exception:
        return None
    return raw if len(raw) == 20 else None


def _password_kek(password: str, salt: bytes, kdf: str) -> bytes:
    return _hkdf(derive_key(password, salt, kdf, 32), 32, b"EncryptX kek password")


def _bound_kek(password_kek: bytes, binding: bytes, salt: bytes) -> bytes:
    """Key of a slot that also needs the values of the computer (binding). b"" = no binding."""
    if not binding:
        return password_kek
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
                info=b"EncryptX kek bound").derive(password_kek + binding)


def _recovery_kek(raw: bytes, salt: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
                info=b"EncryptX kek recovery").derive(raw)


def policy_hash(policy_json) -> bytes:
    """Hash of the canonical conditions text (or of 'no conditions')."""
    return hashlib.sha256(b"EncryptX policy|" + (policy_json or "").encode("utf-8")).digest()


# ----------------------------------------------------------------------------
# Writing
# ----------------------------------------------------------------------------
class StreamEncryptor:
    """Push-style encryptor:   write(data) ... write(data)  finish(trailer)

    Only ONE chunk is buffered, so memory does not grow with the file size.
    policy_json: canonical conditions text (see core/policy.py) or None.
    recovery_key: text from generate_recovery_key() or None.
    bindings: one secret per way of opening (core/binding.py); b"" = password alone.
              None = just the password.
    """

    def __init__(self, out, password: str, algo_name: str, kdf: str, header: dict,
                 chunk_size: int = CHUNK_SIZE, policy_json=None, recovery_key=None,
                 bindings=None):
        self._algo = ALGORITHMS[algo_name]
        self._out = out
        self._chunk = chunk_size
        self._index = 0
        self._buf = bytearray()

        salt = secrets.token_bytes(SALT_LEN)
        file_key = secrets.token_bytes(32)                       # the real key of this file
        password_kek = _password_kek(password, salt, kdf)        # the ONLY slow step
        keks = [_bound_kek(password_kek, b, salt) for b in dict.fromkeys(bindings or [b""])]
        if recovery_key:
            raw = parse_recovery_key(recovery_key)
            if raw is None:
                raise ValueError("The recovery key is not valid.")
            keks.append(_recovery_kek(raw, salt))

        if len(keks) > SLOT_COUNT:
            raise ValueError("Too many ways to open this file (computers / combinations).")
        slots = [secrets.token_bytes(SLOT_LEN) for _ in range(SLOT_COUNT)]      # decoys
        for position, kek in zip(secrets.SystemRandom().sample(range(SLOT_COUNT), len(keks)), keks):
            nonce = secrets.token_bytes(12)
            slots[position] = nonce + AESGCM(kek).encrypt(nonce, file_key, salt + bytes([position]))
        slots_blob = b"".join(slots)

        pol_hash = policy_hash(policy_json)
        header = {**header, "algo": algo_name, "chunk": chunk_size}
        if policy_json:
            header["policy"] = policy_json
        header_nonce = secrets.token_bytes(HNONCE_LEN)
        enc_header = AESGCM(_hkdf(file_key, 32, b"EncryptX header v3")).encrypt(
            header_nonce, pack_block(header, HEADER_SIZE), salt + slots_blob)
        prefix = salt + slots_blob + header_nonce + enc_header
        out.write(prefix)

        self._aad = hashlib.sha256(prefix).digest() + pol_hash
        self._cipher = self._algo.factory(
            _hkdf(file_key, self._algo.key_len, b"EncryptX body v3" + pol_hash))

    def write(self, data) -> None:
        self._buf += data
        # '>' (not '>=') keeps the last chunk buffered, so we know which one is last.
        while len(self._buf) > self._chunk:
            self._emit(bytes(self._buf[:self._chunk]), last=False)
            del self._buf[:self._chunk]

    def finish(self, trailer: dict) -> None:
        self._emit(bytes(self._buf), last=True)
        self._buf[:] = bytes(len(self._buf))                     # wipe our plaintext buffer
        self._buf.clear()
        nonce = secrets.token_bytes(self._algo.nonce_len)
        block = pack_block(trailer, TRAILER_SIZE)
        self._out.write(nonce + self._cipher.encrypt(nonce, block, self._aad + b"T"))

    def _emit(self, chunk: bytes, last: bool) -> None:
        nonce = secrets.token_bytes(self._algo.nonce_len)
        aad = self._aad + struct.pack(">QB", self._index, last)
        self._out.write(nonce + self._cipher.encrypt(nonce, chunk, aad))
        self._index += 1


# ----------------------------------------------------------------------------
# Reading
# ----------------------------------------------------------------------------
class Decryptor:
    """Opens a .encx file object. Raises DecryptionFailed (always the same message).

    secret    the password OR the recovery key (both are tried)
    bindings  secrets made from the values of THIS computer / the key file the user gave
              (core/binding.candidates()): each one is tried together with the password
    .header        dict stored by the encryptor (name, kind, compressed, ...)
    .policy_json   canonical conditions text or None
    .via_recovery  True when the recovery key opened the file (conditions are skipped)
    .bound         True when the file was opened through a slot that needed those values
    .trailer       dict with the checksum of the original data
    .pieces()      generator of plaintext chunks (each chunk is authenticated)
    """

    def __init__(self, f, secret: str, bindings=()):
        self._f = f
        self.bound = False
        size = f.seek(0, 2)
        f.seek(0)
        if size < LEGACY_PREFIX_LEN:
            raise DecryptionFailed()
        head = f.read(PREFIX_LEN)
        salt = head[:SALT_LEN]

        found = None
        self.via_recovery = False
        raw = parse_recovery_key(secret)
        if raw is not None and len(head) == PREFIX_LEN:                       # 1) recovery key (fast)
            found = self._open_v3(head, _recovery_kek(raw, salt))
            if found:
                self.via_recovery = True
        if found is None:                                                     # 2) password (slow KDF)
            for kdf in KDFS:
                master = derive_key(secret, salt, kdf, 32)
                if len(head) == PREFIX_LEN:
                    password_kek = _hkdf(master, 32, b"EncryptX kek password")
                    for binding in (b"", *bindings):                       # unbound first, then bound
                        found = self._open_v3(head, _bound_kek(password_kek, binding, salt))
                        if found:
                            self.bound = bool(binding)
                            break
                if found is None:
                    found = self._open_legacy(head, master)                   # EncryptX 2.0 files
                if found:
                    self.via_recovery = False
                    break
        if found is None:
            raise DecryptionFailed()

        header, file_key_or_master, prefix_len, aad, body_key_info = found
        algo = ALGORITHMS.get(header.get("algo"))
        if algo is None:
            raise DecryptionFailed()
        self.header = header
        self.policy_json = header.get("policy") if prefix_len == PREFIX_LEN else None
        self.chunk_size = header["chunk"]
        self._algo = algo
        self._prefix_len = prefix_len
        if prefix_len == PREFIX_LEN:
            pol_hash = policy_hash(self.policy_json)
            self._aad = aad + pol_hash
            self._cipher = algo.factory(_hkdf(file_key_or_master, algo.key_len,
                                              b"EncryptX body v3" + pol_hash))
        else:                                                                 # EncryptX 2.0
            self._aad = aad
            self._cipher = algo.factory(_hkdf(file_key_or_master, algo.key_len, b"EncryptX body"))

        # The trailer is a fixed-size record at the very end of the file.
        trailer_len = algo.nonce_len + TRAILER_SIZE + algo.overhead
        self._data_end = size - trailer_len
        if self._data_end - prefix_len < algo.nonce_len + algo.overhead:
            raise DecryptionFailed()
        f.seek(self._data_end)
        record = f.read(trailer_len)
        try:
            block = self._cipher.decrypt(record[:algo.nonce_len], record[algo.nonce_len:],
                                         self._aad + b"T")
        except (InvalidTag, InvalidSignature):
            raise DecryptionFailed()
        self.trailer = unpack_block(block)

    # -- layouts -----------------------------------------------------------------
    @staticmethod
    def _open_v3(head: bytes, kek: bytes):
        salt = head[:SALT_LEN]
        slots_blob = head[SALT_LEN:SALT_LEN + SLOTS_LEN]
        for position in range(SLOT_COUNT):
            slot = slots_blob[position * SLOT_LEN:(position + 1) * SLOT_LEN]
            try:
                file_key = AESGCM(kek).decrypt(slot[:12], slot[12:], salt + bytes([position]))
            except InvalidTag:
                continue
            hn = SALT_LEN + SLOTS_LEN
            try:
                header = unpack_block(AESGCM(_hkdf(file_key, 32, b"EncryptX header v3")).decrypt(
                    head[hn:hn + HNONCE_LEN], head[hn + HNONCE_LEN:PREFIX_LEN], salt + slots_blob))
            except InvalidTag:
                return None
            return header, file_key, PREFIX_LEN, hashlib.sha256(head[:PREFIX_LEN]).digest(), None
        return None

    @staticmethod
    def _open_legacy(head: bytes, master: bytes):
        salt = head[:SALT_LEN]
        try:
            header = unpack_block(AESGCM(_hkdf(master, 32, b"EncryptX header")).decrypt(
                head[SALT_LEN:SALT_LEN + HNONCE_LEN],
                head[SALT_LEN + HNONCE_LEN:LEGACY_PREFIX_LEN], salt))
        except (InvalidTag, ValueError):
            return None
        return header, master, LEGACY_PREFIX_LEN, hashlib.sha256(head[:LEGACY_PREFIX_LEN]).digest(), None

    def pieces(self):
        f, algo = self._f, self._algo
        record_size = algo.nonce_len + self.chunk_size + algo.overhead
        pos, index = self._prefix_len, 0
        f.seek(pos)
        while pos < self._data_end:
            remaining = self._data_end - pos
            last = remaining <= record_size        # the last record is the shorter/final one
            size = min(record_size, remaining)
            record = f.read(size)
            if len(record) != size:
                raise DecryptionFailed()
            aad = self._aad + struct.pack(">QB", index, last)
            try:
                plain = self._cipher.decrypt(record[:algo.nonce_len],
                                             record[algo.nonce_len:], aad)
            except (InvalidTag, InvalidSignature):
                raise DecryptionFailed()
            yield plain
            pos += size
            index += 1
