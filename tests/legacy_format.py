"""Test fixture: the v2.0 file writer (1 KiB header, no key slots, no policy).
Used only to prove that files made by EncryptX 2.0 can still be decrypted."""
import hashlib
import secrets
import struct

from encryptx.crypto.modern import (ALGORITHMS, AESGCM, CHUNK_SIZE, HNONCE_LEN, SALT_LEN, TRAILER_SIZE, _hkdf,
                                    derive_key, pack_block)

HEADER_SIZE = 1024


class LegacyEncryptor:
    """Push-style encryptor:   write(data) ... write(data)  finish(trailer)

    Only ONE chunk is buffered, so memory does not grow with the file size.
    """

    def __init__(self, out, password: str, algo_name: str, kdf: str,
                 header: dict, chunk_size: int = CHUNK_SIZE):
        self._algo = ALGORITHMS[algo_name]
        self._out = out
        self._chunk = chunk_size
        self._index = 0
        self._buf = bytearray()

        salt = secrets.token_bytes(SALT_LEN)
        header_nonce = secrets.token_bytes(HNONCE_LEN)
        master = derive_key(password, salt, kdf, 32)             # the ONLY slow step

        header = {**header, "algo": algo_name, "chunk": chunk_size}
        enc_header = AESGCM(_hkdf(master, 32, b"EncryptX header")).encrypt(
            header_nonce, pack_block(header, HEADER_SIZE), salt)
        prefix = salt + header_nonce + enc_header
        out.write(prefix)

        self._aad = hashlib.sha256(prefix).digest()
        self._cipher = self._algo.factory(_hkdf(master, self._algo.key_len, b"EncryptX body"))

    def write(self, data) -> None:
        self._buf += data
        # '>' (not '>=') keeps the last chunk buffered, so we know which one is last.
        while len(self._buf) > self._chunk:
            self._emit(bytes(self._buf[:self._chunk]), last=False)
            del self._buf[:self._chunk]

    def finish(self, trailer: dict) -> None:
        self._emit(bytes(self._buf), last=True)
        self._buf.clear()
        nonce = secrets.token_bytes(self._algo.nonce_len)
        block = pack_block(trailer, TRAILER_SIZE)
        self._out.write(nonce + self._cipher.encrypt(nonce, block, self._aad + b"T"))

    def _emit(self, chunk: bytes, last: bool) -> None:
        nonce = secrets.token_bytes(self._algo.nonce_len)
        aad = self._aad + struct.pack(">QB", self._index, last)
        self._out.write(nonce + self._cipher.encrypt(nonce, chunk, aad))
        self._index += 1


