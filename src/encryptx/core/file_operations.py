"""
core/file_operations.py - everything that touches files (no GUI code).

    Checksum   hash_path(), matching_algorithms()
    Encrypt    encrypt_path()   file/folder -> NAME.encx
    Decrypt    decrypt_path()   NAME.encx  -> file/folder (+ checksum check)

Design (why it is fast and light):

* STREAMING. Data flows  disk -> [hash] -> [compress] -> encrypt -> disk  in 1 MiB
  pieces, so memory stays ~constant (O(1)) and the time is a single O(n) pass.
* FOLDERS are streamed through an in-memory TAR into the encryptor - no temporary
  .zip file (saves a full extra write + read and O(n) disk space).
* The checksum is computed in the SAME pass that reads the data (no second read).
  When restoring, it is computed while writing (no second read either).
* VERIFY: after encrypting, the new file is decrypted in the background into "nowhere"
  (nothing is written) and its hash is compared with the hash of the original. Only then
  is the .encx file put in place - so a broken encryption can never replace your data.
* CONDITIONS: a policy (core/policy.py) is stored encrypted inside the file and checked
  before anything is decrypted. Every refusal looks the same and takes the same time.
* Plain checksum of a file/folder reads the data ONCE and feeds every algorithm
  (hashlib releases the GIL, so the algorithms run in parallel threads).
"""

import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import tarfile
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, Iterator, List, Optional

from ..crypto.modern import (ALGORITHMS, CHUNK_SIZE, DEFAULT_ALGORITHM, KDFS, DecryptionFailed,
                             Decryptor, StreamEncryptor)
from . import binding as binding_mod
from . import policy as policy_mod
from .secure_delete import remove as remove_source          # noqa: F401  (re-exported)

EXTENSION = ".encx"
READ_BLOCK = 1 << 20
COMPRESSION_LEVEL = 6          # level 9 is ~3-5x slower for only a few % smaller output

# Already-compressed formats: compressing them again only wastes CPU time.
INCOMPRESSIBLE = {
    ".zip", ".7z", ".rar", ".gz", ".bz2", ".xz", ".zst", ".jpg", ".jpeg", ".png",
    ".gif", ".webp", ".mp3", ".mp4", ".mkv", ".avi", ".mov", ".flac", ".aac", ".ogg",
    ".docx", ".xlsx", ".pptx", ".pdf", EXTENSION,
}

Progress = Optional[Callable[[float], None]]


FAIL_FLOOR = 3.0         # a refused file ALWAYS takes at least this long (seconds) ...
NET_BUDGET = 2.0         # ... and the network checks never take longer than this


class OperationCancelled(Exception):
    pass


class VerificationFailed(RuntimeError):
    """The freshly encrypted file could not be decrypted back to the original."""


def _check(cancel) -> None:
    if cancel is not None and cancel.is_set():
        raise OperationCancelled("Cancelled")


# ----------------------------------------------------------------------------
# Small helpers
# ----------------------------------------------------------------------------
def unique_path(path: Path) -> Path:
    """If the path exists, return 'name (1).ext', 'name (2).ext', ..."""
    if not path.exists():
        return path
    i = 1
    while True:
        candidate = path.with_name(f"{path.stem} ({i}){path.suffix}")
        if not candidate.exists():
            return candidate
        i += 1


def delete_path(path) -> None:
    path = str(path)
    if os.path.isdir(path):
        shutil.rmtree(path, ignore_errors=True)
    elif os.path.exists(path):
        os.remove(path)


def read_blocks(path, cancel=None, size: int = READ_BLOCK) -> Iterator[bytes]:
    with open(path, "rb", buffering=0) as f:
        while True:
            _check(cancel)
            block = f.read(size)
            if not block:
                return
            yield block


def iter_folder_entries(root) -> Iterator[tuple]:
    """Yield (relative_posix_path, absolute_path, is_dir, size) in ONE fixed order.

    Depth-first, names sorted inside every folder, symlinks skipped. Encrypting,
    restoring and checksumming a folder all use this order, so the folder checksum
    is identical everywhere.
    """
    def walk(abs_dir: str, rel_dir: str):
        with os.scandir(abs_dir) as it:
            entries = sorted(it, key=lambda e: e.name)
        for e in entries:
            if e.is_symlink():
                continue
            rel = f"{rel_dir}/{e.name}" if rel_dir else e.name
            if e.is_dir(follow_symlinks=False):
                yield rel, e.path, True, 0
                yield from walk(e.path, rel)
            elif e.is_file(follow_symlinks=False):
                yield rel, e.path, False, e.stat(follow_symlinks=False).st_size
    yield from walk(str(root), "")


def path_size(path) -> int:
    if os.path.isdir(path):
        return sum(size for _, _, is_dir, size in iter_folder_entries(path) if not is_dir)
    return os.path.getsize(path)


# ----------------------------------------------------------------------------
# Checksums
# ----------------------------------------------------------------------------
class Crc32:
    """Same interface as hashlib objects."""

    def __init__(self):
        self.value = 0

    def update(self, data) -> None:
        self.value = zlib.crc32(data, self.value)

    def hexdigest(self) -> str:
        return f"{self.value & 0xFFFFFFFF:08x}"


CHECKSUM_ALGOS = {
    "MD5": "md5", "SHA-1": "sha1", "SHA-224": "sha224", "SHA-256": "sha256",
    "SHA-384": "sha384", "SHA-512": "sha512", "SHA3-256": "sha3_256",
    "SHA3-512": "sha3_512", "BLAKE2b": "blake2b", "BLAKE2s": "blake2s", "CRC32": None,
}


def new_hasher(name: str):
    return Crc32() if name == "CRC32" else hashlib.new(CHECKSUM_ALGOS[name])


def entry_header(rel: str, is_dir: bool, size: int) -> bytes:
    """What is hashed for a folder entry BEFORE its content (names + sizes count)."""
    name = rel.encode("utf-8")
    if is_dir:
        return b"D\0" + name + b"\0"
    return b"F\0" + name + b"\0" + size.to_bytes(8, "big")


class HashGroup:
    """Feeds the same data to several hashers (in parallel for big blocks)."""

    PARALLEL_MIN = 64 * 1024

    def __init__(self, names):
        self.hashers = {n: new_hasher(n) for n in names}
        self._pool = ThreadPoolExecutor(len(self.hashers)) if len(self.hashers) > 1 else None

    def update(self, data) -> None:
        if self._pool and len(data) >= self.PARALLEL_MIN:
            for f in [self._pool.submit(h.update, data) for h in self.hashers.values()]:
                f.result()
        else:
            for h in self.hashers.values():
                h.update(data)

    def hexdigests(self) -> Dict[str, str]:
        return {n: h.hexdigest() for n, h in self.hashers.items()}

    def close(self) -> None:
        if self._pool:
            self._pool.shutdown()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def hash_path(path, names=None, progress: Progress = None, cancel=None) -> Dict[str, str]:
    """Checksum of a file (standard hash of its bytes) or of a folder
    (hash of every entry's name, size and content in a fixed order).
    Reads the data once for all algorithms."""
    names = list(names or CHECKSUM_ALGOS)
    total = max(path_size(path), 1)
    done = 0

    def advance(n: int) -> None:
        nonlocal done
        done += n
        if progress:
            progress(min(done / total, 1.0))

    with HashGroup(names) as group:
        if os.path.isdir(path):
            for rel, abs_path, is_dir, size in iter_folder_entries(path):
                group.update(entry_header(rel, is_dir, size))
                if not is_dir:
                    for block in read_blocks(abs_path, cancel, 4 * READ_BLOCK):
                        group.update(block)
                        advance(len(block))
        else:
            for block in read_blocks(path, cancel, 4 * READ_BLOCK):
                group.update(block)
                advance(len(block))
        return group.hexdigests()


def extract_candidates(text: str) -> List[str]:
    """Hex strings found in the text. Accepts '0xABC', 'sha256:ABC', or a whole
    'sha256sum' output line ('<hash>  file.txt')."""
    found = []
    for token in re.split(r"[\s:=,;]+", text.strip().lower()):
        token = token[2:] if token.startswith("0x") else token
        if token and re.fullmatch(r"[0-9a-f]+", token):
            found.append(token)
    return found


def matching_algorithms(digests: Dict[str, str], text: str) -> List[str]:
    """Names of the algorithms whose digest equals the hash typed by the user."""
    candidates = set(extract_candidates(text))
    return [name for name, digest in digests.items() if digest.lower() in candidates]


# ----------------------------------------------------------------------------
# Encrypt
# ----------------------------------------------------------------------------
class _CountingReader:
    """File wrapper used by tarfile: hashes + counts the bytes it hands out."""

    def __init__(self, f, hasher, advance, cancel):
        self._f, self._hasher, self._advance, self._cancel = f, hasher, advance, cancel

    def read(self, n=-1):
        _check(self._cancel)
        data = self._f.read(n)
        if self._hasher:
            self._hasher.update(data)
        self._advance(len(data))
        return data


class _TarSink:
    """File-like object that forwards what tarfile writes to a callback."""

    def __init__(self, feed):
        self._feed = feed

    def write(self, data) -> int:
        self._feed(bytes(data))
        return len(data)


def _pack_folder(src: Path, feed, hasher, advance, cancel) -> None:
    with tarfile.open(fileobj=_TarSink(feed), mode="w|", format=tarfile.PAX_FORMAT,
                      bufsize=CHUNK_SIZE) as tar:
        for rel, abs_path, is_dir, _ in iter_folder_entries(src):
            _check(cancel)
            info = tar.gettarinfo(abs_path, arcname=rel)
            if info is None:
                continue
            info.uid = info.gid = 0                    # do not store owner names
            info.uname = info.gname = ""
            if is_dir:
                if hasher:
                    hasher.update(entry_header(rel, True, 0))
                tar.addfile(info)
            else:
                if hasher:
                    hasher.update(entry_header(rel, False, info.size))
                with open(abs_path, "rb") as fh:
                    tar.addfile(info, _CountingReader(fh, hasher, advance, cancel))


class _Fan:
    """Feeds the same bytes to several hashers."""

    def __init__(self, *hashers):
        self._hashers = [h for h in hashers if h is not None]

    def update(self, data) -> None:
        for h in self._hashers:
            h.update(data)


def _sleep(seconds: float, cancel=None) -> None:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        _check(cancel)
        time.sleep(min(0.05, max(0.0, end - time.monotonic())))


def verify_encrypted(path, password: str, expected_sha256: str, progress: Progress = None,
                     cancel=None, bindings=()) -> None:
    """Decrypt the .encx file into NOWHERE and compare the hash of what comes out with the
    hash of the original. Raises VerificationFailed. (The conditions are not checked here:
    this only proves that the encryption itself works.)"""
    size = max(os.path.getsize(path), 1)
    hasher = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            dec = Decryptor(f, password, bindings)

            def pieces() -> Iterator[bytes]:
                for piece in dec.pieces():
                    _check(cancel)
                    if progress:
                        progress(min(f.tell() / size, 1.0))
                    yield piece

            stream = _decompress(pieces()) if dec.header["compressed"] else pieces()
            if dec.header["kind"] == "tar":
                _unpack_folder(stream, None, hasher, cancel)
            else:
                for block in stream:
                    hasher.update(block)
    except DecryptionFailed:
        raise VerificationFailed("Verification failed: the encrypted file could not be read back. "
                                 "Your original was not touched.")
    if not hmac.compare_digest(hasher.hexdigest(), expected_sha256):
        raise VerificationFailed("Verification failed: the decrypted data differs from the "
                                 "original. Your original was not touched.")


def encrypt_path(src, out_dir, password: str, algo: str = DEFAULT_ALGORITHM,
                 kdf: str = KDFS[0], compress: bool = True, hide_name: bool = True,
                 checksum_algo: Optional[str] = None, progress: Progress = None,
                 cancel=None, on_checksum: Optional[Callable[[str, str], None]] = None,
                 policy: Optional[dict] = None, recovery_key: Optional[str] = None,
                 verify: bool = True, stage: Optional[Callable] = None,
                 bind: bool = False, keyfile_hashes: Optional[dict] = None) -> str:
    """Encrypt a file or folder into  out_dir/NAME.encx  and return that path.

    checksum_algo  e.g. "SHA-256": the hash of the original is stored (encrypted) in the file
                   and checked again by decrypt_path().  on_checksum(alg, digest) reports it.
    policy         conditions to open the file (core/policy.py), stored encrypted.
    recovery_key   text from crypto.modern.generate_recovery_key(): opens the file WITHOUT
                   the conditions.
    verify         decrypt the result in the background before keeping it (default: yes).
    stage          stage(name, first, last): which part of the 0..1 progress is running now.
    bind           put the values of hwid / tenant / key file conditions into the key (core/binding.py):
                   only a computer that has them can open the file, even without the checks.
    keyfile_hashes {fingerprint: sha256 of the key file} for the key files used in the conditions.
    """
    src = Path(src)
    if not src.exists():
        raise FileNotFoundError(str(src))
    is_dir = src.is_dir()
    if compress and not is_dir and src.suffix.lower() in INCOMPRESSIBLE:
        compress = False
    policy_json = policy_mod.canonical(policy) if policy else None
    bindings = (binding_mod.alternatives(policy_mod.normalize(policy), keyfile_hashes)
                if policy and bind else None)

    total = max(path_size(src), 1)
    hasher = new_hasher(checksum_algo) if checksum_algo else None
    verify_hasher = hashlib.sha256() if verify else None
    fan = _Fan(hasher, verify_hasher)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    name = (secrets.token_hex(8) if hide_name else src.name) + EXTENSION
    out_path = unique_path(out_dir / name)
    part = out_path.with_name(out_path.name + ".part")     # written first, renamed at the end
    share = 0.6 if verify else 1.0                          # part of the progress bar for encrypting
    done = 0

    def advance(n: int) -> None:
        nonlocal done
        done += n
        if progress:
            progress(min(done / total, 1.0) * share)

    try:
        if stage:
            stage("Encrypting", 0.0, share)
        with open(part, "wb") as out:
            enc = StreamEncryptor(out, password, algo, kdf, {
                "name": src.name, "kind": "tar" if is_dir else "file", "compressed": compress},
                policy_json=policy_json, recovery_key=recovery_key, bindings=bindings)
            compressor = zlib.compressobj(COMPRESSION_LEVEL) if compress else None

            def feed(data: bytes) -> None:
                enc.write(compressor.compress(data) if compressor else data)

            if is_dir:
                _pack_folder(src, feed, fan, advance, cancel)
            else:
                for block in read_blocks(src, cancel):
                    fan.update(block)
                    feed(block)
                    advance(len(block))
            if compressor:
                enc.write(compressor.flush())
            enc.finish({"alg": checksum_algo, "digest": hasher.hexdigest()} if hasher
                       else {"alg": None})
            if hasher and on_checksum:
                on_checksum(checksum_algo, hasher.hexdigest())
            out.flush()
            os.fsync(out.fileno())                           # really on disk before we test it

        if verify:                                           # the "hidden" decryption test
            if stage:
                stage("Verifying", share, 1.0)
            verify_encrypted(part, password, verify_hasher.hexdigest(),
                             (lambda f: progress(share + (1 - share) * f)) if progress else None,
                             cancel, bindings or ())
        if progress:
            progress(1.0)
        os.replace(part, out_path)
    except BaseException:
        part.unlink(missing_ok=True)
        raise
    return str(out_path)


# ----------------------------------------------------------------------------
# Decrypt
# ----------------------------------------------------------------------------
@dataclass
class DecryptResult:
    path: str
    checksum: str                    # "verified" | "mismatch" | "none"
    algorithm: Optional[str] = None
    conditions: str = "none"         # "none" | "met" | "recovery" (opened with the recovery key)


class PieceReader(io.RawIOBase):
    """Turns an iterator of byte pieces into a readable file object (for tarfile)."""

    def __init__(self, pieces):
        self._it = iter(pieces)
        self._piece, self._pos = b"", 0

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:
        while self._pos >= len(self._piece):
            try:
                self._piece, self._pos = next(self._it), 0
            except StopIteration:
                return 0
        n = min(len(b), len(self._piece) - self._pos)
        b[:n] = self._piece[self._pos:self._pos + n]
        self._pos += n
        return n

    def drain(self) -> None:
        for _ in self._it:       # reading to the end makes sure EVERY chunk is verified
            pass


def _decompress(pieces) -> Iterator[bytes]:
    d = zlib.decompressobj()
    for piece in pieces:
        data = piece
        while data:
            out = d.decompress(data, 4 * READ_BLOCK)     # bounded output => bounded memory
            if out:
                yield out
            data = d.unconsumed_tail
    tail = d.flush()
    if tail:
        yield tail
    if not d.eof:                                  # zlib does not complain about a cut-off stream
        raise DecryptionFailed()


def _unpack_folder(pieces, dest: Optional[Path], hasher, cancel) -> None:
    """Extract the tar stream into dest. dest=None: read + hash only, write nothing."""
    root = None
    if dest is not None:
        dest.mkdir()
        root = dest.resolve()
    reader = PieceReader(pieces)
    with tarfile.open(fileobj=reader, mode="r|") as tar:
        for member in tar:
            _check(cancel)
            target = None
            if root is not None:
                target = (root / member.name).resolve()
                if target != root and root not in target.parents:
                    raise ValueError("Unsafe path inside the archive.")
            if member.isdir():
                if hasher:
                    hasher.update(entry_header(member.name, True, 0))
                if target is not None:
                    target.mkdir(parents=True, exist_ok=True)
            elif member.isreg():
                if hasher:
                    hasher.update(entry_header(member.name, False, member.size))
                source = tar.extractfile(member)
                out = None
                if target is not None:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    out = open(target, "wb")
                try:
                    while True:
                        block = source.read(READ_BLOCK)
                        if not block:
                            break
                        if hasher:
                            hasher.update(block)
                        if out:
                            out.write(block)
                finally:
                    if out:
                        out.close()
                if target is not None:
                    try:
                        os.utime(target, (member.mtime, member.mtime))
                    except OSError:
                        pass
            else:
                raise ValueError("Unsupported entry inside the archive.")
    reader.drain()


def decrypt_path(src, out_dir, password: str, progress: Progress = None, cancel=None,
                 check_policy: bool = True, env=None, keyfile: Optional[str] = None) -> DecryptResult:
    """Decrypt NAME.encx into out_dir, restoring the original name.

    password   the password OR the recovery key (a recovery key skips the conditions)
    keyfile    path of a key file, if the conditions need one
    Refusals (wrong password, unmet conditions, damaged file) raise DecryptionFailed - always
    the same message, and never faster than FAIL_FLOOR seconds, so nothing reveals the reason.
    """
    started = time.monotonic()
    try:
        return _decrypt_path(src, out_dir, password, progress, cancel, check_policy, env, keyfile)
    except DecryptionFailed:
        _sleep(FAIL_FLOOR - (time.monotonic() - started), cancel)
        raise


def _decrypt_path(src, out_dir, password, progress, cancel, check_policy, env,
                  keyfile) -> DecryptResult:
    src = Path(src)
    total = max(src.stat().st_size, 1)
    out_dir = Path(out_dir)

    if env is None:
        from ..platform.environment import Environment
        env = Environment(budget=NET_BUDGET, keyfile=keyfile)
    # what THIS computer can present to a bound key slot (computer id, tenant, key file)
    candidates = binding_mod.candidates(*env.binding_values())

    with open(src, "rb") as f:
        dec = Decryptor(f, password, candidates)             # DecryptionFailed if wrong password
        header, trailer = dec.header, dec.trailer
        conditions = "none"
        if dec.policy_json:
            if dec.via_recovery:
                conditions = "recovery"
            elif check_policy:
                try:
                    env.prefetch(policy_mod.leaf_types(
                        policy_mod.normalize(json.loads(dec.policy_json))))
                except (ValueError, TypeError):
                    raise DecryptionFailed()
                if not policy_mod.permits(dec.policy_json, env):
                    raise DecryptionFailed()                 # same error as a wrong password
                conditions = "met"
        out_dir.mkdir(parents=True, exist_ok=True)

        algorithm = trailer.get("alg")
        hasher = new_hasher(algorithm) if algorithm else None
        name = Path(header.get("name") or "decrypted").name or "decrypted"

        def pieces() -> Iterator[bytes]:
            for piece in dec.pieces():
                _check(cancel)
                if progress:
                    progress(min(f.tell() / total, 1.0))
                yield piece

        stream = _decompress(pieces()) if header["compressed"] else pieces()
        out_path = unique_path(out_dir / name)

        if header["kind"] == "tar":
            try:
                _unpack_folder(stream, out_path, hasher, cancel)
            except BaseException:
                shutil.rmtree(out_path, ignore_errors=True)
                raise
        else:
            part = out_path.with_name(out_path.name + ".part")
            try:
                with open(part, "wb") as out:
                    for block in stream:
                        if hasher:
                            hasher.update(block)
                        out.write(block)
                os.replace(part, out_path)
            except BaseException:
                part.unlink(missing_ok=True)
                raise

    if progress:
        progress(1.0)                                        # the trailer is not counted above
    if hasher is None:
        return DecryptResult(str(out_path), "none", None, conditions)
    same = hmac.compare_digest(hasher.hexdigest(), trailer.get("digest", ""))
    return DecryptResult(str(out_path), "verified" if same else "mismatch", algorithm, conditions)
