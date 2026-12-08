"""Persistent virtual-node identity. No MQTT or wire-format assumptions."""
import base64
import hashlib
import json
import os
import secrets
import sqlite3
import stat
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption


def _read_private(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise ValueError("Identity file must be a regular file with owner-only permissions")
        return f.read()


class VirtualIdentity:
    """One identity per data directory; never serialize private material to the API."""

    def __init__(self, directory, node_number, long_name, short_name, import_key=None):
        if not 0 < node_number < 0xffffffff:
            raise ValueError("Invalid node number")
        self.lock = threading.RLock()
        self.directory = Path(directory)
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.directory.is_symlink() or self.directory.stat().st_mode & 0o077:
            raise ValueError("Identity directory must have owner-only permissions")
        path = self.directory / "identity.json"
        if not path.exists():
            key = (X25519PrivateKey.from_private_bytes(_read_private(import_key))
                   if import_key else X25519PrivateKey.generate())
            record = {
                "schema": 1,
                "node_number": node_number,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "private_key": base64.b64encode(key.private_bytes(
                    Encoding.Raw, PrivateFormat.Raw, NoEncryption())).decode("ascii"),
                "packet_start": secrets.randbelow(0xfffffffe) + 1,
            }
            fd, temp = tempfile.mkstemp(dir=self.directory)
            try:
                with os.fdopen(fd, "w") as f:
                    json.dump(record, f)
                    f.flush()
                    os.fsync(f.fileno())
                try:
                    os.link(temp, path)
                    dir_fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        os.fsync(dir_fd)
                    finally:
                        os.close(dir_fd)
                except FileExistsError:
                    pass
            finally:
                os.unlink(temp)
        record = json.loads(_read_private(path))
        if record["schema"] != 1 or record["node_number"] != node_number:
            raise ValueError("Stored identity does not match configured node number")
        self.path = path
        self._private_key = X25519PrivateKey.from_private_bytes(
            base64.b64decode(record["private_key"], validate=True))
        self.node_number = node_number
        self.long_name = long_name
        self.short_name = short_name
        self.created_at = record["created_at"]
        self.packet_start = record["packet_start"]
        self.public_key = self._private_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw)
        self.counter_path = self.directory / "packet-state.db"
        with sqlite3.connect(self.counter_path) as c:
            c.execute("CREATE TABLE IF NOT EXISTS counter (id INTEGER PRIMARY KEY CHECK(id=1), used INTEGER NOT NULL)")
            c.execute("INSERT OR IGNORE INTO counter VALUES (1,0)")

    def reset(self):
        """Atomically rotate the virtual key; preserve node number and packet counter."""
        with self.lock:
            key = X25519PrivateKey.generate()
            record = {
                "schema": 1, "node_number": self.node_number,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "private_key": base64.b64encode(key.private_bytes(
                    Encoding.Raw, PrivateFormat.Raw, NoEncryption())).decode("ascii"),
                "packet_start": self.packet_start,
            }
            fd, temp = tempfile.mkstemp(dir=self.directory)
            try:
                with os.fdopen(fd, "w") as f:
                    json.dump(record,f)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(temp,self.path)
                self._private_key = key
                self.public_key = key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
                self.created_at = record["created_at"]
                dir_fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            finally:
                if os.path.exists(temp):
                    os.unlink(temp)

    @property
    def hex_id(self):
        return f"!{self.node_number:08x}"

    def public_metadata(self):
        return {
            "node_number": self.node_number,
            "hex_id": self.hex_id,
            "long_name": self.long_name,
            "short_name": self.short_name,
            "public_key": base64.b64encode(self.public_key).decode("ascii"),
            "fingerprint": hashlib.sha256(self.public_key).hexdigest(),
            "created_at": self.created_at,
            "key_status": "active",
            "gateway_id": self.hex_id,
            "client_id": "meshweb-" + self.hex_id[1:],
        }

    def exchange(self, peer_public_key):
        """Return raw X25519 shared secret for the protocol implementation."""
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
        return self._private_key.exchange(X25519PublicKey.from_public_bytes(peer_public_key))

    def next_packet_id(self):
        """Allocate a nonzero 32-bit ID transactionally; never wrap into reuse."""
        with sqlite3.connect(self.counter_path, timeout=10) as c:
            c.execute("BEGIN IMMEDIATE")
            used = c.execute("SELECT used FROM counter WHERE id=1").fetchone()[0]
            if used >= 0xfffffffe:
                raise OverflowError("Packet ID space exhausted")
            packet_id = ((self.packet_start - 1 + used) % 0xfffffffe) + 1
            c.execute("UPDATE counter SET used=used+1 WHERE id=1")
        return packet_id
