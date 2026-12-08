import tempfile
import os
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption

from virtual_identity import VirtualIdentity


@unittest.skipUnless(os.name=='posix','Owner-only POSIX identity storage requires Linux')
class IdentityTests(unittest.TestCase):
    def test_restart_and_packet_ids(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root) / "identity"
            a = VirtualIdentity(directory, 1234, "Example", "EX")
            first = a.next_packet_id()
            b = VirtualIdentity(directory, 1234, "Example", "EX")
            self.assertEqual(a.public_metadata(), b.public_metadata())
            self.assertNotEqual(first, b.next_packet_id())
            self.assertNotIn("private_key", b.public_metadata())
            self.assertEqual((directory / "identity.json").stat().st_mode & 0o777, 0o600)
            with self.assertRaises(ValueError):
                VirtualIdentity(directory, 1235, "Example", "EX")

    def test_pairwise_exchange(self):
        with tempfile.TemporaryDirectory() as root:
            a = VirtualIdentity(Path(root) / "a", 1234, "A", "A")
            b = VirtualIdentity(Path(root) / "b", 1235, "B", "B")
            self.assertEqual(a.exchange(b.public_key), b.exchange(a.public_key))

    def test_reset_preserves_packet_counter_and_persists(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root) / "identity"
            a = VirtualIdentity(directory, 1234, "Example", "EX")
            old=a.public_key
            packet=a.next_packet_id()
            a.reset()
            self.assertNotEqual(old,a.public_key)
            b=VirtualIdentity(directory,1234,"Example","EX")
            self.assertEqual(a.public_key,b.public_key)
            self.assertNotEqual(packet,b.next_packet_id())

    def test_import(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "import.key"
            key = X25519PrivateKey.generate()
            path.touch(mode=0o600)
            path.write_bytes(key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))
            a = VirtualIdentity(Path(root) / "a", 1234, "A", "A", import_key=path)
            self.assertEqual(a.public_key, key.public_key().public_bytes_raw())


if __name__ == "__main__":
    unittest.main()
