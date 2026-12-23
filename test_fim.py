import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import fim


class TestHashAndSnapshot(unittest.TestCase):
    def test_hash_matches_hashlib(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp, "a.txt")
            p.write_bytes(b"hello integrity")
            self.assertEqual(fim.hash_file(p), hashlib.sha256(b"hello integrity").hexdigest())

    def test_snapshot_and_compare(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.py").write_text("x=1\n", encoding="utf-8")
            (root / "b.py").write_text("y=2\n", encoding="utf-8")
            snap1 = fim.build_snapshot([str(root)], [], set())
            self.assertEqual(len(snap1["files"]), 2)
            (root / "a.py").write_text("x=999\n", encoding="utf-8")   # modified
            (root / "b.py").unlink()                                  # deleted
            (root / "c.py").write_text("z=3\n", encoding="utf-8")     # added
            snap2 = fim.build_snapshot([str(root)], [], set())
            changes = {(c.kind, Path(c.path).name) for c in fim.compare(snap1["files"], snap2["files"])}
            self.assertEqual(changes, {("modified", "a.py"), ("deleted", "b.py"), ("added", "c.py")})

    def test_exclude_pattern(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "keep.py").write_text("ok\n", encoding="utf-8")
            (root / "skip.log").write_text("noise\n", encoding="utf-8")
            snap = fim.build_snapshot([str(root)], ["*.log"], set())
            self.assertEqual([Path(p).name for p in snap["files"]], ["keep.py"])

    def test_db_inside_scanned_dir_not_tracked(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "code.py").write_text("ok\n", encoding="utf-8")
            db = root / "integrity.json"
            db.write_text("{}", encoding="utf-8")
            snap = fim.build_snapshot([str(root)], [], {db.resolve()})
            self.assertNotIn(str(db.resolve()), snap["files"])


class TestInitCheckUpdate(unittest.TestCase):
    def test_flow(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp, "app")
            root.mkdir()
            (root / "main.py").write_text("v1\n", encoding="utf-8")
            cfg = fim.Config(paths=[str(root)], db=str(Path(tmp, "db.json")),
                             log=str(Path(tmp, "alerts.log")))
            fim.run_init(cfg)
            self.assertEqual(fim.run_check(cfg), [])
            (root / "main.py").write_text("v2 tamper\n", encoding="utf-8")
            changes = fim.run_check(cfg)
            self.assertEqual([(c.kind, Path(c.path).name) for c in changes], [("modified", "main.py")])
            self.assertTrue(Path(cfg.log).exists())
            fim.run_update(cfg)
            self.assertEqual(fim.run_check(cfg), [])

    def test_check_without_db_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = fim.Config(paths=[tmp], db=str(Path(tmp, "nope.json")))
            with self.assertRaises(FileNotFoundError):
                fim.run_check(cfg)


class TestTelegram(unittest.TestCase):
    def test_telegram_skipped_without_credentials(self):
        self.assertFalse(fim.send_telegram("", "", "hi"))

    def test_telegram_sends(self):
        fake = mock.MagicMock(status=200)
        fake.__enter__.return_value = fake
        fake.__exit__.return_value = False
        with mock.patch.object(fim.urllib.request, "urlopen", return_value=fake):
            self.assertTrue(fim.send_telegram("tok", "42", "alert"))


if __name__ == "__main__":
    unittest.main()
