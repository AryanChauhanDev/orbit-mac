"""Different valid images must stay put even under a legacy visual-clean option."""
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import time
import unittest
from unittest import mock
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sys_optimizer import dashboard, perf_plus as pp


def solid_rgb_png(value):
    def chunk(kind, payload):
        return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", zlib.crc32(kind+payload))
    pixels = (b"\0" + bytes([value, 20, 30]) * 32) * 32
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 32, 32, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(pixels)) + chunk(b"IEND", b""))


class SimilarityPolicy(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.base = Path(td.name); self.home = self.base/"home"; self.now = time.time()
        for dirname in ["Downloads", "Documents"]:
            (self.home/dirname).mkdir(parents=True, exist_ok=True)
        self.state = self.base/"state.json"
        self.state.write_text(json.dumps({"dup_crosscheck_v1": int(self.now - 86400)}))
        opened = mock.patch.object(pp, "_file_open_by_process", return_value=False)
        opened.start(); self.addCleanup(opened.stop)

    def write(self, path, data):
        dest = self.home/path
        dest.write_bytes(data)
        os.utime(dest, (self.now-86400, self.now-86400))
        return dest

    def cycle(self, cfg):
        return pp.dup_clean_cycle(now=self.now, cfg=cfg, home=str(self.home), state_path=str(self.state),
                                  trash_dir=str(self.base/"Trash"), undo_dir=str(self.base/"undo"),
                                  dhash_fn=lambda _: 0, dims_fn=lambda _: (32,32))

    def test_legacy_flag_does_not_stage_nonidentical_pngs(self):
        a = self.write("Downloads/similar.png", solid_rgb_png(80))
        b = self.write("Documents/similar.png", solid_rgb_png(81))
        self.assertNotEqual(a.read_bytes(), b.read_bytes())
        res = self.cycle({"PERF_PLUS_DUP_VISUAL": "1"})
        self.assertEqual(len(res["image_remove"]), 1)   # visible detection still works
        self.assertTrue(a.is_file() and b.is_file(), (res.get("actions"), res.get("moved")))
        self.assertFalse((self.base/"Trash").exists())
        self.assertFalse(res["visual_auto"])
        self.assertEqual(res["staged_bytes"], 0)
        self.assertNotIn("undo_manifest", res)

    def test_matching_hash_exact_control_stages_only_one_with_undo(self):
        payload = solid_rgb_png(100)
        a = self.write("Downloads/exact.png", payload); b = self.write("Documents/exact.png", payload)
        with mock.patch.dict(os.environ, {"PERF_PLUS_DUP_VISUAL": "1"}):
            res = self.cycle({})
        self.assertTrue(b.is_file()); self.assertFalse(a.exists())
        self.assertEqual(b.read_bytes(), payload)
        self.assertEqual(len(res["moved"]), 1)
        self.assertEqual(Path(res["moved"][0]["to"]).read_bytes(), payload)
        self.assertEqual(json.loads(Path(res["undo_manifest"]).read_text())["moved"][0]["kind"], "exact")
        self.assertFalse(res["visual_auto"])

    def test_shared_gate_requires_an_independent_matching_keep_even_without_upstream_digest(self):
        a = self.write("Downloads/a.png", solid_rgb_png(80)); b = self.write("Documents/b.png", solid_rgb_png(81))
        for keep, reason in [(str(b), "keep_copy_hash_mismatch"), (None, "keep_copy_missing"),
                             (str(a), "keep_copy_same_file")]:
            with self.subTest(reason=reason):
                result = pp.crosscheck_removal(str(a), now=self.now, home=str(self.home), scope="dup", keep_path=keep)
                self.assertFalse(result["ok"]); self.assertEqual(result["skip_reason"], reason)

    def test_equal_digest_alone_does_not_authorize_staging(self):
        a = self.write("Downloads/a.png", b"a" * 5000)
        b = self.write("Documents/b.png", b"a" * 4999 + b"b")
        result = pp.crosscheck_removal(str(a), now=self.now, home=str(self.home),
                                       keep_path=str(b), hash_fn=lambda _: "0" * 64)
        self.assertEqual(result["skip_reason"], "keep_copy_bytes_unverified")

    def test_keeper_disappears_during_open_check(self):
        a = self.write("Downloads/a.png", b"a" * 5000)
        b = self.write("Documents/b.png", a.read_bytes())

        def check_open(_):
            b.unlink()
            return False

        result = pp.crosscheck_removal(str(a), now=self.now, home=str(self.home),
                                       keep_path=str(b), open_fn=check_open)
        self.assertEqual(result["skip_reason"], "keep_copy_changed")
        self.assertTrue(a.exists())

    def test_keeper_symlink_and_hard_link_are_not_independent_copies(self):
        a = self.write("Downloads/a.png", solid_rgb_png(80))
        symlink = self.home/"Documents/link"; symlink.symlink_to(a)
        hardlink = self.home/"Documents/alias"; os.link(a, hardlink)
        for keeper, reason in ((symlink, "keep_copy_missing"), (hardlink, "keep_copy_same_file")):
            with self.subTest(keeper=keeper.name):
                out = pp.crosscheck_removal(str(a), now=self.now, home=str(self.home), scope="dup",
                                            keep_path=str(keeper))
                self.assertEqual(out["skip_reason"], reason)
                self.assertTrue(a.is_file())

    def test_dashboard_never_presents_legacy_option_as_auto(self):
        for cfg, env in [({"PERF_PLUS_DUP_VISUAL":"1"}, {}), ({}, {"PERF_PLUS_DUP_VISUAL":"1"}), ({}, {})]:
            rows = dashboard.build_module_toggles(cfg, env)["modules"]
            row = next(x for x in rows if x["key"] == "dup_visual")
            self.assertEqual(row["state"], "report_only")
            self.assertIn("cannot", row["disabled_reason"].lower())
