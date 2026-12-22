# SPDX-License-Identifier: BSD-3-Clause
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib
import unittest
from unittest.mock import patch

from build_all_in_one import bundle_version


class BundleVersionTests(unittest.TestCase):
    desktop = Path(__file__).resolve().parents[1]

    def test_tag_overrides_desktop_version(self):
        for tag in ("v0.2.1", "v1.2.3-rc.1", "v1.2.3+build.42"):
            with self.subTest(tag=tag), patch.dict(os.environ, GITHUB_REF_TYPE="tag", GITHUB_REF_NAME=tag):
                self.assertEqual(bundle_version(self.desktop), tag[1:])

    @patch.dict(os.environ, GITHUB_REF_TYPE="branch", GITHUB_REF_NAME="main")
    def test_main_uses_nearest_reachable_tag_and_current_revision(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            desktop = root / "desktop"
            desktop.mkdir()
            (desktop / "Cargo.toml").write_text('[package]\nversion = "0.1.0"\n')

            def git(*args):
                return subprocess.check_output(
                    ["git", "-c", "user.name=Test", "-c", "user.email=test@example.org",
                     "-c", "commit.gpgsign=false", *args], cwd=root, text=True
                ).strip()

            git("init", "-q", "-b", "main")
            git("commit", "--allow-empty", "-qm", "first")
            with self.assertRaisesRegex(ValueError, "tag"):
                bundle_version(desktop)
            git("tag", "v1.0.0")
            git("commit", "--allow-empty", "-qm", "next")
            git("tag", "v1.2.3-rc.1")
            git("tag", "nightly")
            git("checkout", "-qb", "side")
            git("commit", "--allow-empty", "-qm", "unmerged")
            git("tag", "v9.0.0")
            git("checkout", "-q", "main")
            git("commit", "--allow-empty", "-qm", "main")
            revision = git("rev-parse", "--short=12", "HEAD")
            self.assertEqual(bundle_version(desktop), f"1.2.3-rc.1+{revision}")
            with patch.dict(os.environ, GITHUB_REF_TYPE="", GITHUB_REF_NAME=""):
                self.assertEqual(bundle_version(desktop), f"1.2.3-rc.1+{revision}")
            git("tag", "v1.2.3+build.42")
            git("checkout", "--detach", "-q", "HEAD")
            self.assertEqual(bundle_version(desktop), f"1.2.3+build.42.{revision}")
            with patch.dict(os.environ, GITHUB_REF_TYPE="tag", GITHUB_REF_NAME="v1.2.3+build.42"):
                self.assertEqual(bundle_version(desktop), "1.2.3+build.42")

    def test_other_branch_keeps_desktop_version(self):
        with (self.desktop / "Cargo.toml").open("rb") as stream:
            expected = tomllib.load(stream)["package"]["version"]
        with patch.dict(os.environ, GITHUB_REF_TYPE="branch", GITHUB_REF_NAME="v9.0.0"):
            self.assertEqual(bundle_version(self.desktop), expected)

    def test_invalid_tag_cannot_fall_back_or_form_a_path(self):
        for tag in ("", "v", "v1/invalid"):
            with self.subTest(tag=tag), patch.dict(os.environ, GITHUB_REF_TYPE="tag", GITHUB_REF_NAME=tag):
                with self.assertRaises(ValueError):
                    bundle_version(self.desktop)


if __name__ == "__main__":
    unittest.main()
