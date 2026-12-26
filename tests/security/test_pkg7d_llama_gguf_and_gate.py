"""PAKET 7D Security & Mini Red-Team Tests: GGUF/Multimodal Projector Lock, llama-server Version Floor & S1-S10 Gate."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from kalkan_ai.ai.llama_server_manager import (
    MIN_SAFE_LLAMA_BUILD,
    LlamaServerManager,
    build_server_command,
    check_llama_server_version,
    generate_session_api_key,
    validate_gguf_model_file,
    validate_no_multimodal_args,
)
from scripts import security_gate


class TestPkg7dLlamaGgufLockAndRedTeam(unittest.TestCase):
    def test_redteam_1_multimodal_projector_flag_and_filename_evasion_blocked(self) -> None:
        key = generate_session_api_key()
        # Case variations, equals-sign, tab injection, projector aliases
        for bad_flag in (
            ["--mmproj", "foo.gguf"],
            ["--MMPROJ=foo.gguf"],
            ["--mmproj\tfoo.gguf"],
            ["-mmproj", "clip.gguf"],
            ["--audio-projector=gemma.gguf"],
            ["--image-projector=vision.gguf"],
            ["--clip-model=clip.gguf"],
            ["--host=0.0.0.0"],
            ["--host", "0.0.0.0"],
            ["--api-key=attacker"],
            ["--mmproj foo.gguf"],
        ):
            with self.assertRaises(ValueError, msg=f"Should block {bad_flag}"):
                build_server_command(
                    "llama-server.exe",
                    "qwen2.5-7b.gguf",
                    host="127.0.0.1",
                    port=18080,
                    api_key=key,
                    extra_args=bad_flag,
                )

        for bad_model in (
            "mmproj-model-f16.gguf",
            "model_MMPROJ_v1.GGUF",
            "gemma4a-audio-projector.gguf",
            "vision_projector.gguf",
        ):
            with self.assertRaises(ValueError, msg=f"Should block model {bad_model}"):
                build_server_command(
                    "llama-server.exe",
                    bad_model,
                    host="127.0.0.1",
                    port=18080,
                    api_key=key,
                )

    def test_redteam_2_fake_empty_zip_and_pe_renamed_to_gguf_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Valid GGUF header passes
            valid = root / "qwen-text.gguf"
            valid.write_bytes(b"GGUF\x03\x00\x00\x00test")
            self.assertEqual(validate_gguf_model_file(valid, allowed_root=root), valid)

            # Empty, lowercase gguf, ZIP (PK\x03\x04), PE (MZ), wrong extension all rejected
            bad_cases = (
                ("empty.gguf", b""),
                ("short.gguf", b"GGU"),
                ("lower.gguf", b"gguf1234"),
                ("fake_zip.gguf", b"PK\x03\x04\x14\x00\x00\x00"),
                ("fake_pe.gguf", b"MZ\x90\x00\x03\x00\x00\x00"),
                ("wrong.bin", b"GGUF\x03\x00\x00\x00"),
            )
            for fname, payload in bad_cases:
                p = root / fname
                p.write_bytes(payload)
                with self.assertRaises(ValueError, msg=f"Should reject {fname}"):
                    validate_gguf_model_file(p, allowed_root=root)

    def test_redteam_3_symlink_and_path_traversal_outside_models_dir_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            models_dir = Path(tmp) / "models"
            outside_dir = Path(tmp) / "outside"
            models_dir.mkdir()
            outside_dir.mkdir()

            outside_gguf = outside_dir / "evil.gguf"
            outside_gguf.write_bytes(b"GGUF\x03\x00\x00\x00")

            # Traversal via ..\\..\\outside\\evil.gguf
            trav_path = models_dir / ".." / "outside" / "evil.gguf"
            with self.assertRaises(ValueError):
                validate_gguf_model_file(trav_path, allowed_root=models_dir)

            # Simulated symlink via os.lstat (platform-independent on Windows)
            inside_gguf = models_dir / "link.gguf"
            inside_gguf.write_bytes(b"GGUF\x03\x00\x00\x00")
            fake_lnk = os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, 0, 0, 16, 0, 0, 0))
            with patch("kalkan_ai.ai.llama_server_manager.os.lstat", return_value=fake_lnk):
                with self.assertRaises(ValueError):
                    validate_gguf_model_file(inside_gguf, allowed_root=models_dir)

    def test_redteam_4_llama_version_parser_safe_outdated_timeout_and_100kb_ansi_bidi_garbage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / "llama-server.exe"
            fake_bin.write_bytes(b"MZ")

            # 1. Up-to-date binary
            ok_res = check_llama_server_version(
                fake_bin,
                runner=lambda *a, **kw: SimpleNamespace(stdout=b"version: 5420 (abc1234)\n", stderr=b""),
            )
            self.assertEqual(ok_res.status, "ok")
            self.assertTrue(ok_res.is_safe)
            self.assertEqual(ok_res.build_number, 5420)

            # 2. Outdated binary (< MIN_SAFE_LLAMA_BUILD)
            old_res = check_llama_server_version(
                fake_bin,
                runner=lambda *a, **kw: SimpleNamespace(stdout=b"version: 4100 (oldhash)\n", stderr=b""),
            )
            self.assertEqual(old_res.status, "outdated_binary")
            self.assertFalse(old_res.is_safe)
            self.assertEqual(old_res.warning_key, "llama.warn_outdated_binary")
            self.assertIn("CVE-2026-126976", old_res.warning_tr)
            self.assertIn("CVE-2026-131832", old_res.warning_en)

            # 3. 100 KB hostile garbage + ANSI escapes + CRLF + BiDi RLO
            hostile_out = (b"\x1b[31m\x1b]0;pwn\x07\r\n" + "\u202e".encode("utf-8") + (b"X" * 100_000))
            garb_res = check_llama_server_version(
                fake_bin,
                runner=lambda *a, **kw: SimpleNamespace(stdout=hostile_out, stderr=b""),
            )
            self.assertEqual(garb_res.status, "unknown_version")
            self.assertLessEqual(len(garb_res.version_text), 120)
            self.assertNotIn("\x1b", garb_res.version_text)
            self.assertNotIn("\r", garb_res.version_text)
            self.assertNotIn("\n", garb_res.version_text)
            self.assertNotIn("\u202e", garb_res.version_text)

            # 4. Timeout handled gracefully without raising
            def _raise_timeout(*_a, **_kw):
                raise subprocess.TimeoutExpired(cmd="llama-server", timeout=3.0)

            to_res = check_llama_server_version(fake_bin, runner=_raise_timeout)
            self.assertEqual(to_res.status, "timeout")
            self.assertFalse(to_res.is_safe)

            # 5. Missing binary handled gracefully
            miss_res = check_llama_server_version(Path(tmp) / "does_not_exist.exe")
            self.assertEqual(miss_res.status, "missing_binary")
            self.assertEqual(miss_res.warning_key, "llama.warn_missing_binary")

    def test_redteam_5_security_gate_ast_scanners_catch_real_shell_ssrf_and_sqli_traps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_root = Path(tmp)
            pkg = fake_root / "kalkan_ai" / "demo_trap"
            pkg.mkdir(parents=True)
            (pkg / "bad.py").write_text(
                "import subprocess, requests, socket\n"
                "def f(uid):\n"
                "    subprocess.run('whoami', shell=True)\n"
                "    requests.get('https://x', verify=False, allow_redirects=True)\n"
                "    s = socket.socket(); s.bind(('0.0.0.0', 8080))\n"
                "    conn.execute(f\"SELECT * FROM users WHERE id = '{uid}'\")\n"
                "    conn.execute('SELECT * FROM users WHERE id = %s' % uid)\n",
                encoding="utf-8",
            )
            sh_hits = security_gate.check_shell_true_ast(fake_root)
            net_hits = security_gate.check_network_ssrf_ast(fake_root)
            sql_hits = security_gate.check_raw_sql_ast(fake_root)

            self.assertEqual(len(sh_hits), 1)
            self.assertGreaterEqual(len(net_hits), 3)
            self.assertEqual(len(sql_hits), 2)

        # Verify tr.json == en.json parity & live gate S1-S10
        tr_data = json.loads((PROJECT_ROOT / "kalkan_ai" / "locales" / "tr.json").read_text(encoding="utf-8"))
        en_data = json.loads((PROJECT_ROOT / "kalkan_ai" / "locales" / "en.json").read_text(encoding="utf-8"))
        self.assertEqual(set(tr_data.keys()), set(en_data.keys()))
        self.assertIn("llama.warn_outdated_binary", tr_data)


if __name__ == "__main__":
    unittest.main()
