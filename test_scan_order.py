import unittest
from contextlib import chdir
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import sslscan_screenshot as scan
from update_sslscan_report import ordered_images


class ScanTests(unittest.TestCase):
    def test_order_and_connection(self):
        disabled = "SSL/TLS Protocols:\n TLSv1.2 disabled\n TLSv1.3 disabled"
        with TemporaryDirectory() as tmp, chdir(tmp), patch("sys.argv", ["scan"]), patch(
            "sslscan_screenshot.run_sslscan",
            side_effect=[disabled, disabled.replace("disabled", "enabled"), "Connection refused"],
        ):
            Path("domains.txt").write_text("z.test\n# skip\na.test\nb.test\n")
            scan.main()
            root = Path("output")
            report = (root / "failed_audit_report.txt").read_text(encoding="utf8")
            self.assertLess(report.index("z.test"), report.index("b.test"))
            self.assertIn("disabled", report)
            self.assertNotIn("a.test", report)
            self.assertEqual(
                [p.name for _, cat, p in ordered_images(root) if cat == "TLS"],
                ["01-z.test_TLS.png", "02-a.test_TLS.png", "03-b.test_TLS.png"],
            )
