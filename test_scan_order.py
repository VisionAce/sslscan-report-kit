import unittest
from contextlib import chdir
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import sslscan_screenshot as scan
from update_sslscan_report import ordered_images


class ScanTests(unittest.TestCase):
    def test_excel_selection(self):
        with TemporaryDirectory() as tmp, chdir(tmp):
            book = scan.openpyxl.Workbook()
            book.save("a.xlsx")
            with patch("builtins.input", side_effect=["1", "2", "missing.xlsx", "3"]), patch.object(
                scan, "browse_excel", return_value=""
            ) as browse:
                self.assertIsNone(scan.resolve_excel_template(None))
                browse.assert_called_once()
            book.active["A1"] = " tls "
            book.save("b.xlsx")
            target = Path("b.xlsx").resolve()
            for answers in [["4", "5"], ["2", f'"{target}"'], ["1"]]:
                with patch("builtins.input", side_effect=answers), patch.object(
                    scan, "browse_excel", return_value=str(target)
                ):
                    self.assertEqual(scan.resolve_excel_template(None), target)
            with patch("builtins.input", return_value="0"), self.assertRaises(SystemExit):
                scan.resolve_excel_template("missing.xlsx")
            self.assertEqual(scan.resolve_excel_template(str(target)), target)
            Path("a.xlsx").unlink()
            self.assertEqual(scan.resolve_excel_template(None), target)

    @patch("builtins.input", return_value="3")
    def test_order_and_connection(self, choose_new):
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
