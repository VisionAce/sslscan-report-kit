import unittest
from contextlib import chdir
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from docx import Document

import sslscan_screenshot as scan
from update_sslscan_report import ordered_images


class ScanTests(unittest.TestCase):
    def test_auto_word_reports(self):
        with TemporaryDirectory() as tmp, chdir(tmp), patch("sys.argv", ["scan"]), patch(
            "sslscan_screenshot.run_sslscan", return_value="SSL/TLS Protocols:\n TLSv1.2 enabled"
        ), patch("builtins.input", side_effect=AssertionError("unexpected prompt")):
            Path("domains.txt").write_text("site.test\napi.site.test\n")
            doc = Document()
            table = doc.add_table(2, 1)
            table.cell(0, 0).text = "MASVS-NETWORK-1 Testing Data Encryption on the Network"
            table.cell(1, 0).text = "檢測說明：(1)僅採用 TLS 1.2"
            doc.save("sample.docx")
            scan.main()
            result = Document("sample_已更新sslscan.docx")
            self.assertEqual(len(result.inline_shapes), 2)
            self.assertEqual(len(Document("sample.docx").inline_shapes), 0)
            mas = Document()
            mas.add_paragraph("4.1.2.4.1")
            mas.add_paragraph("(1)僅採用 TLS 1.2（含）以上版本加密協定")
            mas.save("MAS.docx")
            scan.main()
            for name in ("MAS_已更新sslscan.docx", "sample_已更新sslscan_2.docx"):
                result = Document(name)
                self.assertEqual(result.element.body.xpath(".//pic:cNvPr/@name"),
                                 ["sslscan:TLS:site.test", "sslscan:TLS:api.site.test"])
            self.assertEqual(len(Document("MAS.docx").inline_shapes), 0)
            top10 = Document()
            top10.add_table(1, 1).cell(0, 0).text = "M5: Insecure Communication"
            top10.add_table(1, 1).cell(0, 0).text = "(1)僅採用 TLS 1.2"
            top10.save("Top10.docx")
            scan.main()
            for stem in ("MAS_已更新sslscan_2", "sample_已更新sslscan_3", "Top10_已更新sslscan"):
                result = Document(stem + ".docx")
                self.assertEqual(result.element.body.xpath(".//pic:cNvPr/@name"),
                                 ["sslscan:TLS:site.test", "sslscan:TLS:api.site.test"])
            self.assertEqual(len(Document("Top10.docx").inline_shapes), 0)
            doc.add_paragraph("https://api.site.test/")
            doc.save("api.docx")
            scan.main()
            result = Document("api_已更新sslscan.docx")
            self.assertEqual(len(result.inline_shapes), 1)
            self.assertIn("api.site.test", result.tables[0].cell(1, 0).text)
            self.assertEqual(len(list(Path.cwd().glob("*已更新*.docx"))), 7)

    def test_word_picker(self):
        with TemporaryDirectory() as tmp, chdir(tmp), patch("sys.argv", ["scan"]), patch(
            "sslscan_screenshot.run_sslscan", return_value="SSL/TLS Protocols:\n TLSv1.2 enabled"
        ), patch("builtins.input", side_effect=["4", "4"]):
            Path("domains.txt").write_text("site.test\n")
            folder = Path("Word reports")
            folder.mkdir()
            doc = Document()
            doc.add_paragraph("4.1.2.4.1")
            doc.add_paragraph("僅採用 TLS 1.2")
            doc.save(folder / "MAS.docx")
            second = Document()
            second.add_table(1, 1).cell(0, 0).text = "M5: Insecure Communication"
            second.add_table(1, 1).cell(0, 0).text = "(1)僅採用 TLS 1.2"
            second.save(folder / "Top10.docx")
            with patch.object(scan, "browse_reports", side_effect=[(), tuple(folder.glob("*.docx"))]):
                scan.main()
            self.assertFalse(list(Path("output").glob("*.xlsx")))
            for stem in ("MAS", "Top10"):
                self.assertEqual(len(Document(folder / f"{stem}_已更新sslscan.docx").inline_shapes), 1)
                self.assertEqual(len(Document(folder / f"{stem}.docx").inline_shapes), 0)

    def test_excel_selection(self):
        with TemporaryDirectory() as tmp, chdir(tmp):
            book = scan.openpyxl.Workbook()
            book.save("a.xlsx")
            with patch("builtins.input", side_effect=["1", "2", "missing.xlsx", "3"]), patch.object(
                scan, "browse_reports", return_value=""
            ) as browse:
                self.assertIsNone(scan.resolve_excel_template(None))
                browse.assert_called_once()
            book.active["A1"] = " tls "
            book.save("b.xlsx")
            target = Path("b.xlsx").resolve()
            for answers in [["5", "6"], ["2", f'"{target}"'], ["1"]]:
                with patch("builtins.input", side_effect=answers), patch.object(
                    scan, "browse_reports", return_value=str(target)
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
