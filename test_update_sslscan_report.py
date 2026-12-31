import unittest
from contextlib import redirect_stdout
from io import BytesIO, StringIO
from pathlib import Path
from tempfile import TemporaryDirectory

from docx import Document
from PIL import Image

from update_sslscan_report import (
    EMBEDDED_PICTURES,
    evidence_pictures,
    picture_id,
    report_points,
    update_report,
    UPDATED_SUFFIX,
)


def kinds(doc):
    return [types[0] for _, _, types in report_points(doc)]


class FindingTests(unittest.TestCase):
    def test_m10_shared_paragraph(self):
        for result in ("以上之 RSA 或 ECC 加密演算法(Pass)", "以下之 RSA 加密演算法(Fail)"):
            doc = Document()
            doc.add_table(1, 1).cell(0, 0).text = "M10: Insufficient Cryptography"
            cell = doc.add_table(1, 1).cell(0, 0)
            cell.text = "1.皆使用 https 加密連線傳輸敏感性資料"
            run = cell.add_paragraph().add_run()
            image = BytesIO()
            Image.new("RGB", (80, 50)).save(image, format="PNG")
            run.add_picture(image)
            run.add_break()
            run.add_text("2.行動應用程式採用金鑰有效長度為 2048 位元（含）" + result)
            run.add_break()
            run.add_picture(image)
            run.add_picture(image)
            (label, anchor, categories), = report_points(doc)
            self.assertEqual((label, categories), ("M10", ("Certificate",)))
            self.assertEqual(len(anchor.xpath(".//pic:pic")), 2)
            self.assertEqual(len(anchor.getprevious().xpath(".//pic:pic")), 1)

    def test_mobile_summary_and_fail(self):
        doc = Document()
        text = "１．通訊協定低於 TLS 1.2 版(Fail)\n2.伺服器憑證非第三方機構所發布之有效憑證(Fail)\n3.未使用 RC4、3DES 等不安全加密器(Pass)\n4.未進行憑證綁定(Fail)"
        summary = doc.add_table(1, 2)
        summary.cell(0, 0).text = "ID Mobile Top 10"
        summary.cell(0, 1).text = text
        doc.add_table(1, 1).cell(0, 0).text = text
        self.assertEqual(kinds(doc), ["TLS", "Certificate", "Cipher"])
        self.assertEqual(summary.cell(0, 1).text, text)

    def test_mas(self):
        doc = Document()
        doc.add_paragraph("4.1.2.4.1")
        doc.add_paragraph("(1)行動應用程式未僅採用 TLS 1.2（含）以上版本加密協定")
        doc.add_paragraph("(2)行動應用程式僅採用金鑰有效長度為 2048 位元以上之 RSA 加密演算法")
        doc.add_paragraph("(3)行動應用程式未僅採用金鑰有效長度為 128 位元以上之 AES")
        doc.add_paragraph("4.1.4.2.2")
        doc.add_paragraph("（1）憑證被註銷或於有效期間之外。")
        doc.add_paragraph("(2)行動應用程式未使用憑證綁定")
        doc.add_paragraph("4.1.4.2.3")
        doc.add_paragraph("系統使用之憑證並非為行動作業系統內建可信任之憑證機構所簽發")
        self.assertEqual(kinds(doc), ["TLS", "Certificate", "Cipher", "Certificate", "Certificate"])

    def test_insurance(self):
        doc = Document()
        doc.add_paragraph("憑證驗證機制")
        doc.add_paragraph("行動應用程式採用TLS加密傳輸，並內建憑證綁定")
        doc.add_paragraph("1.憑證已被註銷且不在有效期間內。(Fail)")
        doc.add_paragraph("2.App未實作憑證綁定")
        self.assertEqual(kinds(doc), ["Certificate"])

    def test_mas_certificate_features_and_pinning_evidence(self):
        for issuer_finding in (
            "測試環境的連線憑證過期。",
            "本次檢測發現伺服器憑證已逾期，故不符合檢測基準。",
            "經確認，TWCA 核發本系統的伺服器憑證。",
        ):
            with self.subTest(issuer_finding=issuer_finding), TemporaryDirectory() as tmp:
                root = Path(tmp)
                category = root / "Certificate"
                category.mkdir()
                replacement = category / "01-site_Certificate.png"
                Image.new("RGB", (80, 50), "blue").save(replacement)
                old_certificate = BytesIO()
                Image.new("RGB", (80, 50), "red").save(old_certificate, format="PNG")
                pinning_evidence = BytesIO()
                Image.new("RGB", (80, 50), "green").save(pinning_evidence, format="PNG")

                doc = Document()
                doc.add_paragraph("4.1.4.2.2 憑證有效性")
                doc.add_paragraph("檢測基準：確認伺服器憑證的效期")
                doc.add_paragraph("檢測說明：")
                doc.add_paragraph("（1）本次確認憑證於有效期間之外。")
                mixed = doc.add_paragraph().add_run()
                mixed.add_picture(old_certificate)
                mixed.add_break()
                pinning_text = "（2）Certificate Pinning 驗證使用的憑證仍在有效期間內。"
                mixed.add_text(pinning_text)
                mixed.add_break()
                mixed.add_picture(pinning_evidence)

                doc.add_paragraph("4.1.4.2.3 憑證簽發機構")
                doc.add_paragraph("檢測基準：確認伺服器憑證的簽發者")
                doc.add_paragraph("檢測說明：" + issuer_finding).add_run().add_picture(old_certificate)
                doc.add_paragraph("建議修補方式：")
                doc.add_paragraph("（1）更換憑證以避免過期。")
                doc.add_paragraph("4.1.4.2.4 其他檢查")
                doc.add_paragraph(issuer_finding)
                source = root / "sample.docx"
                doc.save(source)

                with redirect_stdout(StringIO()):
                    self.assertTrue(update_report(source, root, True))
                result = Document(source.with_stem(source.stem + UPDATED_SUFFIX))
                points = list(report_points(result))
                self.assertEqual([label for label, _, _ in points], ["4.1.4.2.2", "4.1.4.2.3"])
                anchors = {anchor for _, anchor, _ in points}
                for _, anchor, categories in points:
                    self.assertEqual(categories, ("Certificate",))
                    picture, = evidence_pictures(anchor, anchors)
                    self.assertEqual(result.part.related_parts[picture_id(picture)].blob, replacement.read_bytes())

                pinning = next(p for p in result.paragraphs if p.text == pinning_text + "\n")
                picture, = EMBEDDED_PICTURES(pinning._p)
                self.assertEqual(result.part.related_parts[picture_id(picture)].blob, pinning_evidence.getvalue())
                self.assertEqual(len(result.inline_shapes), 3)

    def test_ambiguous(self):
        doc = Document()
        doc.add_paragraph("4.1.2.4.1")
        for _ in range(2):
            doc.add_paragraph("僅採用 TLS 1.2（含）以上版本加密協定")
        self.assertEqual(kinds(doc), [])

    def test_repair_and_risk_are_not_findings(self):
        doc = Document()
        doc.add_paragraph("M5: Insecure Communication")
        doc.add_paragraph("風險說明")
        doc.add_paragraph("通訊協定低於 TLS 1.2 版")
        doc.add_paragraph("檢測紀錄")
        doc.add_paragraph("3.使用 RC4、3DES 等不安全加密器 (Fail)")
        doc.add_paragraph("建議修補方式：")
        doc.add_paragraph("僅採用 TLS 1.2（含）以上版本加密協定")
        self.assertEqual(kinds(doc), ["Cipher"])

    def test_mas32(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "MAS3.2.docx"
            doc = Document()
            doc.add_paragraph("4.1.2.4.1")
            doc.add_paragraph("僅採用 TLS 1.2（含）以上版本加密協定")
            doc.save(path)
            self.assertIsNone(update_report(path, Path(tmp), True))
            self.assertEqual(list(Path(tmp).glob("*.docx")), [path])

    def test_mas_pagination_after_refresh(self):
        self.check_pagination("4.1.2.4.1", "(1)僅採用 TLS 1.2（含）以上版本加密協定傳輸資料", "TLS")

    def test_insurance_pagination_after_refresh(self):
        self.check_pagination("憑證驗證機制", "1.憑證已被註銷且不在有效期間內。(Fail)", "Certificate")

    def check_pagination(self, heading, description, category):
        with TemporaryDirectory() as tmp, redirect_stdout(StringIO()):
            root = Path(tmp)
            (root / category).mkdir()
            Image.new("RGB", (80, 50)).save(root / category / f"01-site_{category}.png")
            doc = Document()
            doc.add_paragraph(heading)
            fmt = doc.add_paragraph(description).paragraph_format
            fmt.keep_with_next = fmt.keep_together = True
            source = root / "sample.docx"
            doc.save(source)
            for _ in range(2):
                self.assertTrue(update_report(source, root, True))
                source = source.with_name(source.stem + UPDATED_SUFFIX + ".docx")
                result = Document(source)
                self.assertEqual(len(result.inline_shapes), 1)
                self.assert_pagination_off(result.paragraphs[1:3])

    def assert_pagination_off(self, paragraphs):
        self.assertEqual(len(paragraphs), 2)
        for paragraph in paragraphs:
            self.assertIs(paragraph.paragraph_format.keep_with_next, False)
            self.assertIs(paragraph.paragraph_format.keep_together, False)

    def test_owasp_shared_cell(self):
        with TemporaryDirectory() as tmp, redirect_stdout(StringIO()):
            root = Path(tmp)
            (root / "Certificate").mkdir()
            (root / "scan_images.txt").write_text("01-site\n", encoding="utf-8")
            Image.new("RGB", (80, 50), "blue").save(root / "Certificate/01-site_Certificate.png")
            doc = Document()
            table = doc.add_table(2, 1)
            table.cell(0, 0).text = "MASVS-NETWORK-2 Testing Endpoint Identity Verification"
            cell = table.cell(1, 0)
            cell.text = "檢測說明：(1)憑證未被註銷且於有效期間內"
            for color in ("red", "green"):
                image = BytesIO()
                Image.new("RGB", (80, 50), color).save(image, format="PNG")
                if color == "green":
                    cell.add_paragraph("(2)行動應用程式使用憑證綁定")
                cell.add_paragraph().add_run().add_picture(image)
            source = root / "sample.docx"
            doc.save(source)
            for _ in range(2):
                self.assertTrue(update_report(source, root, True))
                source = source.with_name(source.stem + UPDATED_SUFFIX + ".docx")
                result = Document(source)
                self.assertEqual(len(result.inline_shapes), 2)
                self.assertIn("site (Certificate)", result.tables[0].cell(1, 0).text)
                self.assert_pagination_off(result.tables[0].cell(1, 0).paragraphs[:2])
                rid = result.element.body.xpath(".//a:blip/@r:embed")[-1]
                self.assertEqual(result.part.related_parts[rid].blob, image.getvalue())
