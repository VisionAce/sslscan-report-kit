"""Clear and repopulate sslscan evidence in supported Word reports."""

import argparse
import re
import unicodedata
from copy import deepcopy
from io import BytesIO
from pathlib import Path

from docx import Document
from docx.oxml import OxmlElement
from docx.oxml.ns import nsmap, qn
from docx.shared import Inches
from docx.table import _Cell
from docx.text.paragraph import Paragraph
from lxml import etree
from PIL import Image

from sslscan_screenshot import CATEGORIES, OUTPUT_ROOT, PNG_DISPLAY_SIZE_KEY, sanitize_filename


MAS_SECTIONS = {"4.1.2.4.1", "4.1.4.2.2", "4.1.4.2.3"}
OWASP_TESTS = (
    "Testing Data Encryption on the Network",
    "Testing Endpoint Identify Verification",
    "Testing the TLS Settings",
    "Testing Custom Certificate Stores and Certificate Pinning",
)
UPDATED_SUFFIX = "_已更新sslscan"
EMBEDDED_PICTURES = etree.XPath(".//pic:pic[pic:blipFill/a:blip/@r:embed]", namespaces=nsmap)
OWASP_NAMES = (
    "測試網路通訊時資料加密情況",
    "測試終端識別驗證",
    "測試TLS設定",
    "測試自定義憑證存儲和憑證固定",
)


def block_text(block):
    return " ".join("".join(node.text or "" for node in block.iter(qn("w:t"))).split())


def normalize(text):
    return re.sub(r"\s+", "", unicodedata.normalize("NFKC", text)).lower()


NUMBER = r"(?:\([1-9]\)|[1-9][.、])"
INSURANCE = "憑證驗證機制"
CERTIFICATE_EXPIRATION = re.compile(r"失效|到期|過期|逾期|有效期(?:間)?之外")
CERTIFICATE_VALIDITY = re.compile(
    r"有效(?:性|期|日|時間)|效期|註銷|撤銷|"
    r"主體(?:名稱|別名|替代名稱)|網域名稱|主機名稱|notvalid(?:before|after)"
)
CERTIFICATE_ISSUER = re.compile(
    r"簽發|核發|頒發|簽署機構|發證機構|認證機構|憑證機構|"
    r"憑證授權中心|憑證鏈|信任鏈|certificateauthority|issuer"
)
MAS_CERTIFICATE_FEATURES = {
    "4.1.4.2.2": (CERTIFICATE_VALIDITY, CERTIFICATE_EXPIRATION),
    "4.1.4.2.3": (CERTIFICATE_ISSUER, CERTIFICATE_EXPIRATION),
}
MAS_REPORT_FIELD = re.compile(
    r"^(檢測(?:分類|基準|結果|工具|說明|紀錄)|建議修補方式|修補建議|風險說明)(?::|$)"
)
CERTIFICATE_PINNING = re.compile(r"憑證(?:綁定|固定|釘選|鎖定)|certificatepinning")


def description(text):
    text = re.sub(r"^檢測說明:", "", normalize(text))
    return re.sub("^" + NUMBER, "", text)


def classify(text, section=None):
    """Match a finding, never a keyword buried in a recommendation."""
    t = description(text)
    if re.match(r"(?:建議|修補|風險|不適用|n/?a)", t) or "憑證綁定" in t:
        return None
    if section in MAS_CERTIFICATE_FEATURES:
        if "憑證" in t and not CERTIFICATE_PINNING.search(t) and any(
            feature.search(t) for feature in MAS_CERTIFICATE_FEATURES[section]
        ):
            return "Certificate"
        return None
    if re.match(r"(?:行動應用程式)?(?:未?僅?採用|支援|通訊協定低於)tls1\.\d", t):
        return "TLS"
    if re.match(r"使用(?:rc4|3des)|未使用(?:rc4|3des)", t) and "加密器" in t:
        return "Cipher"
    if re.match(r"行動應用程式.*金鑰有效長度", t):
        if "rsa" in t or "橢圓曲線" in t or "ecc" in t:
            return "Certificate"
        if "aes" in t or "chacha20" in t:
            return "Cipher"
    if re.match(r"憑證(?:未|已)?被註銷|系統使用之憑證|伺服器憑證.*第三方機構", t):
        return "Certificate"
    return None


def split_items(paragraph):
    """Split only at item boundaries, including drawings before the next title."""
    cursor = paragraph
    pending_break = None
    has_picture = False
    for run in list(paragraph):
        if run.tag != qn("w:r"):
            continue
        for child in list(run):
            if child.tag == qn("w:drawing"):
                has_picture = True
                pending_break = None
            elif child.tag == qn("w:br") and not child.get(qn("w:type")):
                pending_break = child
            elif child.tag == qn("w:t") and (child.text or "").strip():
                if (
                    pending_break is None
                    and not has_picture
                    and not re.match(r"^\([2-9]", normalize(child.text))
                ):
                    continue
                tail = normalize(
                    "".join(child.xpath("self::w:t/text() | following-sibling::w:t/text()"))
                    + "".join(block_text(r) for r in run.itersiblings())
                )
                preceding = any(block_text(r) for r in run.itersiblings(preceding=True))
                if has_picture or (re.match(NUMBER, tail) and (pending_break is not None or preceding)):
                    new = OxmlElement("w:p")
                    props = cursor.find(qn("w:pPr"))
                    if props is not None:
                        new.append(deepcopy(props))
                    cursor.addnext(new)
                    after = list(run.itersiblings())
                    right = OxmlElement("w:r")
                    if run.rPr is not None:
                        right.append(deepcopy(run.rPr))
                    right.extend(list(run)[run.index(child) :])
                    new.append(right)
                    new.extend(after)
                    if pending_break is not None:
                        pending_break.getparent().remove(pending_break)
                    yield new
                    cursor = new
                    run = right
                    has_picture = False
                pending_break = None


def scoped_points(label, paragraphs, candidates=None):
    if candidates is None:
        candidates = []
    mas_certificate = label in MAS_CERTIFICATE_FEATURES
    # Some older reports have finding paragraphs directly under the section heading.
    in_findings = not mas_certificate or not any(
        MAS_REPORT_FIELD.match(normalize(block_text(paragraph))) for paragraph in paragraphs
    )
    for paragraph in paragraphs:
        text = block_text(paragraph)
        raw = normalize(text)
        if mas_certificate and (field := MAS_REPORT_FIELD.match(raw)):
            in_findings = field[1] in ("檢測說明", "檢測紀錄")
        if not in_findings:
            continue
        candidates.append(paragraph)
        if (
            text
            and not is_picture_caption(text)
            and (classify(raw, label) or re.search(NUMBER, raw) or CERTIFICATE_PINNING.search(raw))
        ):
            candidates.extend(split_items(paragraph))
    in_repair = False
    for i, paragraph in enumerate(candidates):
        raw = normalize(block_text(paragraph))
        if raw.startswith(("建議修補方式", "修補建議", "風險說明")):
            in_repair = True
            continue
        if raw.startswith(("檢測說明", "檢測紀錄")) or re.match(NUMBER, raw):
            in_repair = False
        if in_repair:
            continue
        t = description(raw)
        kind = classify(raw, label)
        if not kind:
            continue
        if label == "M10" and not (
            kind == "Certificate" and t.startswith("行動應用程式") and "金鑰有效長度" in t
        ):
            continue
        if label == "4.1.2.4.1" and kind != "TLS" and not t.startswith("行動應用程式"):
            continue
        if label == "M5" and not (
            t.startswith(("伺服器憑證", "使用rc4", "未使用rc4", "使用3des", "未使用3des")) or kind == "TLS"
        ):
            continue
        if label in (INSURANCE, OWASP_NAMES[1], OWASP_NAMES[3]):
            if not t.startswith("憑證") or kind != "Certificate":
                continue
        if label == OWASP_NAMES[2] and kind != "TLS":
            continue
        anchor = paragraph
        if not EMBEDDED_PICTURES(anchor):
            for following in candidates[i + 1 :]:
                text = normalize(block_text(following))
                if text.startswith(("建議修補方式", "修補建議")):
                    anchor = following
                    if text.rstrip(":") in ("建議修補方式", "修補建議"):
                        detail = following.getnext()
                        if detail is not None and detail.tag == qn("w:p"):
                            line = normalize(block_text(detail))
                            if line.startswith(("僅採用", "建議", "請", "應採用", "使用")):
                                anchor = detail
                    break
                if text or EMBEDDED_PICTURES(following):
                    break
        names = [name for p in evidence_paragraphs(anchor, set()) for name in p.xpath(".//pic:cNvPr/@name")]
        if any(name.startswith("sslscan:") and not name.startswith(f"sslscan:{kind}:") for name in names):
            print(f"  略過 {label} {kind}：同一圖區包含其他類別的圖片")
            continue
        yield label, anchor, (kind,)


def report_points(document, scopes=None):
    body = document.element.body
    section = None
    groups = []
    for block in body:
        text = normalize(block_text(block))
        mobile = re.match(r"^(m\d+):", text)
        if mobile and block.tag in (qn("w:p"), qn("w:tbl")):
            section = mobile[1].upper()
            groups.append((section, []))
            continue
        if block.tag == qn("w:p"):
            heading = re.match(r"^(4\.\d+\.\d+\.\d+\.\d+)(?![\d.])", text)
            if heading or text == INSURANCE:
                section = heading[1] if heading else text
                groups.append((section, []))
            elif section in MAS_SECTIONS or section in (INSURANCE, "M5", "M10"):
                groups[-1][1].append(block)
            continue
        if block.tag != qn("w:tbl"):
            continue
        if text.startswith(("idmobiletop10", "項次不符合項目", "檢測項目檢測結果")):
            continue
        if text == INSURANCE:
            section = INSURANCE
            groups.append((section, []))
            continue
        cells = block.xpath("./w:tr/w:tc")
        if text.startswith(("masvs-network-1", "masvs-network-2")):
            tests = [
                name
                for name, english in zip(OWASP_NAMES, OWASP_TESTS)
                if normalize(name) in text or normalize(english) in text.replace("identity", "identify")
            ]
            cells = [c for c in cells if normalize(block_text(c)).startswith("檢測說明:")]
            if len(tests) == len(cells) == 1:
                groups.append((tests[0], cells[0].xpath("./w:p")))
            else:
                print("  略過無法唯一定位的 MASVS 網路測試表格")
            continue
        for cell in cells:
            content = normalize(block_text(cell))
            paragraphs = cell.xpath("./w:p")
            if section in MAS_CERTIFICATE_FEATURES and content.startswith(("檢測說明:", "檢測紀錄:")):
                groups.append((section, paragraphs))
            elif section in ("M5", "M10") and (len(cells) == 1 or content.startswith("檢測說明:")):
                if section != "M10" or "金鑰有效長度" in content:
                    groups.append((section, paragraphs))
            elif len(cells) == 1 and "伺服器憑證" in content and "加密器" in content and "tls1." in content:
                groups.append(("M5", paragraphs))
            elif "註銷" in content and (
                "憑證驗證機制" in text
                or section == INSURANCE
                or "app使用憑證綁定" in content
                or "app未實作憑證綁定" in content
            ):
                groups.append((INSURANCE, paragraphs))
            elif section in MAS_SECTIONS and content.startswith("檢測說明:"):
                groups.append((section, paragraphs))
    found = {}
    for label, paragraphs in groups:
        candidates = []
        for point in scoped_points(label, paragraphs, candidates):
            if scopes is not None:
                scopes[point[1]] = candidates
            found.setdefault((label, point[2]), []).append(point)
    for (label, kinds), matches in found.items():
        if len(matches) == 1:
            yield matches[0]
        else:
            print(f"  略過 {label} {kinds[0]}：找到多個可能位置，保留原圖")


def mark_picture(picture, domain, category):
    picture.xpath("./pic:nvPicPr/pic:cNvPr")[0].set("name", f"sslscan:{category}:{domain}")


def picture_stream(path, category):
    """Trim the second cyan section heading from legacy generated Cipher PNGs."""
    data = path.read_bytes()
    if category != "Cipher":
        return BytesIO(data)
    with Image.open(BytesIO(data)) as image:
        rgb = image.convert("RGB")
        pixels = rgb.load()
        width, height = rgb.size
        rows = []
        for y in range(height):
            cyan = 0
            for x in range(min(width, 560)):
                r, g, b = pixels[x, y]
                if g >= 120 and b >= 120 and abs(g - b) <= 30 and min(g, b) - r >= 50:
                    cyan += 1
            if cyan >= 5:
                rows.append(y)
        if not rows:
            return BytesIO(data)
        starts = [rows[0], *(row for last, row in zip(rows, rows[1:]) if row - last > 6)]
        if len(starts) < 2:
            return BytesIO(data)
        # Keep the same vertical padding as above the first heading.
        bottom = starts[1] - starts[0]
        if bottom <= rows[0]:
            return BytesIO(data)
        result = BytesIO()
        image.crop((0, 0, width, bottom)).save(result, format="PNG")
        result.seek(0)
        return result


def caption_text(domain, category):
    return f"{domain} ({'Protocols' if category == 'TLS' else category})"


def add_caption(paragraph, text, run_properties):
    run = paragraph.add_run(text)
    if run_properties is not None:
        run._r.insert(0, deepcopy(run_properties))
    run.bold = False
    run.font.cs_bold = False
    run.add_break()
    format_picture_paragraph(paragraph)


def format_picture_paragraph(paragraph):
    properties = paragraph._p.get_or_add_pPr()
    number_id = properties.get_or_add_numPr().get_or_add_numId()
    paragraph_format = paragraph.paragraph_format
    changed = (
        number_id.get(qn("w:val")) != "0"
        or paragraph_format.first_line_indent != 0
        or paragraph_format.keep_together is not False
        or paragraph_format.keep_with_next is not False
        or paragraph_format.page_break_before is not False
    )
    # Disable numbering inherited from the report's "檢測說明" style.
    number_id.val = 0
    paragraph_format.first_line_indent = 0
    paragraph_format.keep_together = False
    paragraph_format.keep_with_next = False
    paragraph_format.page_break_before = False
    return changed


def picture_format(picture):
    container = picture.xpath("ancestor::wp:inline | ancestor::wp:anchor")[0]
    run = picture.xpath("ancestor::w:r")[0]
    paragraph = picture.xpath("ancestor::w:p")[0]
    return (
        int(container.xpath("./wp:extent")[0].get("cx")),
        paragraph.find(qn("w:pPr")),
        run.find(qn("w:rPr")),
    )


def remove_picture(picture, anchors):
    container = picture.xpath("ancestor::wp:inline | ancestor::wp:anchor")[0]
    drawing = container.getparent()
    run = drawing.getparent()
    paragraph = picture.xpath("ancestor::w:p")[0]
    if len(drawing) == 1:
        run.remove(drawing)
    else:
        drawing.remove(container)
    if all(child.tag == qn("w:rPr") for child in run):
        previous = run.getprevious()
        run.getparent().remove(run)
        if previous is not None and is_picture_caption(block_text(previous)):
            paragraph.remove(previous)
    if paragraph not in anchors and not block_text(paragraph):
        # Keep paragraphs containing other evidence or layout controls.
        if all(
            node.tag in {qn("w:pPr"), qn("w:r"), qn("w:rPr"), qn("w:br")}
            and node.get(qn("w:type")) not in {"page", "column"}
            for child in paragraph
            if child.tag != qn("w:pPr")
            for node in child.iter()
        ):
            paragraph.getparent().remove(paragraph)


def is_picture_caption(text):
    return re.fullmatch(r"[A-Za-z0-9._-]+ \((?:Protocols|TLS|Cipher|Certificate)\)", text)


def evidence_paragraphs(anchor, anchors):
    paragraph = anchor
    while paragraph is not None:
        yield paragraph
        paragraph = paragraph.getnext()
        if paragraph is None or paragraph in anchors or paragraph.tag != qn("w:p"):
            break
        text = block_text(paragraph)
        if text and not is_picture_caption(text):
            break


def evidence_pictures(anchor, anchors):
    for paragraph in evidence_paragraphs(anchor, anchors):
        yield from EMBEDDED_PICTURES(paragraph)


def picture_id(picture):
    return picture.find("pic:blipFill/a:blip", nsmap).get(qn("r:embed"))


def duplicate_tls_pictures(anchor, anchors, tls_ids):
    # Some OWASP tables group both sets of evidence after the ZAP description.
    if anchor.getparent().tag != qn("w:tc"):
        return
    for paragraph in anchor.itersiblings():
        if paragraph in anchors or paragraph.tag != qn("w:p"):
            break
        text = block_text(paragraph)
        if text and not is_picture_caption(text):
            if "ZAP" in text.upper():
                for picture in evidence_pictures(paragraph, anchors):
                    if picture_id(picture) in tls_ids:
                        yield picture
            break


def legacy_certificates(document, anchor, anchors):
    # Older OWASP cells group terminal captures before proxy and phone evidence.
    if anchor.getparent().tag != qn("w:tc"):
        return
    for paragraph in anchor.itersiblings():
        if paragraph in anchors or paragraph.tag != qn("w:p"):
            return
        text = block_text(paragraph)
        if not text or is_picture_caption(text):
            continue
        if "憑證綁定" not in text and "certificate pinning" not in text.lower():
            return
        for picture in evidence_pictures(paragraph, anchors):
            data = document.part.related_parts[picture_id(picture)].blob
            try:
                with Image.open(BytesIO(data)) as image:
                    if image.width <= image.height:
                        return
                    rgb = image.convert("RGB")
            except OSError:
                return
            # Require a cyan heading on black and green validity dates below.
            w, h = rgb.size
            header = rgb.crop((0, 0, w // 2, h // 6))
            colors = header.getcolors(65536)
            if not colors or sum(n for n, pixel in colors if max(pixel) < 50) < header.width * header.height * 0.7:
                return
            if sum(n for n, (r, g, b) in colors if min(g, b) > 130 and r < 100) < 20:
                return
            dates = rgb.crop((0, h * 2 // 3, w, h)).getcolors(65536)
            if not dates or sum(n for n, (r, g, b) in dates if g > 130 and max(r, b) < 100) < 20:
                return
            yield picture
        return


def remove_old_captions(anchor, anchors):
    for paragraph in list(evidence_paragraphs(anchor, anchors)):
        if paragraph is anchor or not is_picture_caption(block_text(paragraph)):
            continue
        if EMBEDDED_PICTURES(paragraph) or paragraph.xpath("./w:pPr/w:sectPr"):
            continue
        paragraph.getparent().remove(paragraph)


def is_trailing_whitespace(node):
    if node.tag == qn("w:r"):
        return all(is_trailing_whitespace(child) for child in node)
    if node.tag == qn("w:t"):
        return not (node.text or "").strip()
    if node.tag == qn("w:br"):
        return node.get(qn("w:type"), "textWrapping") == "textWrapping"
    return node.tag in {qn("w:rPr"), qn("w:tab"), qn("w:cr"), qn("w:lastRenderedPageBreak")}


def trim_trailing_whitespace(paragraph):
    for run in reversed(list(paragraph)):
        if run.tag != qn("w:r"):
            break
        for child in reversed(list(run)):
            if not is_trailing_whitespace(child):
                return
            run.remove(child)
        paragraph.remove(run)


def is_blank_paragraph(paragraph):
    return not paragraph.xpath("./w:pPr/w:sectPr | ./w:pPr/w:pageBreakBefore") and all(
        is_trailing_whitespace(node) for node in paragraph if node.tag != qn("w:pPr")
    )


def compact_picture_spacing(document, paragraphs):
    """Keep one line break within a paragraph and none at a paragraph boundary."""
    previous = None
    blanks = []
    for p in paragraphs:
        if p.getparent() is None:
            continue
        if previous is not None and p.getprevious() is not (blanks[-1] if blanks else previous):
            previous = None
            blanks.clear()
        if is_blank_paragraph(p):
            blanks.append(p)
            continue
        breaks = []
        has_text = False
        for node in p.xpath("./w:r/*"):
            if is_trailing_whitespace(node):
                if node.tag in (qn("w:br"), qn("w:cr")):
                    breaks.append(node)
                continue
            if node.tag == qn("w:drawing") and EMBEDDED_PICTURES(node):
                if not has_text and previous is not None and block_text(previous):
                    for blank in blanks:
                        blank.getparent().remove(blank)
                    trim_trailing_whitespace(previous)
                    Paragraph(previous, document).paragraph_format.space_after = 0
                    Paragraph(p, document).paragraph_format.space_before = 0
                for br in breaks[int(has_text):]:
                    br.getparent().remove(br)
            has_text = True
            breaks.clear()
        previous = p
        blanks.clear()


def prepare_evidence_spacing(document, anchor, anchors):
    paragraph = Paragraph(anchor, document)
    following = anchor.getnext()
    while following is not None and following not in anchors and following.tag == qn("w:p"):
        if not is_blank_paragraph(following):
            break
        successor = following.getnext()
        following.getparent().remove(following)
        following = successor
    trim_trailing_whitespace(paragraph._p)
    paragraph.paragraph_format.space_after = 0
    paragraph.paragraph_format.keep_with_next = False
    paragraph.paragraph_format.keep_together = False


def append_picture(document, anchor, path, domain, category, template):
    section = document.sections[0]
    max_width = section.page_width - section.left_margin - section.right_margin
    max_height = section.page_height - section.top_margin - section.bottom_margin - Inches(1)
    if anchor.getparent().tag == qn("w:tc"):
        cell = _Cell(anchor.getparent(), document)
        if cell.width:
            max_width = min(max_width, cell.width - Inches(0.2))
    element = OxmlElement("w:p")
    anchor.addnext(element)
    paragraph = Paragraph(element, document)
    stream = picture_stream(path, category)
    with Image.open(stream) as image:
        width, height = image.size
        size = re.fullmatch(r"([1-9][0-9]*),[1-9][0-9]*", image.info.get(PNG_DISPLAY_SIZE_KEY, ""))
        display_width = int(size[1]) if size else width
    stream.seek(0)
    run_properties = None
    if template is None:
        picture_width = max(1, min(Inches(display_width / 96), max_width, round(max_height * width / height)))
    else:
        picture_width, properties, run_properties = template
        if properties is not None:
            paragraph._p.insert(0, deepcopy(properties))
    add_caption(paragraph, caption_text(domain, category), run_properties)
    paragraph.paragraph_format.space_before = 0
    run = paragraph.add_run()
    if run_properties is not None:
        run._r.insert(0, deepcopy(run_properties))
    run.add_picture(stream, width=picture_width)
    mark_picture(EMBEDDED_PICTURES(paragraph._p)[0], domain, category)
    return paragraph._p


def ordered_images(image_dir, domains=()):
    manifest = image_dir / "scan_images.txt"
    names = (manifest.read_text(encoding="utf-8").splitlines() if manifest.exists() else
             {p.name.removesuffix(f"_{cat}.png") for cat in CATEGORIES for p in (image_dir / cat).glob(f"*_{cat}.png")})
    numbered = []
    for name in names:
        match = re.fullmatch(r"(\d+)-([\w.-]+)", name)
        if match:
            numbered.append((int(match[1]), match[2], name))
    if manifest.exists() or numbered:
        for _, domain, name in sorted(numbered):
            if domains and domain not in domains:
                continue
            for category in CATEGORIES:
                path = image_dir / category / f"{name}_{category}.png"
                if path.is_file():
                    yield domain, category, path
        return

    # Older runs have no sequence numbers.
    source = Path("domains.txt")
    order = [sanitize_filename(line.strip()) for line in source.read_text(
        encoding="utf-8-sig").splitlines() if line.strip() and not line.lstrip().startswith("#")] if source.exists() else []
    legacy = {}
    for category in CATEGORIES:
        suffix = f"_{category}.png"
        for path in sorted((image_dir / category).glob(f"*{suffix}")):
            domain = path.name.removesuffix(suffix)
            legacy.setdefault(domain, []).append((category, path))
    for domain in dict.fromkeys(order or sorted(legacy)):
        if not domains or domain in domains:
            for category, path in legacy.get(domain, []):
                yield domain, category, path


def update_report(source, image_dir, apply, domains=()):
    document = Document(source)
    version = r"mas(?:標準)?[-_v.]*3\.2(?!\d)"
    if re.search(version, normalize(source.stem)) or any(
        re.search(version, normalize(p.text)) for p in document.paragraphs[:20]
    ):
        print(f"略過已棄用的 MAS 3.2：{source.name}")
        return None
    scopes = {}
    points = list(report_points(document, scopes))
    if not points:
        print(f"未找到可唯一定位的檢測說明：{source.name}")
        return None
    print(f"報告：{source.name}")
    anchors = {anchor for _, anchor, _ in points}
    selected = list(ordered_images(image_dir, domains))
    output_categories = {category for _, category, _ in selected}
    templates = {}
    removed = 0
    added = 0

    # Refresh each evidence area as a whole using the current scan output.
    active_scopes = {}
    tls_ids = {
        picture_id(pic) for label, anchor, _ in points if label == OWASP_NAMES[2]
        for pic in evidence_pictures(anchor, anchors)
    }
    for label, anchor, categories in points:
        active = output_categories.intersection(categories)
        if not active:
            continue
        pictures = list(evidence_pictures(anchor, anchors))
        if label == OWASP_NAMES[0] and "TLS" in active:
            pictures.extend(duplicate_tls_pictures(anchor, anchors, tls_ids))
        if label in (OWASP_NAMES[1], OWASP_NAMES[3]) and "Certificate" in active:
            pictures.extend(legacy_certificates(document, anchor, anchors))
        for picture in pictures:
            for category in active:
                templates.setdefault((label, category), picture_format(picture))
            print(f"  {'移除' if apply else '預計移除'} {label}：舊圖")
            if apply:
                remove_picture(picture, anchors)
            removed += 1
        if apply:
            remove_old_captions(anchor, anchors)
            prepare_evidence_spacing(document, anchor, anchors)
            scope = scopes[anchor]
            active_scopes[scope[0]] = scope

    # Removing duplicate screenshots can leave breaks before the retained image.
    for paragraphs in active_scopes.values():
        compact_picture_spacing(document, paragraphs)

    for label, anchor, categories in points:
        cursor = anchor
        for domain, category, path in selected:
            if category not in categories:
                continue
            print(f"  {'重貼' if apply else '預計重貼'} {label}：{path.name}")
            if apply:
                template = templates.get((label, category))
                cursor = append_picture(document, cursor, path, domain, category, template)
            added += 1

    if apply and added:
        target = source.with_name(f"{source.stem}{UPDATED_SUFFIX}.docx")
        revision = 2
        while True:
            try:
                file = target.open("xb")
            except FileExistsError:
                target = source.with_name(f"{source.stem}{UPDATED_SUFFIX}_{revision}.docx")
                revision += 1
            else:
                with file:
                    document.save(file)
                break
        print(f"已另存報告（移除 {removed} 張舊圖，重貼 {added} 張）：{target}")
    elif not added:
        print("沒有找到可重貼的圖片。")
    return True if added else None


def discover_reports():
    return sorted(
        path for path in Path.cwd().glob("*.docx")
        if path.is_file() and not path.name.startswith("~$")
        and not re.search(rf"{UPDATED_SUFFIX}(?:_\d+)?$", path.stem)
    )


def auto_update_reports(reports, image_dir, domains):
    from zipfile import BadZipFile
    from docx.opc.exceptions import PackageNotFoundError

    texts = {}
    mas, masvs, top10 = set(), set(), set()
    for source in reports:
        try:
            document = Document(source)
            body = document.element.body
            text = source.stem + "\n" + "\n".join(block_text(p) for p in body.xpath(".//w:p"))
            texts[source] = text
            labels = {label for label, _, _ in report_points(document)}
            if labels.intersection(MAS_SECTIONS):
                mas.add(source)
            if labels.intersection(OWASP_NAMES):
                masvs.add(source)
            if labels.intersection({"M5", "M10"}):
                top10.add(source)
        except (OSError, ValueError, KeyError, BadZipFile, PackageNotFoundError, etree.XMLSyntaxError) as exc:
            print(f"無法讀取 {source.name}，{exc}")

    groups = [group for group in (mas, masvs, top10) if group]
    shared = mas | masvs | top10
    if not mas or len(groups) < 2 or len(shared) != len(groups) or any(len(g) != 1 for g in groups):
        shared.clear()
    for source, text in texts.items():
        try:
            selected = domains
            if len(reports) > 1 and source not in shared:
                selected = [
                    domain for domain in domains
                    if re.search(r"(?<![a-z0-9.-])" + re.escape(domain) + r"(?![a-z0-9-]|\.[a-z0-9])",
                                 text, re.I)
                ]
                if not selected:
                    print(f"略過 {source.name}，找不到對應網域。")
                    continue
            update_report(source, image_dir, True, [sanitize_filename(d) for d in selected])
        except (OSError, ValueError, KeyError, BadZipFile, PackageNotFoundError, etree.XMLSyntaxError) as exc:
            print(f"無法更新 {source.name}，{exc}")


def main():
    parser = argparse.ArgumentParser(description="預覽或整批重貼 Word 報告的 sslscan 圖片。")
    parser.add_argument("reports", type=Path, nargs="*", help="Word 報告檔案，省略時搜尋目前資料夾")
    parser.add_argument("--image-dir", type=Path, default=OUTPUT_ROOT, help="截圖輸出資料夾")
    parser.add_argument("--domain", action="append", default=[], help="篩選要重貼的輸出圖，可重複使用")
    parser.add_argument("--apply", action="store_true", help="另存更新後的副本，預設只預覽")
    args = parser.parse_args()
    reports = args.reports or discover_reports()
    if not reports:
        parser.exit(1, "目前資料夾沒有可檢查的 Word 報告。\n")
    try:
        domains = [sanitize_filename(domain) for domain in args.domain]
        results = [update_report(source, args.image_dir, args.apply, domains) for source in reports]
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    if args.reports:
        return 0 if all(results) else 1
    return 0 if True in results and False not in results else 1


if __name__ == "__main__":
    raise SystemExit(main())
