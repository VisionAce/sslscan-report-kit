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
OWASP_CATEGORIES = dict(zip(OWASP_TESTS, (("TLS", "Cipher"), ("Certificate",), ("TLS",), ("Certificate",))))
def block_text(block):
    return " ".join("".join(node.text or "" for node in block.iter(qn("w:t"))).split())


def mas_categories(label, text):
    text = unicodedata.normalize("NFKC", text)
    if label == "4.1.2.4.1":
        if re.match(r"^(?:\(1\)\s*)?僅採用\s*TLS", text, re.I):
            return ("TLS",)
        if re.match(r"^\(2\)\s*行動應用程式.*RSA", text, re.I):
            return ("Certificate",)
        if re.match(r"^\(3\)\s*行動應用程式.*(?:AES|ChaCha20)", text, re.I):
            return ("Cipher",)
    elif label == "4.1.4.2.2" and re.match(r"^(?:\(1\)\s*)?憑證未被註銷且於有效期間內", text):
        return ("Certificate",)
    elif label == "4.1.4.2.3" and text.startswith("系統使用之憑證"):
        return ("Certificate",)
    return ()


def starts_pinning_item(text):
    return re.match(r"^\(2\)\s*行動應用程式.*憑證綁定", unicodedata.normalize("NFKC", text))


def split_mas_evidence(blocks):
    """Separate numbered evidence items that Word stores in one paragraph."""
    for label, block in blocks:
        if label not in {"4.1.2.4.1", "4.1.4.2.2"}:
            continue
        text = block_text(block)
        starts_with_evidence = bool(mas_categories(label, text))
        leading_pinning_picture = label == "4.1.4.2.2" and starts_pinning_item(text)
        if not (starts_with_evidence or leading_pinning_picture):
            continue
        properties = block.find(qn("w:pPr"))
        cursor = block
        children = [child for child in block if child is not properties]
        for index, child in enumerate(children[1:], 1):
            start = unicodedata.normalize("NFKC", block_text(child))
            if not start.startswith("("):
                continue
            remainder = "".join(block_text(item) for item in children[index:])
            if not re.match(r"^\([23]\)", unicodedata.normalize("NFKC", remainder)):
                continue
            if leading_pinning_picture:
                # Some reports store the last certificate image before the
                # first text run of the pinning paragraph.
                if not starts_pinning_item(remainder) or not any(
                    EMBEDDED_PICTURES(item) for item in children[:index]
                ):
                    continue
            elif not (mas_categories(label, remainder) or (
                label == "4.1.4.2.2" and starts_pinning_item(remainder)
            )):
                continue
            paragraph = OxmlElement("w:p")
            if properties is not None:
                paragraph.append(deepcopy(properties))
            cursor.addnext(paragraph)
            paragraph.extend(children[index:])
            cursor = paragraph


def report_blocks(document):
    section = None
    for block in document.element.body:
        text = block_text(block)
        if block.tag == qn("w:p"):
            heading = re.match(r"^(4\.\d+\.\d+\.\d+\.\d+)(?![\d.])", text)
            if heading:
                section = heading[1]
            if section in MAS_SECTIONS:
                yield section, block
        elif block.tag == qn("w:tbl") and text.startswith(("MASVS-NETWORK-1", "MASVS-NETWORK-2")):
            for test in OWASP_TESTS:
                if test in text:
                    yield test, block
                    break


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
    return int(container.xpath("./wp:extent")[0].get("cx")), paragraph.find(qn("w:pPr")), run.find(qn("w:rPr"))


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
        if all(node.tag in {qn("w:pPr"), qn("w:r"), qn("w:rPr"), qn("w:br")}
               and node.get(qn("w:type")) not in {"page", "column"}
               for child in paragraph if child.tag != qn("w:pPr") for node in child.iter()):
            paragraph.getparent().remove(paragraph)


def insertion_points(blocks):
    for label, block in blocks:
        text = block_text(block)
        categories = mas_categories(label, text)
        if categories:
            yield label, block, categories
        elif label in OWASP_CATEGORIES:
            cells = [
                cell for cell in block.xpath("./w:tr/w:tc")
                if re.match(r"^檢測說明\s*[：:]", block_text(cell))
            ]
            if len(cells) == 1:
                yield label, cells[0], OWASP_CATEGORIES[label]


def is_picture_caption(text):
    return re.fullmatch(r"[A-Za-z0-9._-]+ \((?:Protocols|TLS|Cipher|Certificate)\)", text)


def evidence_paragraphs(anchor, anchors):
    if anchor.tag == qn("w:tc"):
        yield from anchor.xpath(".//w:p")
        return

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


def prepare_evidence_spacing(document, anchor, anchors):
    if anchor.tag == qn("w:tc"):
        paragraphs = _Cell(anchor, document).paragraphs
        if not paragraphs:
            return
        for candidate in reversed(paragraphs[1:]):
            if not is_blank_paragraph(candidate._p):
                break
            anchor.remove(candidate._p)
        paragraph = _Cell(anchor, document).paragraphs[-1]
    else:
        paragraph = Paragraph(anchor, document)
        following = anchor.getnext()
        while following is not None and following not in anchors and following.tag == qn("w:p"):
            if not is_blank_paragraph(following):
                break
            successor = following.getnext()
            following.getparent().remove(following)
            following = successor
    trim_trailing_whitespace(paragraph._p)
    paragraph.add_run().add_break()


def append_picture(document, anchor, path, domain, category, template):
    section = document.sections[0]
    max_width = section.page_width - section.left_margin - section.right_margin
    max_height = section.page_height - section.top_margin - section.bottom_margin - Inches(1)
    if anchor.tag == qn("w:tc"):
        cell = _Cell(anchor, document)
        paragraph = cell.add_paragraph()
        if cell.width:
            max_width = min(max_width, cell.width - Inches(0.2))
    else:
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


def update_report(source, image_dir, apply, domains=()):
    document = Document(source)
    blocks = list(report_blocks(document))
    if not blocks:
        print(f"未找到支援的報告章節：{source.name}")
        return None
    split_mas_evidence(blocks)
    blocks = list(report_blocks(document))

    print(f"報告：{source.name}")
    images = {}
    for category in CATEGORIES:
        suffix = f"_{category}.png"
        for path in sorted((image_dir / category).glob(f"*{suffix}")):
            domain = path.name.removesuffix(suffix)
            images[domain, category] = path
    points = list(insertion_points(blocks))
    anchors = {anchor for _, anchor, _ in points}
    selected = {key: path for key, path in images.items() if not domains or key[0] in domains}
    output_categories = {category for _, category in selected}
    templates = {}
    removed = 0
    added = 0

    # Refresh each evidence area as a whole using the current scan output.
    for label, anchor, categories in points:
        active = output_categories.intersection(categories)
        if not active:
            continue
        if anchor.tag == qn("w:tc") and active != set(categories):
            print(f"  保留 {label}：目前輸出缺少此共用欄位的部分圖片類別")
            continue
        for picture in list(evidence_pictures(anchor, anchors)):
            for category in active:
                templates.setdefault((label, category), picture_format(picture))
            print(f"  {'移除' if apply else '預計移除'} {label}：舊圖")
            if apply:
                remove_picture(picture, anchors)
            removed += 1
        if apply:
            remove_old_captions(anchor, anchors)
            prepare_evidence_spacing(document, anchor, anchors)

    pasted = set()
    for label, anchor, categories in points:
        cursor = anchor
        for (domain, category), path in selected.items():
            placement = (label, domain, category)
            if category not in categories or placement in pasted or (
                anchor.tag == qn("w:tc") and not set(categories) <= output_categories
            ):
                continue
            print(f"  {'重貼' if apply else '預計重貼'} {label}：{path.name}")
            if apply:
                template = templates.get((label, category))
                paragraph = append_picture(document, cursor, path, domain, category, template)
                if anchor.tag != qn("w:tc"):
                    cursor = paragraph
            pasted.add(placement)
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


def main():
    parser = argparse.ArgumentParser(description="預覽或整批重貼 Word 報告的 sslscan 圖片。")
    parser.add_argument("reports", type=Path, nargs="*", help="Word 報告檔案，省略時搜尋目前資料夾")
    parser.add_argument("--image-dir", type=Path, default=OUTPUT_ROOT, help="截圖輸出資料夾")
    parser.add_argument("--domain", action="append", default=[], help="篩選要重貼的輸出圖，可重複使用")
    parser.add_argument("--apply", action="store_true", help="另存更新後的副本，預設只預覽")
    args = parser.parse_args()
    reports = args.reports or sorted(
        path for path in Path.cwd().glob("*.docx")
        if path.is_file() and not path.name.startswith("~$")
        and not re.search(rf"{UPDATED_SUFFIX}(?:_\d+)?$", path.stem)
    )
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
