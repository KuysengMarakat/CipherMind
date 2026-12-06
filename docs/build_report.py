#!/usr/bin/env python3
"""
Build docs/final-report.pdf and docs/final-report.docx from docs/final-report.md.

    python3 docs/build_report.py          # both files
    python3 docs/build_report.py pdf      # only the PDF
    python3 docs/build_report.py docx     # only the Word file

PDF:  needs pandoc, Google Chrome (or Chromium) and pdftotext (poppler-utils).
Word: needs pandoc, Node.js with the docx package (npm install docx),
      LibreOffice and pdftotext.

Neither Chrome nor the Word generator knows the page numbers for the table of
contents, so each file is laid out twice. The first pass finds the page of
every heading; the second pass writes those page numbers into the contents.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

DOCS = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.join(DOCS, "final-report.md")
TEMPLATE = os.path.join(DOCS, "report", "template.html")
OUTPUT = os.path.join(DOCS, "final-report.pdf")
DOCX_OUTPUT = os.path.join(DOCS, "final-report.docx")
DOCX_SCRIPT = os.path.join(DOCS, "report", "build_docx.js")
IMAGES = os.path.join(DOCS, "images")

BROWSERS = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser")

HEADING = re.compile(r'(<h[12]\b[^>]*\bid="([^"]+)"[^>]*>)')
TOC_LINK = re.compile(r'(<a href="#([^"]+)"[^>]*>)(.*?)</a>', re.S)


def find_browser():
    for name in BROWSERS:
        path = shutil.which(name)
        if path:
            return path
    sys.exit("Google Chrome or Chromium is needed to print the PDF.")


def render_html():
    """Markdown to one self-contained HTML page (cover, contents, body)."""
    result = subprocess.run(
        ["pandoc", SOURCE, "--to", "html5", "--standalone", "--embed-resources",
         "--toc", "--toc-depth=2", "--resource-path", DOCS, "--template", TEMPLATE],
        cwd=DOCS, check=True, capture_output=True, text=True,
    )
    return result.stdout


def with_markers(page):
    """Put an invisible marker in every heading so its page can be found."""
    return HEADING.sub(lambda m: f'{m.group(1)}<span class="pdfmark">CMPAGE[{m.group(2)}]</span>', page)


def with_page_numbers(page, numbers):
    """Add dotted leaders and page numbers to each contents entry."""
    def entry(match):
        number = numbers.get(match.group(2), "00")
        return (f'{match.group(1)}<span class="t">{match.group(3)}</span>'
                f'<span class="dots"></span><span class="pg">{number}</span></a>')

    start = page.index('<nav class="contents">')
    end = page.index("</nav>", start)
    return page[:start] + TOC_LINK.sub(entry, page[start:end]) + page[end:]


def print_pdf(browser, page, pdf_path, workdir):
    html_path = os.path.join(workdir, "report.html")
    with open(html_path, "w", encoding="utf-8") as handle:
        handle.write(page)
    subprocess.run(
        [browser, "--headless=new", "--disable-gpu", "--no-sandbox", "--no-pdf-header-footer",
         f"--user-data-dir={os.path.join(workdir, 'profile')}",
         f"--print-to-pdf={pdf_path}", "file://" + html_path],
        check=True, capture_output=True, timeout=180,
    )


def heading_pages(pdf_path):
    """Map heading id -> page number, read from the markers in the PDF."""
    text = subprocess.run(["pdftotext", pdf_path, "-"], check=True,
                          capture_output=True, text=True).stdout
    numbers = {}
    for index, page_text in enumerate(text.split("\f"), start=1):
        for heading_id in re.findall(r"CMPAGE\[([^\]]+)\]", page_text):
            numbers.setdefault(heading_id, str(index))
    return numbers


def build_pdf():
    browser = find_browser()
    page = render_html()
    with tempfile.TemporaryDirectory() as workdir:
        first = os.path.join(workdir, "first.pdf")
        print_pdf(browser, with_markers(with_page_numbers(page, {})), first, workdir)
        numbers = heading_pages(first)
        print_pdf(browser, with_page_numbers(page, numbers), OUTPUT, workdir)
    print(f"Wrote {os.path.relpath(OUTPUT)} ({len(numbers)} headings numbered)")


# ---------------- Word (.docx) ----------------

def plain(inlines):
    """Plain text of pandoc inline elements (same rules as build_docx.js)."""
    parts = []
    for node in inlines:
        kind = node["t"]
        if kind == "Str":
            parts.append(node["c"])
        elif kind in ("Space", "SoftBreak"):
            parts.append(" ")
        elif kind == "Code":
            parts.append(node["c"][1])
        elif kind == "Quoted":
            parts.append("\u201c" + plain(node["c"][1]) + "\u201d")
        elif kind in ("Strong", "Emph"):
            parts.append(plain(node["c"]))
        elif kind == "Link":
            parts.append(plain(node["c"][1]))
    return "".join(parts)


def docx_headings(ast):
    """(id, text) of every level 1 and 2 heading, in order."""
    return [(block["c"][1][0], plain(block["c"][2]))
            for block in ast["blocks"]
            if block["t"] == "Header" and block["c"][0] <= 2]


def docx_heading_pages(pdf_path, headings):
    """Find each heading's page in the LibreOffice print of the first pass."""
    text = subprocess.run(["pdftotext", pdf_path, "-"], check=True,
                          capture_output=True, text=True).stdout
    pages = [[" ".join(line.split()) for line in page.splitlines()] for page in text.split("\f")]
    # The body starts after the contents, which ends with the TOCEND marker.
    start = next(i for i, page in enumerate(pages) if any("\u00a7TOCEND\u00a7" in line for line in page)) + 1
    numbers, current = {}, start
    for heading_id, title in headings:
        for index in range(current, len(pages)):
            if title in pages[index]:
                numbers[heading_id] = index + 1
                current = index
                break
    return numbers


TOC_BEGIN = re.compile(r"<w:r>(?:(?!</w:r>).)*?\u00a7TOCBEGIN\u00a7</w:t></w:r>", re.S)
TOC_END = re.compile(r"<w:r>(?:(?!</w:r>).)*?\u00a7TOCEND\u00a7</w:t></w:r>", re.S)


def make_toc_field(docx_in, docx_out):
    """Turn the contents list into a real Word table of contents.

    The entries stay as the field's current result, so the contents show in
    any program, and Word can still refresh them (right-click > Update Field).
    """
    with zipfile.ZipFile(docx_in) as source:
        files = {name: source.read(name) for name in source.namelist() if not name.endswith("/")}
    xml = files["word/document.xml"].decode("utf-8")
    begin = ('<w:r><w:fldChar w:fldCharType="begin"/></w:r>'
             '<w:r><w:instrText xml:space="preserve"> TOC \\o "1-2" \\h \\z \\u </w:instrText></w:r>'
             '<w:r><w:fldChar w:fldCharType="separate"/></w:r>')
    end = '<w:r><w:fldChar w:fldCharType="end"/></w:r>'
    xml, found_begin = TOC_BEGIN.subn(lambda _: begin, xml)
    xml, found_end = TOC_END.subn(lambda _: end, xml)
    if (found_begin, found_end) != (1, 1):
        sys.exit("Could not find the contents markers in the Word file.")
    files["word/document.xml"] = xml.encode("utf-8")
    with zipfile.ZipFile(docx_out, "w", zipfile.ZIP_DEFLATED) as target:
        for name, data in files.items():
            target.writestr(name, data)


def to_pdf_with_libreoffice(docx_path, workdir):
    office = shutil.which("soffice") or shutil.which("libreoffice")
    if not office:
        sys.exit("LibreOffice is needed to lay out the Word file.")
    subprocess.run([office, "--headless", f"-env:UserInstallation=file://{workdir}/lo",
                    "--convert-to", "pdf", "--outdir", workdir, docx_path],
                   check=True, capture_output=True, timeout=300)
    return os.path.join(workdir, os.path.splitext(os.path.basename(docx_path))[0] + ".pdf")


def build_docx():
    if not shutil.which("node"):
        sys.exit("Node.js is needed for the Word file.")
    ast_json = subprocess.run(["pandoc", SOURCE, "--to", "json"], cwd=DOCS, check=True,
                              capture_output=True, text=True).stdout
    ast = json.loads(ast_json)
    with tempfile.TemporaryDirectory() as workdir:
        ast_path = os.path.join(workdir, "report.json")
        pages_path = os.path.join(workdir, "pages.json")
        first = os.path.join(workdir, "first.docx")
        second = os.path.join(workdir, "second.docx")
        with open(ast_path, "w", encoding="utf-8") as handle:
            handle.write(ast_json)

        def generate(out_path, with_pages):
            command = ["node", DOCX_SCRIPT, ast_path, IMAGES, out_path]
            if with_pages:
                command.append(pages_path)
            result = subprocess.run(command, capture_output=True, text=True)
            if result.returncode != 0:
                sys.exit("Word generator failed (is the docx package installed? npm install docx):\n"
                         + result.stderr[-800:])

        generate(first, with_pages=False)
        numbers = docx_heading_pages(to_pdf_with_libreoffice(first, workdir), docx_headings(ast))
        with open(pages_path, "w", encoding="utf-8") as handle:
            json.dump(numbers, handle)
        generate(second, with_pages=True)
        make_toc_field(second, DOCX_OUTPUT)
    print(f"Wrote {os.path.relpath(DOCX_OUTPUT)} ({len(numbers)} headings numbered)")


def main():
    targets = sys.argv[1:] or ["pdf", "docx"]
    if "pdf" in targets:
        build_pdf()
    if "docx" in targets:
        build_docx()


if __name__ == "__main__":
    main()
