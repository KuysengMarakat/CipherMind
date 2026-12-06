#!/usr/bin/env python3
"""
Build docs/final-report.pdf from docs/final-report.md.

Needs pandoc, Google Chrome (or Chromium) and pdftotext (poppler-utils).
Edit the names, IDs, supervisor and date at the top of final-report.md,
then run:

    python3 docs/build_report.py

Chrome cannot put page numbers into a table of contents by itself, so the
report is printed twice. The first print finds the page of every heading;
the second print writes those page numbers into the contents.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile

DOCS = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.join(DOCS, "final-report.md")
TEMPLATE = os.path.join(DOCS, "report", "template.html")
OUTPUT = os.path.join(DOCS, "final-report.pdf")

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


def main():
    browser = find_browser()
    page = render_html()
    with tempfile.TemporaryDirectory() as workdir:
        first = os.path.join(workdir, "first.pdf")
        print_pdf(browser, with_markers(with_page_numbers(page, {})), first, workdir)
        numbers = heading_pages(first)
        print_pdf(browser, with_page_numbers(page, numbers), OUTPUT, workdir)
    print(f"Wrote {os.path.relpath(OUTPUT)} ({len(numbers)} headings numbered)")


if __name__ == "__main__":
    main()
