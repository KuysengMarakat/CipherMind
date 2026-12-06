// Build the Word version of the CipherMind final report.
//
//   node build_docx.js <report.json> <images-dir> <out.docx> [pages.json]
//
// <report.json> is docs/final-report.md converted by `pandoc -t json`.
// <pages.json> maps heading ids to page numbers for the contents list.
// Normally run through docs/build_report.py, which fills in the page numbers.
// Needs Node.js and the docx package (npm install docx).

const fs = require("fs");
const path = require("path");
const {
  AlignmentType, BorderStyle, Bookmark, Document, Footer, Header, HeadingLevel,
  ImageRun, InternalHyperlink, LevelFormat, LineRuleType, Packer, PageNumber, Paragraph,
  ShadingType, Tab, Table, TableCell, TableRow, TabStopType, TextRun, WidthType,
} = require("docx");

const [, , jsonPath, imageDir, outPath, pagesPath] = process.argv;
const ast = JSON.parse(fs.readFileSync(jsonPath, "utf8"));
const pages = pagesPath && fs.existsSync(pagesPath) ? JSON.parse(fs.readFileSync(pagesPath, "utf8")) : {};

// A4 with 2 cm margins.
const PAGE = { width: 11906, height: 16838, margin: 1134 };
const CONTENT = PAGE.width - 2 * PAGE.margin; // 9638 DXA
const CONTENT_PX = (CONTENT / 1440) * 96;

const BODY_FONT = "Cambria";   // LibreOffice shows it as Caladea (same metrics)
const HEAD_FONT = "Calibri";   // LibreOffice shows it as Carlito (same metrics)
const CODE_FONT = "Courier New";
const INK = "1E293B", INDIGO = "4338CA", DEEP = "312E81", MUTED = "64748B", LINE = "CBD5E1";

// ---------- helpers ----------

function plain(inlines) {
  return inlines.map((node) => {
    switch (node.t) {
      case "Str": return node.c;
      case "Space": case "SoftBreak": return " ";
      case "Code": return node.c[1];
      case "Quoted": return "“" + plain(node.c[1]) + "”";
      case "Strong": case "Emph": return plain(node.c);
      case "Link": return plain(node.c[1]);
      default: return "";
    }
  }).join("");
}

function meta(key) {
  const value = ast.meta[key];
  if (!value) return "";
  if (value.t === "MetaList") return value.c.map((item) => plain(item.c));
  if (value.t === "MetaInlines") return plain(value.c);
  if (value.t === "MetaString") return value.c;
  return "";
}

function anchorFor(id) {
  return ("h_" + id.replace(/[^A-Za-z0-9]/g, "_")).slice(0, 40);
}

function runs(inlines, style = {}) {
  const out = [];
  for (const node of inlines) {
    switch (node.t) {
      case "Str":
        out.push(new TextRun({ text: node.c, ...style }));
        break;
      case "Space": case "SoftBreak":
        out.push(new TextRun({ text: " ", ...style }));
        break;
      case "Strong":
        out.push(...runs(node.c, { ...style, bold: true }));
        break;
      case "Emph":
        out.push(...runs(node.c, { ...style, italics: true }));
        break;
      case "Code":
        out.push(new TextRun({
          text: node.c[1], ...style, font: CODE_FONT,
          size: Math.round((style.size || 22) * 0.86),
          shading: { type: ShadingType.CLEAR, color: "auto", fill: "F1F5F9" },
        }));
        break;
      case "Quoted":
        out.push(new TextRun({ text: "“", ...style }), ...runs(node.c[1], style), new TextRun({ text: "”", ...style }));
        break;
      case "Link":
        out.push(...runs(node.c[1], style));
        break;
      default:
        break;
    }
  }
  return out;
}

function pngSize(file) {
  const data = fs.readFileSync(file);
  return { width: data.readUInt32BE(16), height: data.readUInt32BE(20) };
}

// ---------- blocks ----------

let section = "";       // id of the current level-1 heading
const headings = [];    // for the contents list

function codeBlock(text) {
  const lines = text.split("\n");
  const AUTO = LineRuleType.AUTO;
  return lines.map((line, index) => new Paragraph({
    style: "Code",
    keepNext: index < lines.length - 1,
    spacing: {
      before: index === 0 ? 60 : 0,
      after: index === lines.length - 1 ? 180 : 0,
      line: 240, lineRule: AUTO,
    },
    children: [new TextRun({ text: line.length ? line : " " })],
  }));
}

function figure(node) {
  const [, caption, blocks] = node.c;
  const image = blocks[0].c.find((inline) => inline.t === "Image");
  const [[, , attrs], , [src]] = image.c;
  let file = path.join(imageDir, path.basename(src).replace(/\.svg$/, ".png"));
  const size = pngSize(file);
  const share = (attrs.find(([key]) => key === "width") || [null, "100%"])[1];
  const width = Math.round(CONTENT_PX * parseFloat(share) / 100);
  const height = Math.round(width * size.height / size.width);
  const captionText = caption[1].length ? plain(caption[1][0].c) : "";
  return [
    new Paragraph({
      alignment: AlignmentType.CENTER, keepNext: true, spacing: { before: 120, after: 80, line: 240, lineRule: LineRuleType.AUTO },
      children: [new ImageRun({
        type: "png", data: fs.readFileSync(file),
        transformation: { width, height },
        altText: { title: captionText.slice(0, 60), description: captionText, name: path.basename(file) },
      })],
    }),
    new Paragraph({ style: "Caption", children: [new TextRun(captionText)] }),
  ];
}

function table(node) {
  const [, , colspecs, head, bodies] = node.c;
  const rows = [
    ...head[1].map((row) => ({ row, header: true })),
    ...bodies.flatMap((body) => body[3].map((row) => ({ row, header: false }))),
  ];
  const cellText = (cell) => cell[4].map((block) => plain(block.c)).join(" ");
  // Column widths from the longest text in each column.
  const weights = colspecs.map((_, col) => {
    const longest = Math.max(...rows.map(({ row }) => cellText(row[1][col]).length));
    return Math.min(Math.max(longest, 7), 70);
  });
  const total = weights.reduce((a, b) => a + b, 0);
  const widths = weights.map((w) => Math.floor(CONTENT * w / total));
  widths[widths.length - 1] += CONTENT - widths.reduce((a, b) => a + b, 0);

  const border = { style: BorderStyle.SINGLE, size: 4, color: LINE };
  const borders = { top: border, bottom: border, left: border, right: border };

  return new Table({
    width: { size: CONTENT, type: WidthType.DXA },
    columnWidths: widths,
    rows: rows.map(({ row, header }) => new TableRow({
      tableHeader: header,
      cantSplit: true,
      children: row[1].map((cell, col) => {
        const right = colspecs[col][0].t === "AlignRight";
        const style = header ? { font: HEAD_FONT, bold: true, size: 19, color: "1E1B4B" } : { size: 19 };
        return new TableCell({
          width: { size: widths[col], type: WidthType.DXA },
          borders,
          margins: { top: 50, bottom: 50, left: 100, right: 100 },
          shading: header ? { type: ShadingType.CLEAR, color: "auto", fill: "EEF2FF" } : undefined,
          children: cell[4].length ? cell[4].map((block) => new Paragraph({
            alignment: right ? AlignmentType.RIGHT : AlignmentType.LEFT,
            spacing: { before: 0, after: 0, line: 252, lineRule: LineRuleType.AUTO },
            children: runs(block.c, style),
          })) : [new Paragraph("")],
        });
      }),
    })),
  });
}

let listInstance = 0;

function list(items, ordered) {
  listInstance += 1;
  const out = [];
  for (const item of items) {
    item.forEach((block, index) => {
      out.push(new Paragraph({
        numbering: index === 0 ? { reference: ordered ? "numbers" : "bullets", level: 0, instance: listInstance } : undefined,
        indent: index === 0 ? undefined : { left: 360 },
        spacing: { after: 60 },
        alignment: AlignmentType.LEFT,
        children: runs(block.c),
      }));
    });
  }
  return out;
}

function blocksToDocx(blocks) {
  const out = [];
  for (const node of blocks) {
    switch (node.t) {
      case "Header": {
        const [level, [id], inlines] = node.c;
        const text = plain(inlines);
        if (level === 1) section = id;
        if (level <= 2) headings.push({ level, id, text });
        out.push(new Paragraph({
          heading: level === 1 ? HeadingLevel.HEADING_1 : level === 2 ? HeadingLevel.HEADING_2 : HeadingLevel.HEADING_3,
          children: [new Bookmark({ id: anchorFor(id), children: [new TextRun(text)] })],
        }));
        break;
      }
      case "Para": case "Plain": {
        const reference = section === "vi.-references";
        out.push(new Paragraph({
          alignment: reference ? AlignmentType.LEFT : AlignmentType.JUSTIFIED,
          indent: reference ? { left: 480, hanging: 480 } : undefined,
          spacing: reference ? { after: 60, line: 252, lineRule: LineRuleType.AUTO } : undefined,
          children: runs(node.c, reference ? { size: 19 } : {}),
        }));
        break;
      }
      case "CodeBlock": out.push(...codeBlock(node.c[1])); break;
      case "Figure": out.push(...figure(node)); break;
      case "Table": out.push(table(node), new Paragraph({ spacing: { after: 60 }, children: [] })); break;
      case "BulletList": out.push(...list(node.c, false)); break;
      case "OrderedList": out.push(...list(node.c[1], true)); break;
      default: break;
    }
  }
  return out;
}

// ---------- cover and contents ----------

function cover() {
  const label = (text) => new TextRun({ text: text.toUpperCase(), font: HEAD_FONT, size: 17, color: MUTED, characterSpacing: 20 });
  const value = (lines) => (Array.isArray(lines) ? lines : [lines]).map((line) =>
    new Paragraph({ spacing: { after: 20 }, children: [new TextRun({ text: line, font: HEAD_FONT, size: 23 })] }));
  const none = { style: BorderStyle.NONE, size: 0, color: "FFFFFF" };
  const noBorders = { top: none, bottom: none, left: none, right: none };
  const rows = [
    ["Category", meta("category")],
    ["Prepared by", meta("members")],
    ["Programme", meta("programme")],
    ["Supervisor", meta("supervisor")],
    ["Academic year", meta("academic_year")],
    ["Submission date", meta("date")],
    ["Repository", [meta("repository"), "tag " + meta("version")]],
  ];
  return [
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 1100, after: 0, line: 240, lineRule: LineRuleType.AUTO },
      children: [new TextRun({ text: meta("institution").toUpperCase(), font: HEAD_FONT, size: 26, color: "334155", characterSpacing: 40 })] }),
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 2000, after: 120, line: 240, lineRule: LineRuleType.AUTO },
      children: [new TextRun({ text: meta("report").toUpperCase(), font: HEAD_FONT, size: 24, color: INDIGO, characterSpacing: 60 })] }),
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 80, line: 240, lineRule: LineRuleType.AUTO },
      children: [new TextRun({ text: meta("title"), font: HEAD_FONT, size: 92, bold: true, color: "0F172A" })] }),
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 1500, line: 240, lineRule: LineRuleType.AUTO },
      children: [new TextRun({ text: meta("subtitle"), font: HEAD_FONT, size: 34, color: "334155" })] }),
    new Table({
      alignment: AlignmentType.CENTER,
      width: { size: 7600, type: WidthType.DXA },
      columnWidths: [2300, 5300],
      borders: { top: none, bottom: none, left: none, right: none, insideHorizontal: none, insideVertical: none },
      rows: rows.map(([name, text]) => new TableRow({
        children: [
          new TableCell({ width: { size: 2300, type: WidthType.DXA }, borders: noBorders,
            margins: { top: 60, bottom: 60, left: 0, right: 120 },
            children: [new Paragraph({ spacing: { before: 30, after: 0 }, children: [label(name)] })] }),
          new TableCell({ width: { size: 5300, type: WidthType.DXA }, borders: noBorders,
            margins: { top: 60, bottom: 60, left: 0, right: 0 }, children: value(text) }),
        ],
      })),
    }),
  ];
}

function contents() {
  const out = [new Paragraph({
    pageBreakBefore: true, spacing: { after: 240 },
    border: { bottom: { style: BorderStyle.SINGLE, size: 12, color: INDIGO, space: 4 } },
    children: [new TextRun({ text: "Contents", font: HEAD_FONT, size: 44, bold: true, color: "0F172A" })],
  })];
  headings.forEach((heading, index) => {
    const children = [];
    if (index === 0) children.push(new TextRun("§TOCBEGIN§"));
    children.push(new InternalHyperlink({
      anchor: anchorFor(heading.id),
      children: [new TextRun({ text: heading.text }), new TextRun({ children: [new Tab(), String(pages[heading.id] || 0)] })],
    }));
    if (index === headings.length - 1) children.push(new TextRun("§TOCEND§"));
    out.push(new Paragraph({
      style: heading.level === 1 ? "TOC1" : "TOC2",
      tabStops: [{ type: TabStopType.RIGHT, position: CONTENT, leader: "dot" }],
      children,
    }));
  });
  return out;
}

// ---------- document ----------

const body = blocksToDocx(ast.blocks);

const smallGrey = { font: HEAD_FONT, size: 17, color: MUTED };

const doc = new Document({
  creator: "CipherMind project team",
  title: `${meta("title")} - ${meta("report")}`,
  description: meta("subtitle"),
  styles: {
    default: {
      document: { run: { font: BODY_FONT, size: 22, color: INK }, paragraph: { spacing: { after: 120, line: 276, lineRule: LineRuleType.AUTO } } },
      heading1: {
        run: { font: HEAD_FONT, size: 38, bold: true, color: "0F172A" },
        paragraph: {
          pageBreakBefore: true, keepNext: true, keepLines: true, spacing: { before: 0, after: 240 },
          border: { bottom: { style: BorderStyle.SINGLE, size: 12, color: INDIGO, space: 4 } }, outlineLevel: 0,
        },
      },
      heading2: {
        run: { font: HEAD_FONT, size: 27, bold: true, color: DEEP },
        paragraph: { keepNext: true, keepLines: true, spacing: { before: 280, after: 100 }, outlineLevel: 1 },
      },
      heading3: {
        run: { font: HEAD_FONT, size: 23, bold: true, color: "0F172A" },
        paragraph: { keepNext: true, keepLines: true, spacing: { before: 200, after: 80 }, outlineLevel: 2 },
      },
    },
    paragraphStyles: [
      { id: "Caption", name: "Caption", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { font: HEAD_FONT, size: 19, italics: true, color: "475569" },
        paragraph: { alignment: AlignmentType.CENTER, spacing: { before: 0, after: 240 } } },
      { id: "Code", name: "Code", basedOn: "Normal", quickFormat: true,
        run: { font: CODE_FONT, size: 17, color: "0F172A" },
        paragraph: {
          keepLines: true, spacing: { before: 0, after: 0, line: 240, lineRule: LineRuleType.AUTO }, indent: { left: 120 },
          shading: { type: ShadingType.CLEAR, color: "auto", fill: "F8FAFC" },
          border: { left: { style: BorderStyle.SINGLE, size: 18, color: "6366F1", space: 6 } },
        } },
      { id: "TOC1", name: "toc 1", basedOn: "Normal", next: "Normal",
        run: { font: HEAD_FONT, size: 24, color: "0F172A" },
        paragraph: { spacing: { before: 100, after: 20 } } },
      { id: "TOC2", name: "toc 2", basedOn: "Normal", next: "Normal",
        run: { font: HEAD_FONT, size: 21, color: "334155" },
        paragraph: { indent: { left: 440 }, spacing: { before: 0, after: 20 } } },
    ],
  },
  numbering: {
    config: [
      { reference: "bullets", levels: [{ level: 0, format: LevelFormat.BULLET, text: "•", alignment: AlignmentType.LEFT,
        style: { paragraph: { indent: { left: 360, hanging: 260 } } } }] },
      { reference: "numbers", levels: [{ level: 0, format: LevelFormat.DECIMAL, text: "%1.", alignment: AlignmentType.LEFT,
        style: { paragraph: { indent: { left: 360, hanging: 300 } } } }] },
    ],
  },
  sections: [{
    properties: {
      titlePage: true,
      page: { size: { width: PAGE.width, height: PAGE.height },
        margin: { top: PAGE.margin, bottom: PAGE.margin, left: PAGE.margin, right: PAGE.margin, header: 567, footer: 567 } },
    },
    headers: {
      first: new Header({ children: [new Paragraph("")] }),
      default: new Header({ children: [new Paragraph({ alignment: AlignmentType.RIGHT,
        children: [new TextRun({ text: `${meta("title")} · ${meta("report")}`, ...smallGrey })] })] }),
    },
    footers: {
      first: new Footer({ children: [new Paragraph("")] }),
      default: new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER,
        children: [new TextRun({ children: [PageNumber.CURRENT], ...smallGrey })] })] }),
    },
    children: [...cover(), ...contents(), ...body],
  }],
});

Packer.toBuffer(doc).then((buffer) => {
  fs.writeFileSync(outPath, buffer);
  console.log(`Wrote ${outPath}`);
});
