import fs from "node:fs/promises";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { inflateRawSync } from "node:zlib";

const OFFICE_EXTENSIONS = new Set([".docx", ".xlsx", ".pptx"]);
const IMAGE_EXTENSIONS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".webp",
  ".tif",
  ".tiff",
  ".bmp",
  ".heic",
]);

function decodeXml(value) {
  return value
    .replace(/<w:tab\/>/g, "\t")
    .replace(/<w:br\/>/g, "\n")
    .replace(/<\/(?:w:p|a:p|row)>/g, "\n")
    .replace(/<[^>]+>/g, " ")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, "&")
    .replace(/&#(\d+);/g, (_, number) => String.fromCodePoint(Number(number)))
    .replace(/[ \t]+/g, " ")
    .replace(/\n[ \t]+/g, "\n");
}

function findEndOfCentralDirectory(buffer) {
  const signature = 0x06054b50;
  const start = Math.max(0, buffer.length - 65_557);
  for (let offset = buffer.length - 22; offset >= start; offset -= 1) {
    if (buffer.readUInt32LE(offset) === signature) return offset;
  }
  return -1;
}

export function readZipEntries(buffer, limits = {}) {
  const maxEntries = limits.maxEntries ?? 10_000;
  const maxOutput = limits.maxOutput ?? 32 * 1024 * 1024;
  const eocd = findEndOfCentralDirectory(buffer);
  if (eocd < 0) throw new Error("ZIP central directory not found");

  const entryCount = Math.min(buffer.readUInt16LE(eocd + 10), maxEntries);
  let offset = buffer.readUInt32LE(eocd + 16);
  let outputBytes = 0;
  const entries = [];

  for (let index = 0; index < entryCount; index += 1) {
    if (offset + 46 > buffer.length || buffer.readUInt32LE(offset) !== 0x02014b50) break;
    const method = buffer.readUInt16LE(offset + 10);
    const compressedSize = buffer.readUInt32LE(offset + 20);
    const uncompressedSize = buffer.readUInt32LE(offset + 24);
    const nameLength = buffer.readUInt16LE(offset + 28);
    const extraLength = buffer.readUInt16LE(offset + 30);
    const commentLength = buffer.readUInt16LE(offset + 32);
    const localOffset = buffer.readUInt32LE(offset + 42);
    const name = buffer.subarray(offset + 46, offset + 46 + nameLength).toString("utf8");
    offset += 46 + nameLength + extraLength + commentLength;

    if (
      name.endsWith("/") ||
      uncompressedSize > maxOutput ||
      outputBytes + uncompressedSize > maxOutput ||
      localOffset + 30 > buffer.length ||
      buffer.readUInt32LE(localOffset) !== 0x04034b50
    ) {
      continue;
    }

    const localNameLength = buffer.readUInt16LE(localOffset + 26);
    const localExtraLength = buffer.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + localNameLength + localExtraLength;
    const dataEnd = dataStart + compressedSize;
    if (dataEnd > buffer.length) continue;

    const compressed = buffer.subarray(dataStart, dataEnd);
    let data;
    if (method === 0) data = compressed;
    else if (method === 8) data = inflateRawSync(compressed, { maxOutputLength: maxOutput });
    else continue;

    outputBytes += data.length;
    entries.push({ name, data });
  }
  return entries;
}

export async function extractOfficeText(file, maxBytes) {
  const buffer = await fs.readFile(file);
  const entries = readZipEntries(buffer, { maxOutput: Math.max(maxBytes * 4, 32 * 1024 * 1024) });
  const relevant = entries.filter(({ name }) => {
    if (!name.endsWith(".xml")) return false;
    return /^(?:word\/|xl\/(?:sharedStrings|worksheets\/)|ppt\/(?:slides|notesSlides)\/)/.test(
      name,
    );
  });
  return relevant.map(({ data }) => decodeXml(data.toString("utf8"))).join("\n");
}

function commandText(command, args, maxBytes) {
  const result = spawnSync(command, args, {
    encoding: "utf8",
    timeout: 20_000,
    maxBuffer: maxBytes,
    windowsHide: true,
  });
  if (result.error || result.status !== 0) return null;
  return result.stdout || "";
}

export async function extractDocument(file, options) {
  const extension = path.extname(file).toLowerCase();
  if (OFFICE_EXTENSIONS.has(extension)) {
    try {
      return {
        text: await extractOfficeText(file, options.maxFileSize),
        inspected: true,
        extractor: "office-xml",
      };
    } catch (error) {
      return { text: "", inspected: false, extractor: "office-xml", error: error.message };
    }
  }
  if (extension === ".pdf") {
    const text = commandText("pdftotext", ["-q", "-enc", "UTF-8", file, "-"], options.maxFileSize * 4);
    return text === null
      ? { text: "", inspected: false, extractor: "pdftotext" }
      : { text, inspected: true, extractor: "pdftotext" };
  }
  if (IMAGE_EXTENSIONS.has(extension)) {
    if (!options.ocr) return { text: "", inspected: false, extractor: "ocr-disabled" };
    const text = commandText(
      "tesseract",
      [file, "stdout", "-l", options.ocrLanguages || "eng+kor", "--psm", "6"],
      options.maxFileSize * 4,
    );
    return text === null
      ? { text: "", inspected: false, extractor: "tesseract" }
      : { text, inspected: true, extractor: "tesseract" };
  }
  return null;
}

export function isDocumentExtension(extension) {
  return OFFICE_EXTENSIONS.has(extension) || extension === ".pdf" || IMAGE_EXTENSIONS.has(extension);
}

export { decodeXml, IMAGE_EXTENSIONS, OFFICE_EXTENSIONS };
