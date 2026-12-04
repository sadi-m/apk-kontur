importScripts('./risk.js');

const MiB = 1024 * 1024;
const MAX_FILE = 400 * MiB;
const MAX_READ = 600 * MiB;
const MAX_ROWS = 10000;
const MAX_REPORT = 2 * MiB;
const OVERLAP = 8192;
const utf8 = new TextDecoder();
const utf16le = new TextDecoder('utf-16le');
const utf16be = new TextDecoder('utf-16be');
const byteText = new TextDecoder('windows-1252');
const scheme = /https?:\/\/|h\0t\0t\0p\0(?:s\0)?:\0\/\0\//gi;
const urlPattern = /^https?:\/\/[^\s<>"'\u0000-\u001f\u007f-\u009f\ufffd]+/i;
const CRC = Uint32Array.from({length: 256}, (_, byte) => {
  for (let bit = 0; bit < 8; bit++) byte = (byte >>> 1) ^ ((byte & 1) ? 0xedb88320 : 0);
  return byte;
});

async function read(blob, start, length) {
  if (start < 0 || start + length > blob.size) throw new Error('Повреждённый архив APK.');
  return new DataView(await blob.slice(start, start + length).arrayBuffer());
}

async function listEntries(file) {
  const tailOffset = Math.max(0, file.size - 65557);
  const tail = await read(file, tailOffset, file.size - tailOffset);
  let end = tail.byteLength - 22;
  while (end >= 0 && (tail.getUint32(end, true) !== 0x06054b50 ||
      end + 22 + tail.getUint16(end + 20, true) !== tail.byteLength)) end--;
  if (end < 0) throw new Error('Файл не является APK или архив повреждён.');
  const count = tail.getUint16(end + 10, true);
  const size = tail.getUint32(end + 12, true);
  const offset = tail.getUint32(end + 16, true);
  if (tail.getUint32(end + 4, true) || tail.getUint16(end + 8, true) !== count ||
      count > 20000 || size > 8 * MiB || offset + size > tailOffset + end) {
    throw new Error('Формат или размер каталога APK превышает возможности проверки в браузере.');
  }
  const directory = await read(file, offset, size);
  const entries = [];
  let position = 0;
  for (let i = 0; i < count; i++) {
    if (position + 46 > size || directory.getUint32(position, true) !== 0x02014b50) {
      throw new Error('Каталог APK повреждён.');
    }
    const nameSize = directory.getUint16(position + 28, true);
    const next = position + 46 + nameSize + directory.getUint16(position + 30, true) + directory.getUint16(position + 32, true);
    if (next > size) throw new Error('Каталог APK обрезан.');
    const path = utf8.decode(new Uint8Array(directory.buffer, position + 46, nameSize));
    if (!path.endsWith('/')) entries.push({
      path, flags: directory.getUint16(position + 8, true), method: directory.getUint16(position + 10, true),
      crc: directory.getUint32(position + 16, true), compressed: directory.getUint32(position + 20, true),
      size: directory.getUint32(position + 24, true), offset: directory.getUint32(position + 42, true)
    });
    position = next;
  }
  if (!entries.some(entry => entry.path === 'AndroidManifest.xml')) throw new Error('В архиве отсутствует AndroidManifest.xml.');
  return {entries, offset};
}

function* addresses(data, limit, bigEndian) {
  const bytes = byteText.decode(data);
  for (const match of bytes.matchAll(scheme)) {
    const start = match.index;
    if (start >= limit) break;
    const sample = data.subarray(start, start + OVERLAP);
    let text;
    if (data[start + 1] !== 0) text = utf8.decode(sample);
    else if (!bigEndian) text = utf16le.decode(sample.subarray(0, sample.length & ~1));
    else text = 'h' + utf16be.decode(sample.subarray(1, sample.length - ((sample.length - 1) % 2)));
    const url = urlPattern.exec(text)?.[0];
    if (url && url.length <= 2048) yield url.replace(/[.,;)\]}]+$/, '');
  }
}

async function scanEntry(file, entry, directoryOffset, deadline, onAddress) {
  const header = await read(file, entry.offset, 30);
  if (header.getUint32(0, true) !== 0x04034b50 || header.getUint16(8, true) !== entry.method ||
      (header.getUint16(6, true) & 1)) throw new Error('Повреждённый файл в APK.');
  const start = entry.offset + 30 + header.getUint16(26, true) + header.getUint16(28, true);
  if (start + entry.compressed > directoryOffset) throw new Error('Повреждённый архив APK.');
  const stream = file.slice(start, start + entry.compressed).stream();
  const reader = (entry.method === 8 ? stream.pipeThrough(new DecompressionStream('deflate-raw')) : stream).getReader();
  let tail = new Uint8Array();
  let size = 0;
  let crc = 0xffffffff;
  let bigEndian = false;
  try {
    while (true) {
      if (performance.now() > deadline) throw new AnalysisLimit('Достигнут предел времени проверки.');
      const {value, done} = await reader.read();
      if (done) break;
      const length = size + value.length;
      if (length > entry.size) throw new Error('Файл распаковывается сверх указанного размера.');
      for (const byte of value) crc = (crc >>> 8) ^ CRC[(crc ^ byte) & 255];
      const data = new Uint8Array(tail.length + value.length);
      data.set(tail);
      data.set(value, tail.length);
      if (size < 2) bigEndian = data[0] === 0xfe && data[1] === 0xff;
      size = length;
      const limit = Math.max(0, data.length - OVERLAP);
      for (const address of addresses(data, limit, bigEndian)) onAddress(address);
      tail = data.slice(limit);
    }
    if (size !== entry.size || ((crc ^ 0xffffffff) >>> 0) !== entry.crc) throw new Error('Ошибка целостности файла.');
    for (const address of addresses(tail, tail.length, bigEndian)) onAddress(address);
  } finally {
    reader.cancel().catch(() => {});
  }
}

class AnalysisLimit extends Error {}

async function analyze(file) {
  if (file.size === 0 || file.size > MAX_FILE) throw new Error('Выберите непустой APK размером до 400 МБ.');
  const {entries, offset} = await listEntries(file);
  const findings = new Map();
  const deadline = performance.now() + 120000;
  let scanned = 0;
  let skipped = 0;
  let unpacked = 0;
  let reportSize = 0;
  let candidates = 0;
  let limit = '';
  let updated = 0;
  for (const [index, entry] of entries.entries()) {
    const now = performance.now();
    if (now - updated > 200) {
      postMessage({type: 'progress', processed: index, total: entries.length});
      updated = now;
    }
    if ((entry.flags & 1) || ![0, 8].includes(entry.method) || unpacked + entry.size > MAX_READ) {
      skipped++;
      continue;
    }
    unpacked += entry.size;
    const matches = new Map();
    let entryReportSize = 0;
    let newRows = 0;
    try {
      await scanEntry(file, entry, offset, deadline, address => {
        if (++candidates > 150000) throw new AnalysisLimit('Достигнут предел числа проверяемых совпадений.');
        const row = classifyUrl(address);
        if (!row || matches.has(row.key)) return;
        const saved = findings.get(row.key);
        if (saved?.paths.at(-1) === entry.path) return;
        entryReportSize += entry.path.length + 32 + (saved ? 0 : row.address.length + 300);
        if (!saved) newRows++;
        if (findings.size + newRows > MAX_ROWS || reportSize + entryReportSize > MAX_REPORT) {
          throw new AnalysisLimit('Достигнут предел размера отчёта.');
        }
        matches.set(row.key, saved || row);
      });
      for (const [key, row] of matches) {
        row.paths.push(entry.path);
        findings.set(key, row);
      }
      reportSize += entryReportSize;
      scanned++;
    } catch (error) {
      if (error instanceof AnalysisLimit) {
        limit = error.message;
        break;
      }
      skipped++;
    }
  }
  const rows = [...findings.values()].sort((left, right) => right.score - left.score || left.host.localeCompare(right.host));
  return {rows, scanned, skipped, limit};
}

self.onmessage = async ({data: file}) => {
  try {
    try { new DecompressionStream('deflate-raw'); } catch {
      throw new Error('Для распаковки APK обновите браузер или откройте страницу в другом браузере.');
    }
    await loadGoogleDomains();
    postMessage({type: 'result', report: await analyze(file)});
  } catch (error) {
    postMessage({type: 'error', message: error.message || 'Ошибка чтения APK.'});
  }
};
