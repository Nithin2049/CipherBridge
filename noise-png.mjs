import { crc32, deflateSync, inflateSync } from 'node:zlib';
import { maxPackageSize } from './crypto.mjs';

const signature = Buffer.from('89504e470d0a1a0a', 'hex');
const width = 256;
const rgbWidth = width * 3;
const rowSize = rgbWidth + 1;
const maxRows = Math.ceil((maxPackageSize + 4) / rgbWidth);
export const maxPngSize = maxRows * rowSize + 1024 * 1024;

function chunk(type, data) {
  const bytes = Buffer.alloc(data.length + 12);
  bytes.writeUInt32BE(data.length);
  bytes.write(type, 4, 'ascii');
  data.copy(bytes, 8);
  bytes.writeUInt32BE(crc32(bytes.subarray(4, -4)), bytes.length - 4);
  return bytes;
}

export function makeNoisePng(packet) {
  const payload = Buffer.alloc(packet.length + 4);
  payload.writeUInt32BE(packet.length);
  packet.copy(payload, 4);
  const height = Math.ceil(payload.length / rgbWidth);
  const header = Buffer.alloc(13);
  header.writeUInt32BE(width);
  header.writeUInt32BE(height, 4);
  header[8] = 8;
  header[9] = 2; // RGB

  const scanlines = Buffer.alloc(height * rowSize);
  for (let row = 0; row < height; row++) {
    payload.copy(scanlines, row * rowSize + 1, row * rgbWidth,
      Math.min((row + 1) * rgbWidth, payload.length));
  }
  return Buffer.concat([
    signature, chunk('IHDR', header), chunk('IDAT', deflateSync(scanlines)),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

export function readNoisePng(png) {
  const invalid = () => new Error('Use the original encrypted PNG produced by CipherBridge.');
  if (!png.subarray(0, signature.length).equals(signature)) throw invalid();
  let offset = signature.length;
  function take(type) {
    if (offset + 12 > png.length) throw invalid();
    const length = png.readUInt32BE(offset);
    const end = offset + 8 + length;
    if (end + 4 > png.length || png.toString('ascii', offset + 4, offset + 8) !== type ||
        crc32(png.subarray(offset + 4, end)) !== png.readUInt32BE(end)) throw invalid();
    const data = png.subarray(offset + 8, end);
    offset = end + 4;
    return data;
  }
  const header = take('IHDR');
  if (header.length !== 13 || header.readUInt32BE(0) !== width ||
      !header.subarray(8).equals(Buffer.from([8, 2, 0, 0, 0]))) throw invalid();
  const height = header.readUInt32BE(4);
  if (height < 1 || height > maxRows) throw invalid();
  const compressed = take('IDAT');
  if (take('IEND').length !== 0 || offset !== png.length) throw invalid();
  let scanlines;
  try {
    scanlines = inflateSync(compressed, { maxOutputLength: height * rowSize });
  } catch {
    throw invalid();
  }
  if (scanlines.length !== height * rowSize) throw invalid();
  const payload = Buffer.alloc(height * rgbWidth);
  for (let row = 0; row < height; row++) {
    const start = row * rowSize;
    if (scanlines[start] !== 0) throw invalid();
    scanlines.copy(payload, row * rgbWidth, start + 1, start + rowSize);
  }
  const length = payload.readUInt32BE(0);
  if (length === 0 || length > maxPackageSize || Math.ceil((length + 4) / rgbWidth) !== height) {
    throw invalid();
  }
  return payload.subarray(4, 4 + length);
}
