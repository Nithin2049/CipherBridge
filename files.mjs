import { link, mkdtemp, open, rm, rmdir, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';

export async function readBounded(path, limit) {
  const file = await open(path, 'r');
  try {
    const stat = await file.stat();
    if (!stat.isFile()) throw new Error('Input must be a regular file.');
    const { size } = stat;
    if (size > limit) throw new Error('Input exceeds the supported size.');
    const bytes = Buffer.alloc(size + 1);
    let total = 0;
    while (total < bytes.length) {
      const { bytesRead } = await file.read(bytes, total, bytes.length - total, total);
      if (bytesRead === 0) break;
      total += bytesRead;
    }
    if (total !== size) throw new Error('Input size changed while reading.');
    return bytes.subarray(0, size);
  } finally {
    await file.close();
  }
}

export async function publish(path, bytes) {
  const directory = await mkdtemp(join(dirname(resolve(path)), '.cipherbridge-'));
  const staged = join(directory, 'output');
  try {
    await writeFile(staged, bytes, { flag: 'wx', mode: 0o600 });
    await link(staged, resolve(path));
  } finally {
    await rm(staged, { force: true });
    await rmdir(directory);
  }
}
