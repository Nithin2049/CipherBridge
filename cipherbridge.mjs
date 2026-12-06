import { mkdir, rm } from 'node:fs/promises';
import { extname, join } from 'node:path';
import { createInterface } from 'node:readline';
import { parseArgs } from 'node:util';
import { decrypt, encrypt, generateKeys, maxFileSize, maxPackageSize, overhead, publicFingerprint } from './crypto.mjs';
import { publish, readBounded } from './files.mjs';
import { makeNoisePng, maxPngSize, readNoisePng } from './noise-png.mjs';

const help = `CipherBridge
  node cipherbridge.mjs keygen
  node cipherbridge.mjs fingerprint <public.pem>
  node cipherbridge.mjs -e photo.jpg -i encrypted.png -p keys/public.pem
  node cipherbridge.mjs -d encrypted.png -i recovered.jpg -p keys/private.pem
  node cipherbridge.mjs -t -i message.cb -p keys/public.pem
  node cipherbridge.mjs -d message.cb -t -p keys/private.pem`;
const options = {
  encrypt: { type: 'string', short: 'e' },
  decrypt: { type: 'string', short: 'd' },
  output: { type: 'string', short: 'i' },
  key: { type: 'string', short: 'p' },
  text: { type: 'boolean', short: 't' },
  fingerprint: { type: 'string', short: 'f' },
};
const isPng = (path) => extname(path).toLowerCase() === '.png';

async function makeKeys(directory) {
  await mkdir(directory, { mode: 0o700 });
  const publicPath = join(directory, 'public.pem');
  const privatePath = join(directory, 'private.pem');
  try {
    const { publicKey, privateKey } = generateKeys();
    await publish(privatePath, privateKey);
    await publish(publicPath, publicKey);
    console.log('Public key:', publicPath);
    console.log('Private key:', privatePath);
    console.log('Fingerprint:', publicFingerprint(Buffer.from(publicKey)));
  } catch (error) {
    await rm(directory, { recursive: true, force: true });
    throw error;
  }
}

async function readMessage() {
  const terminal = createInterface({ input: process.stdin, crlfDelay: Infinity });
  try {
    process.stdout.write('Type a message and press Enter: ');
    const { value } = await terminal[Symbol.asyncIterator]().next();
    if (!value) throw new Error('Enter a message.');
    const message = Buffer.from(value);
    if (message.length > 4096) throw new Error('Use a message of up to 4 KB.');
    return message;
  } finally {
    terminal.close();
  }
}

async function main(args) {
  if (args.length === 0 || args[0] === '--help' || args[0] === '-h') {
    console.log(help);
    return;
  }
  if (args[0] === 'keygen' && args.length <= 2) return makeKeys(args[1] ?? 'keys');
  if (args[0] === 'fingerprint' && args.length === 2) {
    console.log(publicFingerprint(await readBounded(args[1], 16384)));
    return;
  }

  const { values } = parseArgs({ args, options });
  const { encrypt: source, decrypt: input, output, key, text, fingerprint } = values;
  if (!key || (input ? source || fingerprint !== undefined || Boolean(output) === Boolean(text)
    : (!source && !text) || (source && text) || !output)) throw new Error(help);

  const keyBytes = await readBounded(key, 16384);
  let plaintext;
  try {
    if (input) {
      const png = isPng(input);
      const data = await readBounded(input, png ? maxPngSize : maxPackageSize);
      plaintext = decrypt(png ? readNoisePng(data) : data, keyBytes);
      if (text) {
        const message = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(plaintext);
        console.log('Decrypted text:', message.replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f]/g,
          (character) => JSON.stringify(character).slice(1, -1)));
      } else {
        await publish(output, plaintext);
        console.log('File restored:', output);
      }
      return;
    }
    plaintext = text ? await readMessage() : await readBounded(source, maxFileSize);
    const packet = encrypt(plaintext, keyBytes, fingerprint ?? publicFingerprint(keyBytes));
    await publish(output, isPng(output) ? makeNoisePng(packet) : packet);
    console.log('Encrypted file saved:', output);
    if (text) console.log('Encrypted text (hex):', packet.subarray(overhead).toString('hex'));
  } finally {
    plaintext?.fill(0);
    keyBytes.fill(0);
  }
}

main(process.argv.slice(2)).catch((error) => {
  console.error(error.code === 'EEXIST' ? 'That name already exists. Choose another.' : error.message);
  process.exitCode = 1;
});
