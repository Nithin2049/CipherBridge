import {
  constants, createCipheriv, createDecipheriv, createHash, createPrivateKey,
  createPublicKey, generateKeyPairSync, privateDecrypt, publicEncrypt, randomBytes,
} from 'node:crypto';

const magic = Buffer.from('CBRIDGE\x01');
const ivSize = 12;
const tagSize = 16;
const keySize = 32;
const rsaBits = 3072;
const wrappedSize = rsaBits / 8;
const headerSize = magic.length + ivSize;
export const overhead = headerSize + wrappedSize + tagSize;

export const maxFileSize = 32 * 1024 * 1024;
export const maxPackageSize = maxFileSize + overhead;

export function generateKeys() {
  return generateKeyPairSync('rsa', {
    modulusLength: rsaBits,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

function requireRsaKey(key) {
  if (key.asymmetricKeyType !== 'rsa' || key.asymmetricKeyDetails.modulusLength !== rsaBits) {
    throw new Error('This prototype requires a 3072-bit RSA key.');
  }
  return key;
}

function readPublicKey(pem) {
  if (!pem.toString().trimStart().startsWith('-----BEGIN PUBLIC KEY-----')) {
    throw new Error('Expected a public key in SPKI PEM format.');
  }
  return requireRsaKey(createPublicKey(pem));
}

function fingerprint(key) {
  const der = key.export({ type: 'spki', format: 'der' });
  return createHash('sha256').update(der).digest('hex');
}

export function publicFingerprint(pem) {
  return fingerprint(readPublicKey(pem));
}

function oaepOptions(key) {
  return { key, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' };
}

export function encrypt(plaintext, publicPem, verifiedFingerprint) {
  if (plaintext.length > maxFileSize) throw new Error('File exceeds the 32 MiB limit.');
  const recipient = readPublicKey(publicPem);
  if (fingerprint(recipient) !== verifiedFingerprint.toLowerCase()) {
    throw new Error('Recipient fingerprint mismatch. Verify the public key with the recipient.');
  }

  const sessionKey = randomBytes(keySize);
  try {
    const iv = randomBytes(ivSize);
    const header = Buffer.concat([magic, iv]);
    const wrapped = publicEncrypt(oaepOptions(recipient), sessionKey);
    const cipher = createCipheriv('aes-256-gcm', sessionKey, iv, { authTagLength: tagSize });
    cipher.setAAD(header);
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    return Buffer.concat([header, wrapped, cipher.getAuthTag(), ciphertext]);
  } finally {
    sessionKey.fill(0);
  }
}

export function decrypt(packet, privatePem) {
  if (packet.length < overhead || packet.length > maxPackageSize ||
      !packet.subarray(0, magic.length).equals(magic)) {
    throw new Error('Invalid CipherBridge package or unsupported version.');
  }

  const recipient = requireRsaKey(createPrivateKey(privatePem));
  const header = packet.subarray(0, headerSize);
  const wrapped = packet.subarray(headerSize, headerSize + wrappedSize);
  const tag = packet.subarray(headerSize + wrappedSize, overhead);
  const ciphertext = packet.subarray(overhead);

  let sessionKey;
  let plaintext;
  try {
    sessionKey = privateDecrypt(oaepOptions(recipient), wrapped);
    if (sessionKey.length !== keySize) throw new Error('Invalid session key.');

    const decipher = createDecipheriv('aes-256-gcm', sessionKey, header.subarray(magic.length), {
      authTagLength: tagSize,
    });
    decipher.setAAD(header);
    decipher.setAuthTag(tag);
    plaintext = decipher.update(ciphertext);
    const tail = decipher.final();
    return Buffer.concat([plaintext, tail]);
  } catch {
    throw new Error('Decryption failed. The package or recipient key is invalid.');
  } finally {
    sessionKey?.fill(0);
    plaintext?.fill(0);
  }
}
