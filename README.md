# CipherBridge

A terminal demo. Use Node.js 24 and PowerShell in this folder. No npm install is needed.

## 1. Create your keys

```powershell
node .\cipherbridge.mjs keygen
```

Run this once. It creates `keys/public.pem` and `keys/private.pem`.

## 2. Encrypt and recover a photo

Put a photo named `photo.jpg` in this folder, or use its actual filename.

```powershell
node .\cipherbridge.mjs -e photo.jpg -i encrypted.png -p keys/public.pem
node .\cipherbridge.mjs -d encrypted.png -i recovered.jpg -p keys/private.pem
```

Open `encrypted.png` in Photos to see the encrypted bytes displayed as colored noise. Open `recovered.jpg` to show the original photo. Use the original extension for your recovered file. To send the encrypted PNG, attach it as a document and keep the original attachment unchanged. Image editors and photo uploads can alter its bytes.

## 3. Encrypt and recover text

```powershell
node .\cipherbridge.mjs -t -i message.cb -p keys/public.pem
node .\cipherbridge.mjs -d message.cb -t -p keys/private.pem
```

Type your message when prompted. The first command shows the encrypted text bytes in hex and saves the complete encrypted package. The second command reads that package and shows the original text.

## How it works

AES-256-GCM encrypts and authenticates the data. RSA-OAEP with SHA-256 encrypts the one-time AES key using the recipient's public key. The recipient opens the package with the matching private key. Decryption verifies authentication before showing the original text or saving the recovered file.

For a two-computer demo, use the receiving computer's public key on the sender. Compare its fingerprint with the value the receiver provides independently, then add `-f VERIFIED_FINGERPRINT` to the encrypt command. Share the encrypted file and keep the private key on the receiver. Files up to 32 MiB are supported. Use a `.cb` output for a normal encrypted package or `.png` for a visual demo.
