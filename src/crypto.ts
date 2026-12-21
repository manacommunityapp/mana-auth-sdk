let cachedKey: { pem: string; key: CryptoKey } | undefined;

function pemToArrayBuffer(pem: string): ArrayBuffer {
  const base64 = pem
    .replace(/-----BEGIN [A-Z0-9_\-\s]+-----/g, "")
    .replace(/-----END [A-Z0-9_\-\s]+-----/g, "")
    .replace(/[\r\n\s]/g, "");
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return bytes.buffer;
}

async function importPublicKey(pem: string): Promise<CryptoKey> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error("Secure password encryption is unavailable in this browser.");
  if (cachedKey?.pem === pem) return cachedKey.key;
  const key = await subtle.importKey("spki", pemToArrayBuffer(pem), { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]);
  cachedKey = { pem, key };
  return key;
}

/** Encrypts credentials using the identity service's RSA-OAEP public key. */
export async function encryptPasswordPayload(password: string, pemPublicKey: string): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error("Secure password encryption is unavailable in this browser.");
  const key = await importPublicKey(pemPublicKey);
  const payload = new TextEncoder().encode(JSON.stringify({ p: password, t: Date.now() }));
  const encrypted = new Uint8Array(await subtle.encrypt({ name: "RSA-OAEP" }, key, payload));
  let binary = "";
  for (const byte of encrypted) binary += String.fromCharCode(byte);
  return btoa(binary);
}
