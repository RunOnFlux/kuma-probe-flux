/**
 * The registration answer (targets and push tokens) travels over a direct node-to-node connection
 * without TLS, so it is sealed to the probe: the probe makes an X25519 key pair at start and
 * publishes the public half on its own port; the helper seals the answer with an ephemeral key of
 * its own (ECDH → HKDF-SHA256 → AES-256-GCM). Only the holder of the probe's private key opens it.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';

const INFO = Buffer.from('kuma-probe/register/v1');

const pubOf = (privateKey) => crypto.createPublicKey(privateKey).export({ type: 'spki', format: 'der' }).toString('base64');

export function newKeyPair() {
  const { privateKey } = crypto.generateKeyPairSync('x25519');
  return { privateKey, pub: pubOf(privateKey) };
}

/**
 * The probe's key pair, kept in a file so it outlives the container's process. FluxOS restarts an
 * app's containers when its node's IP changes, and the same key is how the helper knows the probe
 * it had under the old address. `files` in order of preference: the app's own volume (/data,
 * kept even when the container is made anew) and then the container's /tmp (kept by a restart).
 * The first that holds a key is used; a new key goes to the first that can be written. None
 * writable only costs that: the key lives in memory, as before.
 */
export function keyPairAt(files) {
  const list = [].concat(files).filter(Boolean);
  for (const file of list) {
    try {
      const privateKey = crypto.createPrivateKey(fs.readFileSync(file, 'utf8'));
      if (privateKey.asymmetricKeyType === 'x25519') return { privateKey, pub: pubOf(privateKey) };
    } catch { /* none here, or not a key */ }
  }
  const keys = newKeyPair();
  const pem = keys.privateKey.export({ type: 'pkcs8', format: 'pem' });
  for (const file of list) {
    try { fs.writeFileSync(file, pem, { mode: 0o600 }); break; } catch { /* the next one */ }
  }
  return keys;
}

const importPub = (b64) => crypto.createPublicKey({ key: Buffer.from(String(b64), 'base64'), format: 'der', type: 'spki' });
const derive = (privateKey, publicKey, salt) => Buffer.from(crypto.hkdfSync('sha256', crypto.diffieHellman({ privateKey, publicKey }), salt, INFO, 32));

export function seal(recipientPubB64, payload) {
  const recipient = importPub(recipientPubB64);
  if (recipient.asymmetricKeyType !== 'x25519') throw new Error('not an x25519 key');
  const eph = crypto.generateKeyPairSync('x25519');
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', derive(eph.privateKey, recipient, salt), iv);
  const data = Buffer.concat([cipher.update(JSON.stringify(payload), 'utf8'), cipher.final()]);
  return {
    pub: eph.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    salt: salt.toString('base64'), iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'), data: data.toString('base64'),
  };
}

export function open(privateKey, box) {
  const key = derive(privateKey, importPub(box.pub), Buffer.from(box.salt, 'base64'));
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(box.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(box.tag, 'base64'));
  return JSON.parse(Buffer.concat([decipher.update(Buffer.from(box.data, 'base64')), decipher.final()]).toString('utf8'));
}
