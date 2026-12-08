/**
 * The registration answer (targets and push tokens) travels over a direct node-to-node connection
 * without TLS, so it is sealed to the probe: the probe makes an X25519 key pair at start and
 * publishes the public half on its own port; the helper seals the answer with an ephemeral key of
 * its own (ECDH → HKDF-SHA256 → AES-256-GCM). Only the holder of the probe's private key opens it.
 */
import crypto from 'node:crypto';

const INFO = Buffer.from('kuma-probe/register/v1');

export function newKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  return { privateKey, pub: publicKey.export({ type: 'spki', format: 'der' }).toString('base64') };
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
