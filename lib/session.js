const crypto = require('node:crypto');

// Two AES-256 keys, one per direction, from premaster + both hello randoms.
function deriveKeys(premaster, clientRandom, serverRandom) {
  const salt = Buffer.concat([clientRandom, serverRandom]);
  const keys = Buffer.from(crypto.hkdfSync('sha256', premaster, salt, 'tls-sim session keys', 64));
  return { client: keys.subarray(0, 32), server: keys.subarray(32) };
}

const nonce = (seq) => Buffer.concat([Buffer.alloc(4), seq]);

// Record: session id (8 B) | sequence number (8 B) | GCM tag (16 B) | ciphertext.
class Session {
  constructor(sid, peer, sendKey, receiveKey) {
    this.sid = sid;
    this.peer = peer;
    this.sendKey = sendKey;
    this.receiveKey = receiveKey;
    this.sendSeq = 0n;
    this.receiveSeq = 0n;
  }

  seal(kind, plaintext) {
    const id = Buffer.from(this.sid, 'hex');
    const seq = Buffer.alloc(8);
    seq.writeBigUInt64BE(this.sendSeq++);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.sendKey, nonce(seq));
    cipher.setAAD(Buffer.concat([id, Buffer.from(kind)]));
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    return Buffer.concat([id, seq, cipher.getAuthTag(), ciphertext]);
  }

  open(kind, record) {
    const seq = record.subarray(8, 16);
    if (seq.readBigUInt64BE() !== this.receiveSeq) throw new Error('unexpected sequence number (replay or lost record)');
    const decipher = crypto.createDecipheriv('aes-256-gcm', this.receiveKey, nonce(seq));
    decipher.setAAD(Buffer.concat([record.subarray(0, 8), Buffer.from(kind)]));
    decipher.setAuthTag(record.subarray(16, 32));
    const plaintext = Buffer.concat([decipher.update(record.subarray(32)), decipher.final()]);
    this.receiveSeq++;
    return plaintext;
  }
}

module.exports = { Session, deriveKeys };
