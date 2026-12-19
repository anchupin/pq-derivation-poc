// Cross-implementation vectors for rust/pq-crypto, produced by @noble/post-quantum 0.7.1.
import { createHash } from 'node:crypto';
const N = process.argv[2];
const { ml_dsa44, ml_dsa65, ml_dsa87 } = await import(`${N}/ml-dsa.js`);
const { slh_dsa_sha2_128s, slh_dsa_shake_128s, slh_dsa_sha2_192s } = await import(`${N}/slh-dsa.js`);
const { falcon512, falcon1024 } = await import(`${N}/falcon.js`);

const hex = (b) => Buffer.from(b).toString('hex');
const sha256 = (b) => createHash('sha256').update(b).digest('hex');
// Deterministic, distinct bytes per purpose: SHAKE-free so the vector is easy to rebuild.
const bytes = (label, len) => {
  const out = Buffer.alloc(len);
  let i = 0, ctr = 0;
  while (i < len) {
    const h = createHash('sha256').update(`${label}/${ctr++}`).digest();
    h.copy(out, i, 0, Math.min(32, len - i));
    i += 32;
  }
  return out;
};

const message = Buffer.from('chain-kit post-quantum cross-check');
const context = Buffer.from('chainkit-test');
const randomness = bytes('randomness', 32);
const out = [];

for (const [name, scheme, n] of [
  ['ML-DSA-44', ml_dsa44, null], ['ML-DSA-65', ml_dsa65, null], ['ML-DSA-87', ml_dsa87, null],
  ['SLH-DSA-SHA2-128s', slh_dsa_sha2_128s, 16], ['SLH-DSA-SHAKE-128s', slh_dsa_shake_128s, 16],
  ['SLH-DSA-SHA2-192s', slh_dsa_sha2_192s, 24],
]) {
  const seed = bytes(`seed/${name}`, scheme.lengths.seed);
  const { secretKey, publicKey } = scheme.keygen(seed);
  const extraEntropy = n === null ? randomness : randomness.subarray(0, n);
  const signature = scheme.sign(message, secretKey, { context, extraEntropy });
  if (!scheme.verify(signature, message, publicKey, { context })) throw new Error(name);
  out.push({ algorithm: name, seed: hex(seed), public_key_sha256: sha256(publicKey),
    message: hex(message), context: hex(context), randomness: hex(randomness),
    signature_sha256: sha256(signature) });
}

for (const [name, scheme] of [['Falcon-512', falcon512], ['Falcon-1024', falcon1024]]) {
  const seed = bytes(`seed/${name}`, 48);
  const { secretKey, publicKey } = scheme.keygen(seed);
  const signature = scheme.sign(message, secretKey, { extraEntropy: bytes(`sign/${name}`, 48) });
  if (!scheme.verify(signature, message, publicKey)) throw new Error(name);
  out.push({ algorithm: name, seed: hex(seed), public_key_sha256: sha256(publicKey),
    message: hex(message), signature: hex(signature) });
}
console.log(JSON.stringify(out, null, 2));
