// gen_falcon4x_wallet.mjs -- signs one 32-byte digest per NIST KAT key with @noble/post-quantum.
// Input of pythonref/falcon4x_bench.py.
//
//   cd jsref && npm ci && node gen_falcon4x_wallet.mjs      writes ../test/falcon4x_wallet.json
import { falcon512, falcon1024 } from '@noble/post-quantum/falcon.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { readFileSync, writeFileSync } from 'node:fs';

const hex = (b) => Buffer.from(b).toString('hex');
const out = {};
for (const [n, falcon] of [[512, falcon512], [1024, falcon1024]]) {
  const rsp = readFileSync(new URL(`../test/falcon${n}-KAT.rsp`, import.meta.url), 'utf8');
  const get = (k) => [...rsp.matchAll(new RegExp(`^${k} = (.*)$`, 'gm'))].map((m) => Uint8Array.from(Buffer.from(m[1].trim(), 'hex')));
  const pk = get('pk'), sk = get('sk');
  out[n] = pk.map((p, i) => {
    const digest = sha256(new TextEncoder().encode(`falcon4x ${n} ${i}`));
    const rnd = new Uint8Array(1024);
    for (let j = 0; j < 32; j++) rnd.set(sha256(new TextEncoder().encode(`rnd ${n} ${i} ${j}`)), 32 * j);
    const len = falcon.lengths?.signRand ?? 48;
    const sig = falcon.sign(digest, sk[i], { extraEntropy: rnd.slice(0, len) });
    if (!falcon.verify(sig, digest, p)) throw new Error(`${n} ${i}`);
    return { pk: hex(p), digest: hex(digest), sig: hex(sig) };
  });
}
writeFileSync(new URL('../test/falcon4x_wallet.json', import.meta.url), JSON.stringify(out, null, 1));
console.log(Object.entries(out).map(([n, v]) => `${n}: ${v.length} signatures of ${v[0].sig.length / 2}.. bytes`).join(', '));
