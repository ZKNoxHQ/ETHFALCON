// check_falcon_kat.mjs -- re-verifies the KAT triples of test/falcon<n>_vectors.json with
// @noble/post-quantum falcon<n>.verify (detached form 0x30|logn || salt || compressed s2),
// and checks that a one-bit change in the message is rejected.
//
//   cd jsref && npm ci && node check_falcon_kat.mjs 512 && node check_falcon_kat.mjs 1024
import { falcon512, falcon1024 } from '@noble/post-quantum/falcon.js';
import { readFileSync } from 'node:fs';

const n = Number(process.argv[2] ?? 1024);
const falcon = { 512: falcon512, 1024: falcon1024 }[n];
if (!falcon) throw new Error('n must be 512 or 1024');
const hex = (s) => Uint8Array.from(Buffer.from(s.slice(2), 'hex'));
const { kat } = JSON.parse(readFileSync(new URL(`../test/falcon${n}_vectors.json`, import.meta.url)));
let ok = 0;
for (const v of kat) {
  const pk = hex(v.pk), sig = hex(v.sig), msg = hex(v.msg);
  if (!falcon.verify(sig, msg, pk)) throw new Error(`noble rejects KAT ${v.count}`);
  const bad = msg.slice();
  bad[0] ^= 1;
  if (falcon.verify(sig, bad, pk)) throw new Error(`noble accepts tampered KAT ${v.count}`);
  ok++;
}
console.log(`noble falcon${n}.verify: ${ok}/${kat.length} KAT accepted, tampered messages rejected`);
