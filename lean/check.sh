#!/bin/sh
# SPDX-License-Identifier: MIT
# Builds the proofs and checks their axioms, the bytecodes and the known answers. From lean/, after `forge build` in ..
# MLDSA=<clone of ETHDILITHIUM>/lean uses a clone that is already built.
# ONLY=falcon4x, falcon1024, falcon512 or falcon1024v checks one of the four libraries (the four hinted verifiers, ZKNOX_falcon1024,
# ZKNOX_falcon512, ZKNOX_falcon1024_verity).
# KAT_STEP=k runs one known answer out of k, from KAT_FIRST; all of them by default (about 20 minutes).
set -e
cd "$(dirname "$0")"
if [ -n "$MLDSA" ]; then
  P=$(mktemp); trap 'rm -f "$P"' EXIT
  printf '{"version":"1.3.0","packages":[{"type":"path","name":"mldsa","scope":"","inherited":false,"dir":"%s","manifestFile":"lake-manifest.json","configFile":"lakefile.toml"}]}' "$MLDSA" > "$P"
  L="lake --packages=$P"
else L=lake; fi
if [ "${ONLY:-falcon4x}" = falcon4x ]; then
echo "== build"
# these certificates need up to 8 GB each: one at a time
LEAN_NUM_THREADS=1 $L build Falcon4x.HVx0 Falcon4x.HVx1 Falcon4x.HVx2 Falcon4x.HVx3 Falcon4x.HVg0 Falcon4x.HVg1 Falcon4x.HVg2 Falcon4x.HVg3
$L build Falcon4x
echo "== axioms"; $L env lean Audit.lean
echo "== words that must not appear"
if grep -rnwE "sorry|native_decide|bv_decide|axiom" Falcon4x; then echo "found"; exit 1; fi
echo "== bytecodes"; python3 -I tools/img_check.py
echo "== known answers of NIST"; python3 -I tools/kat_check.py ../test
$L env lean --run Falcon4x/Kat.lean ../test/falcon4x_vectors.json "${KAT_STEP:-1}" "${KAT_FIRST:-0}"
fi
if [ "${ONLY:-falcon1024}" = falcon1024 ]; then
echo "== build, ZKNOX_falcon1024"; $L build Falcon1024
echo "== axioms"; $L env lean Audit1024.lean
echo "== words that must not appear"
if grep -rnwE "sorry|native_decide|bv_decide|axiom" Falcon1024; then echo "found"; exit 1; fi
echo "== bytecodes and hash of the helper"; python3 -I tools/f1024_gen.py --check; python3 -I tools/khash_gen.py --check
echo "== known answers of NIST"; python3 -I tools/f1024_kat.py ../test
$L env lean --run Falcon1024/Kat.lean ../test/falcon1024_vectors.json "${KAT_STEP:-1}" "${KAT_FIRST:-0}"
fi
if [ "${ONLY:-falcon512}" = falcon512 ]; then
echo "== build, ZKNOX_falcon512"; $L build Falcon512
echo "== axioms"; $L env lean Audit512.lean
echo "== words that must not appear"
if grep -rnwE "sorry|native_decide|bv_decide|axiom" Falcon512; then echo "found"; exit 1; fi
echo "== bytecodes and hashes of the kernels"
for t in img h2p host khash; do python3 -I tools/f512_$t.py --check; done
echo "== known answers of NIST"; python3 -I tools/kat_check.py ../test
$L env lean --run Falcon512/V/Kat.lean ../test/falcon4x_vectors.json ../test/falcon512_vectors.json "${KAT_STEP:-1}" "${KAT_FIRST:-0}"
fi
if [ "${ONLY:-falcon1024v}" = falcon1024v ]; then
echo "== build, ZKNOX_falcon1024_verity"; $L build Falcon1024v
echo "== axioms"; $L env lean Audit1024v.lean
echo "== words that must not appear"
if grep -rnwE "sorry|native_decide|bv_decide|axiom" Falcon1024v; then echo "found"; exit 1; fi
echo "== bytecodes and hashes"
for t in img h2p host khash; do python3 -I tools/f1024v_$t.py --check; done
# the specification and the reading of the fields are those of ZKNOX_falcon1024: the same run
if [ -n "$ONLY" ]; then
echo "== known answers of NIST"; python3 -I tools/f1024_kat.py ../test
$L env lean --run Falcon1024/Kat.lean ../test/falcon1024_vectors.json "${KAT_STEP:-1}" "${KAT_FIRST:-0}"
fi
fi
echo "OK"
