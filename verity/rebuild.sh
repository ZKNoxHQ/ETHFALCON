#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Run from any directory. Rebuilds the three kernels of ZKNOX_falcon1024_verity:
# the two arithmetic ones with the upstream Verity frontend (they are written
# only if they equal the Verity word functions), the hash-to-point one with its
# Python generator, then the code hashes the contract pins.
set -euo pipefail
cd "$(dirname "$0")"
src=$PWD
root=$(cd .. && pwd)
build="$root/out/verity1024"
pin=ab64f5c457402b63f499b6b3a3fe78a5b9098239
checkout=${VERITY_DIR:-"$build/lfglabs"}
mkdir -p "$build"
if [[ ! -d "$checkout" ]]; then
    git init -q "$checkout"
    git -C "$checkout" remote add origin https://github.com/lfglabs-dev/verity.git
    git -C "$checkout" fetch --depth 1 origin "$pin"
    git -C "$checkout" checkout --detach FETCH_HEAD
fi
checkout=$(cd "$checkout" && pwd)
test "$(git -C "$checkout" rev-parse HEAD)" = "$pin"
git -C "$checkout" diff --exit-code HEAD -- Compiler Verity
cmp lean-toolchain "$checkout/lean-toolchain"
cp lean-toolchain "$build/"
cd "$build"
# The four imports and the Verity DSL use Lean/Std only. A narrow project
# avoids compiling unrelated EVMYulLean and Mathlib proofs in upstream CI.
ln -sfn "$checkout/Compiler" Compiler
ln -sfn "$checkout/Verity" Verity
cat > lakefile.toml <<'LAKE'
name = "falcon1024"
[[lean_lib]]
name = "Verity"
[[lean_lib]]
name = "Compiler"
LAKE
lean --version | grep 'version 4.36.0'
lake build Verity.Macro Verity.Core.Model.DenoteFunctionCalls Compiler.CompilationModel Compiler.Yul.PrettyPrint
cp "$src"/{Asm,Emit1024,Words1024,Symbolic,Check1024,Build1024,Mutate1024}.lean .
export LEAN_PATH="$build/.lake/build/lib/lean:$build"
rm -rf generated
mkdir generated
{
    lean -o Asm.olean Asm.lean
    lean -o Emit1024.olean Emit1024.lean
    lean -o Words1024.olean Words1024.lean
    lean -o Symbolic.olean Symbolic.lean
    lean -o Check1024.olean Check1024.lean
    lean --run Build1024.lean generated
} | tee axioms.log
if grep -q sorryAx axioms.log; then exit 1; fi
cd "$root"
mkdir -p verity/generated
cp "$build"/generated/{forward1024.hex,inverse1024.hex,words1024.yul,report1024.txt} verity/generated/
python3 pythonref/gen_h2p1024.py > "$build/h2p1024.hex"
cp "$build/h2p1024.hex" test/h2p1024.hex
python3 verity/render1024.py
forge fmt src/ZKNOX_falcon1024_verity_kernels.sol
echo "Regenerated the Falcon-1024 kernels from Verity $pin"
