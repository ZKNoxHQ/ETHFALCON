#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Run from any directory, in a checkout with initialized submodules. Checks of
# the Falcon-1024 kernels: the word model, the three runtimes on the Python
# interpreter, the files against their generators, the Lean comparison on
# altered runtimes (when rebuild.sh has left its build directory), Foundry.
set -euo pipefail
cd "$(dirname "$0")/.."
export FOUNDRY_PROFILE=${FOUNDRY_PROFILE:-default}
unset PYTHONOPTIMIZE
logs="$PWD/out/verity1024-tests"
mkdir -p "$logs"
python3 pythonref/model_verity1024.py | tee "$logs/model.log"
python3 pythonref/check_verity1024.py | tee "$logs/kernels.log"
python3 pythonref/gen_h2p1024.py | cmp - test/h2p1024.hex
python3 verity/render1024.py --check
build="$PWD/out/verity1024"
if [[ -d "$build/.lake" ]]; then
    cmp "$build/generated/forward1024.hex" verity/generated/forward1024.hex
    cmp "$build/generated/inverse1024.hex" verity/generated/inverse1024.hex
    (
        cd "$build"
        export LEAN_PATH="$build/.lake/build/lib/lean:$build"
        lean --run Mutate1024.lean "${MUTATIONS:-200}"
    ) | tee "$logs/mutation.log"
else
    echo "no build directory: run verity/rebuild.sh for the Lean checks"
fi
forge test --match-path 'test/{falcon1024_verity,falcon1024,Benchmarks}.t.sol' -vv | tee "$logs/forge.log"
grep -E "NIST-1024|Verity" "$logs/forge.log"
