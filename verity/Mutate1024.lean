-- SPDX-License-Identifier: MIT
-- Copyright (C) 2026 - ZKNOX
import Check1024
open Check1024 Falcon1024

/-! lean --run Mutate1024.lean <count>: the comparison of Check1024.lean on
    runtimes with one byte changed. Every change must be refused: a byte that
    could change with no effect on the comparison would not be covered by it. -/

def nextRandom (s : Nat) : Nat := (s * 6364136223846793005 + 1442695040888963407) % 2^64

def main (args : List String) : IO UInt32 := do
  let n := (args.headD "100").toNat!
  let tb := tables
  let ws ← IO.ofExcept words
  let mut accepted := 0
  for (name, prog, spec) in [("forward1024", kernelForward tb, forwardSpec ws tb),
                             ("inverse1024", kernelInverse tb, inverseSpec ws tb)] do
    let (bytes, _) ← render name prog
    let code := bytes.toArray
    let mut seed := 20261223
    let mut refused := 0
    for _ in [0:n] do
      seed := nextRandom seed
      let pos := (seed >>> 20) % code.size
      seed := nextRandom seed
      let changed := code.set! pos ((code[pos]! + 1 + (seed >>> 20) % 255) % 256)
      match checkKernel name changed.toList spec with
      | .ok _ =>
        accepted := accepted + 1
        IO.println s!"{name}: accepted with byte {pos} changed from {code[pos]!} to {changed[pos]!}"
      | .error _ => refused := refused + 1
    IO.println s!"{name}: {refused} of {n} single-byte changes refused"
  return (if accepted == 0 then 0 else 1)
