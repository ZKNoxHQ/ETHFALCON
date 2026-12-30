/- SPDX-License-Identifier: MIT
   The jump destinations that the theorems ask of the world are the valid ones of the EVM: the JUMPDEST bytes that are met when
   the code is read from 0, the operands of PUSH1 to PUSH32 skipped. -/
import Falcon4x.Final
set_option autoImplicit false
set_option maxRecDepth 100000

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- The set of the valid destinations at p or after, as the bits of a number, added to a. The code is N, n bytes. -/
def jumps (N n : Nat) : Nat → Nat → Nat → Nat
  | 0, _, a => a
  | f + 1, p, a => if n ≤ p then a else
    fN (natCode N n p) fun o =>
      if o = 0x5b then fN (a ||| 2 ^ p) fun a => fN (p + 1) fun p => jumps N n f p a
      else if 0x60 ≤ o ∧ o ≤ 0x7f then fN (p + (o - 0x5e)) fun p => jumps N n f p a
      else fN (p + 1) fun p => jumps N n f p a

def jumpsOK (N n : Nat) (J : List Nat) : Bool := fN (jumps N n n 0 0) fun a => J.all fun d => a.testBit d

theorem jd512 : jumpsOK F512.N F512.size F512.J = true := by decide +kernel
theorem jd1024 : jumpsOK F1024.N F1024.size F1024.J = true := by decide +kernel
theorem jd512p : jumpsOK F512p.N F512p.size F512p.J = true := by decide +kernel
theorem jd1024p : jumpsOK F1024p.N F1024p.size F1024p.J = true := by decide +kernel
theorem jdx : jumpsOK HX.N HX.size HX.dests = true := by decide +kernel
theorem jdg : jumpsOK HG.N HG.size HG.dests = true := by decide +kernel

end Falcon4x
