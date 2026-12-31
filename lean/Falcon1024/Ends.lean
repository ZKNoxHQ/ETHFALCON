/- SPDX-License-Identifier: MIT
   What a call ends with. -/
import Falcon1024.CoreV
set_option autoImplicit false

namespace Falcon1024
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- A call ends with r (a RETURN or a REVERT, with its data). -/
def Ends (E : Env3) (r : Res) : Prop := RunEnd E ⟨0, [], fun _ => 0, 0⟩ [] r

theorem ends_unique {E : Env3} {r r' : Res} (h : Ends E r) (h' : Ends E r') (x : Evm4.Halted r) (x' : Evm4.Halted r') : r = r' := by
  obtain ⟨m1, b1, h⟩ := h 0
  obtain ⟨m2, b2, h'⟩ := h' 0
  exact reach4_end_unique E _ _ _ _ _ _ _ h h' x x'

theorem w32_inj {a b : Nat} (ha : a < 2^256) (hb : b < 2^256) (h : w32 a = w32 b) : a = b := by
  have e : ∀ x, x < 2^256 → wordAt (fun i => (w32 x).getD i 0) 0 = x := by
    intro x hx
    refine Eq.trans ?_ (w_same (fun _ => 0) 0 x hx)
    refine Rec.wordAt_congr _ _ _ fun j hj => ?_
    rw [← w32_mem (fun _ => 0) 0 x, Q.rm_getD _ _ _ _ (by omega), Nat.zero_add]
  rw [← e a ha, ← e b hb, h]

end Falcon1024
