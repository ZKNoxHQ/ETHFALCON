/- SPDX-License-Identifier: MIT
   The sampler of the hash-to-point kernel: its walks, the same for the five groups up to the places in the code. -/
import Falcon512.H.Prog
import Falcon4x.SampF
set_option autoImplicit false

namespace Falcon512.H
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- The code for the walks. The variable 0 is not used. -/
def img : Img := { N := helperN, n := helperLen, win := [(0, helperLen)], J := sJds, any := false, nf := 1 }

theorem img_ok {E : Env3} (h : HCode E sJds) : img.Ok (fun _ => 0) E := by
  refine ⟨fun p hp => h.code p ?_, fun d hd => h.jd d ?_, fun e he => by cases he⟩
  · simp only [Img.has, img, List.any_cons, List.any_nil, Bool.or_false, Bool.and_eq_true, Nat.ble_eq] at hp; omega
  · simpa [Img.jd, img] using hd

end Falcon512.H
