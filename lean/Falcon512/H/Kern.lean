/- SPDX-License-Identifier: MIT
   **The hash-to-point kernel of ZKNOX_falcon512** (test/h2p512.hex), from its first instruction: on the input I it returns the point that
   algorithm 3 of Falcon draws from SHAKE256(I), and it never ends when this stream has no point. -/
import Falcon512.H.SmpK
import Falcon512.H.Abs
set_option autoImplicit false

namespace Falcon512.H
open MLDSA.KS.Q (cdOfL)
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- The bytes of a point: coefficient j is the big-endian pair at 1022 - 2 j, below 5 q and congruent to c j. -/
def PtB (c : Nat → Int) (B : List Nat) : Prop :=
  B.length = 1024 ∧ (∀ v ∈ B, v < 256) ∧
    ∀ j, j < 512 → 256 * B.getD (1022 - 2 * j) 0 + B.getD (1023 - 2 * j) 0 ≤ 61444 ∧
      c j = (((256 * B.getD (1022 - 2 * j) 0 + B.getD (1023 - 2 * j) 0) % 12289 : Nat) : Int)

theorem kept_acq (s : Nat → Nat) (k : Nat) : Spec.kept s k = (acq (Spec.cand s) k).map (· % 12289) := rfl

theorem acq_lt (cand : Nat → Nat) (t j : Nat) (h : j < (acq cand t).length) : (acq cand t).getD j 0 ≤ 61444 := by
  have : (acq cand t).getD j 0 ∈ acq cand t := by
    rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem h]; exact List.getElem_mem h
  have := of_decide_eq_true (List.mem_filter.mp this).2
  unfold Q5 at this; omega

/-- The first accepted candidates do not depend on how many are looked at. -/
theorem acq_pre (cand : Nat → Nat) {t t' j : Nat} (h : j < (acq cand t).length) (h' : j < (acq cand t').length) : (acq cand t).getD j 0 = (acq cand t').getD j 0 := by
  have key : ∀ t d, j < (acq cand t).length → (acq cand t).getD j 0 = (acq cand (t + d)).getD j 0 := by
    intro t d h
    rw [acq_add, List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD, List.getElem?_append_left h]
  rcases Nat.le_total t t' with q | q
  · obtain ⟨d, rfl⟩ := Nat.exists_eq_add_of_le q; exact key _ _ h
  · obtain ⟨d, rfl⟩ := Nat.exists_eq_add_of_le q; exact (key _ _ h').symm

section
variable {E : Env3} (hE : HCode E sJds) {I : List Nat} (hI : ∀ v ∈ I, v < 256) (hcd : E.toEnv.cd = cdOfL I) (hsz : E.cdsize = I.length)
  (h40 : 40 ≤ I.length) (hb : I.length + 136 < 2^256) (rds : Nat) (buf : List Nat)
include hE hI hcd hsz h40 hb

/-- **The point.** -/
theorem h2p_point {c : Nat → Int} (hc : Spec.HashToPoint (Spec.xof I) 512 c) :
    ∃ B, RunEnd E ⟨0, [], fun _ => 0, rds⟩ buf (.ret B) ∧ PtB c B := by
  obtain ⟨t, h1, h2⟩ := hc
  rw [kept_acq, List.length_map] at h1
  obtain ⟨st, mem, r0, a1, a2⟩ := absorb_run E hE I hI hcd hsz h40 hb rds buf
  obtain ⟨k, B, b1, ⟨b2, b3, b4⟩, b5⟩ := sample_run hE (Falcon1024.absorb_lt I) (Falcon1024.cand_xof I) (r := rds) (b := buf) h1 t 0 (by omega)
    (show BlkI _ _ 0 st mem from ⟨a1, a2, fun j hj => absurd hj (Nat.not_lt_zero _)⟩) (show 0 < 512 by decide)
  refine ⟨B, run_end r0 b5, b2, b3, fun j hj => ?_⟩
  rw [b4 j hj]
  refine ⟨acq_lt _ _ _ (by omega), ?_⟩
  rw [h2 j hj, kept_acq, acq_pre _ (t := 68 * k) (t' := t) (by omega) (by omega)]
  congr 1
  rw [List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_eq_getElem (show j < _ by omega)]; rfl

/-- **No point, no end.** -/
theorem h2p_never (hc : ¬ ∃ c, Spec.HashToPoint (Spec.xof I) 512 c) : Falcon1024.NoEnd E ⟨0, [], fun _ => 0, rds⟩ buf := by
  obtain ⟨st, mem, r0, a1, a2⟩ := absorb_run E hE I hI hcd hsz h40 hb rds buf
  refine Falcon1024.NoEnd.back r0 (sample_never hE (Falcon1024.absorb_lt I) (Falcon1024.cand_xof I) (r := rds) (b := buf) (fun t => Nat.lt_of_not_le fun h => ?_) (k := 0)
    (show BlkI _ _ 0 st mem from ⟨a1, a2, fun j hj => absurd hj (Nat.not_lt_zero _)⟩))
  exact hc ⟨_, t, by rw [kept_acq, List.length_map]; exact h, fun _ _ => rfl⟩
end

end Falcon512.H
