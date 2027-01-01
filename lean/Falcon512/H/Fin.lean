/- SPDX-License-Identifier: MIT
   The state between two permutations, and one permutation. -/
import Falcon512.H.Rel
set_option autoImplicit false

namespace Falcon512.H
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.Host MLDSA.KS.Q MLDSA.KS.Helper

/-- The state at the end of the rounds: the label L, the lanes S. -/
def AtRE (L : Nat) (S : Nat → Nat) (st : List Nat) (mem : Nat → Nat) : Prop :=
  ∃ (a : Array UInt64) (G : Nat → Nat), StOK (ρA (extL a G)) st mem finStateS ∧
    (∀ i, i < 4 → extL a G (57 + i) = L / 2 ^ (64 * (3 - i)) % 2 ^ 64) ∧ ∀ l, l < 25 → S l = extL a G l

/-- From the end of a leg at 622 (checked by `r0Check`) through the rounds to 11992. -/
theorem fin_round (E : Env3) (hE : HCode E sJds) (ρ : Nat → Bool) (σ : Nat → Option (Nat × Bool)) (S' : Nat → Nat)
    (hS' : ∀ i, S' i < 2 ^ 64) (hσ : ∀ α p, σ α = some p → α < 1600 ∧ ρA S' α = (par ρ p.1 ^^ p.2)) (L : Nat)
    (hL : L < 2 ^ 256) (st1 : List Nat) (mem1 : Nat → Nat) (s : SState) (hs1 : StOK ρ st1 mem1 s)
    (h0 : r0Check σ L s = true) (rds : Nat) (buf : List Nat) :
    ∃ st2 mem2, Run E ⟨622, st1, mem1, rds⟩ buf ⟨11992, st2, mem2, rds⟩ buf ∧ AtRE L (keccakF S') st2 mem2 ∧
      (∀ a, 288 ≤ a → mem2 a = mem1 a) := by
  have h2 := r0_entry ρ σ S' (fun i _ => hS' i) hσ L hL st1 mem1 s hs1 h0
  obtain ⟨st2, mem2, h3, k, r2⟩ := rounds_runS (a0Of S') (gOf L mem1) E hE rds buf st1 mem1 h2
  refine ⟨st2, mem2, r2, ⟨_, gOf L mem1, h3, fun i hi => gOf_label L mem1 _ i hi, fun l hl => ?_⟩, fun a ha => ?_⟩
  · rw [extL_lo _ _ _ hl]; exact (lanes_fin _ l).symm
  · by_cases h : a < 544
    · exact frame_same _ mem1 mem2 hs1.2.1 (fun c hc => gOf_frame L mem1 _ c hc) h3.2 a ha h
    · exact k a (by omega)

end Falcon512.H
