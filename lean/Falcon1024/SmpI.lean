/- SPDX-License-Identifier: MIT
   The sampler: a whole group of sixteen candidates, in terms of the list of the accepted ones. -/
import Falcon1024.SmpH
set_option autoImplicit false

namespace Falcon1024
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- 1024 H^2. -/
def K0 : Nat := 38654705664

theorem ssum_le (L : List Nat) (ci : Nat → Nat) (n : Nat) : ssum L ci n ≤ n * 37748736 := rsum_le _ _ (fun _ => cen_le _ _) n

theorem gsum_eq {m : Nat → Nat} {s1 : Nat} {w c : Nat} {A L : List Nat} (h : ∀ j, j < c → d16 w j = L.getD j 0) :
    ssum A (fA m (s1 + 32)) A.length + gsum m s1 A.length (d16 w) c = ssum (A ++ L) (fA m (s1 + 32)) (A.length + c) := by
  rw [ssum_append]
  unfold gsum
  congr 1
  exact rsum_congr c fun j hj => by rw [h j hj]

theorem sub_step {a b c : Nat} (h : a + b = c) (hc : c ≤ K0) : wsub (K0 - a) b = K0 - c := by
  unfold K0 at *
  rw [sub_eq (by omega) (by omega)]; omega

section
variable {F : Nat → Nat} {E : Env3} (hI : img.Ok F E) (hs : E.cdsize < 2^64) {m : Nat → Nat} (hm : ∀ a, m a < 256) {T : List Nat} {r : Nat} (hr : r < 2^256) {b : List Nat}
  {lp xm le m32 c17 s1 X n2 st : Nat} (hF : F 0 < 2^256) (hv : ∀ x ∈ [xm, le, m32, c17, s1, X, n2, st], x < 2^256)
  (h1 : s1 < 2^64) (hl : lp < 2^64) (hle : lp < le) (hg : ∀ j, j < 1024 → fA m (s1 + 32) j ≤ 24578)
include hI hs hm hr hv hF h1 hl hle hg

theorem group_run {cand : Nat → Nat} {g : Nat} {a : Nat → Nat} (hlen : (accd cand g).length < 1024) (la : ∀ j, j < 4 → a j < 2^64 ∧ wordAt m (lp + 32 * j) = a j)
    (hc : ∀ j, j < 16 → lcand (a (j / 4)) (j % 4) = cand (16 * g + j)) :
    ((accd cand (g + 1)).length < 1024 →
      Run E ⟨7469, hd (F 0) lp xm le m32 c17 s1 X (accd cand g).length n2 (K0 - ssum (accd cand g) (fA m (s1 + 32)) (accd cand g).length) st ++ T, m, r⟩ b
        ⟨7469, hd (F 0) (lp + 128) xm le m32 c17 s1 X (accd cand (g + 1)).length n2 (K0 - ssum (accd cand (g + 1)) (fA m (s1 + 32)) (accd cand (g + 1)).length) st ++ T, m, r⟩ b) ∧
    (1024 ≤ (accd cand (g + 1)).length →
      Run E ⟨7469, hd (F 0) lp xm le m32 c17 s1 X (accd cand g).length n2 (K0 - ssum (accd cand g) (fA m (s1 + 32)) (accd cand g).length) st ++ T, m, r⟩ b
        ⟨7477, hd (F 0) lp xm le m32 c17 s1 X 1024 n2 (K0 - ssum (accd cand (g + 1)) (fA m (s1 + 32)) 1024) st ++ T, m, r⟩ b) := by
  have hv' : ∀ x, x ∈ [xm, le, m32, c17, s1, X, n2, st] → x < 2^256 := hv
  simp only [List.mem_cons, List.not_mem_nil, or_false, forall_eq_or_imp, forall_eq] at hv'
  obtain ⟨v1, v2, v3, v4, v5, v6, v7, v8⟩ := hv'
  have lacc : ∀ x, K0 - x < 2^256 := fun x => Nat.lt_of_le_of_lt (Nat.sub_le _ _) (by decide)
  obtain ⟨w, b0, hb0, R0, r1⟩ := seg_B hI hs hm hr (T := T) (b := b) (lp := lp) (xm := xm) (le := le) (m32 := m32) (c17 := c17) (s1 := s1) (X := X) (n2 := n2) (st := st)
    (i := (accd cand g).length) (acc := K0 - ssum (accd cand g) (fA m (s1 + 32)) (accd cand g).length) (by
      simp only [List.mem_cons, List.not_mem_nil, or_false, forall_eq_or_imp, forall_eq]
      exact ⟨hF, by omega, v1, v2, v3, v4, v5, v6, by omega, v7, lacc _, v8⟩) hle hl
    (la 0 (by decide)).1 (la 1 (by decide)).1 (la 2 (by decide)).1 (la 3 (by decide)).1 (la 0 (by decide)).2 (la 1 (by decide)).2 (la 2 (by decide)).2 (la 3 (by decide)).2
  rw [List.map_congr_left (g := fun j => cand (16 * g + j)) fun j hj => by
    have hj := List.mem_range.mp hj
    rw [← hc j hj]
    congr 1
    rcases (by omega : j / 4 = 0 ∨ j / 4 = 1 ∨ j / 4 = 2 ∨ j / 4 = 3) with h | h | h | h <;> rw [h] <;> rfl] at R0
  obtain ⟨w', R', r2⟩ := rej_loop hI (T := T) (m := m) (r := r) (b := b) (xm := xm) (le := le) (m32 := m32) (c17 := c17) (s1 := s1) (X := X) (lp := lp) (i := (accd cand g).length) (n2 := n2)
    (acc := K0 - ssum (accd cand g) (fA m (s1 + 32)) (accd cand g).length) (st := st) 16 _ w b0 (by simp) R0 hb0
  have r12 := run_trans r1 r2
  have eA := accd_succ cand g
  generalize hL : ((List.range 16).map fun j => cand (16 * g + j)).filter (· < Q5) = L at R' r12 eA
  have q : ∀ x ∈ L, x < Q5 := by
    intro x hx
    rw [← hL] at hx
    exact of_decide_eq_true (List.mem_filter.mp hx).2
  have ht : ∀ j, j < L.length → d16 w' j < Q5 := by
    intro j hj
    rw [R'.lane j hj, List.getD_eq_getElem?_getD, List.getElem?_eq_getElem hj]
    exact q _ (List.getElem_mem hj)
  have hvi : ∀ x ∈ F 0 :: [0, 0, w', K0 - ssum (accd cand g) (fA m (s1 + 32)) (accd cand g).length, L.length, xm, le, m32, c17, s1, X, lp, n2, (accd cand g).length, st], x < 2^256 := by
    have := R'.len
    simp only [List.mem_cons, List.not_mem_nil, or_false, forall_eq_or_imp, forall_eq]
    exact ⟨hF, by decide, by decide, R'.hw, lacc _, by omega, v1, v2, v3, v4, v5, v6, by omega, v7, by omega, v8⟩
  have len : (accd cand (g + 1)).length = (accd cand g).length + L.length := by rw [eA, List.length_append]
  constructor
  · intro h
    have r3 := seg_D0 hI hs hm hr (T := T) (b := b) hvi hlen h1 hl R'.len ht hg (by omega)
    have e := gsum_eq (m := m) (s1 := s1) (A := accd cand g) (c := L.length) R'.lane
    have le' := ssum_le (accd cand (g + 1)) (fA m (s1 + 32)) (accd cand (g + 1)).length
    rw [← eA, ← len] at e
    rw [sub_step e (by unfold K0; omega), ← len] at r3
    exact run_trans r12 r3
  · intro h
    have le' := ssum_le (accd cand (g + 1)) (fA m (s1 + 32)) 1024
    rcases Nat.lt_or_ge 1024 ((accd cand g).length + L.length) with k | k
    · have r3 := seg_X1 hI hs hm hr (T := T) (b := b) hvi hlen h1 hl R'.len ht hg k
      have e := gsum_eq (m := m) (s1 := s1) (A := accd cand g) (c := 1024 - (accd cand g).length) (fun j hj => R'.lane j (by omega))
      rw [← eA, show (accd cand g).length + (1024 - (accd cand g).length) = 1024 by omega] at e
      rw [sub_step e (by unfold K0; omega)] at r3
      exact run_trans r12 r3
    · have r3 := seg_X0 hI hs hm hr (T := T) (b := b) hvi hlen h1 hl R'.len ht hg (by omega)
      have e := gsum_eq (m := m) (s1 := s1) (A := accd cand g) (c := L.length) R'.lane
      rw [← eA, show (accd cand g).length + L.length = 1024 by omega] at e
      rw [sub_step e (by unfold K0; omega)] at r3
      exact run_trans r12 r3
end

end Falcon1024
