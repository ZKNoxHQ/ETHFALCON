/- SPDX-License-Identifier: MIT
   The sampler: the terms of the accepted candidates are subtracted, and the loop goes on or ends; a whole group of sixteen candidates. -/
import Falcon1024.SmpG
set_option autoImplicit false

namespace Falcon1024
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- The terms of the candidates w, number i and following of the sum. -/
def gsum (m : Nat → Nat) (s1 i : Nat) (t : Nat → Nat) (c : Nat) : Nat := rsum (fun j => cen (t j) (fA m (s1 + 32) (i + j))) c

section
variable {F : Nat → Nat} {E : Env3} (hI : img.Ok F E) (hs : E.cdsize < 2^64) {m : Nat → Nat} (hm : ∀ a, m a < 256) {T : List Nat} {r : Nat} (hr : r < 2^256) {b : List Nat}
  {lp xm le m32 c17 s1 X i n2 acc st w c : Nat} (hv : ∀ x ∈ F 0 :: [0, 0, w, acc, c, xm, le, m32, c17, s1, X, lp, n2, i, st], x < 2^256)
  (hi : i < 1024) (h1 : s1 < 2^64) (hl : lp < 2^64) (hc : c ≤ 16) (ht : ∀ j, j < c → d16 w j < Q5) (hg : ∀ j, j < 1024 → fA m (s1 + 32) j ≤ 24578)
include hI hs hm hr hv hi h1 hl hc ht hg

theorem seg_D0 (hq : i + c < 1024) : Run E ⟨7802, inn (F 0) 0 w acc c xm le m32 c17 s1 X lp n2 i st ++ T, m, r⟩ b ⟨7469, hd (F 0) (lp + 128) xm le m32 c17 s1 X (i + c) n2 (wsub acc (gsum m s1 i (d16 w) c)) st ++ T, m, r⟩ b := by
  have hvm := fun x (h : x ∈ [0, 0, w, acc, c, xm, le, m32, c17, s1, X, lp, n2, i, st]) => hv x (List.mem_cons_of_mem _ h)
  have hw : w < 2^256 := hvm _ (by simp only [List.mem_cons, true_or, or_true])
  clear hvm
  obtain ⟨ρ, e1, hv', H⟩ := evs_ex (E := E) (m := m) (r := r) hm hs hr (evA0 ++ (evT0 ++ (evU0 ++ [.jz (.v 85) true, .pu 1 [.c 128, .v 12]]))) 16 (rl (F 0) [0, 0, w, acc, c, xm, le, m32, c17, s1, X, lp, n2, i, st]) (by decide +kernel)
    (fun i _ => rl_lt hv i)
  have HA := evs_l _ evA0 16 H
  have H2 := evs_r _ evA0 16 H
  have HT := evs_l _ evT0 57 H2
  have HU : evsOK E m r ρ (evU0 ++ [.jz (.v 85) true, .pu 1 [.c 128, .v 12]]) 84 := evs_r _ evT0 57 H2
  have a5 : ρ 5 = c := e1 5 (by decide)
  have a14 : ρ 14 = i := e1 14 (by decide)
  have a12 : ρ 12 = lp := e1 12 (by decide)
  have h16 := HA.1.trans (pw_add E (ρ 14) (ρ 5) _ _)
  have h17 : ρ 17 = _ := HA.2.1.trans (pw_gt E (ρ 16) 1024 _ _)
  rw [a14, a5, add_eq, Nat.mod_eq_of_lt (by omega)] at h16
  rw [h16] at h17
  have A := aval0 hm HA (e1 3 (by decide)) a5 (e1 10 (by decide)) a14 hw (by omega) hi h1 (fun j hj => ht j (by omega)) (fun j hj => hg _ (by omega))
  have B : ρ 83 = wsub acc (gsum m s1 i (d16 w) c) := tval0 hv' HT (e1 4 (by decide)) (by omega) A
  have h84 := HU.1.trans (pw_add E (ρ 14) (ρ 5) _ _)
  have h85 : ρ 85 = _ := HU.2.1.trans (pw_eq E (ρ 84) 1024 _ _)
  rw [a14, a5, add_eq, Nat.mod_eq_of_lt (by omega)] at h84
  rw [h84] at h85
  have h86 : ρ 86 = _ := HU.2.2.1.trans (pw_add E 128 (ρ 12) _ _)
  rw [a12, add_eq, Nat.mod_eq_of_lt (by omega)] at h86
  refine seg hI img_nf wD0 (by decide) inS_bd [0, 0, w, acc, c, xm, le, m32, c17, s1, X, lp, n2, i, st] rfl ?_
  have t17 : ρ 17 = 0 := by
    rw [h17]; exact if_neg (by omega)
  have t85 : ρ 85 = 0 := by
    rw [h85]; exact if_neg (by omega)
  have t : tests ρ (evA0 ++ (evT0 ++ (evU0 ++ [.jz (.v 85) true, .pu 1 [.c 128, .v 12]]))) := (show ρ 1 = 0 ∧ ρ 17 = 0 ∧ ρ 85 = 0 ∧ True from ⟨e1 1 (by decide), t17, t85, trivial⟩)
  refine play_pure _ 16 _ ρ (by decide +kernel) e1 H t ?_
  · intro ρ1 g
    refine ⟨?_, rfl, rfl, rfl⟩
    have g0 : ∀ k, k < 16 → ρ1 k = rl (F 0) [0, 0, w, acc, c, xm, le, m32, c17, s1, X, lp, n2, i, st] k := fun k hk => (g k (Nat.lt_of_lt_of_le hk (Nat.le_add_right _ _))).trans (e1 k hk)
    simp only [Sim.vals, List.map_cons, List.map_nil, Sl.val, g 83 (by decide), g 84 (by decide), g 86 (by decide), h86, B, h84, g0 0 (by decide),
      g0 6 (by decide), g0 7 (by decide), g0 8 (by decide), g0 9 (by decide), g0 10 (by decide), g0 11 (by decide), g0 13 (by decide), g0 15 (by decide)]
    rw [Nat.add_comm 128 lp]; rfl

theorem seg_X0 (hq : i + c = 1024) : Run E ⟨7802, inn (F 0) 0 w acc c xm le m32 c17 s1 X lp n2 i st ++ T, m, r⟩ b ⟨7477, hd (F 0) lp xm le m32 c17 s1 X 1024 n2 (wsub acc (gsum m s1 i (d16 w) c)) st ++ T, m, r⟩ b := by
  have hvm := fun x (h : x ∈ [0, 0, w, acc, c, xm, le, m32, c17, s1, X, lp, n2, i, st]) => hv x (List.mem_cons_of_mem _ h)
  have hw : w < 2^256 := hvm _ (by simp only [List.mem_cons, true_or, or_true])
  clear hvm
  obtain ⟨ρ, e1, hv', H⟩ := evs_ex (E := E) (m := m) (r := r) hm hs hr (evA0 ++ (evT0 ++ (evU0 ++ [.jz (.v 85) false]))) 16 (rl (F 0) [0, 0, w, acc, c, xm, le, m32, c17, s1, X, lp, n2, i, st]) (by decide +kernel)
    (fun i _ => rl_lt hv i)
  have HA := evs_l _ evA0 16 H
  have H2 := evs_r _ evA0 16 H
  have HT := evs_l _ evT0 57 H2
  have HU : evsOK E m r ρ (evU0 ++ [.jz (.v 85) false]) 84 := evs_r _ evT0 57 H2
  have a5 : ρ 5 = c := e1 5 (by decide)
  have a14 : ρ 14 = i := e1 14 (by decide)
  have a12 : ρ 12 = lp := e1 12 (by decide)
  have h16 := HA.1.trans (pw_add E (ρ 14) (ρ 5) _ _)
  have h17 : ρ 17 = _ := HA.2.1.trans (pw_gt E (ρ 16) 1024 _ _)
  rw [a14, a5, add_eq, Nat.mod_eq_of_lt (by omega)] at h16
  rw [h16] at h17
  have A := aval0 hm HA (e1 3 (by decide)) a5 (e1 10 (by decide)) a14 hw (by omega) hi h1 (fun j hj => ht j (by omega)) (fun j hj => hg _ (by omega))
  have B : ρ 83 = wsub acc (gsum m s1 i (d16 w) c) := tval0 hv' HT (e1 4 (by decide)) (by omega) A
  have h84 := HU.1.trans (pw_add E (ρ 14) (ρ 5) _ _)
  have h85 : ρ 85 = _ := HU.2.1.trans (pw_eq E (ρ 84) 1024 _ _)
  rw [a14, a5, add_eq, Nat.mod_eq_of_lt (by omega)] at h84
  rw [h84] at h85
  refine seg hI img_nf wX0 (by decide) inS_bd [0, 0, w, acc, c, xm, le, m32, c17, s1, X, lp, n2, i, st] rfl ?_
  have t17 : ρ 17 = 0 := by
    rw [h17]; exact if_neg (by omega)
  have t85 : ρ 85 ≠ 0 := by
    rw [h85]; rw [if_pos (by omega)]; decide
  have t : tests ρ (evA0 ++ (evT0 ++ (evU0 ++ [.jz (.v 85) false]))) := (show ρ 1 = 0 ∧ ρ 17 = 0 ∧ ρ 85 ≠ 0 ∧ True from ⟨e1 1 (by decide), t17, t85, trivial⟩)
  refine play_pure _ 16 _ ρ (by decide +kernel) e1 H t ?_
  · intro ρ1 g
    refine ⟨?_, rfl, rfl, rfl⟩
    have g0 : ∀ k, k < 16 → ρ1 k = rl (F 0) [0, 0, w, acc, c, xm, le, m32, c17, s1, X, lp, n2, i, st] k := fun k hk => (g k (Nat.lt_of_lt_of_le hk (Nat.le_add_right _ _))).trans (e1 k hk)
    simp only [Sim.vals, List.map_cons, List.map_nil, Sl.val, g 83 (by decide), g 84 (by decide), B, h84, g0 12 (by decide), g0 0 (by decide),
      g0 6 (by decide), g0 7 (by decide), g0 8 (by decide), g0 9 (by decide), g0 10 (by decide), g0 11 (by decide), g0 13 (by decide), g0 15 (by decide)]
    rw [hq]; rfl

theorem seg_X1 (hq : 1024 < i + c) : Run E ⟨7802, inn (F 0) 0 w acc c xm le m32 c17 s1 X lp n2 i st ++ T, m, r⟩ b ⟨7477, hd (F 0) lp xm le m32 c17 s1 X 1024 n2 (wsub acc (gsum m s1 i (d16 w) (1024 - i))) st ++ T, m, r⟩ b := by
  have hvm := fun x (h : x ∈ [0, 0, w, acc, c, xm, le, m32, c17, s1, X, lp, n2, i, st]) => hv x (List.mem_cons_of_mem _ h)
  have hw : w < 2^256 := hvm _ (by simp only [List.mem_cons, true_or, or_true])
  clear hvm
  obtain ⟨ρ, e1, hv', H⟩ := evs_ex (E := E) (m := m) (r := r) hm hs hr (evA1 ++ (evT1 ++ (evU1 ++ [.jz (.v 86) false]))) 16 (rl (F 0) [0, 0, w, acc, c, xm, le, m32, c17, s1, X, lp, n2, i, st]) (by decide +kernel)
    (fun i _ => rl_lt hv i)
  have HA := evs_l _ evA1 16 H
  have H2 := evs_r _ evA1 16 H
  have HT := evs_l _ evT1 58 H2
  have HU : evsOK E m r ρ (evU1 ++ [.jz (.v 86) false]) 85 := evs_r _ evT1 58 H2
  have a5 : ρ 5 = c := e1 5 (by decide)
  have a14 : ρ 14 = i := e1 14 (by decide)
  have a12 : ρ 12 = lp := e1 12 (by decide)
  have h16 := HA.1.trans (pw_add E (ρ 14) (ρ 5) _ _)
  have h17 : ρ 17 = _ := HA.2.1.trans (pw_gt E (ρ 16) 1024 _ _)
  rw [a14, a5, add_eq, Nat.mod_eq_of_lt (by omega)] at h16
  rw [h16] at h17
  have h18 : ρ 18 = _ := HA.2.2.1.trans (pw_sub E 1024 (ρ 14) _ _)
  rw [a14, sub_eq (by omega) (by decide)] at h18
  have A := aval1 hm HA (e1 3 (by decide)) h18 (e1 10 (by decide)) a14 hw (by omega) hi h1 (fun j hj => ht j (by omega)) (fun j hj => hg _ (by omega))
  have B : ρ 84 = wsub acc (gsum m s1 i (d16 w) (1024 - i)) := tval1 hv' HT (e1 4 (by decide)) (by omega) A
  have h84 := HU.1.trans (pw_add E (ρ 14) (ρ 18) _ _)
  have h85 : ρ 86 = _ := HU.2.1.trans (pw_eq E (ρ 85) 1024 _ _)
  rw [a14, h18, add_eq, Nat.mod_eq_of_lt (by omega)] at h84
  rw [h84] at h85
  refine seg hI img_nf wX1 (by decide) inS_bd [0, 0, w, acc, c, xm, le, m32, c17, s1, X, lp, n2, i, st] rfl ?_
  have t17 : ρ 17 ≠ 0 := by
    rw [h17]; rw [if_pos (by omega)]; decide
  have t85 : ρ 86 ≠ 0 := by
    rw [h85]; rw [if_pos (by omega)]; decide
  have t : tests ρ (evA1 ++ (evT1 ++ (evU1 ++ [.jz (.v 86) false]))) := (show ρ 1 = 0 ∧ ρ 17 ≠ 0 ∧ ρ 86 ≠ 0 ∧ True from ⟨e1 1 (by decide), t17, t85, trivial⟩)
  refine play_pure _ 16 _ ρ (by decide +kernel) e1 H t ?_
  · intro ρ1 g
    refine ⟨?_, rfl, rfl, rfl⟩
    have g0 : ∀ k, k < 16 → ρ1 k = rl (F 0) [0, 0, w, acc, c, xm, le, m32, c17, s1, X, lp, n2, i, st] k := fun k hk => (g k (Nat.lt_of_lt_of_le hk (Nat.le_add_right _ _))).trans (e1 k hk)
    simp only [Sim.vals, List.map_cons, List.map_nil, Sl.val, g 84 (by decide), g 85 (by decide), B, h84, g0 12 (by decide), g0 0 (by decide),
      g0 6 (by decide), g0 7 (by decide), g0 8 (by decide), g0 9 (by decide), g0 10 (by decide), g0 11 (by decide), g0 13 (by decide), g0 15 (by decide)]
    rw [show i + (1024 - i) = 1024 by omega]; rfl
end

end Falcon1024
