/- SPDX-License-Identifier: MIT
   The sampler: the runs of the machine over one group of sixteen candidates, from the head of the loop to itself or to its exit. -/
import Falcon1024.SmpD
set_option autoImplicit false

namespace Falcon1024
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- The stack at the head of the loop. -/
def hd (h lp xm le m32 c17 s1 X i n2 acc st : Nat) : List Nat := [lp, xm, le, m32, c17, s1, X, i, n2, acc, 1344, st, h]
/-- The stack in the loop of the rejections. -/
def inn (h b w acc c xm le m32 c17 s1 X lp n2 i st : Nat) : List Nat := [b, b, w, acc, c, xm, le, m32, c17, s1, X, lp, n2, i, 1344, st, h]

theorem wadd_comm (a b : Nat) : wadd a b = wadd b a := by rw [add_eq, add_eq, Nat.add_comm]
theorem wxor_comm (a b : Nat) : wxor a b = wxor b a := Nat.xor_comm ..
theorem ff_lit : 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff = 2^256 - 1 := by decide
theorem ffb_lit : 0xffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb = R16 0xffb := by decide +kernel
theorem k8_R : 0x8000800080008000800080008000800080008000800080008000800080008000 = R16 0x8000 := by decide +kernel

theorem rl_lt {h : Nat} {l : List Nat} (hv : ∀ x ∈ h :: l, x < 2^256) (i : Nat) : rl h l i < 2^256 := by
  match i with
  | 0 => exact hv _ (List.mem_cons_self ..)
  | i + 1 =>
    show l.getD i 0 < _
    rw [List.getD_eq_getElem?_getD]
    rcases h : l[i]? with _ | y
    · decide
    · exact hv _ (List.mem_cons_of_mem _ (List.mem_of_getElem? h))

section
variable {F : Nat → Nat} {E : Env3} (hI : img.Ok F E) (hs : E.cdsize < 2^64) {m : Nat → Nat} (hm : ∀ a, m a < 256) {T : List Nat} {r : Nat} (hr : r < 2^256) {b : List Nat}
  {lp xm le m32 c17 s1 X i n2 acc st : Nat}
include hI hs hm hr

/-- The word of the candidates and the mask of the ones to reject. -/
theorem seg_B (hv : ∀ x ∈ F 0 :: [lp, xm, le, m32, c17, s1, X, i, n2, acc, st], x < 2^256) (hlp : lp < le) (hlp' : lp < 2^64) {a0 a1 a2 a3 : Nat}
    (l0 : a0 < 2^64) (l1 : a1 < 2^64) (l2 : a2 < 2^64) (l3 : a3 < 2^64)
    (h0 : wordAt m lp = a0) (h1 : wordAt m (lp + 32) = a1) (h2 : wordAt m (lp + 64) = a2) (h3 : wordAt m (lp + 96) = a3) :
    ∃ w b0, b0 < 2^256 ∧ Rej w b0 ((List.range 16).map fun j => lcand ([a0, a1, a2, a3].getD (j / 4) 0) (j % 4)) ∧
      Run E ⟨7469, hd (F 0) lp xm le m32 c17 s1 X i n2 acc st ++ T, m, r⟩ b ⟨7802, inn (F 0) b0 w acc 16 xm le m32 c17 s1 X lp n2 i st ++ T, m, r⟩ b := by
  obtain ⟨ρ, e1, hv, H⟩ := evs_ex (E := E) (m := m) (r := r) hm hs hr evB 12 (rl (F 0) [lp, xm, le, m32, c17, s1, X, i, n2, acc, st]) (by decide +kernel) (by
    exact fun i _ => rl_lt hv i)
  have a1' : ρ 1 = lp := e1 1 (by decide)
  have a3' : ρ 3 = le := e1 3 (by decide)
  obtain ⟨h12, h13, h14, h15, h16, h17, h18, h19, h20, h21, h22, h23, h24, h25, h26, h27, h28, h29, h30, h31, h32, h33, h34, h35, -⟩ := id H
  simp only [Sim.vals, List.map_cons, List.map_nil, Sl.val, Nat.reduceAdd] at h12 h13 h14 h15 h16 h17 h18 h19 h20 h21 h22 h23 h24 h25 h26 h27 h28 h29 h30 h31 h32 h33 h34 h35
  simp only [pw_and, pw_add, pw_shr, pw_shl, pw_or, pw_mload, pw_lt, a1', a3'] at h12 h13 h14 h15 h16 h17 h18 h19 h20 h21 h22 h23 h24 h25 h26 h27 h28 h29 h30 h31 h32 h33 h34 h35
  have p (k : Nat) (hk : k < 2^64) : wadd lp k = lp + k := by rw [add_eq]; omega
  rw [h13, p 96 (by decide), h3] at h14
  rw [h16, p 64 (by decide), h2] at h17
  rw [h20, p 32 (by decide), h1] at h21
  rw [h0] at h23
  rw [h14] at h15; rw [h17] at h18; rw [h21] at h22; rw [h23] at h24
  obtain ⟨q1, q2, q3⟩ := cand_word l0 l1 l2 l3 h15 h18 h19 h22 h24 h25 h26 h27 h28 h29 h30 h31 h32
  have R := Rej.start q2
  rw [List.map_congr_left (g := fun j => lcand ([a0, a1, a2, a3].getD (j / 4) 0) (j % 4)) fun j hj => q3 j (List.mem_range.mp hj),
    ← q1, ← ffb_lit, ← k8_R, ← h33, ← h34, ← h35] at R
  refine ⟨ρ 30, ρ 35, hv 35, R, ?_⟩
  refine seg hI img_nf wB (by decide) hdS_bd [lp, xm, le, m32, c17, s1, X, i, n2, acc, st] rfl ?_
  refine play_pure evB 12 _ ρ (by decide +kernel) e1 H ⟨?_, trivial⟩ ?_
  · show ρ 12 ≠ 0; rw [h12, ite_eq_left hlp]; decide
  · intro ρ1 g
    refine ⟨?_, rfl, rfl, rfl⟩
    have g0 : ∀ k, k < 12 → ρ1 k = rl (F 0) [lp, xm, le, m32, c17, s1, X, i, n2, acc, st] k := fun k hk => (g k (by omega)).trans (e1 k hk)
    simp only [Sim.vals, List.map_cons, List.map_nil, Sl.val, g 30 (by decide), g 35 (by decide), g0 0 (by decide), g0 1 (by decide), g0 2 (by decide), g0 3 (by decide),
      g0 4 (by decide), g0 5 (by decide), g0 6 (by decide), g0 7 (by decide), g0 8 (by decide), g0 9 (by decide), g0 10 (by decide), g0 11 (by decide)]
    rfl

omit hs hm hr in
/-- One turn of the loop of the rejections. -/
theorem seg_R {b0 w c : Nat} (h0 : b0 ≠ 0) (hc : 0 < c) (hc' : c ≤ 16) :
    Run E ⟨7802, inn (F 0) b0 w acc c xm le m32 c17 s1 X lp n2 i st ++ T, m, r⟩ b
      ⟨7802, inn (F 0) (wshr 16 (wxor b0 (wand b0 (wsub 0 b0)))) (wxor (wand (wxor (wshr 16 w) w) (wadd (wshr 15 (wand b0 (wsub 0 b0))) (2^256 - 1))) (wshr 16 w)) acc (c - 1) xm le m32 c17 s1 X lp n2 i st ++ T, m, r⟩ b := by
  refine seg hI img_nf wR (by decide) inS_bd [b0, b0, w, acc, c, xm, le, m32, c17, s1, X, lp, n2, i, st] rfl ?_
  refine ⟨h0, ?_⟩
  intro v16 h16
  have h16 := h16.trans (pw_add E 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff c _ _)
  intro v17 h17
  have h17 := h17.trans (pw_shr E 16 w _ _)
  intro v18 h18
  have h18 := h18.trans (pw_xor E v17 w _ _)
  intro v19 h19
  have h19 := h19.trans (pw_sub E 0 b0 _ _)
  intro v20 h20
  have h20 := h20.trans (pw_and E b0 v19 _ _)
  intro v21 h21
  have h21 := h21.trans (pw_shr E 15 v20 _ _)
  intro v22 h22
  have h22 := h22.trans (pw_add E 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff v21 _ _)
  intro v23 h23
  have h23 := h23.trans (pw_and E v22 v18 _ _)
  intro v24 h24
  have h24 := h24.trans (pw_xor E v17 v23 _ _)
  intro v25 h25
  have h25 := h25.trans (pw_xor E b0 v20 _ _)
  intro v26 h26
  have h26 := h26.trans (pw_shr E 16 v25 _ _)
  refine ⟨?_, rfl, rfl, rfl⟩
  have e1 : v24 = wxor (wand (wxor (wshr 16 w) w) (wadd (wshr 15 (wand b0 (wsub 0 b0))) (2^256 - 1))) (wshr 16 w) := by
    rw [h24, h23, h22, h21, h20, h19, h18, h17, ff_lit, wadd_comm (2^256 - 1), wand_comm (wadd _ _), wxor_comm]
  have e2 : v26 = wshr 16 (wxor b0 (wand b0 (wsub 0 b0))) := by rw [h26, h25, h20, h19]
  have e3 : v16 = c - 1 := by
    rw [h16, ff_lit, wadd_comm]; exact wadd_neg (by omega) (by omega) (by decide)
  rw [← e1, ← e2, ← e3]
  rfl

omit hs hm hr in
/-- The loop of the rejections. -/
theorem rej_loop : ∀ (c : Nat) (L : List Nat) (w b0 : Nat), L.length = c → Rej w b0 L → b0 < 2^256 →
    ∃ w', Rej w' 0 (L.filter (· < Q5)) ∧ Run E ⟨7802, inn (F 0) b0 w acc c xm le m32 c17 s1 X lp n2 i st ++ T, m, r⟩ b
      ⟨7802, inn (F 0) 0 w' acc (L.filter (· < Q5)).length xm le m32 c17 s1 X lp n2 i st ++ T, m, r⟩ b := by
  intro c
  induction c with
  | zero =>
    intro L w b0 hl R hb
    by_cases h0 : b0 = 0
    · subst h0
      have := R.done
      exact ⟨w, by rw [this]; exact R, by rw [this, hl]; exact run_refl _ _ _⟩
    · obtain ⟨L', l1, -, -⟩ := R.step hb h0; omega
  | succ c ih =>
    intro L w b0 hl R hb
    by_cases h0 : b0 = 0
    · subst h0
      have := R.done
      exact ⟨w, by rw [this]; exact R, by rw [this, hl]; exact run_refl _ _ _⟩
    · obtain ⟨L', l1, l2, R'⟩ := R.step hb h0
      have lt : wshr 16 (wxor b0 (wand b0 (wsub 0 b0))) < 2^256 :=
        Nat.lt_of_le_of_lt (wshr_le _ _) (Nat.xor_lt_two_pow hb (wand_lt _ _ hb))
      obtain ⟨w', q1, q2⟩ := ih L' _ _ (by omega) R' lt
      rw [l2] at q1 q2
      exact ⟨w', q1, run_trans (seg_R hI h0 (by omega) (by have := R.len; omega)) q2⟩
end

end Falcon1024
