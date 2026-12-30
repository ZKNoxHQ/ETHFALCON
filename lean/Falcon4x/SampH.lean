/- SPDX-License-Identifier: MIT
   The whole loop of the sampler, by induction on the words read. -/
import Falcon4x.SampG
import X4.Kernel
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

section
variable {I : Img} {P : SP} (W : SWalk I P) {F : Nat → Nat} {E : Env3} (hI : I.Ok F E) (hf : I.nf = 1)
  {out h s1 x : Nat} (hx : P.okx x) {T : List Nat}
  {s1r : Nat} {cand ci : Nat → Nat} {st : List Nat} {A : Nat → List Nat} (Z : Strm E h P.tot cand st A)
  (hs : s1r + 2 * P.n ≤ out) (h32 : 32 ≤ s1r) (ht : 2 ∣ P.tot) (ho : out + P.tot + 4096 < 2^64)
  (hga : ∀ r, 0 < r → r ≤ P.n → wadd (wadd s1 (wshl 1 r)) P.off = s1r + 2 * r - 32) (hci : ∀ i, i < P.n → ci i ≤ 24578) (hn : P.n ≤ 1024)
include W hI hf hx Z hs h32 ht ho hga hci hn

/-- From the head of the loop after k words: the exit with the sum over the n first accepted candidates, which come in the
    first k' + 1 words, or the REVERT because the words of the first blocks and of six more do not hold n of them. -/
theorem samp_run : ∀ (N k R : Nat) (m : Nat → Nat) (nx rds : Nat) (buf : List Nat), P.tot + 816 < 32 * (k + 1 + N) →
    Inv E h P.tot P.n out s1r cand ci A m nx k R → (accd cand k).length < P.n →
    let s := ⟨P.lp, [nx, out, out + 832 - 136 * R, out + 832 + P.tot - 32 * (k + 1), P.n - (accd cand k).length, h, s1, x,
      P.n * 37748736 - ssum (accd cand k) ci (accd cand k).length] ++ T, m, rds⟩
    (∃ k', P.n ≤ (accd cand (k' + 1)).length ∧ 32 * (k' + 1) ≤ P.tot + 816 ∧ ∃ m' rds' buf',
      Run E s buf ⟨P.out, P.exv x (P.n * 37748736 - ssum (accd cand (k' + 1)) ci P.n) ++ T, m', rds'⟩ buf') ∨
    (∃ k', (accd cand k').length < P.n ∧ P.tot + 816 < 32 * (k' + 1) ∧ ∃ l m' rds' buf', Run E s buf ⟨P.rev, l ++ T, m', rds'⟩ buf') := by
  intro N
  induction N with
  | zero =>
    intro k R m nx rds buf hN V hl
    have := V.hk; have := V.hR
    refine Or.inr ⟨k, hl, hN, _, _, _, _, segR W hI hf hx (by omega) (by omega) (by omega)⟩
  | succ N ih =>
    intro k R m nx rds buf hN V hl
    dsimp only
    by_cases hrev : P.tot + 816 < 32 * (k + 1)
    · have := V.hk; have := V.hR
      exact Or.inr ⟨k, hl, hrev, _, _, _, _, segR W hI hf hx (by omega) (by omega) (by omega)⟩
    -- the word is there, after a refill if needed
    generalize hacc : P.n * 37748736 - ssum (accd cand k) ci (accd cand k).length = acc
    have A1 : ∃ R' m1 nx1 rds1 buf1, Inv E h P.tot P.n out s1r cand ci A m1 nx1 k R' ∧ 32 * (k + 1) ≤ P.tot + 136 * R' ∧
        Run E ⟨P.lp, [nx, out, out + 832 - 136 * R, out + 832 + P.tot - 32 * (k + 1), P.n - (accd cand k).length, h, s1, x, acc] ++ T, m, rds⟩ buf
          ⟨P.lq, [acc, nx1, out, out + 832 - 136 * R', out + 832 + P.tot - 32 * (k + 1), P.n - (accd cand k).length, h, s1, x,
            P.n - (accd cand k).length] ++ T, m1, rds1⟩ buf1 := by
      by_cases hp : 32 * (k + 1) ≤ P.tot + 136 * R
      · exact ⟨R, m, nx, rds, buf, V, hp, segA W hI hf hx (by have := V.hR; omega)⟩
      · have hR : R < 6 := by have := V.hR; omega
        have hk := V.hk
        have V' := Inv.refill Z V hs hR ht rfl rfl rfl
        refine ⟨R + 1, _, out + (863 + P.tot), 936, A R, V', by omega, ?_⟩
        rw [show out + 832 - 136 * (R + 1) = out + 832 - 136 * R - 136 by omega]
        exact segB W hI hf hx (p := out + 832 + P.tot - 32 * (k + 1)) (by omega) (by omega) ho (by omega) (V.nxt hR) (Z.len R hR) rfl rfl rfl
    obtain ⟨R', m1, nx1, rds1, buf1, V1, hR', q1⟩ := A1
    have hR6 := V1.hR
    generalize hp : out + 832 + P.tot - 32 * (k + 1) = p at q1 ⊢
    generalize hr : P.n - (accd cand k).length = r at q1 ⊢
    have hw : wordAt m1 p < 2^256 := X4.word_lt m1 V1.byte p
    have q2 := segQ W hI hf hx (acc := acc) (nx := nx1) (out := out) (base := out + 832 - 136 * R') (p := p) (r := r) (h := h) (s1 := s1)
      (T := T) (m := m1) (rds := rds1) (buf := buf1) (by omega) (by omega) rfl rfl (r0 := r)
    -- its candidates
    have hL : (List.range 16).map (d16 (wordAt m1 p)) = (List.range 16).map fun j => cand (16 * k + j) := by
      refine List.map_congr_left fun j hj => ?_
      have hj := List.mem_range.mp hj
      rw [lane_bytes m1 V1.byte _ _ hj, ← V1.seen (16 * k + j) (by omega)]
      rw [show p + 30 - 2 * j = out + 832 + P.tot - 2 * (16 * k + j) - 2 by omega, show p + 31 - 2 * j = out + 832 + P.tot - 2 * (16 * k + j) - 1 by omega]
    have rs := Rej.start hw
    rw [hL] at rs
    generalize hM : ((List.range 16).map fun j => cand (16 * k + j)).filter (· < Q5) = M at *
    have hbl : wand (wand (wadd (wand (wordAt m1 p) (R16 0x7fff)) (R16 0xffb)) (wordAt m1 p)) (R16 0x8000) < 2^256 :=
      wand_lt _ _ (wand_lt _ _ (Nat.mod_lt _ (by decide)))
    obtain ⟨w', rj, q3⟩ := rej_run W hI hf hx (acc := acc) (nx := nx1) (out := out) (base := out + 832 - 136 * R') (p := p - 32) (r := r) (h := h) (s1 := s1)
      (T := T) (m := m1) (rds := rds1) (buf := buf1) (r0 := r) 16 _ _ _ (by simp) rs hbl
    rw [hM] at rj q3
    have q := run_trans q1 (run_trans q2 q3)
    have hac : accd cand (k + 1) = accd cand k ++ M := by rw [accd_succ, hM]
    -- s1
    have hr0 : 0 < r := by omega
    have hg : ∀ j, j < r → j < 16 → d16 (wordAt m1 (wadd (wadd s1 (wshl 1 r)) P.off)) j = ci ((accd cand k).length + j) := by
      intro j h1 h2
      rw [hga r hr0 (by omega), lane_bytes m1 V1.byte _ _ h2, ← V1.s1m _ (show (accd cand k).length + j < P.n by omega)]
      rw [show s1r + 2 * r - 32 + 30 - 2 * j = s1r + 2 * (P.n - 1 - ((accd cand k).length + j)) by omega,
        show s1r + 2 * r - 32 + 31 - 2 * j = s1r + 2 * (P.n - 1 - ((accd cand k).length + j)) + 1 by omega]
    have hMQ : ∀ a ∈ M, a < Q5 := by
      rw [← hM]; intro a ha
      exact of_decide_eq_true (List.mem_filter.mp ha).2
    have hM5 : ∀ j, j < M.length → M.getD j 0 < Q5 := by
      intro j hj
      have : M.getD j 0 ∈ M := by rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem hj]; exact List.getElem_mem _
      exact hMQ _ this
    have hc16 := rj.len
    have hS1 : ssum (accd cand k) ci (accd cand k).length ≤ (accd cand k).length * 37748736 := rsum_le _ _ (fun j => cen_le _ _) _
    have key : ∀ c, c ≤ M.length → c ≤ r → rsum (fun j => cen (d16 w' j) (d16 (wordAt m1 (wadd (wadd s1 (wshl 1 r)) P.off)) j)) c ≤ acc ∧
        acc - rsum (fun j => cen (d16 w' j) (d16 (wordAt m1 (wadd (wadd s1 (wshl 1 r)) P.off)) j)) c =
          P.n * 37748736 - ssum (accd cand (k + 1)) ci ((accd cand k).length + c) := by
      intro c c1 c2
      have e : rsum (fun j => cen (d16 w' j) (d16 (wordAt m1 (wadd (wadd s1 (wshl 1 r)) P.off)) j)) c =
          rsum (fun j => cen (M.getD j 0) (ci ((accd cand k).length + j))) c :=
        rsum_congr _ fun j hj => by rw [rj.lane j (by omega), hg j (by omega) (by omega)]
      have b : rsum (fun j => cen (M.getD j 0) (ci ((accd cand k).length + j))) c ≤ c * 37748736 := rsum_le _ _ (fun j => cen_le _ _) _
      rw [e, hac, ssum_append]
      have : (accd cand k).length + c ≤ P.n := by omega
      omega
    have ha : acc < 2^256 := by omega
    rcases Nat.lt_or_ge M.length r with hc | hc
    · -- go on
      obtain ⟨k1, k2⟩ := key M.length (Nat.le_refl _) (Nat.le_of_lt hc)
      have q4 := segL W hI hf hx (nx := nx1) (out := out) (base := out + 832 - 136 * R') (p := p - 32) (r := r) (h := h) (s1 := s1)
        (T := T) (m := m1) (rds := rds1) (buf := buf1) (w := w') hc (by omega) ha rfl rj.hw hc16 (fun j hj => by rw [rj.lane j hj]; exact hM5 j hj)
        (fun j hj => by rw [hg j (by omega) (by omega)]; exact hci _ (by omega)) k1
      have q := run_trans q q4
      have hl' : (accd cand (k + 1)).length = (accd cand k).length + M.length := by rw [hac, List.length_append]
      have z1 : P.tot + 816 < 32 * (k + 1 + 1 + N) := by omega
      have z2 : (accd cand (k + 1)).length < P.n := by omega
      have z3 : r - M.length = P.n - (accd cand (k + 1)).length := by omega
      have z4 : p - 32 = out + 832 + P.tot - 32 * (k + 1 + 1) := by omega
      have r' := ih (k + 1) R' m1 nx1 rds1 buf1 z1 { V1 with hk := hR' } z2
      dsimp only at r'
      rw [k2, z3, z4, ← hl'] at q
      rcases r' with ⟨k', a1, a2, m', rds', buf', a3⟩ | ⟨k', a1, a2, l, m', rds', buf', a3⟩
      · exact Or.inl ⟨k', a1, a2, m', rds', buf', run_trans q a3⟩
      · exact Or.inr ⟨k', a1, a2, l, m', rds', buf', run_trans q a3⟩
    · -- the end
      obtain ⟨k1, k2⟩ := key r hc (Nat.le_refl _)
      have q4 := segX W hI hf hx (nx := nx1) (out := out) (base := out + 832 - 136 * R') (p := p - 32) (r := r) (h := h) (s1 := s1)
        (T := T) (m := m1) (rds := rds1) (buf := buf1) (w := w') hc (by omega) ha rfl rj.hw hc16 (fun j hj => by rw [rj.lane j hj]; exact hM5 j hj)
        (fun j hj => by rw [hg j (by omega) (by omega)]; exact hci _ (by omega)) k1
      have q := run_trans q q4
      rw [k2, show (accd cand k).length + r = P.n by omega] at q
      exact Or.inl ⟨k, by rw [hac, List.length_append]; omega, by omega, m1, rds1, buf1, q⟩
end

end Falcon4x
