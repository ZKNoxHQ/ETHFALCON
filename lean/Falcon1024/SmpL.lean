/- SPDX-License-Identifier: MIT
   The sampler, as many blocks as it takes: the run from its start to the end of _s1NormStreaming as soon as 1024 candidates are accepted among
   the first ones, however far; and no end of the run at all if this never happens. -/
import Falcon1024.SmpK
import Falcon4x.SampU
set_option autoImplicit false

namespace Falcon1024
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim MLDSA.KS.Host

/-- The machine never halts from the state a. -/
def NoEnd (E : Env3) (a : St) (b : List Nat) : Prop := ∀ m n, ¬ Evm4.Halted (runN4 E n ((.run a, m), b)).1.1

theorem halted_mono {E : Env3} {x : (Res × Nat) × List Nat} {n n' : Nat} (h : n ≤ n') (hh : Evm4.Halted (runN4 E n x).1.1) : Evm4.Halted (runN4 E n' x).1.1 := by
  obtain ⟨d, rfl⟩ := Nat.exists_eq_add_of_le h
  rw [runN4_add]
  generalize runN4 E n x = y at hh ⊢
  obtain ⟨⟨r, m⟩, b⟩ := y
  rw [runN4_halted E d r m b hh]; exact hh

theorem NoEnd.back {E : Env3} {a a' : St} {b b' : List Nat} (r : Run E a b a' b') (h : NoEnd E a' b') : NoEnd E a b := by
  intro m n hh
  obtain ⟨m', j, hj⟩ := r m
  have q := halted_mono (n' := j + n) (by omega) hh
  rw [runN4_add, hj] at q
  exact h m' n q

theorem NoEnd.not_end {E : Env3} {a : St} {b : List Nat} (h : NoEnd E a b) (r : Res) (hr : Evm4.Halted r) : ¬ RunEnd E a b r := by
  intro hh
  obtain ⟨m', bb, n, hn⟩ := hh 0
  refine h 0 n ?_
  rw [hn]; exact hr

/-- States that lead to one another through some other place of the code: no end. -/
theorem noEnd_of (E : Env3) (P : St → List Nat → Prop) (h : ∀ a b, P a b → ∃ c bc a' b', c.pc ≠ a.pc ∧ Run E a b c bc ∧ Run E c bc a' b' ∧ P a' b') :
    ∀ a b, P a b → NoEnd E a b := by
  have H : ∀ n a b m, P a b → ¬ Evm4.Halted (runN4 E n ((.run a, m), b)).1.1 := by
    intro n
    induction n using Nat.strongRecOn with
    | _ n ih =>
      intro a b m p hh
      obtain ⟨c, bc, a', b', ne, r1, r2, p'⟩ := h a b p
      obtain ⟨m1, j1, h1⟩ := r1 m
      obtain ⟨m2, j2, h2⟩ := r2 m1
      have pos : j1 ≠ 0 := by
        rintro rfl
        have : a = c := by
          have := congrArg (fun x => x.1.1) h1
          exact Res.run.inj this
        exact ne (this ▸ rfl)
      rcases Nat.lt_or_ge (j1 + j2) n with k | k
      · refine ih (n - (j1 + j2)) (by omega) a' b' m2 p' ?_
        rw [show n = (j1 + j2) + (n - (j1 + j2)) by omega, runN4_add, runN4_add, h1, h2] at hh
        exact hh
      · have q := halted_mono k hh
        rw [runN4_add, h1, h2] at q
        exact q
  exact fun a b p m n => H n a b m p

theorem accd_mono (cand : Nat → Nat) {g g' : Nat} (h : g ≤ g') : (accd cand g).length ≤ (accd cand g').length := by
  obtain ⟨d, rfl⟩ := Nat.exists_eq_add_of_le h
  obtain ⟨l, hl⟩ := accd_prefix cand g d
  rw [hl, List.length_append]; omega

/-- The first 1024 accepted candidates do not depend on how many are looked at. -/
theorem ssum_any (cand ci : Nat → Nat) {g g' : Nat} (h : 1024 ≤ (accd cand g).length) (h' : 1024 ≤ (accd cand g').length) :
    ssum (accd cand g) ci 1024 = ssum (accd cand g') ci 1024 := by
  have H : ∀ {g g' : Nat}, g ≤ g' → 1024 ≤ (accd cand g).length → ssum (accd cand g) ci 1024 = ssum (accd cand g') ci 1024 := by
    intro g g' k h
    obtain ⟨d, rfl⟩ := Nat.exists_eq_add_of_le k
    obtain ⟨l, hl⟩ := accd_prefix cand g d
    refine rsum_congr 1024 fun j hj => ?_
    rw [hl]; simp only [List.getD, List.getElem?_append_left (show j < (accd cand g).length by omega)]
  rcases Nat.le_total g g' with k | k
  · exact H k h
  · exact (H k h').symm

section
variable {F : Nat → Nat} {E : Env3} (hI : img.Ok F E) (hs : E.cdsize < 2^64) {T : List Nat} (hF : F 0 < 2^256) (hP : PermH E (F 0))
  {m0 A cand ci : Nat → Nat} {X s1 n2 : Nat} (hA : ∀ i, A i < 2^64) (hX : 96 ≤ X) (hX' : X < 2^41) (h1 : s1 + 2080 ≤ X) (hn : n2 < 2^64)
  (hci : ∀ j, j < 1024 → fA m0 (s1 + 32) j = ci j) (hg : ∀ j, j < 1024 → ci j ≤ 24578)
  (hc : ∀ t, lcand (Lane A (t / 4)) (t % 4) = cand t)
include hI hs hF hP hA hX hX' h1 hn hci hg hc

/-- Enough candidates are accepted among the G first groups. -/
theorem sample_run {G : Nat} (hG : 1024 ≤ (accd cand G).length) : ∀ (n k : Nat) {m : Nat → Nat} {r : Nat} {b : List Nat}, G ≤ bg (k + n) → BI m0 A X k m → r < 2^256 → (accd cand (bg k)).length < 1024 →
    ∃ m' r' b', (∀ a, m' a < 256) ∧ Run E ⟨7438, bst (F 0) s1 X (accd cand (bg k)).length n2 (lft cand ci (bg k)) (bc k) ++ T, m, r⟩ b
        ⟨1344, [n2 + (K0 - ssum (accd cand G) ci 1024)] ++ T, m', r'⟩ b'
  | 0, k, m, r, b, h, W, hr, hl => absurd (Nat.lt_of_le_of_lt (Nat.le_trans hG (accd_mono cand h)) hl) (Nat.lt_irrefl _)
  | n + 1, k, m, r, b, h, W, hr, hl => by
    rcases block_run hI hs hF hP hA hX hX' h1 hn hci hg hc (T := T) (b := b) W hr hl with ⟨g', m', a1, a2, a3⟩ | ⟨a1, m', b', s, V', r1, r2⟩
    · rw [ssum_any cand ci a1 hG] at a3
      exact ⟨m', r, b, a2, a3⟩
    · obtain ⟨m2, r', b2, a2, a3⟩ := sample_run hG n (k + 1) (b := b') (by rw [show k + 1 + n = k + (n + 1) by omega]; exact h) V' (r := 800) (by decide) a1
      exact ⟨m2, r', b2, a2, run_trans r1 (run_trans r2 a3)⟩

/-- 1024 candidates are never accepted. -/
theorem sample_never (hN : ∀ g, (accd cand g).length < 1024) {k : Nat} {m : Nat → Nat} {r : Nat} {b : List Nat} (V : BI m0 A X k m) (hr : r < 2^256) :
    NoEnd E ⟨7438, bst (F 0) s1 X (accd cand (bg k)).length n2 (lft cand ci (bg k)) (bc k) ++ T, m, r⟩ b := by
  refine noEnd_of E (fun a b => ∃ k m r, BI m0 A X k m ∧ r < 2^256 ∧ a = ⟨7438, bst (F 0) s1 X (accd cand (bg k)).length n2 (lft cand ci (bg k)) (bc k) ++ T, m, r⟩) ?_ _ _ ⟨k, m, r, V, hr, rfl⟩
  rintro a b ⟨k, m, r, V, hr, rfl⟩
  rcases block_run hI hs hF hP hA hX hX' h1 hn hci hg hc (T := T) (b := b) V hr (hN _) with ⟨g', m', a1, -, -⟩ | ⟨a1, m', b', s, V', r1, r2⟩
  · exact absurd (hN g') (by omega)
  · exact ⟨_, _, _, _, (show (7469 : Nat) ≠ 7438 by decide), r1, r2, k + 1, m', 800, V', by decide, rfl⟩
end

end Falcon1024
