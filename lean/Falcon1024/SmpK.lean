/- SPDX-License-Identifier: MIT
   The sampler, a block of the squeeze: the groups that it completes, then the next permutation. The lanes are numbered from the start of
   the squeeze, 17 a block; group g is made of the lanes 4 g to 4 g + 3, so that up to three lanes are left to the next block. -/
import Falcon1024.SmpJ
import Falcon4x.Xof
import Falcon4x.SampS
set_option autoImplicit false

namespace Falcon1024
open MLDSA.KS.Q (rm_getD rm_length rm_ext wm_in wm_out)
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim MLDSA.KS.Host

/-- Lane l of the squeeze from the state A. -/
def Lane (A : Nat → Nat) (l : Nat) : Nat := pw (l / 17) A (l % 17)
/-- The groups that the k first blocks complete. -/
def bg (k : Nat) : Nat := 17 * k / 4
/-- The lanes that they leave. -/
def bc (k : Nat) : Nat := 17 * k % 4

theorem bg_eq (k : Nat) : 4 * bg k + bc k = 17 * k := by unfold bg bc; omega
theorem bc_lt (k : Nat) : bc k < 4 := Nat.mod_lt _ (by decide)
theorem bc_next (k : Nat) : (17 + bc k) % 4 = bc (k + 1) := by unfold bc; omega
theorem bg_mono (k : Nat) : bg k ≤ bg (k + 1) := by unfold bg; omega
theorem bg_ge (k : Nat) : k ≤ bg k := by unfold bg; omega
theorem bg_zero : bg 0 = 0 := rfl
theorem bc_zero : bc 0 = 0 := rfl
attribute [irreducible] bg bc

theorem pwA_lt {A : Nat → Nat} (hA : ∀ i, A i < 2^64) : ∀ k i, pw k A i < 2^64
  | 0, i => hA i
  | k + 1, i => keccakF_lt _ i

theorem ssum_congr {L : List Nat} {f g : Nat → Nat} (n : Nat) (h : ∀ i, i < n → f i = g i) : ssum L f n = ssum L g n :=
  rsum_congr n fun j hj => by rw [h j hj]

/-- The memory at the start of block k. -/
structure BI (m0 A : Nat → Nat) (X k : Nat) (m : Nat → Nat) : Prop where
  byte : ∀ a, m a < 256
  st : StAt m (X + 96) (pw k A)
  car : ∀ j, j < bc k → wordAt m (X + 96 - 32 * bc k + 32 * j) = Lane A (4 * bg k + j)
  frame : ∀ x, x < X → m x = m0 x

theorem BI.lane {m0 A : Nat → Nat} {X k : Nat} {m : Nat → Nat} (V : BI m0 A X k m) (hX : 96 ≤ X) {l : Nat} (h1 : 4 * bg k ≤ l) (h2 : l < 17 * (k + 1)) :
    wordAt m (X + 96 + 32 * l - 544 * k) = Lane A l := by
  have e := bg_eq k
  have c := bc_lt k
  rcases Nat.lt_or_ge l (17 * k) with h | h
  · have q := V.car (l - 4 * bg k) (by omega)
    rw [show X + 96 - 32 * bc k + 32 * (l - 4 * bg k) = X + 96 + 32 * l - 544 * k by omega, show 4 * bg k + (l - 4 * bg k) = l by omega] at q
    exact q
  · have q := V.st (l - 17 * k) (by omega)
    rw [show X + 96 + 32 * (l - 17 * k) = X + 96 + 32 * l - 544 * k by omega] at q
    rw [q]; unfold Lane
    rw [show l / 17 = k by omega, show l % 17 = l - 17 * k by omega]


theorem carM_out {m : Nat → Nat} {X q x : Nat} (hX : 96 ≤ X) (hq : q < 4) (h : x < X ∨ X + 96 ≤ x) : carM m X q x = m x := by
  unfold carM
  exact wm_out _ _ _ _ (by rw [rm_length]; omega)

theorem carM_in {m : Nat → Nat} {X q x : Nat} (hX : 96 ≤ X) (hq : q < 4) (h : x < 32 * q) : carM m X q (X + 96 - 32 * q + x) = m (X + 640 - 32 * q + x) := by
  unfold carM
  rw [wm_in _ _ _ _ (by omega) (by rw [rm_length]; omega), Nat.add_sub_cancel_left, rm_getD _ _ _ _ h]

theorem carM_word {m : Nat → Nat} {X q j : Nat} (hX : 96 ≤ X) (hq : q < 4) (hj : j < q) {o : List Nat} :
    wordAt (writeMem (carM m X q) (X + 96) o) (X + 96 - 32 * q + 32 * j) = wordAt m (X + 640 - 32 * q + 32 * j) := by
  refine Falcon4x.wordAt_congr _ _ _ _ fun x hx => ?_
  rw [wm_out _ _ _ _ (Or.inl (by omega)), show X + 96 - 32 * q + 32 * j + x = X + 96 - 32 * q + (32 * j + x) by omega,
    carM_in (m := m) hX hq (show 32 * j + x < 32 * q by omega)]
  congr 1; omega

/-- The memory at the start of the next block. -/
theorem BI.next {m0 A : Nat → Nat} {X k : Nat} {m : Nat → Nat} (V : BI m0 A X k m) (hX : 96 ≤ X) :
    BI m0 A X (k + 1) (writeMem (carM m X (bc (k + 1))) (X + 96) (encState (keccakF (pw k A)))) := by
  have e0 := bg_eq k
  have e1 := bg_eq (k + 1)
  have c0 := bc_lt k
  have c1 := bc_lt (k + 1)
  refine ⟨Rec.wm_lt _ _ _ (Rec.wm_lt _ _ _ V.byte (Rec.rm_lt _ _ _ V.byte)) (encState_lt _), stAt_write _ _ _ fun i => Nat.lt_trans (keccakF_lt _ i) (by decide), ?_, ?_⟩
  · intro j hj
    have q1 : 4 * bg k ≤ 4 * bg (k + 1) + j := by clear V; omega
    have q2 : 4 * bg (k + 1) + j < 17 * (k + 1) := by clear V; omega
    have q3 : X + 96 + 32 * (4 * bg (k + 1) + j) - 544 * k = X + 640 - 32 * bc (k + 1) + 32 * j := by clear V; omega
    exact (carM_word hX c1 hj).trans (q3 ▸ V.lane hX q1 q2)
  · intro x hx
    rw [wm_out _ _ _ _ (by omega), carM_out hX c1 (Or.inl hx)]
    exact V.frame x hx

section
variable {F : Nat → Nat} {E : Env3} (hI : img.Ok F E) (hs : E.cdsize < 2^64) {T : List Nat} (hF : F 0 < 2^256) (hP : PermH E (F 0))
  {m0 A cand ci : Nat → Nat} {X s1 n2 : Nat} (hA : ∀ i, A i < 2^64) (hX : 96 ≤ X) (hX' : X < 2^41) (h1 : s1 + 2080 ≤ X) (hn : n2 < 2^64)
  (hci : ∀ j, j < 1024 → fA m0 (s1 + 32) j = ci j) (hg : ∀ j, j < 1024 → ci j ≤ 24578)
  (hc : ∀ t, lcand (Lane A (t / 4)) (t % 4) = cand t)
include hI hs hF hA hX hX' h1 hn hci hg hc

omit hI hs hF hA hX hX' hn hg hc in
theorem fA_frame {m : Nat → Nat} (f : ∀ x, x < X → m x = m0 x) : ∀ j, j < 1024 → fA m (s1 + 32) j = ci j := by
  intro j hj
  rw [← hci j hj]
  unfold fA
  rw [Rec.wordAt_congr m m0 _ fun x hx => f _ (by omega)]

/-- What is left of 1024 H^2 after the accepted candidates of g groups. -/
def lft (cand ci : Nat → Nat) (g : Nat) : Nat := K0 - ssum (accd cand g) ci (accd cand g).length

/-- The groups of a block. -/
theorem groups_run {k : Nat} {m : Nat → Nat} {r : Nat} {b : List Nat} (V : BI m0 A X k m) (hr : r < 2^256) : ∀ (n g : Nat), g + n = bg (k + 1) → bg k ≤ g → (accd cand g).length < 1024 →
    ∃ lp, (∃ g', 1024 ≤ (accd cand g').length ∧
        Run E ⟨7469, hd (F 0) (X + 96 + 128 * g - 544 * k) (X - 32 * bc (k + 1)) (X + 640 - 32 * bc (k + 1)) (32 * bc (k + 1)) (17 + bc k) s1 X (accd cand g).length n2 (lft cand ci g) (X + 96) ++ T, m, r⟩ b
          ⟨7477, hd (F 0) lp (X - 32 * bc (k + 1)) (X + 640 - 32 * bc (k + 1)) (32 * bc (k + 1)) (17 + bc k) s1 X 1024 n2 (K0 - ssum (accd cand g') ci 1024) (X + 96) ++ T, m, r⟩ b) ∨
      ((accd cand (bg (k + 1))).length < 1024 ∧
        Run E ⟨7469, hd (F 0) (X + 96 + 128 * g - 544 * k) (X - 32 * bc (k + 1)) (X + 640 - 32 * bc (k + 1)) (32 * bc (k + 1)) (17 + bc k) s1 X (accd cand g).length n2 (lft cand ci g) (X + 96) ++ T, m, r⟩ b
          ⟨7477, hd (F 0) lp (X - 32 * bc (k + 1)) (X + 640 - 32 * bc (k + 1)) (32 * bc (k + 1)) (17 + bc k) s1 X (accd cand (bg (k + 1))).length n2 (lft cand ci (bg (k + 1))) (X + 96) ++ T, m, r⟩ b) := by
  have e0 := bg_eq k
  have e1 := bg_eq (k + 1)
  have c0 := bc_lt k
  have c1 := bc_lt (k + 1)
  have fr := fA_frame (hci := hci) h1 V.frame
  intro n
  induction n with
  | zero =>
    intro g h _ hl
    rw [show g = bg (k + 1) by omega] at hl ⊢
    exact ⟨_, Or.inr ⟨hl, seg_K0 hI (by omega)⟩⟩
  | succ n ih =>
    intro g h h2 hl
    have hv : ∀ x ∈ [X - 32 * bc (k + 1), X + 640 - 32 * bc (k + 1), 32 * bc (k + 1), 17 + bc k, s1, X, n2, X + 96], x < 2^256 := by
      simp only [List.mem_cons, List.not_mem_nil, or_false, forall_eq_or_imp, forall_eq]
      omega
    have G := group_run hI hs V.byte (T := T) hr (b := b) hF hv (lp := X + 96 + 128 * g - 544 * k) (by omega) (by omega) (by omega) (fun j hj => by rw [fr j hj]; exact hg j hj)
      (cand := cand) (g := g) (a := fun j => Lane A (4 * g + j)) hl (fun j hj => ⟨pwA_lt hA _ _, by
        rw [show X + 96 + 128 * g - 544 * k + 32 * j = X + 96 + 32 * (4 * g + j) - 544 * k by omega]
        exact V.lane hX (by omega) (by omega)⟩)
      (fun j hj => by
        rw [← hc]
        show lcand (Lane A (4 * g + j / 4)) (j % 4) = _
        rw [show (16 * g + j) / 4 = 4 * g + j / 4 by omega, show (16 * g + j) % 4 = j % 4 by omega])
    have e : lft cand ci g = K0 - ssum (accd cand g) (fA m (s1 + 32)) (accd cand g).length := by
      unfold lft; rw [ssum_congr _ fun i hi => fr i (by omega)]
    rcases Nat.lt_or_ge (accd cand (g + 1)).length 1024 with q | q
    · have r1 := G.1 q
      rw [ssum_congr (L := accd cand (g + 1)) _ fun i hi => fr i (by omega), ← e] at r1
      rw [show X + 96 + 128 * g - 544 * k + 128 = X + 96 + 128 * (g + 1) - 544 * k by omega] at r1
      obtain ⟨lp, h'⟩ := ih (g + 1) (by omega) (by omega) q
      refine ⟨lp, h'.imp ?_ ?_⟩
      · rintro ⟨g', x, y⟩; exact ⟨g', x, run_trans r1 y⟩
      · rintro ⟨x, y⟩; exact ⟨x, run_trans r1 y⟩
    · have r1 := G.2 q
      rw [ssum_congr (L := accd cand (g + 1)) _ fun i hi => fr i (by omega), ← e] at r1
      exact ⟨_, Or.inl ⟨g + 1, q, r1⟩⟩

/-- The stack at the start of block k. -/
def bst (h cs1 X i n2 acc c : Nat) : List Nat := [c, cs1, X, i, n2, acc, 1344, X + 96, h]

include hP in
/-- A block. -/
theorem block_run {k : Nat} {m : Nat → Nat} {r : Nat} {b : List Nat} (V : BI m0 A X k m) (hr : r < 2^256) (hl : (accd cand (bg k)).length < 1024) :
    (∃ g' m', 1024 ≤ (accd cand g').length ∧ (∀ a, m' a < 256) ∧
      Run E ⟨7438, bst (F 0) s1 X (accd cand (bg k)).length n2 (lft cand ci (bg k)) (bc k) ++ T, m, r⟩ b
        ⟨1344, [n2 + (K0 - ssum (accd cand g') ci 1024)] ++ T, m', r⟩ b) ∨
    ((accd cand (bg (k + 1))).length < 1024 ∧ ∃ m' b' s, BI m0 A X (k + 1) m' ∧
      Run E ⟨7438, bst (F 0) s1 X (accd cand (bg k)).length n2 (lft cand ci (bg k)) (bc k) ++ T, m, r⟩ b ⟨7469, s, m, r⟩ b ∧
      Run E ⟨7469, s, m, r⟩ b ⟨7438, bst (F 0) s1 X (accd cand (bg (k + 1))).length n2 (lft cand ci (bg (k + 1))) (bc (k + 1)) ++ T, m', 800⟩ b') := by
  have e0 := bg_eq k
  have e1 := bg_eq (k + 1)
  have c0 := bc_lt k
  have c1 := bc_lt (k + 1)
  have ec := bc_next k
  have r0 := seg_KH hI hX hX' (m := m) (T := T) (r := r) (b := b) (s1 := s1) (i := (accd cand (bg k)).length) (n2 := n2) (acc := lft cand ci (bg k)) c0
  rw [ec] at r0
  have cb : ∀ a, carM m X (bc (k + 1)) a < 256 := Rec.wm_lt _ _ _ V.byte (Rec.rm_lt _ _ _ V.byte)
  have hq : ∀ g, K0 - ssum (accd cand g) ci 1024 ≤ K0 := fun g => Nat.sub_le _ _
  obtain ⟨lp, ⟨g', a1, a2⟩ | ⟨a1, a2⟩⟩ := groups_run hI hs hF hA hX hX' h1 hn hci hg hc (T := T) (b := b) V hr (bg (k + 1) - bg k) (bg k) (by have := bg_mono k; omega) (Nat.le_refl _) hl
  all_goals rw [show X + 96 + 128 * bg k - 544 * k = X + 96 - 32 * bc k by omega] at a2
  · refine Or.inl ⟨g', _, a1, cb, run_trans r0 (run_trans a2 (seg_K2 hI hX hX' c1 ?_))⟩
    have := hq g'; unfold K0 at *; omega
  · have st1 : StAt (carM m X (bc (k + 1))) (X + 96) (pw k A) := stAt_frame _ _ _ _ V.st fun x h1 h2 => wm_out _ _ _ _ (by rw [rm_length]; omega)
    have r1 := seg_K1 hI hX hX' (m := m) (T := T) (r := r) (b := b) (lp := lp) (n2 := n2) (s1 := s1) (acc := lft cand ci (bg (k + 1))) c1 (show 17 + bc k < 24 by omega) ec a1
      (by rw [stAt_read _ cb _ _ st1]; exact hP.perm _ (pwA_lt hA k)) (encState_length _)
    refine Or.inr ⟨a1, _, _, _, ?_, r0, run_trans a2 r1⟩
    exact V.next hX
end

end Falcon1024
