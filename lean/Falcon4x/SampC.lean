/- SPDX-License-Identifier: MIT
   The rejected candidates of a word of sixteen: the mask of the sampler has the top bit of the lanes that hold a number
   >= 5q = 61445, and its loop drops them one at a time, the first one first. -/
import Falcon4x.SampB
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm

/-- 5q: a candidate of 16 bits is accepted when it is below. -/
def Q5 : Nat := 61445

theorem odd_part : ∀ (n b : Nat), b < 2^n → 0 < b → ∃ k a, b = 2^k * (2 * a + 1) := by
  intro n
  induction n with
  | zero => intro b h h0; omega
  | succ n ih =>
    intro b h h0
    rcases (by omega : b % 2 = 1 ∨ b % 2 = 0) with e | e
    · exact ⟨0, b / 2, by omega⟩
    · obtain ⟨k, a, h⟩ := ih (b / 2) (by omega) (by omega)
      exact ⟨k + 1, a, by rw [Nat.pow_succ, Nat.mul_right_comm, ← h]; omega⟩

theorem low_bit (b : Nat) (hb : b < 2^256) (h0 : b ≠ 0) :
    ∃ k, k < 256 ∧ b.testBit k = true ∧ (∀ i, i < k → b.testBit i = false) ∧ wand b (wsub 0 b) = 2^k := by
  obtain ⟨k, a, e⟩ := odd_part 256 b hb (by omega)
  have t : ∀ i, b.testBit i = (decide (k ≤ i) && (2 * a + 1).testBit (i - k)) := by
    intro i; rw [e, Nat.testBit_two_pow_mul]
  have tk : b.testBit k = true := by rw [t]; simp
  have hk : k < 256 := by
    rcases Nat.lt_or_ge k 256 with h | h
    · exact h
    · rw [Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hb (Nat.pow_le_pow_right (by decide) h))] at tk; cases tk
  refine ⟨k, hk, tk, fun i hi => by rw [t]; simp; omega, ?_⟩
  have e256 : (2 : Nat)^256 = 2^k * (2 * 2^(255 - k)) := by rw [← Nat.pow_succ', ← Nat.pow_add]; congr 1; omega
  have ha : a < 2^(255 - k) := by
    rw [e, e256] at hb
    have := Nat.lt_of_mul_lt_mul_left hb; omega
  have w : wsub 0 b = 2^k * (2 * (2^(255 - k) - (a + 1)) + 1) := by
    show (0 + (2^256 - b % 2^256)) % 2^256 = _
    rw [Nat.mod_eq_of_lt hb, Nat.zero_add, Nat.mod_eq_of_lt (by omega)]
    have : 2 * (2^(255 - k) - (a + 1)) + 1 = 2 * 2^(255 - k) - (2 * a + 1) := by omega
    rw [this, Nat.mul_sub, ← e256, ← e]
  apply Nat.eq_of_testBit_eq
  intro i
  show (b &&& wsub 0 b).testBit i = _
  rw [Nat.testBit_and, w, Nat.testBit_two_pow_mul, t, Nat.testBit_two_pow]
  rcases Nat.lt_trichotomy i k with h | h | h
  · rw [show decide (k ≤ i) = false by simp; omega, show decide (k = i) = false by simp; omega]; rfl
  · subst h; simp
  · obtain ⟨j, rfl⟩ : ∃ j, i = k + (j + 1) := ⟨i - k - 1, by omega⟩
    rw [Nat.add_sub_cancel_left, Nat.testBit_succ, Nat.testBit_succ, show (2 * a + 1) / 2 = a by omega,
      show (2 * (2^(255 - k) - (a + 1)) + 1) / 2 = 2^(255 - k) - (a + 1) by omega, Nat.testBit_two_pow_sub_succ ha]
    cases a.testBit j <;> simp

theorem d16_bit (w j i : Nat) (hi : i < 16) : (d16 w j).testBit i = w.testBit (16 * j + i) := by
  unfold d16
  rw [Nat.testBit_mod_two_pow, Nat.testBit_div_two_pow, show i + 16 * j = 16 * j + i by omega]
  simp [hi]

theorem d16_ext (v x j : Nat) (hx : x < 2^16) (h : ∀ i, i < 16 → v.testBit (16 * j + i) = x.testBit i) : d16 v j = x := by
  apply Nat.eq_of_testBit_eq
  intro i
  by_cases hi : i < 16
  · rw [d16_bit _ _ _ hi, h i hi]
  · have g : (2 : Nat)^16 ≤ 2^i := Nat.pow_le_pow_right (by decide) (by omega)
    rw [Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le (d16_lt v j) g), Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hx g)]

/-- The state of the loop: the first |L| lanes of w are L, b marks those that are rejected. -/
structure Rej (w b : Nat) (L : List Nat) : Prop where
  len : L.length ≤ 16
  hw : w < 2^256
  lane : ∀ j, j < L.length → d16 w j = L.getD j 0
  mark : ∀ i, b.testBit i = decide (i % 16 = 15 ∧ i / 16 < L.length ∧ Q5 ≤ L.getD (i / 16) 0)

theorem wand_bit (x y i : Nat) : (wand x y).testBit i = (x.testBit i && y.testBit i) := Nat.testBit_and ..

theorem bit8000 (i : Nat) (hi : i < 256) : (R16 0x8000).testBit i = decide (i % 16 = 15) := by
  have e : i = 16 * (i / 16) + i % 16 := by omega
  have h := d16_bit (R16 0x8000) (i / 16) (i % 16) (by omega)
  rw [d16_R (by decide) (by omega), ← e, show 0x8000 = 2^15 by rfl, Nat.testBit_two_pow] at h
  rw [← h]
  apply decide_eq_decide.mpr; omega

theorem bit8000' (i : Nat) (hi : 256 ≤ i) : (R16 0x8000).testBit i = false := by
  have h : R16 0x8000 < 2^256 := P16_lt 16 (fun _ => 0x8000) fun _ _ => by decide
  generalize R16 0x8000 = x at h ⊢
  exact Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le h (Nat.pow_le_pow_right (by decide) hi))

theorem top_bit (x j : Nat) : x.testBit (16 * j + 15) = decide (d16 x j / 2^15 % 2 = 1) := by
  rw [← d16_bit _ _ _ (by omega), Nat.testBit_eq_decide_div_mod_eq]

theorem Rej.start {w : Nat} (hw : w < 2^256) :
    Rej w (wand (wand (wadd (wand w (R16 0x7fff)) (R16 0xffb)) w) (R16 0x8000)) ((List.range 16).map (d16 w)) := by
  have g : ∀ j, j < 16 → ((List.range 16).map (d16 w)).getD j 0 = d16 w j := by
    intro j hj; simp [List.getD, hj]
  refine ⟨by simp, hw, fun j hj => (g j (by simpa using hj)).symm, fun i => ?_⟩
  rw [List.length_map, List.length_range]
  have L := fun hi => ge_lane w 0xffb (i / 16) hw (by decide) hi
  generalize wand (wadd (wand w (R16 0x7fff)) (R16 0xffb)) w = x at L ⊢
  rw [wand_bit]
  by_cases hi : i < 256
  · have hi : i / 16 < 16 := by omega
    rw [bit8000 i (by omega)]
    by_cases h : i % 16 = 15
    · have e : i = 16 * (i / 16) + 15 := by omega
      have b2 : x.testBit i = decide (d16 x (i / 16) / 2^15 % 2 = 1) := by
        rw [← top_bit, ← e]
      rw [b2, L hi, g _ hi, decide_eq_true h, Bool.and_true]
      apply decide_eq_decide.mpr
      unfold Q5
      split <;> omega
    · simp [h]
  · rw [bit8000' i (by omega), Bool.and_false]
    exact (decide_eq_false fun h => by omega).symm

theorem getD_erase (L : List Nat) (i j : Nat) : (L.eraseIdx i).getD j 0 = if j < i then L.getD j 0 else L.getD (j + 1) 0 := by
  simp only [List.getD_eq_getElem?_getD, List.getElem?_eraseIdx]
  split <;> rfl

theorem filter_erase (p : Nat → Bool) : ∀ (L : List Nat) (i : Nat), i < L.length → p (L.getD i 0) = false → (L.eraseIdx i).filter p = L.filter p
  | [], _, h, _ => by cases h
  | a :: L, 0, _, h => by
    have h : p a = false := h
    simp [h]
  | a :: L, i + 1, hi, h => by
    simp only [List.eraseIdx_cons_succ, List.filter_cons]
    rw [filter_erase p L i (by simpa using hi) h]

/-- One turn of the loop. -/
theorem Rej.step {w b : Nat} {L : List Nat} (R : Rej w b L) (hb : b < 2^256) (h0 : b ≠ 0) :
    ∃ L', L'.length + 1 = L.length ∧ L'.filter (· < Q5) = L.filter (· < Q5) ∧
      Rej (wxor (wand (wxor (wshr 16 w) w) (wadd (wshr 15 (wand b (wsub 0 b))) (2^256 - 1))) (wshr 16 w)) (wshr 16 (wxor b (wand b (wsub 0 b)))) L' := by
  obtain ⟨k, k1, k2, k3, k4⟩ := low_bit b hb h0
  rw [k4]
  have m := R.mark k
  rw [k2] at m
  obtain ⟨m1, m2, m3⟩ := of_decide_eq_true m.symm
  generalize hj : k / 16 = j0 at m2 m3
  have hk : k = 16 * j0 + 15 := by omega
  have low : ∀ j, j < j0 → L.getD j 0 < Q5 := by
    intro j h
    have a := k3 (16 * j + 15) (by omega)
    rw [R.mark, show (16 * j + 15) / 16 = j by omega] at a
    have a := of_decide_eq_false a
    have : ¬ Q5 ≤ L.getD j 0 := fun h' => a ⟨by omega, by omega, h'⟩
    omega
  have hl := R.len
  have mk : wadd (wshr 15 (2^k)) (2^256 - 1) = 2^(16 * j0) - 1 := by
    have e : wshr 15 (2^k) = 2^(16 * j0) := by
      show 2^k / 2^15 = _
      rw [Nat.pow_div (by omega) (by decide)]; congr 1; omega
    have l : (2 : Nat)^(16 * j0) < 2^256 := Nat.pow_lt_pow_right (by decide) (by omega)
    have p : 0 < (2 : Nat)^(16 * j0) := Nat.pow_pos (by decide)
    rw [e]; show (_ + _) % 2^256 = _; omega
  rw [mk]
  have wt : ∀ i, (wxor (wand (wxor (wshr 16 w) w) (2^(16 * j0) - 1)) (wshr 16 w)).testBit i = if i < 16 * j0 then w.testBit i else w.testBit (i + 16) := by
    intro i
    show ((((w / 2^16) ^^^ w) &&& _) ^^^ (w / 2^16)).testBit i = _
    rw [Nat.testBit_xor, Nat.testBit_and, Nat.testBit_xor, Nat.testBit_two_pow_sub_one, Nat.testBit_div_two_pow]
    split <;> rename_i h <;> simp [h]
    cases w.testBit (i + 16) <;> cases w.testBit i <;> rfl
  have bt : ∀ i, (wshr 16 (wxor b (2^k))).testBit i = (b.testBit (i + 16) && !decide (k = i + 16)) := by
    intro i
    show ((b ^^^ 2^k) / 2^16).testBit i = _
    rw [Nat.testBit_div_two_pow, Nat.testBit_xor, Nat.testBit_two_pow]
    by_cases h : k = i + 16
    · rw [← h, k2]; simp
    · simp [h]
  have len : (L.eraseIdx j0).length = L.length - 1 := List.length_eraseIdx_of_lt m2
  refine ⟨L.eraseIdx j0, by omega, ?_, ⟨by omega, ?_, ?_, ?_⟩⟩
  · exact filter_erase _ L j0 m2 (by simp; exact m3)
  · have h1 : w / 2^16 < 2^256 := Nat.lt_of_le_of_lt (Nat.div_le_self _ _) R.hw
    exact Nat.xor_lt_two_pow (Nat.lt_of_le_of_lt Nat.and_le_left (Nat.xor_lt_two_pow h1 R.hw)) h1
  · intro j hj
    rw [getD_erase]
    split
    · rename_i h
      rw [← R.lane j (by omega)]
      exact d16_ext _ _ _ (d16_lt _ _) fun i hi => by rw [wt, ite_eq_left (by omega), d16_bit _ _ _ hi]
    · rename_i h
      rw [← R.lane (j + 1) (by omega)]
      refine d16_ext _ _ _ (d16_lt _ _) fun i hi => ?_
      rw [wt, ite_eq_right (by omega), d16_bit _ _ _ hi, show 16 * j + i + 16 = 16 * (j + 1) + i by omega]
  · intro i
    rw [bt, R.mark, getD_erase, show (i + 16) / 16 = i / 16 + 1 by omega, show (i + 16) % 16 = i % 16 by omega]
    by_cases h : i / 16 < j0
    · rw [ite_eq_left h]
      have := low _ h
      rw [decide_eq_false (p := i % 16 = 15 ∧ i / 16 < (L.eraseIdx j0).length ∧ Q5 ≤ L.getD (i / 16) 0) fun h => by omega]
      by_cases e : i / 16 + 1 = j0
      · by_cases h15 : i % 16 = 15
        · rw [decide_eq_true (p := k = i + 16) (by omega)]; simp
        · simp [h15]
      · have := low _ (show i / 16 + 1 < j0 by omega)
        rw [decide_eq_false (p := i % 16 = 15 ∧ i / 16 + 1 < L.length ∧ Q5 ≤ L.getD (i / 16 + 1) 0) fun h => by omega]; rfl
    · rw [ite_eq_right h, decide_eq_false (p := k = i + 16) (by omega)]
      simp only [Bool.not_false, Bool.and_true]
      apply decide_eq_decide.mpr
      rw [len]; constructor <;> rintro ⟨a, b, c⟩ <;> exact ⟨a, by omega, c⟩

/-- The end of the loop. -/
theorem Rej.done {w : Nat} {L : List Nat} (R : Rej w 0 L) : L.filter (· < Q5) = L := by
  rw [List.filter_eq_self]
  intro a ha
  obtain ⟨j, hj, rfl⟩ := List.getElem_of_mem ha
  have m := R.mark (16 * j + 15)
  have hl := R.len
  rw [Nat.zero_testBit, show (16 * j + 15) / 16 = j by omega] at m
  have m := of_decide_eq_false m.symm
  have e : L.getD j 0 = L[j] := by simp [List.getD, hj]
  rw [e] at m
  simp only [decide_eq_true_eq]
  have : ¬ Q5 ≤ L[j] := fun h' => m ⟨by omega, hj, h'⟩
  omega

end Falcon4x
