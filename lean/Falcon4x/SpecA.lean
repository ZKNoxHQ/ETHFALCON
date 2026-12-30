/- SPDX-License-Identifier: MIT
   What the sampler and the arithmetic compute, in the words of the specification. -/
import Falcon4x.Spec
import Falcon4x.SampU
import Falcon4x.Arith
set_option autoImplicit false

namespace Falcon4x
open Spec

/-- The candidates are the same, and so are those that are kept. -/
theorem kept_accd (s : Nat → Nat) (cd : Nat → Nat) (N : Nat) (k : Nat) (h : ∀ t, t < N → cd t = Spec.cand s t) (hk : 16 * k ≤ N) :
    kept s (16 * k) = (accd cd k).map (· % 12289) := by
  unfold kept accd
  have : (List.range (16 * k)).map (Spec.cand s) = (List.range (16 * k)).map cd :=
    List.map_congr_left fun t ht => (h t (by have := List.mem_range.mp ht; omega)).symm
  rw [this]
  rfl

theorem kept_prefix (s : Nat → Nat) (a : Nat) : ∀ j, ∃ l, kept s (a + j) = kept s a ++ l
  | 0 => ⟨[], by simp⟩
  | j + 1 => by
    obtain ⟨l, h⟩ := kept_prefix s a j
    refine ⟨l ++ (([Spec.cand s (a + j)].filter (· < 5 * 12289)).map (· % 12289)), ?_⟩
    rw [← List.append_assoc, ← h]
    unfold kept
    rw [← Nat.add_assoc, List.range_succ, List.map_append, List.filter_append, List.map_append]
    rfl

theorem kept_agree (s : Nat → Nat) (n a b i : Nat) (ha : n ≤ (kept s a).length) (hb : n ≤ (kept s b).length) (hi : i < n) :
    (kept s a).getD i 0 = (kept s b).getD i 0 := by
  have key : ∀ a b, a ≤ b → n ≤ (kept s a).length → (kept s a).getD i 0 = (kept s b).getD i 0 := by
    intro a b hab ha
    obtain ⟨l, h⟩ := kept_prefix s a (b - a)
    rw [show a + (b - a) = b by omega] at h
    rw [h]
    simp only [List.getD, List.getElem?_append_left (by omega : i < (kept s a).length)]
  rcases Nat.le_total a b with h | h
  · exact key a b h ha
  · exact (key b a h hb).symm

/-- HashToPoint is a function. -/
theorem h2p_unique {s : Nat → Nat} {n : Nat} {c c' : Nat → Int} (h : HashToPoint s n c) (h' : HashToPoint s n c') : ∀ i, i < n → c i = c' i := by
  obtain ⟨a, ha, h⟩ := h
  obtain ⟨b, hb, h'⟩ := h'
  intro i hi
  rw [h i hi, h' i hi, kept_agree s n a b i ha hb hi]

/-- One term. -/
theorem cen_sq (t g : Nat) : ((37748736 : Nat) : Int) - cen t g = centred (t + g) * centred (t + g) := by
  unfold cen centred
  have e : (((t + g + 6144) % 12289 : Nat) : Int) = ((t : Int) + g + 6144) % 12289 := by omega
  have b : (t + g + 6144) % 12289 < 12289 := Nat.mod_lt _ (by decide)
  rw [← e]
  generalize (t + g + 6144) % 12289 = v at b ⊢
  rw [Int.natCast_mul, Int.ofNat_sub (by omega)]
  grind

theorem centred_mq {a b : Int} (h : Mq a b) : centred a = centred b := by
  obtain ⟨z, rfl⟩ := h
  unfold centred; omega

theorem rsum_ss (f : Nat → Nat) (g : Nat → Int) (K : Nat) : ∀ n, (∀ i, i < n → ((K : Nat) : Int) - f i = g i) → ((n * K : Nat) : Int) - (rsum f n : Nat) = ss n g
  | 0, _ => by simp [rsum, ss]
  | n + 1, h => by
    have := rsum_ss f g K n fun i hi => h i (by omega)
    have := h n (by omega)
    unfold rsum ss
    rw [Nat.succ_mul]; omega

theorem ss_nonneg (g : Nat → Int) (h : ∀ i, 0 ≤ g i) : ∀ n, 0 ≤ ss n g
  | 0 => Int.le_refl 0
  | n + 1 => by have := ss_nonneg g h n; have := h n; unfold ss; omega

theorem sq_nonneg (x : Int) : 0 ≤ x * x := by
  rcases Int.le_total 0 x with h | h
  · exact Int.mul_nonneg h h
  · have := Int.mul_nonneg_of_nonpos_of_nonpos h h; exact this

/-- The squared norm of s1, as the sampler gives it. -/
theorem s1_sum (n : Nat) (t g : Nat → Nat) (c h s2 : Nat → Int) (ht : ∀ i, i < n → Mq (t i) (c i)) (hg : ∀ i, i < n → Mq (g i) (- negc n s2 h i)) :
    ((n * 37748736 - rsum (fun i => cen (t i) (g i)) n : Nat) : Int) = ss n fun i => s1 n c h s2 i * s1 n c h s2 i := by
  have e := rsum_ss (fun i => cen (t i) (g i)) (fun i => s1 n c h s2 i * s1 n c h s2 i) 37748736 n fun i hi => by
    rw [cen_sq]
    have : centred ((t i : Int) + g i) = s1 n c h s2 i := by
      unfold s1; apply centred_mq
      obtain ⟨a, ha⟩ := ht i hi
      obtain ⟨b, hb⟩ := hg i hi
      exact ⟨a + b, by rw [ha, hb]; omega⟩
    rw [this]
  have := rsum_le _ 37748736 (fun i => cen_le (t i) (g i)) n
  rw [← e]; omega

/-- The squared norm of s2. -/
theorem s2_sum (n x : Nat) (cd : Nat → UInt8) (sp : Nat) (h : x + rsum (yy cd sp) n = n * 2^22) : (x : Int) = ss n fun i => s2 cd sp i * s2 cd sp i := by
  have e := rsum_ss (yy cd sp) (fun i => s2 cd sp i * s2 cd sp i) (2^22) n fun i _ => by
    unfold yy s2
    have b : sF cd sp i < 2^12 := Nat.mod_lt _ (by decide)
    generalize sF cd sp i = v at b ⊢
    rw [Int.natCast_mul, Int.ofNat_sub (by omega)]
    grind
  rw [← e]; omega

/-- The word: the comparisons of the bytecode are the one of the specification. -/
theorem ansW_eq (B x y s : Nat) (n : Nat) (c h s2 : Nat → Int) (hx : (x : Int) = ss n fun i => s2 i * s2 i)
    (hy : (y : Int) = ss n fun i => s1 n c h s2 i * s1 n c h s2 i) [Decidable (norm2 n c h s2 ≤ B)] :
    ansW B x y s = if norm2 n c h s2 ≤ B then s else FAILW := by
  unfold ansW
  have e : norm2 n c h s2 = ((x + y : Nat) : Int) := by unfold norm2; rw [← hx, ← hy]; omega
  by_cases h' : x + y ≤ B
  · rw [ite_eq_left ⟨by omega, h'⟩, ite_eq_left (by rw [e]; omega)]
  · rw [ite_eq_right (by omega), ite_eq_right (by rw [e]; omega)]

end Falcon4x
