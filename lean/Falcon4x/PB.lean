/- SPDX-License-Identifier: MIT
   Words of sixteen 16-bit fields. -/
import Falcon4x.Lanes
set_option autoImplicit false

namespace Falcon4x

def P16 : Nat → (Nat → Nat) → Nat
  | 0, _ => 0
  | n + 1, l => l 0 + 2^16 * P16 n fun j => l (j + 1)

/-- Field j. -/
def d16 (v j : Nat) : Nat := v / 2^(16 * j) % 2^16

theorem d16_lt (v j : Nat) : d16 v j < 2^16 := Nat.mod_lt _ (by decide)

theorem P16_congr : ∀ (n : Nat) (l m : Nat → Nat), (∀ j, j < n → l j = m j) → P16 n l = P16 n m
  | 0, _, _, _ => rfl
  | n + 1, l, m, h => by
    simp only [P16]
    rw [h 0 (by omega), P16_congr n _ (fun j => m (j + 1)) (fun j hj => h _ (by omega))]

theorem P16_lt : ∀ (n : Nat) (l : Nat → Nat), (∀ j, j < n → l j < 2^16) → P16 n l < 2^(16 * n)
  | 0, _, _ => by simp [P16]
  | n + 1, l, h => by
    have h1 := P16_lt n (fun j => l (j + 1)) (fun j hj => h _ (by omega))
    have h0 := h 0 (by omega)
    simp only [P16]
    rw [show 16 * (n + 1) = 16 + 16 * n by omega, Nat.pow_add]
    have : 2^16 * (P16 n (fun j => l (j + 1)) + 1) ≤ 2^16 * 2^(16 * n) := Nat.mul_le_mul_left _ h1
    omega

theorem d16_succ (v j : Nat) : d16 v (j + 1) = d16 (v / 2^16) j := by
  unfold d16; rw [Nat.div_div_eq_div_mul, ← Nat.pow_add, show 16 + 16 * j = 16 * (j + 1) by omega]

theorem d16_P : ∀ (n : Nat) (l : Nat → Nat), (∀ j, j < n → l j < 2^16) → ∀ j, j < n → d16 (P16 n l) j = l j
  | 0, _, _, _, h => by omega
  | n + 1, l, h, 0, _ => by
    have h0 := h 0 (by omega)
    unfold d16 P16; rw [show 16 * 0 = 0 by rfl, Nat.pow_zero, Nat.div_one, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt h0]
  | n + 1, l, h, j + 1, hj => by
    have h0 := h 0 (by omega)
    rw [d16_succ]
    simp only [P16]
    rw [Nat.add_mul_div_left _ _ (by decide), Nat.div_eq_of_lt h0, Nat.zero_add]
    exact d16_P n (fun j => l (j + 1)) (fun j hj => h _ (by omega)) j (by omega)

theorem P_d16 : ∀ (n v : Nat), v < 2^(16 * n) → P16 n (d16 v) = v
  | 0, v, h => by simp at h; subst h; rfl
  | n + 1, v, h => by
    simp only [P16]
    have e : (fun j => d16 v (j + 1)) = d16 (v / 2^16) := by funext j; exact d16_succ v j
    rw [e, P_d16 n (v / 2^16) (by
      apply Nat.div_lt_of_lt_mul; rw [← Nat.pow_add, show 16 + 16 * n = 16 * (n + 1) by omega]; exact h)]
    show v / 2^(16 * 0) % 2^16 + _ = v
    rw [Nat.mul_zero, Nat.pow_zero, Nat.div_one]
    exact Nat.mod_add_div v _

theorem P16_add : ∀ (n : Nat) (l m : Nat → Nat), P16 n l + P16 n m = P16 n fun j => l j + m j
  | 0, _, _ => rfl
  | n + 1, l, m => by simp only [P16]; rw [← P16_add n]; omega

theorem d16_and (a b j : Nat) : d16 (a &&& b) j = d16 a j &&& d16 b j := by
  apply Nat.eq_of_testBit_eq; intro i
  simp only [d16, Nat.testBit_mod_two_pow, Nat.testBit_div_two_pow, Nat.testBit_and]
  cases decide (i < 16) <;> simp

theorem d16_or (a b j : Nat) : d16 (a ||| b) j = d16 a j ||| d16 b j := by
  apply Nat.eq_of_testBit_eq; intro i
  simp only [d16, Nat.testBit_mod_two_pow, Nat.testBit_div_two_pow, Nat.testBit_or]
  cases decide (i < 16) <;> simp

theorem zero_iff (v : Nat) (hv : v < 2^256) : v = 0 ↔ ∀ j, j < 16 → d16 v j = 0 := by
  constructor
  · rintro rfl j _; simp [d16]
  · intro h
    rw [← P_d16 16 v hv, P16_congr 16 _ (fun _ => 0) h]; decide

/-- 0x1000 in each field minus w. -/
theorem sub_1000 (w : Nat) (hw : w < 2^256) (h : ∀ j, j < 16 → d16 w j ≤ 4096) (j : Nat) (hj : j < 16) :
    d16 ((P16 16 (fun _ => 4096) + (2^256 - w % 2^256)) % 2^256) j = 4096 - d16 w j := by
  have e : P16 16 (fun j => 4096 - d16 w j) + w = P16 16 fun _ => 4096 := by
    conv => lhs; rw [← P_d16 16 w hw]
    rw [P16_add]
    apply P16_congr; intro j hj
    have := h j hj
    simp only [P_d16 16 w hw]; omega
  have l := P16_lt 16 (fun j => 4096 - d16 w j) (fun j _ => by omega)
  rw [← e]
  have : (P16 16 (fun j => 4096 - d16 w j) + w + (2^256 - w % 2^256)) % 2^256 = P16 16 (fun j => 4096 - d16 w j) := by
    generalize P16 16 (fun j => 4096 - d16 w j) = x at *; omega
  rw [this]
  exact d16_P 16 _ (fun j _ => by omega) j hj

theorem add_4fff (w : Nat) (hw : w < 2^256) (h : ∀ j, j < 16 → d16 w j < 2^14) (j : Nat) (hj : j < 16) :
    d16 ((P16 16 (fun _ => 0x4fff) + w) % 2^256) j = 0x4fff + d16 w j := by
  have e : P16 16 (fun _ => 0x4fff) + w = P16 16 fun j => 0x4fff + d16 w j := by
    conv => lhs; rw [← P_d16 16 w hw]
    rw [P16_add]
  have l : ∀ j, j < 16 → 0x4fff + d16 w j < 2^16 := fun j hj => by have := h j hj; omega
  rw [e, Nat.mod_eq_of_lt (P16_lt 16 _ l)]
  exact d16_P 16 _ l j hj

theorem and_8000 (x : Nat) (hx : x < 2^16) : 0x8000 &&& x = 0 ↔ x < 2^15 := by
  have e : x.testBit 15 = decide (2^15 ≤ x) := by
    rw [Nat.testBit_eq_decide_div_mod_eq]; apply decide_eq_decide.mpr; omega
  constructor
  · intro h
    have := congrArg (·.testBit 15) h
    simp only [Nat.testBit_and, e, Nat.zero_testBit, show (0x8000 : Nat).testBit 15 = true by decide, Bool.true_and, decide_eq_false_iff_not] at this
    omega
  · intro h
    apply Nat.eq_of_testBit_eq; intro i
    rw [Nat.testBit_and, show (0x8000 : Nat) = 2^15 by decide, Nat.testBit_two_pow, Nat.zero_testBit]
    by_cases hi : 15 = i
    · subst hi; rw [e]; simp; omega
    · simp [hi]

/-- Range check of a field of the key. -/
theorem key_bit (k : Nat) (hk : k < 2^14) : 0x8000 &&& (k ||| (0x4fff + k)) = 0 ↔ k ≤ 12288 := by
  have a := and_8000 (0x4fff + k) (by omega)
  have b : 0x8000 &&& k = 0 := (and_8000 k (by omega)).mpr (by omega)
  rw [Nat.and_or_distrib_left, b, Nat.zero_or, a]; omega

theorem s2_bit (y : Nat) (hy : y < 2^12) : 0x1000 &&& (4096 - y) = 0 ↔ y ≠ 0 := by
  constructor
  · rintro h rfl; exact absurd h (by decide)
  · intro h
    rw [show (0x1000 : Nat) = 2^12 by decide]
    apply Nat.eq_of_testBit_eq; intro i
    rw [Nat.testBit_and, Nat.testBit_two_pow, Nat.zero_testBit]
    by_cases hi : 12 = i
    · subst hi; rw [Nat.testBit_lt_two_pow (by omega)]; simp
    · simp [hi]

end Falcon4x
