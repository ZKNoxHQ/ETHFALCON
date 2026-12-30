/- SPDX-License-Identifier: MIT
   Words of eight 32-bit lanes: `P n l` is the number whose lane j is l j. -/
set_option autoImplicit false

namespace Falcon4x

/-- l 0 + l 1 * 2^32 + ..., n lanes. -/
def P : Nat → (Nat → Nat) → Nat
  | 0, _ => 0
  | n + 1, l => l 0 + 2^32 * P n fun j => l (j + 1)

/-- Lane j of a word. -/
def dg (v j : Nat) : Nat := v / 2^(32 * j) % 2^32

theorem P_congr : ∀ (n : Nat) (l m : Nat → Nat), (∀ j, j < n → l j = m j) → P n l = P n m
  | 0, _, _, _ => rfl
  | n + 1, l, m, h => by
    simp only [P]
    rw [h 0 (by omega), P_congr n _ (fun j => m (j + 1)) (fun j hj => h _ (by omega))]

theorem P_lt : ∀ (n : Nat) (l : Nat → Nat), (∀ j, j < n → l j < 2^32) → P n l < 2^(32 * n)
  | 0, _, _ => by simp [P]
  | n + 1, l, h => by
    have h1 := P_lt n (fun j => l (j + 1)) (fun j hj => h _ (by omega))
    have h0 := h 0 (by omega)
    simp only [P]
    rw [show 32 * (n + 1) = 32 + 32 * n by omega, Nat.pow_add]
    have : 2^32 * (P n (fun j => l (j + 1)) + 1) ≤ 2^32 * 2^(32 * n) := Nat.mul_le_mul_left _ h1
    omega

theorem dg_succ (v j : Nat) : dg v (j + 1) = dg (v / 2^32) j := by
  unfold dg; rw [Nat.div_div_eq_div_mul, ← Nat.pow_add, show 32 + 32 * j = 32 * (j + 1) by omega]

theorem dg_lt (v j : Nat) : dg v j < 2^32 := Nat.mod_lt _ (by decide)

theorem dg_P : ∀ (n : Nat) (l : Nat → Nat), (∀ j, j < n → l j < 2^32) → ∀ j, j < n → dg (P n l) j = l j
  | 0, _, _, _, h => by omega
  | n + 1, l, h, 0, _ => by
    have h0 := h 0 (by omega)
    unfold dg P; rw [show 32 * 0 = 0 by rfl, Nat.pow_zero, Nat.div_one, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt h0]
  | n + 1, l, h, j + 1, hj => by
    have h0 := h 0 (by omega)
    rw [dg_succ]
    simp only [P]
    rw [Nat.add_mul_div_left _ _ (by decide), Nat.div_eq_of_lt h0, Nat.zero_add]
    exact dg_P n (fun j => l (j + 1)) (fun j hj => h _ (by omega)) j (by omega)

theorem P_dg : ∀ (n v : Nat), v < 2^(32 * n) → P n (dg v) = v
  | 0, v, h => by simp at h; subst h; rfl
  | n + 1, v, h => by
    simp only [P]
    have e : (fun j => dg v (j + 1)) = dg (v / 2^32) := by funext j; exact dg_succ v j
    rw [e, P_dg n (v / 2^32) (by
      apply Nat.div_lt_of_lt_mul; rw [← Nat.pow_add, show 32 + 32 * n = 32 * (n + 1) by omega]; exact h)]
    show v / 2^(32 * 0) % 2^32 + _ = v
    rw [Nat.mul_zero, Nat.pow_zero, Nat.div_one]
    exact Nat.mod_add_div v _

theorem P_add : ∀ (n : Nat) (l m : Nat → Nat), P n l + P n m = P n fun j => l j + m j
  | 0, _, _ => rfl
  | n + 1, l, m => by simp only [P]; rw [← P_add n]; omega

theorem P_mul (c : Nat) : ∀ (n : Nat) (l : Nat → Nat), c * P n l = P n fun j => c * l j
  | 0, _ => rfl
  | n + 1, l => by simp only [P]; rw [← P_mul c n, Nat.mul_add, Nat.mul_left_comm]

theorem and_split (a b c d : Nat) (ha : a < 2^32) (hc : c < 2^32) :
    (a + 2^32 * b) &&& (c + 2^32 * d) = (a &&& c) + 2^32 * (b &&& d) := by
  have hac : a &&& c < 2^32 := Nat.and_lt_two_pow _ hc
  apply Nat.eq_of_testBit_eq
  intro i
  rw [Nat.testBit_and, Nat.add_comm a, Nat.add_comm c, Nat.add_comm (a &&& c), Nat.testBit_two_pow_mul_add _ ha,
    Nat.testBit_two_pow_mul_add _ hc, Nat.testBit_two_pow_mul_add _ hac]
  split <;> rw [Nat.testBit_and]

theorem P_and : ∀ (n : Nat) (l m : Nat → Nat), (∀ j, j < n → l j < 2^32) → (∀ j, j < n → m j < 2^32) →
    P n l &&& P n m = P n fun j => l j &&& m j
  | 0, _, _, _, _ => Nat.zero_and _
  | n + 1, l, m, h, g => by
    simp only [P]
    rw [and_split _ _ _ _ (h 0 (by omega)) (g 0 (by omega)), P_and n _ _ (fun j hj => h _ (by omega)) (fun j hj => g _ (by omega))]

theorem P_mask16 (n : Nat) (l : Nat → Nat) (h : ∀ j, j < n → l j < 2^32) :
    P n l &&& (P n fun _ => 0xffff) = P n fun j => l j % 2^16 := by
  rw [P_and n l _ h (fun _ _ => by decide)]
  apply P_congr
  intro j _
  exact Nat.and_two_pow_sub_one_eq_mod _ 16

theorem P_shr18 : ∀ (n : Nat) (l : Nat → Nat), (∀ j, j < n → l j < 2^32) →
    P n l / 2^18 &&& (P n fun _ => 0x1f) = P n fun j => l j / 2^18 % 32
  | 0, _, _ => by simp [P]
  | n + 1, l, h => by
    simp only [P]
    have h0 := h 0 (by omega)
    have ih := P_shr18 n (fun j => l (j + 1)) (fun j hj => h _ (by omega))
    generalize P n (fun j => l (j + 1)) = X at *
    have e : (l 0 + 2^32 * X) / 2^18 = (l 0 / 2^18 + 2^14 * (X % 2^18)) + 2^32 * (X / 2^18) := by omega
    rw [e, and_split _ _ _ _ (by omega) (by decide), ih]
    congr 1
    rw [show (0x1f : Nat) = 2^5 - 1 by decide, Nat.and_two_pow_sub_one_eq_mod]
    omega

theorem P_shr16 (n : Nat) (l : Nat → Nat) (h : ∀ j, j < n → l j % 2^16 = 0) :
    P n l / 2^16 = P n fun j => l j / 2^16 := by
  have e : P n l = 2^16 * P n fun j => l j / 2^16 := by
    rw [P_mul]; apply P_congr; intro j hj; have := h j hj; omega
  rw [e, Nat.mul_div_cancel_left _ (by decide)]

/-- The product: lane k of the 16 lanes. -/
def T (a b : Nat → Nat) (k : Nat) : Nat :=
  (List.range 8).foldl (fun s u => s + if u ≤ k ∧ k - u < 8 then a u * b (k - u) else 0) 0

theorem P_prod (a b : Nat → Nat) : P 8 a * P 8 b = P 8 (T a b) + 2^256 * P 8 fun k => T a b (k + 8) := by
  simp [P, T, List.range, List.range.loop]
  grind

theorem T_le (a b : Nat → Nat) (A B k : Nat) (ha : ∀ j, j < 8 → a j ≤ A) (hb : ∀ j, j < 8 → b j ≤ B) : T a b k ≤ 8 * (A * B) := by
  have t : ∀ u, u < 8 → (if u ≤ k ∧ k - u < 8 then a u * b (k - u) else 0) ≤ A * B := by
    intro u hu; split
    · rename_i h; exact Nat.mul_le_mul (ha u hu) (hb _ h.2)
    · exact Nat.zero_le _
  have t0 := t 0 (by decide); have t1 := t 1 (by decide); have t2 := t 2 (by decide); have t3 := t 3 (by decide)
  have t4 := t 4 (by decide); have t5 := t 5 (by decide); have t6 := t 6 (by decide); have t7 := t 7 (by decide)
  simp only [T, List.range, List.range.loop, List.foldl]
  omega

theorem T_tilt (a b : Nat → Nat) (A B : Nat) (ha : ∀ j, j < 8 → a j ≤ A) (hb : ∀ j, j < 8 → b j ≤ B) :
    ∀ k, k < 8 → T a b k ≤ A * B + A * B * k ∧ T a b (k + 8) ≤ A * B * (7 - k) := by
  have t : ∀ u v, u < 8 → v < 8 → a u * b v ≤ A * B := fun u v hu hv => Nat.mul_le_mul (ha u hu) (hb v hv)
  intro k hk
  have t' : ∀ u v, u < 8 → (if u ≤ v ∧ v - u < 8 then a u * b (v - u) else 0) ≤ if u ≤ v ∧ v - u < 8 then A * B else 0 := by
    intro u v hu
    split
    · rename_i h; exact t u _ hu h.2
    · exact Nat.le_refl _
  generalize A * B = C at *
  have q : ∀ v, T a b v ≤ T (fun _ => 1) (fun _ => C) v := by
    intro v
    have t0 := t' 0 v (by decide); have t1 := t' 1 v (by decide); have t2 := t' 2 v (by decide); have t3 := t' 3 v (by decide)
    have t4 := t' 4 v (by decide); have t5 := t' 5 v (by decide); have t6 := t' 6 v (by decide); have t7 := t' 7 v (by decide)
    simp only [T, List.range, List.range.loop, List.foldl, Nat.one_mul]
    omega
  have q1 := q k
  have q2 := q (k + 8)
  clear q t' t
  rcases (by omega : k = 0 ∨ k = 1 ∨ k = 2 ∨ k = 3 ∨ k = 4 ∨ k = 5 ∨ k = 6 ∨ k = 7) with h | h | h | h | h | h | h | h <;> subst h <;>
    constructor <;> simp [T, List.range, List.range.loop] at q1 q2 ⊢ <;> omega

/-- The high half of a product from the residue modulo 2^256 - 1. -/
theorem mulhi (lo hi : Nat) (hl : lo < 2^256) (hh : hi < 2^256 - 1) :
    let mm := (lo + 2^256 * hi) % (2^256 - 1)
    (((mm + (2^256 - lo % 2^256)) % 2^256) + (2^256 - (if mm < lo then 1 else 0) % 2^256)) % 2^256 = hi := by
  intro mm
  have e : mm = (lo + hi) % (2^256 - 1) := by
    show (lo + 2^256 * hi) % (2^256 - 1) = _
    rw [show lo + 2^256 * hi = (lo + hi) + (2^256 - 1) * hi by omega, Nat.add_mul_mod_self_left]
  split <;> omega

end Falcon4x
