/- SPDX-License-Identifier: MIT
   Product in Z_q[X] / (X^n + 1), n = 8 M, from the products modulo X^8 - z for M roots z of X^M + 1.

   Sums are over integers; congruences are modulo q = 12289. The two transforms are not used as such: the only fact on the
   roots is the table of the sums of their powers. -/
import Falcon4x.LinS
set_option autoImplicit false

namespace Falcon4x

theorem Mq.rfl' (a : Int) : Mq a a := ⟨0, by omega⟩
theorem Mq.of_eq {a b : Int} (h : a = b) : Mq a b := h ▸ Mq.rfl' a
theorem Mq.symm {a b : Int} : Mq a b → Mq b a := fun ⟨z, h⟩ => ⟨-z, by omega⟩
theorem Mq.trans {a b c : Int} : Mq a b → Mq b c → Mq a c := fun ⟨z, h⟩ ⟨y, g⟩ => ⟨z + y, by omega⟩
theorem Mq.add {a b c d : Int} : Mq a b → Mq c d → Mq (a + c) (b + d) := fun ⟨z, h⟩ ⟨y, g⟩ => ⟨z + y, by omega⟩
theorem Mq.mul {a b c d : Int} : Mq a b → Mq c d → Mq (a * c) (b * d) := fun ⟨z, h⟩ ⟨y, g⟩ => ⟨b * y + z * d + 12289 * (z * y), by rw [h, g]; grind⟩
theorem Mq.neg {a b : Int} : Mq a b → Mq (-a) (-b) := fun ⟨z, h⟩ => ⟨-z, by omega⟩
theorem Mq.mod (a : Nat) : Mq (a % 12289 : Nat) a := ⟨-(a / 12289 : Nat), by omega⟩

/-- f 0 + ... + f (n - 1). -/
def ss : Nat → (Nat → Int) → Int
  | 0, _ => 0
  | n + 1, f => ss n f + f n

theorem ss_eq {n : Nat} {f g : Nat → Int} (h : ∀ i, i < n → f i = g i) : ss n f = ss n g := by
  induction n with
  | zero => rfl
  | succ n ih => simp only [ss]; rw [ih fun i hi => h i (by omega), h n (by omega)]

theorem ss_mq {n : Nat} {f g : Nat → Int} (h : ∀ i, i < n → Mq (f i) (g i)) : Mq (ss n f) (ss n g) := by
  induction n with
  | zero => exact Mq.rfl' _
  | succ n ih => exact (ih fun i hi => h i (by omega)).add (h n (by omega))

theorem ss_add (n : Nat) (f g : Nat → Int) : ss n (fun i => f i + g i) = ss n f + ss n g := by
  induction n with
  | zero => rfl
  | succ n ih => simp only [ss]; rw [ih]; omega

theorem ss_mul (n : Nat) (c : Int) (f : Nat → Int) : c * ss n f = ss n fun i => c * f i := by
  induction n with
  | zero => exact Int.mul_zero c
  | succ n ih => simp only [ss]; rw [Int.mul_add, ih]

theorem ss_mul' (n : Nat) (c : Int) (f : Nat → Int) : ss n f * c = ss n fun i => f i * c := by
  rw [Int.mul_comm, ss_mul]; exact ss_eq fun i _ => Int.mul_comm _ _

theorem ss_zero (n : Nat) : ss n (fun _ => 0) = 0 := by
  induction n with
  | zero => rfl
  | succ n ih => simp only [ss, ih]; rfl

theorem ss_comm (n m : Nat) (f : Nat → Nat → Int) : (ss n fun i => ss m fun j => f i j) = ss m fun j => ss n fun i => f i j := by
  induction n with
  | zero => simp only [ss]; rw [ss_zero]
  | succ n ih => simp only [ss]; rw [ih, ss_add]

theorem ss_one (n k : Nat) (hk : k < n) (f : Nat → Int) (h : ∀ i, i < n → i ≠ k → f i = 0) : ss n f = f k := by
  induction n with
  | zero => omega
  | succ n ih =>
    simp only [ss]
    by_cases e : k = n
    · subst e
      rw [ss_eq (g := fun _ => 0) fun i hi => h i (by omega) (by omega), ss_zero]; omega
    · rw [ih (by omega) fun i hi hne => h i (by omega) hne, h n (by omega) (by omega)]; omega

theorem ss_8 (M : Nat) (f : Nat → Int) : ss (8 * M) f = ss 8 fun a => ss M fun k => f (8 * k + a) := by
  induction M with
  | zero => rfl
  | succ M ih =>
    have : ss (8 * (M + 1)) f = ss (8 * M) f + ss 8 fun a => f (8 * M + a) := by
      show ss (8 * M + 8) f = _
      simp only [ss, Nat.add_zero, show 8 * M + 1 + 1 + 1 + 1 + 1 + 1 + 1 = 8 * M + 7 by omega, show 8 * M + 1 + 1 + 1 + 1 + 1 + 1 = 8 * M + 6 by omega,
        show 8 * M + 1 + 1 + 1 + 1 + 1 = 8 * M + 5 by omega, show 8 * M + 1 + 1 + 1 + 1 = 8 * M + 4 by omega, show 8 * M + 1 + 1 + 1 = 8 * M + 3 by omega,
        show 8 * M + 1 + 1 = 8 * M + 2 by omega]
      omega
    rw [this, ih, ← ss_add]; rfl

/-- Coefficient i of s h in Z[X] / (X^n + 1). -/
def negc (n : Nat) (s h : Nat → Int) (i : Nat) : Int :=
  ss n fun p => s p * if p ≤ i then h (i - p) else - h (n + i - p)

/-- Coefficient j of a k in Z[X] / (X^8 - z). -/
def mulz (z : Int) (a k : Nat → Int) (j : Nat) : Int :=
  ss 8 fun u => a u * if u ≤ j then k (j - u) else z * k (j + 8 - u)

theorem ring_main (M : Nat) (g : Int) (z : Nat → Int) (s h : Nat → Int)
    (hE : ∀ t, t < 3 * M → Mq (ss M fun w => g * z w ^ t) (if t % M = 0 then if t / M % 2 = 1 then -1 else 1 else 0))
    (u j : Nat) (hu : u < M) (hj : j < 8) :
    Mq (ss M fun w => g * z w ^ (M - u) * mulz (z w) (fun a => ss M fun k => z w ^ k * s (8 * k + a)) (fun v => ss M fun l => z w ^ l * h (8 * l + v)) j)
      (- negc (8 * M) s h (8 * u + j)) := by
  -- the sum over w goes inside
  have e1 : (ss M fun w => g * z w ^ (M - u) * mulz (z w) (fun a => ss M fun k => z w ^ k * s (8 * k + a)) (fun v => ss M fun l => z w ^ l * h (8 * l + v)) j) =
      ss 8 fun a => ss M fun k => ss M fun l => (s (8 * k + a) * h (8 * l + if a ≤ j then j - a else j + 8 - a)) *
        ss M fun w => g * z w ^ (M - u + (if a ≤ j then 0 else 1) + k + l) := by
    have r : ∀ w, g * z w ^ (M - u) * mulz (z w) (fun a => ss M fun k => z w ^ k * s (8 * k + a)) (fun v => ss M fun l => z w ^ l * h (8 * l + v)) j =
        ss 8 fun a => ss M fun k => ss M fun l => (s (8 * k + a) * h (8 * l + if a ≤ j then j - a else j + 8 - a)) *
          (g * z w ^ (M - u + (if a ≤ j then 0 else 1) + k + l)) := by
      intro w
      unfold mulz
      rw [ss_mul]
      apply ss_eq; intro a _
      have q : (if a ≤ j then ss M (fun l => z w ^ l * h (8 * l + (j - a))) else z w * ss M fun l => z w ^ l * h (8 * l + (j + 8 - a))) =
          ss M fun l => z w ^ ((if a ≤ j then 0 else 1) + l) * h (8 * l + if a ≤ j then j - a else j + 8 - a) := by
        split
        · apply ss_eq; intro l _; rw [Nat.zero_add]
        · rw [ss_mul]; apply ss_eq; intro l _; rw [Int.pow_add]; grind
      rw [q, ss_mul', ss_mul]
      apply ss_eq; intro k _
      rw [ss_mul, ss_mul]
      apply ss_eq; intro l _
      rw [show M - u + (if a ≤ j then 0 else 1) + k + l = (M - u) + (k + ((if a ≤ j then 0 else 1) + l)) by omega,
        Int.pow_add _ (M - u), Int.pow_add _ k]
      grind
    rw [ss_eq fun w _ => r w, ss_comm]
    apply ss_eq; intro a _
    rw [ss_comm]
    apply ss_eq; intro k _
    rw [ss_comm]
    apply ss_eq; intro l _
    rw [ss_mul]
  rw [e1]
  unfold negc
  rw [ss_8, show ∀ x : Int, -x = -1 * x by intro x; omega, ss_mul]
  apply ss_mq; intro a ha
  rw [ss_mul]
  apply ss_mq; intro k hk
  -- one value of l is left
  let b := if a ≤ j then 0 else 1
  have hb : b ≤ 1 := by show (if a ≤ j then 0 else 1) ≤ 1; split <;> omega
  let v := if a ≤ j then j - a else j + 8 - a
  let l0 := if k + b ≤ u then u - k - b else M + u - k - b
  have t : Mq (ss M fun l => (s (8 * k + a) * h (8 * l + v)) * ss M fun w => g * z w ^ (M - u + b + k + l))
      (ss M fun l => (s (8 * k + a) * h (8 * l + v)) * if l = l0 then (if k + b ≤ u then -1 else 1) else 0) := by
    apply ss_mq; intro l hl
    refine (Mq.rfl' _).mul (((hE _ (by omega)).trans (Mq.of_eq ?_)))
    by_cases c : k + b ≤ u
    · by_cases d : l = l0
      · have : M - u + b + k + l = M := by simp only [l0, if_pos c] at d; omega
        rw [this, Nat.mod_self, if_pos rfl, if_pos d, if_pos c, Nat.div_self (by omega)]; rfl
      · rw [if_neg d, if_neg]
        intro e
        simp only [l0, if_pos c] at d
        obtain ⟨y, hy⟩ := Nat.dvd_of_mod_eq_zero e
        have : y = 1 := by
          rcases (by omega : y = 0 ∨ y = 1 ∨ 2 ≤ y) with h | h | h
          · subst h; omega
          · exact h
          · have := Nat.mul_le_mul_left M h; omega
        subst this; omega
    · by_cases d : l = l0
      · have : M - u + b + k + l = M * 2 := by simp only [l0, if_neg c] at d; omega
        rw [this, Nat.mul_mod_right, if_pos rfl, if_pos d, if_neg c, Nat.mul_div_cancel_left _ (by omega)]; rfl
      · rw [if_neg d, if_neg]
        intro e
        simp only [l0, if_neg c] at d
        obtain ⟨y, hy⟩ := Nat.dvd_of_mod_eq_zero e
        have : y = 2 := by
          rcases (by omega : y = 0 ∨ y = 1 ∨ y = 2 ∨ 3 ≤ y) with h | h | h | h
          · subst h; omega
          · subst h; omega
          · exact h
          · have := Nat.mul_le_mul_left M h; omega
        subst this; omega
  refine t.trans (Mq.of_eq ?_)
  have hbv : (a ≤ j ∧ b = 0 ∧ v = j - a) ∨ (¬ a ≤ j ∧ b = 1 ∧ v = j + 8 - a) := by
    by_cases d : a ≤ j
    · exact Or.inl ⟨d, if_pos d, if_pos d⟩
    · exact Or.inr ⟨d, if_neg d, if_neg d⟩
  have l0M : l0 < M := by show (if k + b ≤ u then _ else _) < M; split <;> omega
  rw [ss_one M l0 l0M _ (fun i _ hne => by rw [if_neg hne, Int.mul_zero]), if_pos rfl]
  by_cases c : k + b ≤ u
  · have hl0 : l0 = u - k - b := if_pos c
    clear_value l0 b v
    have p : 8 * k + a ≤ 8 * u + j := by omega
    rw [if_pos c, if_pos p]
    have : 8 * l0 + v = 8 * u + j - (8 * k + a) := by omega
    rw [this]; grind
  · have hl0 : l0 = M + u - k - b := if_neg c
    clear_value l0 b v
    have p : ¬ 8 * k + a ≤ 8 * u + j := by omega
    rw [if_neg c, if_neg p]
    have : 8 * l0 + v = 8 * M + (8 * u + j) - (8 * k + a) := by omega
    rw [this]; grind

end Falcon4x
