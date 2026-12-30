/- SPDX-License-Identifier: MIT
   Words of sixteen 16-bit lanes in the sampler, as integers.

   `RI c w f`: the low c lanes of w, taken together, are the sum of the f j 2^(16 j) modulo 2^(16 c). It is kept by
   additions, subtractions and products by a constant, whatever is in the lanes above and with no bound on the f j. When
   each f j is in [0, 2^16), they are the lanes (`RI.ext`). -/
import Falcon4x.ChkS
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm

def SI : Nat → (Nat → Int) → Int
  | 0, _ => 0
  | c + 1, f => SI c f + f c * 2^(16 * c)

theorem SI_congr : ∀ (c : Nat) (f g : Nat → Int), (∀ j, j < c → f j = g j) → SI c f = SI c g
  | 0, _, _, _ => rfl
  | c + 1, f, g, h => by unfold SI; rw [SI_congr c f g fun j hj => h j (by omega), h c (by omega)]

theorem SI_add : ∀ (c : Nat) (f g : Nat → Int), SI c f + SI c g = SI c fun j => f j + g j
  | 0, _, _ => rfl
  | c + 1, f, g => by unfold SI; rw [← SI_add c f g, Int.add_mul]; omega

theorem SI_mul (k : Int) : ∀ (c : Nat) (f : Nat → Int), k * SI c f = SI c fun j => k * f j
  | 0, _ => Int.mul_zero k
  | c + 1, f => by unfold SI; rw [← SI_mul k c f, Int.mul_add, Int.mul_assoc]

theorem SI_range : ∀ (c : Nat) (f : Nat → Int), (∀ j, j < c → 0 ≤ f j ∧ f j < 2^16) → 0 ≤ SI c f ∧ SI c f < 2^(16 * c)
  | 0, _, _ => ⟨Int.le_refl 0, by show (0 : Int) < 1; decide⟩
  | c + 1, f, h => by
    obtain ⟨a, b⟩ := SI_range c f fun j hj => h j (by omega)
    obtain ⟨x, y⟩ := h c (by omega)
    unfold SI
    have e : (2 : Int)^(16 * (c + 1)) = 2^16 * 2^(16 * c) := by rw [← Int.pow_add]; congr 1; omega
    have p : (0 : Int) < 2^(16 * c) := Int.pow_pos (by decide)
    have m1 := Int.mul_nonneg x (Int.le_of_lt p)
    have m2 := Int.mul_le_mul_of_nonneg_right (show f c ≤ 2^16 - 1 by omega) (Int.le_of_lt p)
    rw [Int.sub_mul] at m2
    rw [e]
    omega

theorem SI_P16 : ∀ (c : Nat) (f : Nat → Nat), SI c (fun j => (f j : Int)) = (P16 c f : Nat) := by
  intro c
  have k : ∀ (n : Nat) (f : Nat → Nat), (P16 (n + 1) f : Nat) = P16 n f + f n * 2^(16 * n) := by
    intro n
    induction n with
    | zero => intro f; simp [P16]
    | succ n ih =>
      intro f
      show f 0 + 2^16 * P16 (n + 1) (fun j => f (j + 1)) = f 0 + 2^16 * P16 n (fun j => f (j + 1)) + _
      rw [ih, Nat.mul_add, show 2^(16 * (n + 1)) = 2^16 * 2^(16 * n) by rw [← Nat.pow_add]; congr 1; omega, Nat.mul_left_comm]
      omega
  induction c with
  | zero => intro f; rfl
  | succ c ih => intro f; rw [k]; unfold SI; rw [ih]; simp

def RI (c w : Nat) (f : Nat → Int) : Prop := ∃ k : Int, (w : Int) = SI c f + 2^(16 * c) * k

theorem top16 {c : Nat} (hc : c ≤ 16) : (2 : Int)^256 = 2^(16 * c) * 2^(256 - 16 * c) := by
  rw [← Int.pow_add]; congr 1; omega

theorem RI.congr {c w : Nat} {f g : Nat → Int} (h : RI c w f) (e : ∀ j, j < c → f j = g j) : RI c w g := by
  obtain ⟨k, h⟩ := h; exact ⟨k, by rw [← SI_congr c f g e]; exact h⟩

theorem RI.lanes (w : Nat) : ∀ c, RI c w fun j => d16 w j := by
  intro c
  refine ⟨(w / 2^(16 * c) : Nat), ?_⟩
  induction c with
  | zero => simp [SI]
  | succ c ih =>
    have e : w / 2^(16 * c) = d16 w c + 2^16 * (w / 2^(16 * (c + 1))) := by
      have e1 : 2^(16 * (c + 1)) = 2^(16 * c) * 2^16 := by rw [← Nat.pow_add]; congr 1
      rw [e1, ← Nat.div_div_eq_div_mul]
      unfold d16; omega
    have e2 : (2 : Int)^(16 * (c + 1)) = 2^(16 * c) * 2^16 := by rw [← Int.pow_add]; congr 1
    rw [e] at ih
    generalize w / 2^(16 * (c + 1)) = x at ih ⊢
    show _ = SI c (fun j => (d16 w j : Int)) + (d16 w c : Int) * 2^(16 * c) + _
    have a : ((2^16 * x : Nat) : Int) = 2^16 * (x : Int) := by omega
    rw [ih, e2, Int.natCast_add, a, Int.mul_add, Int.mul_comm (2^(16 * c)) (d16 w c : Int), Int.mul_assoc]
    omega

theorem RI.add {c a b : Nat} {f g : Nat → Int} (hc : c ≤ 16) (h : RI c a f) (h' : RI c b g) : RI c (wadd a b) fun j => f j + g j := by
  obtain ⟨k, h⟩ := h; obtain ⟨l, h'⟩ := h'
  refine ⟨k + l - 2^(256 - 16 * c) * (((a + b) / 2^256 : Nat) : Int), ?_⟩
  have e : ((wadd a b : Nat) : Int) = a + b - 2^256 * (((a + b) / 2^256 : Nat) : Int) := by
    show (((a + b) % 2^256 : Nat) : Int) = _; omega
  rw [e, h, h', ← SI_add, top16 hc, Int.mul_sub, Int.mul_add, Int.mul_assoc]; omega

theorem RI.sub {c a b : Nat} {f g : Nat → Int} (hc : c ≤ 16) (h : RI c a f) (h' : RI c b g) : RI c (wsub a b) fun j => f j - g j := by
  obtain ⟨k, h⟩ := h; obtain ⟨l, h'⟩ := h'
  have e : ∃ m : Int, ((wsub a b : Nat) : Int) = a - b + 2^256 * m := by
    refine ⟨1 + ((b / 2^256 : Nat) : Int) - (((a + (2^256 - b % 2^256)) / 2^256 : Nat) : Int), ?_⟩
    show (((a + (2^256 - b % 2^256)) % 2^256 : Nat) : Int) = _; omega
  obtain ⟨m, e⟩ := e
  refine ⟨k - l + 2^(256 - 16 * c) * m, ?_⟩
  have s : SI c (fun j => f j - g j) = SI c f - SI c g := by
    have := SI_add c f fun j => (-1) * g j
    rw [← SI_mul] at this
    rw [SI_congr c (fun j => f j - g j) (fun j => f j + (-1) * g j) (fun j _ => by omega), ← this]; omega
  rw [e, h, h', s, top16 hc, Int.mul_add, Int.mul_sub, Int.mul_assoc]; omega

theorem RI.mul {c a : Nat} (k : Nat) {f : Nat → Int} (hc : c ≤ 16) (h : RI c a f) : RI c (wmul a k) fun j => (k : Int) * f j := by
  obtain ⟨l, h⟩ := h
  refine ⟨k * l - 2^(256 - 16 * c) * (((a * k) / 2^256 : Nat) : Int), ?_⟩
  have e : ((wmul a k : Nat) : Int) = a * k - 2^256 * (((a * k) / 2^256 : Nat) : Int) := by
    show (((a * k) % 2^256 : Nat) : Int) = _
    rw [← Int.natCast_mul]; omega
  rw [e, h, ← SI_mul, top16 hc, Int.mul_sub, Int.mul_assoc, Int.add_mul, Int.mul_comm (SI c f), Int.mul_left_comm (2^(16 * c)) (k : Int),
    Int.mul_comm _ (k : Int)]
  omega

theorem d16_mod (w c j : Nat) (hj : j < c) : d16 (w % 2^(16 * c)) j = d16 w j := by
  unfold d16
  apply Nat.eq_of_testBit_eq
  intro i
  simp only [Nat.testBit_mod_two_pow, Nat.testBit_div_two_pow]
  by_cases h : i < 16
  · rw [show decide (i + 16 * j < 16 * c) = true by simp; omega]; simp
  · simp [h]

theorem RI.ext {c w : Nat} {f : Nat → Int} (h : RI c w f) (b : ∀ j, j < c → 0 ≤ f j ∧ f j < 2^16) (j : Nat) (hj : j < c) :
    (d16 w j : Int) = f j := by
  obtain ⟨k, h⟩ := h
  obtain ⟨a1, a2⟩ := SI_range c f b
  have e : (w : Int) % 2^(16 * c) = SI c f := by
    rw [h, Int.add_mul_emod_self_left, Int.emod_eq_of_lt a1 a2]
  have e2 : SI c f = (P16 c fun j => (f j).toNat : Nat) := by
    rw [← SI_P16]; exact SI_congr _ _ _ fun j hj => by have := (b j hj).1; omega
  have e3 : w % 2^(16 * c) = P16 c fun j => (f j).toNat := by
    have : (((w % 2^(16 * c) : Nat)) : Int) = (P16 c fun j => (f j).toNat : Nat) := by rw [← e2, ← e]; simp
    omega
  rw [← d16_mod w c j hj, e3, d16_P c _ (fun j hj => by have := b j hj; omega) j hj]
  have := (b j hj).1; omega

/-- The same digit in the 16 lanes. -/
def R16 (m : Nat) : Nat := P16 16 fun _ => m

theorem d16_R {m : Nat} (h : m < 2^16) {j : Nat} (hj : j < 16) : d16 (R16 m) j = m := d16_P 16 _ (fun _ _ => h) j hj

theorem RI.r16 {c m : Nat} (hm : m < 2^16) (hc : c ≤ 16) : RI c (R16 m) fun _ => (m : Int) :=
  (RI.lanes (R16 m) c).congr fun j hj => by rw [d16_R hm (by omega)]

theorem d16_shr (v s m j : Nat) (hs : s ≤ 16) (hm : m < 2^(16 - s)) (hj : j < 16) :
    d16 (wand (wshr s v) (R16 m)) j = (d16 v j / 2^s) &&& m := by
  have hm' : m < 2^16 := Nat.lt_of_lt_of_le hm (Nat.pow_le_pow_right (by decide) (by omega))
  rw [show wshr s v = v / 2^s from ite_eq_left (by omega)]
  show d16 ((v / 2^s) &&& R16 m) j = _
  rw [d16_and, d16_R hm' hj]
  apply Nat.eq_of_testBit_eq
  intro i
  unfold d16
  simp only [Nat.testBit_and, Nat.testBit_mod_two_pow, Nat.testBit_div_two_pow]
  by_cases h : i < 16 - s
  · rw [show decide (i < 16) = true by simp; omega, show decide (i + s < 16) = true by simp; omega, show i + 16 * j + s = i + s + 16 * j by omega]
  · rw [Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hm (Nat.pow_le_pow_right (by decide) (by omega)))]; simp

theorem lt_test (x K : Nat) (hx : x < 2^16) (hK : K < 2^15) : (((0x7fff &&& x) + K) &&& x) / 2^15 = if 2^16 ≤ x + K then 1 else 0 := by
  have e1 : 0x7fff &&& x = x % 2^15 := by rw [Nat.and_comm]; exact Nat.and_two_pow_sub_one_eq_mod x 15
  rw [e1, Nat.and_div_two_pow]
  have a : (x % 2^15 + K) / 2^15 < 2 := by omega
  have b : x / 2^15 < 2 := by omega
  have k :  ∀ p, p < 2 → ∀ q, q < 2 → p &&& q = if p = 1 ∧ q = 1 then 1 else 0 := by decide
  rw [k _ a _ b]
  split <;> split <;> omega

/-- The top bit of a lane says if the lane is at least 2^16 - K. -/
theorem ge_lane (w K j : Nat) (hw : w < 2^256) (hK : K < 2^15) (hj : j < 16) :
    d16 (wand (wadd (wand w (R16 0x7fff)) (R16 K)) w) j / 2^15 = if 2^16 ≤ d16 w j + K then 1 else 0 := by
  have hl := d16_lt w
  have e : wadd (wand w (R16 0x7fff)) (R16 K) = P16 16 fun j => (0x7fff &&& d16 w j) + K := by
    have e1 : wand w (R16 0x7fff) = P16 16 fun j => 0x7fff &&& d16 w j := by
      have hx : wand w (R16 0x7fff) < 2^256 := Nat.lt_of_le_of_lt Nat.and_le_left hw
      rw [← P_d16 16 _ hx]
      refine P16_congr _ _ _ fun j hj => ?_
      show d16 (w &&& R16 0x7fff) j = _
      rw [d16_and, d16_R (by decide) hj, Nat.and_comm]
    rw [e1]
    show (_ + _) % 2^256 = _
    unfold R16
    rw [P16_add, Nat.mod_eq_of_lt (P16_lt 16 _ fun j _ => ?_)]
    have : 0x7fff &&& d16 w j ≤ 0x7fff := Nat.and_le_left
    omega
  rw [e]
  show d16 (_ &&& w) j / _ = _
  rw [d16_and, d16_P 16 _ (fun j _ => by have : 0x7fff &&& d16 w j ≤ 0x7fff := Nat.and_le_left; omega) j hj]
  exact lt_test _ K (hl j) hK

end Falcon4x
