/- SPDX-License-Identifier: MIT
   The moves of 16-bit fields to lanes of 32 bits in the kernels of ZKNOX_falcon1024_verity: `s14`, two products, for fields below 2^14,
   and `s16`, three moves, for any fields; and the word y = (x + H) mod q of the squared norm of s2. -/
import Falcon1024.NormS
import Falcon512.NrmS
set_option autoImplicit false

namespace Falcon1024v
open Falcon4x
open MLDSA.KS (wadd wmul wsub wshr wshl wand wor wmulmod)
open Falcon512 (ALL d16_P8)

/-- The word with l j in field j, for the fields j where m is true. -/
def Mk (m : Nat → Bool) (l : Nat → Nat) : Nat := P16 16 fun j => if m j then l j else 0

theorem mask16 (m : Nat → Bool) (x : Nat) (hx : x < 2^256) : Mk m (fun _ => 0xffff) &&& x = Mk m (d16 x) := by
  have a : ∀ j, j < 16 → d16 (Mk m (fun _ => 0xffff) &&& x) j = if m j then d16 x j else 0 := by
    intro j hj
    rw [d16_and]
    unfold Mk
    rw [d16_P 16 _ (fun j _ => by split; exact (by decide : 65535 < 2^16); decide) j hj]
    cases m j
    · simp
    · simp only [if_true]
      rw [Nat.and_comm, show (0xffff : Nat) = 2^16 - 1 by decide, Nat.and_two_pow_sub_one_eq_mod, Nat.mod_eq_of_lt (d16_lt _ _)]
  rw [← P_d16 16 (Mk m (fun _ => 0xffff) &&& x) (Nat.and_lt_two_pow _ hx)]
  exact P16_congr 16 _ _ a

theorem dg_d16 (v j : Nat) : dg v j = d16 v (2 * j) + 2^16 * d16 v (2 * j + 1) := by
  unfold dg d16
  rw [show 16 * (2 * j + 1) = 32 * j + 16 by omega, show 16 * (2 * j) = 32 * j by omega, Nat.pow_add, ← Nat.div_div_eq_div_mul]
  generalize v / 2^(32 * j) = a
  omega

def PRE1 : Nat := 0xffff0000ffff00000000ffff0000ffff
def K1 : Nat := 0x10000000100000000000100000001
def POST1 : Nat := 0xffff000000000000ffff00000000000000000000ffff000000000000ffff
def PRE2 : Nat := 0xffff0000ffffffff0000ffff0000
def K2 : Nat := 0x1000000010001000000010000
def POST2 : Nat := 0xffff000000000000ffff0000ffff000000000000ffff00000000

/-- Sixteen fields written out. -/
def H (a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 a10 a11 a12 a13 a14 a15 : Nat) : Nat :=
  a0 + 65536 * (a1 + 65536 * (a2 + 65536 * (a3 + 65536 * (a4 + 65536 * (a5 + 65536 * (a6 + 65536 * (a7 + 65536 * (a8 + 65536 * (a9 + 65536 * (a10 +
    65536 * (a11 + 65536 * (a12 + 65536 * (a13 + 65536 * (a14 + 65536 * (a15 + 65536 * 0)))))))))))))))

theorem k1 (a b c d : Nat) : K1 * H a 0 b 0 0 c 0 d 0 0 0 0 0 0 0 0 = H a 0 (a + b) 0 b (a + c) 0 (a + d + b + c) 0 (b + d) c 0 (c + d) 0 d 0 := by
  unfold K1 H; omega
theorem k2 (a b c d : Nat) : K2 * H 0 a 0 b c 0 d 0 0 0 0 0 0 0 0 0 = H 0 0 a 0 (a + b) (a + c) b (a + d + b + c) c (b + d) (c + d) 0 d 0 0 0 := by
  unfold K2 H; omega

def s14 (x : Nat) : Nat := wor (wand POST2 (wmul K2 (wand PRE2 x))) (wand POST1 (wmul K1 (wand PRE1 x)))

theorem s14_ok (x : Nat) (hx : x < 2^256) (h : ∀ j, j < 8 → d16 x j < 2^14) : ∀ j, j < 8 → dg (s14 x) j = d16 x j := by
  have e1 : wand PRE1 x = Mk (fun j => j == 0 || j == 2 || j == 5 || j == 7) (d16 x) := by
    rw [← mask16 _ _ hx]; exact congrArg (· &&& x) (by decide)
  have e2 : wand PRE2 x = Mk (fun j => j == 1 || j == 3 || j == 4 || j == 6) (d16 x) := by
    rw [← mask16 _ _ hx]; exact congrArg (· &&& x) (by decide)
  have h0 := h 0 (by decide); have h1 := h 1 (by decide); have h2 := h 2 (by decide); have h3 := h 3 (by decide)
  have h4 := h 4 (by decide); have h5 := h 5 (by decide); have h6 := h 6 (by decide); have h7 := h 7 (by decide)
  have c16 : ∀ p : Nat → Prop, p 0 → p 1 → p 2 → p 3 → p 4 → p 5 → p 6 → p 7 → p 8 → p 9 → p 10 → p 11 → p 12 → p 13 → p 14 → p 15 → ∀ j, j < 16 → p j := by
    intro p _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ j hj
    rcases (by omega : j = 0 ∨ j = 1 ∨ j = 2 ∨ j = 3 ∨ j = 4 ∨ j = 5 ∨ j = 6 ∨ j = 7 ∨ j = 8 ∨ j = 9 ∨ j = 10 ∨ j = 11 ∨ j = 12 ∨ j = 13 ∨ j = 14 ∨ j = 15) with
      h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h <;> subst h <;> assumption
  have b1 : ∀ j, j < 16 → [d16 x 0, 0, d16 x 0 + d16 x 2, 0, d16 x 2, d16 x 0 + d16 x 5, 0, d16 x 0 + d16 x 7 + d16 x 2 + d16 x 5, 0,
      d16 x 2 + d16 x 7, d16 x 5, 0, d16 x 5 + d16 x 7, 0, d16 x 7, 0].getD j 0 < 2^16 := by apply c16 <;> simp <;> omega
  have b2 : ∀ j, j < 16 → [0, 0, d16 x 1, 0, d16 x 1 + d16 x 3, d16 x 1 + d16 x 4, d16 x 3, d16 x 1 + d16 x 6 + d16 x 3 + d16 x 4, d16 x 4,
      d16 x 3 + d16 x 6, d16 x 4 + d16 x 6, 0, d16 x 6, 0, 0, 0].getD j 0 < 2^16 := by apply c16 <;> simp <;> omega
  have f1 : wmul K1 (wand PRE1 x) = P16 16 fun j => [d16 x 0, 0, d16 x 0 + d16 x 2, 0, d16 x 2, d16 x 0 + d16 x 5, 0, d16 x 0 + d16 x 7 + d16 x 2 + d16 x 5, 0,
      d16 x 2 + d16 x 7, d16 x 5, 0, d16 x 5 + d16 x 7, 0, d16 x 7, 0].getD j 0 := by
    rw [e1, ← Nat.mod_eq_of_lt (P16_lt 16 _ b1)]
    show (K1 * _) % 2^256 = _
    exact congrArg (· % 2^256) (k1 _ _ _ _)
  have f2 : wmul K2 (wand PRE2 x) = P16 16 fun j => [0, 0, d16 x 1, 0, d16 x 1 + d16 x 3, d16 x 1 + d16 x 4, d16 x 3, d16 x 1 + d16 x 6 + d16 x 3 + d16 x 4, d16 x 4,
      d16 x 3 + d16 x 6, d16 x 4 + d16 x 6, 0, d16 x 6, 0, 0, 0].getD j 0 := by
    rw [e2, ← Nat.mod_eq_of_lt (P16_lt 16 _ b2)]
    show (K2 * _) % 2^256 = _
    exact congrArg (· % 2^256) (k2 _ _ _ _)
  have g1 := d16_P 16 _ b1
  have g2 := d16_P 16 _ b2
  rw [← f1] at g1
  rw [← f2] at g2
  have l : ∀ a b : Nat, wmul a b < 2^256 := fun a b => Nat.mod_lt _ (by decide)
  have m1 : wand POST1 (wmul K1 (wand PRE1 x)) = Mk (fun j => j == 0 || j == 4 || j == 10 || j == 14) (d16 (wmul K1 (wand PRE1 x))) := by
    rw [← mask16 _ _ (l _ _)]; exact congrArg (· &&& _) (by decide)
  have m2 : wand POST2 (wmul K2 (wand PRE2 x)) = Mk (fun j => j == 2 || j == 6 || j == 8 || j == 12) (d16 (wmul K2 (wand PRE2 x))) := by
    rw [← mask16 _ _ (l _ _)]; exact congrArg (· &&& _) (by decide)
  have b : ∀ (m : Nat → Bool) (v j : Nat), j < 16 → d16 (Mk m (d16 v)) j = if m j then d16 v j else 0 := fun m v j hj =>
    d16_P 16 _ (fun j _ => by split; exact d16_lt _ _; decide) j hj
  have q : ∀ j, j < 16 → d16 (s14 x) j = (if (j == 2 || j == 6 || j == 8 || j == 12) then d16 (wmul K2 (wand PRE2 x)) j else 0) |||
      (if (j == 0 || j == 4 || j == 10 || j == 14) then d16 (wmul K1 (wand PRE1 x)) j else 0) := by
    intro j hj
    have : s14 x = wand POST2 (wmul K2 (wand PRE2 x)) ||| wand POST1 (wmul K1 (wand PRE1 x)) := rfl
    rw [this, d16_or, m1, m2, b _ _ j hj, b _ _ j hj]
  clear e1 e2 f1 f2 m1 m2 b l
  refine Falcon512.lt8 ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ <;> rw [dg_d16, q _ (by decide), q _ (by decide)] <;> simp <;> first | rw [g1 _ (by decide)]; rfl | rw [g2 _ (by decide)]; rfl

theorem k3 (a b c d e f g h : Nat) : 0xffffffffffffffff * H 0 0 0 0 e f g h 0 0 0 0 0 0 0 0 + H a b c d e f g h 0 0 0 0 0 0 0 0 = H a b c d 0 0 0 0 e f g h 0 0 0 0 := by
  unfold H; omega
theorem k4 (a b c d e f g h : Nat) : 0xffffffff * H 0 0 c d 0 0 0 0 0 0 g h 0 0 0 0 + H a b c d 0 0 0 0 e f g h 0 0 0 0 = H a b 0 0 c d 0 0 e f 0 0 g h 0 0 := by
  unfold H; omega
theorem k5 (a b c d e f g h : Nat) : 0xffff * H 0 b 0 0 0 d 0 0 0 f 0 0 0 h 0 0 + H a b 0 0 c d 0 0 e f 0 0 g h 0 0 = H a 0 b 0 c 0 d 0 e 0 f 0 g 0 h 0 := by
  unfold H; omega

/-- One move: the fields of x in m go 2^k higher, c = 2^k - 1. -/
def mv (m c x : Nat) : Nat := wadd (wmul c (wand m x)) x

def SPA : Nat := 0xffffffffffffffff0000000000000000
def SPB : Nat := 0xffffffff000000000000000000000000ffffffff00000000
def SPC : Nat := 0xffff000000000000ffff000000000000ffff000000000000ffff0000
def s16 (x : Nat) : Nat := mv SPC 0xffff (mv SPB 0xffffffff (mv SPA 0xffffffffffffffff x))

theorem s16_ok (x : Nat) (hx : x < 2^128) : ∀ j, j < 8 → dg (s16 x) j = d16 x j := by
  have l : ∀ j, d16 x j < 2^16 := d16_lt x
  have e0 : x = P16 8 (d16 x) := (P_d16 8 x hx).symm
  have h0 := l 0; have h1 := l 1; have h2 := l 2; have h3 := l 3
  have h4 := l 4; have h5 := l 5; have h6 := l 6; have h7 := l 7
  generalize d16 x = f at *
  have st : ∀ (m : Nat → Bool) (M c : Nat) (a b : List Nat), M = Mk m (fun _ => 0xffff) → (∀ j, j < 16 → a.getD j 0 < 2^16) →
      (c * Mk m (fun j => a.getD j 0) + P16 16 fun j => a.getD j 0) = (P16 16 fun j => b.getD j 0) → (∀ j, j < 16 → b.getD j 0 < 2^16) →
      mv M c (P16 16 fun j => a.getD j 0) = P16 16 fun j => b.getD j 0 := by
    intro m M c a b hM ha h hb
    have la := P16_lt 16 _ ha
    have lb := P16_lt 16 _ hb
    have e : wand M (P16 16 fun j => a.getD j 0) = Mk m fun j => a.getD j 0 := by
      show M &&& _ = _
      rw [hM, mask16 _ _ la]
      apply P16_congr; intro j hj
      rw [d16_P 16 _ ha j hj]
    unfold mv
    rw [e]
    show (c * _ % 2^256 + _) % 2^256 = _
    rw [← h] at lb ⊢
    omega
  have c16 : ∀ a : List Nat, a.length = 16 → (∀ v ∈ a, v < 2^16) → ∀ j, j < 16 → a.getD j 0 < 2^16 := by
    intro a hl h j hj
    rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by omega)]
    exact h _ (List.getElem_mem _)
  have b0 := c16 [f 0, f 1, f 2, f 3, f 4, f 5, f 6, f 7, 0, 0, 0, 0, 0, 0, 0, 0] rfl (by simp; omega)
  have b1 := c16 [f 0, f 1, f 2, f 3, 0, 0, 0, 0, f 4, f 5, f 6, f 7, 0, 0, 0, 0] rfl (by simp; omega)
  have b2 := c16 [f 0, f 1, 0, 0, f 2, f 3, 0, 0, f 4, f 5, 0, 0, f 6, f 7, 0, 0] rfl (by simp; omega)
  have b3 := c16 [f 0, 0, f 1, 0, f 2, 0, f 3, 0, f 4, 0, f 5, 0, f 6, 0, f 7, 0] rfl (by simp; omega)
  have e : x = P16 16 fun j => [f 0, f 1, f 2, f 3, f 4, f 5, f 6, f 7, 0, 0, 0, 0, 0, 0, 0, 0].getD j 0 := e0.trans (by simp only [P16]; rfl)
  have r : s16 x = P16 16 fun j => [f 0, 0, f 1, 0, f 2, 0, f 3, 0, f 4, 0, f 5, 0, f 6, 0, f 7, 0].getD j 0 := by
    unfold s16
    rw [e, st (fun j => Nat.ble 4 j && Nat.ble j 7) SPA _ _ [f 0, f 1, f 2, f 3, 0, 0, 0, 0, f 4, f 5, f 6, f 7, 0, 0, 0, 0] (by decide) b0 (k3 _ _ _ _ _ _ _ _) b1,
      st (fun j => j == 2 || j == 3 || j == 10 || j == 11) SPB _ _ [f 0, f 1, 0, 0, f 2, f 3, 0, 0, f 4, f 5, 0, 0, f 6, f 7, 0, 0] (by decide) b1 (k4 _ _ _ _ _ _ _ _) b2,
      st (fun j => j % 4 == 1) SPC _ _ [f 0, 0, f 1, 0, f 2, 0, f 3, 0, f 4, 0, f 5, 0, f 6, 0, f 7, 0] (by decide) b2 (k5 _ _ _ _ _ _ _ _) b3]
  rw [r]
  refine Falcon512.lt8 ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ <;> rw [dg_d16, d16_P 16 _ b3 _ (by decide), d16_P 16 _ b3 _ (by decide)] <;> simp

/-! The squared norm of s2. -/

def H16 : Nat := 0x1800180018001800180018001800180018001800180018001800180018001800
/-- y = (x + H) mod q in each field. -/
def yF (x : Nat) : Nat := wsub (wadd H16 x) (wmul 12289 (wshr 15 (wand k8000 (wadd k4fff (wadd H16 x)))))

theorem yF_ok (x : Nat) (hx : ∀ j, j < 16 → d16 x j ≤ 12288) : ∀ j, j < 16 → d16 (yF x) j = (d16 x j + 6144) % 12289 := by
  let f : Nat → Nat := fun j => if 12289 ≤ d16 x j + 6144 then 1 else 0
  have r1 : RI 16 (wadd H16 x) fun j => (6144 : Int) + d16 x j := by
    rw [show H16 = R16 0x1800 by decide]; exact RI.add (Nat.le_refl _) (RI.r16 (m := 0x1800) (by decide) (Nat.le_refl _)) (RI.lanes x 16)
  have r2 : RI 16 (wadd k4fff (wadd H16 x)) fun j => (0x4fff : Int) + (6144 + d16 x j) := by
    rw [show k4fff = R16 0x4fff by decide]; exact RI.add (Nat.le_refl _) (RI.r16 (m := 0x4fff) (by decide) (Nat.le_refl _)) r1
  have l3 : ∀ j, j < 16 → d16 (wshr 15 (wand k8000 (wadd k4fff (wadd H16 x)))) j = f j := by
    intro j hj
    have q := r2.ext (fun j hj => by have := hx j hj; omega) j hj
    have a := hx j hj
    have hv := d16_lt (wadd k4fff (wadd H16 x)) j
    generalize wadd k4fff (wadd H16 x) = v at *
    have e : ∀ u : Nat, wshr 15 u = u / 2^15 := fun u => ite_eq_left (by decide)
    have e1 : d16 (wshr 15 (wand k8000 v)) j = d16 v j / 2^15 % 2 := by
      rw [e]
      apply Nat.eq_of_testBit_eq; intro i
      have hk : k8000 = P16 16 fun _ => 0x8000 := k8000_P
      by_cases h0 : i < 16
      · rw [d16_bit _ _ _ h0, Nat.testBit_div_two_pow]
        show (k8000 &&& v).testBit _ = _
        by_cases hi : i = 0
        · subst hi
          rw [show 16 * j + 0 + 15 = 16 * j + 15 by omega, ← d16_bit _ _ _ (by decide), d16_and, hk, d16_P 16 _ (fun _ _ => by decide) j hj, Nat.testBit_and]
          rw [Nat.testBit_eq_decide_div_mod_eq, Nat.testBit_eq_decide_div_mod_eq, Nat.testBit_eq_decide_div_mod_eq]
          simp
        · rw [Nat.testBit_lt_two_pow (show d16 v j / 2^15 % 2 < 2^i from Nat.lt_of_lt_of_le (by omega) (Nat.pow_le_pow_right (by decide) (show 1 ≤ i by omega)))]
          by_cases c : j + 1 < 16
          · rw [show 16 * j + i + 15 = 16 * (j + 1) + (i - 1) by omega, ← d16_bit _ _ _ (by omega), d16_and, hk, d16_P 16 _ (fun _ _ => by decide) _ c, Nat.testBit_and,
              show (0x8000 : Nat) = 2^15 by decide, Nat.testBit_two_pow]
            simp; omega
          · rw [Nat.testBit_lt_two_pow]
            refine Nat.lt_of_lt_of_le (Nat.lt_of_le_of_lt Nat.and_le_left (show k8000 < 2^256 by decide)) (Nat.pow_le_pow_right (by decide) (by omega))
      · rw [Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le (d16_lt _ _) (Nat.pow_le_pow_right (by decide) (show 16 ≤ i by omega))),
          Nat.testBit_lt_two_pow (show d16 v j / 2^15 % 2 < 2^i from Nat.lt_of_lt_of_le (by omega) (Nat.pow_le_pow_right (by decide) (show 1 ≤ i by omega)))]
    rw [e1]
    show _ = if _ then 1 else 0
    split <;> omega
  have r4 : RI 16 (yF x) fun j => (6144 : Int) + d16 x j - 12289 * f j := by
    have r := RI.mul 12289 (Nat.le_refl _) ((RI.lanes (wshr 15 (wand k8000 (wadd k4fff (wadd H16 x)))) 16).congr (g := fun j => (f j : Int)) fun j hj => by rw [l3 j hj])
    have c : ∀ a b : Nat, wmul a b = wmul b a := fun a b => by unfold wmul; rw [Nat.mul_comm]
    unfold yF
    rw [c 12289]
    exact (RI.sub (Nat.le_refl _) r1 r).congr fun j _ => rfl
  have b : ∀ j, j < 16 → (6144 : Int) + d16 x j - 12289 * f j = ((d16 x j + 6144) % 12289 : Nat) := by
    intro j hj
    have := hx j hj
    have fj : f j = if 12289 ≤ d16 x j + 6144 then 1 else 0 := rfl
    rw [fj]; split <;> omega
  intro j hj
  have e1 := r4.ext (fun j hj => by rw [b j hj]; omega) j hj
  have := b j hj
  omega

end Falcon1024v
