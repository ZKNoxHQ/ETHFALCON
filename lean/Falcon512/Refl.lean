/- SPDX-License-Identifier: MIT
   The words on which the two squared norms are computed: the eight lanes of a word in the reverse order, by a rotation modulo
   2^256 - 1 and two exchanges, and the sum of sixteen products in the top lane. -/
import Falcon512.PhT
import Falcon4x.ChkS
set_option autoImplicit false

namespace Falcon512
open Falcon4x MLDSA.KS.Evm MLDSA.KS.Evm3
open MLDSA.KS (wadd wmul wsub wshr wshl wand wor wmulmod)

theorem xor_split (a b c d : Nat) (ha : a < 2^32) (hc : c < 2^32) :
    (a + 2^32 * b) ^^^ (c + 2^32 * d) = (a ^^^ c) + 2^32 * (b ^^^ d) := by
  have hac : a ^^^ c < 2^32 := Nat.xor_lt_two_pow ha hc
  apply Nat.eq_of_testBit_eq
  intro i
  rw [Nat.testBit_xor, Nat.add_comm a, Nat.add_comm c, Nat.add_comm (a ^^^ c), Nat.testBit_two_pow_mul_add _ ha,
    Nat.testBit_two_pow_mul_add _ hc, Nat.testBit_two_pow_mul_add _ hac]
  split <;> rw [Nat.testBit_xor]

theorem P_xor : ∀ (n : Nat) (l m : Nat → Nat), (∀ j, j < n → l j < 2^32) → (∀ j, j < n → m j < 2^32) →
    P n l ^^^ P n m = P n fun j => l j ^^^ m j
  | 0, _, _, _, _ => Nat.xor_self _
  | n + 1, l, m, h, g => by
    simp only [P]
    rw [xor_split _ _ _ _ (h 0 (by omega)) (g 0 (by omega)), P_xor n _ _ (fun j hj => h _ (by omega)) (fun j hj => g _ (by omega))]

theorem or_split (a b c d : Nat) (ha : a < 2^32) (hc : c < 2^32) :
    (a + 2^32 * b) ||| (c + 2^32 * d) = (a ||| c) + 2^32 * (b ||| d) := by
  have hac : a ||| c < 2^32 := Nat.or_lt_two_pow ha hc
  apply Nat.eq_of_testBit_eq
  intro i
  rw [Nat.testBit_or, Nat.add_comm a, Nat.add_comm c, Nat.add_comm (a ||| c), Nat.testBit_two_pow_mul_add _ ha,
    Nat.testBit_two_pow_mul_add _ hc, Nat.testBit_two_pow_mul_add _ hac]
  split <;> rw [Nat.testBit_or]

theorem P_or : ∀ (n : Nat) (l m : Nat → Nat), (∀ j, j < n → l j < 2^32) → (∀ j, j < n → m j < 2^32) →
    P n l ||| P n m = P n fun j => l j ||| m j
  | 0, _, _, _, _ => Nat.or_self _
  | n + 1, l, m, h, g => by
    simp only [P]
    rw [or_split _ _ _ _ (h 0 (by omega)) (g 0 (by omega)), P_or n _ _ (fun j hj => h _ (by omega)) (fun j hj => g _ (by omega))]

def X64 : Nat := 0xffffffffffffffff0000000000000000ffffffffffffffff
def X32 : Nat := 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff

/-- One exchange: r xor t (2^s + 1), t = ((r >> s) xor r) & m. -/
def swF (s m r : Nat) : Nat := wmul (2^s + 1) (wand m (wshr s r ^^^ r)) ^^^ r

theorem swF_ok (s m r : Nat) (l sh mk tt : Nat → Nat) (pi : Nat → Nat) (hr : r = P 8 l) (hl : ∀ j, j < 8 → l j < 2^32)
    (hs : s < 256) (h1 : P 8 l / 2^s = P 8 sh) (h1' : ∀ j, j < 8 → sh j < 2^32) (h2 : m = P 8 mk) (h2' : ∀ j, j < 8 → mk j < 2^32)
    (h3 : (2^s + 1) * P 8 (fun j => mk j &&& (sh j ^^^ l j)) = P 8 tt) (h3' : ∀ j, j < 8 → tt j < 2^32)
    (h4 : ∀ j, j < 8 → tt j ^^^ l j = l (pi j)) : swF s m r = P 8 fun j => l (pi j) := by
  have e1 : wand m (wshr s r ^^^ r) = P 8 fun j => mk j &&& (sh j ^^^ l j) := by
    have e : wshr s r = r / 2^s := ite_eq_left hs
    show m &&& (wshr s r ^^^ r) = _
    rw [e, hr, h1, P_xor 8 _ _ h1' hl, h2, P_and 8 _ _ h2' (fun j hj => Nat.xor_lt_two_pow (h1' j hj) (hl j hj))]
  have l3 := P_lt 8 _ h3'
  unfold swF
  have e2 : wmul (2^s + 1) (wand m (wshr s r ^^^ r)) = P 8 tt := by
    show (_ * _) % 2^256 = _
    rw [e1, h3, Nat.mod_eq_of_lt l3]
  rw [e2, hr, P_xor 8 _ _ h3' hl]
  exact P_congr 8 _ _ h4

theorem xx (a b : Nat) (hb : b < 2^32) (ha : a < 2^32) : (0xffffffff &&& (a ^^^ b)) ^^^ b = a := by
  rw [Nat.and_comm, show (0xffffffff : Nat) = 2^32 - 1 by decide, Nat.and_two_pow_sub_one_eq_mod, Nat.mod_eq_of_lt (Nat.xor_lt_two_pow ha hb),
    Nat.xor_assoc, Nat.xor_self, Nat.xor_zero]

theorem xx' (a b : Nat) (hb : b < 2^32) (ha : a < 2^32) : (0xffffffff &&& (a ^^^ b)) ^^^ a = b := by
  rw [Nat.xor_comm a b]; exact xx b a ha hb

theorem and32 (x : Nat) : 0xffffffff &&& x < 2^32 := by
  rw [Nat.and_comm]; exact Nat.and_lt_two_pow _ (by decide)

theorem lt8 {p : Nat → Prop} (h0 : p 0) (h1 : p 1) (h2 : p 2) (h3 : p 3) (h4 : p 4) (h5 : p 5) (h6 : p 6) (h7 : p 7) : ∀ j, j < 8 → p j := by
  intro j hj
  rcases (by omega : j = 0 ∨ j = 1 ∨ j = 2 ∨ j = 3 ∨ j = 4 ∨ j = 5 ∨ j = 6 ∨ j = 7) with h | h | h | h | h | h | h | h <;> subst h <;> assumption

/-- The pairs of lanes exchanged. -/
def p64 (j : Nat) : Nat := if j % 4 < 2 then j + 2 else j - 2
def p32 (j : Nat) : Nat := if j % 2 < 1 then j + 1 else j - 1

theorem sw64 (l : Nat → Nat) (hl : ∀ j, j < 8 → l j < 2^32) : swF 64 X64 (P 8 l) = P 8 fun j => l (p64 j) := by
  have l0 := hl 0 (by decide); have l1 := hl 1 (by decide); have l2 := hl 2 (by decide); have l3 := hl 3 (by decide)
  have l4 := hl 4 (by decide); have l5 := hl 5 (by decide); have l6 := hl 6 (by decide); have l7 := hl 7 (by decide)
  refine swF_ok 64 X64 _ l (fun j => if j < 6 then l (j + 2) else 0) (fun j => if j % 4 < 2 then 0xffffffff else 0)
    (fun j => 0xffffffff &&& if j % 4 < 2 then l (j + 2) ^^^ l j else l j ^^^ l (j - 2)) p64 rfl hl (by decide) ?_ ?_ (by decide) ?_ ?_ ?_ ?_
  · simp only [P, Nat.reduceAdd, Nat.reduceLT, if_true, if_false]; omega
  · apply lt8 <;> simp <;> omega
  · intro j _; show (if _ then _ else _) < _; split <;> decide
  · simp only [P, Nat.reduceAdd, Nat.reduceLT, Nat.reduceMod, Nat.reduceSub, if_true, if_false, Nat.zero_and]; omega
  · intro j _; exact and32 _
  · apply lt8 <;> simp only [p64, Nat.reduceAdd, Nat.reduceLT, Nat.reduceMod, Nat.reduceSub, if_true, if_false] <;>
      first | (apply xx <;> assumption) | (apply xx' <;> assumption)

theorem sw32 (l : Nat → Nat) (hl : ∀ j, j < 8 → l j < 2^32) : swF 32 X32 (P 8 l) = P 8 fun j => l (p32 j) := by
  have l0 := hl 0 (by decide); have l1 := hl 1 (by decide); have l2 := hl 2 (by decide); have l3 := hl 3 (by decide)
  have l4 := hl 4 (by decide); have l5 := hl 5 (by decide); have l6 := hl 6 (by decide); have l7 := hl 7 (by decide)
  refine swF_ok 32 X32 _ l (fun j => if j < 7 then l (j + 1) else 0) (fun j => if j % 2 < 1 then 0xffffffff else 0)
    (fun j => 0xffffffff &&& if j % 2 < 1 then l (j + 1) ^^^ l j else l j ^^^ l (j - 1)) p32 rfl hl (by decide) ?_ ?_ (by decide) ?_ ?_ ?_ ?_
  · simp only [P, Nat.reduceAdd, Nat.reduceLT, if_true, if_false]; omega
  · apply lt8 <;> simp <;> omega
  · intro j _; show (if _ then _ else _) < _; split <;> decide
  · simp only [P, Nat.reduceAdd, Nat.reduceLT, Nat.reduceMod, Nat.reduceSub, if_true, if_false, Nat.zero_and]; omega
  · intro j _; exact and32 _
  · apply lt8 <;> simp only [p32, Nat.reduceAdd, Nat.reduceLT, Nat.reduceMod, Nat.reduceSub, if_true, if_false] <;>
      first | (apply xx <;> assumption) | (apply xx' <;> assumption)

/-- The lanes in the reverse order. -/
def reflF (f : Nat) : Nat := swF 32 X32 (swF 64 X64 (wmulmod (2^128) f ALL))

theorem rot (l : Nat → Nat) (hl : ∀ j, j < 8 → l j ≤ 2^31) : wmulmod (2^128) (P 8 l) ALL = P 8 fun j => l ((j + 4) % 8) := by
  have l0 := hl 0 (by decide); have l1 := hl 1 (by decide); have l2 := hl 2 (by decide); have l3 := hl 3 (by decide)
  have l4 := hl 4 (by decide); have l5 := hl 5 (by decide); have l6 := hl 6 (by decide); have l7 := hl 7 (by decide)
  rw [wm_all]
  simp only [P, Nat.reduceAdd, Nat.reduceMod]
  generalize l 0 = a0 at *; generalize l 1 = a1 at *; generalize l 2 = a2 at *; generalize l 3 = a3 at *
  generalize l 4 = a4 at *; generalize l 5 = a5 at *; generalize l 6 = a6 at *; generalize l 7 = a7 at *
  have e : 2^128 * (a0 + 2^32 * (a1 + 2^32 * (a2 + 2^32 * (a3 + 2^32 * (a4 + 2^32 * (a5 + 2^32 * (a6 + 2^32 * (a7 + 2^32 * 0)))))))) =
      (a4 + 2^32 * (a5 + 2^32 * (a6 + 2^32 * (a7 + 2^32 * (a0 + 2^32 * (a1 + 2^32 * (a2 + 2^32 * (a3 + 2^32 * 0)))))))) +
      (2^256 - 1) * (a4 + 2^32 * (a5 + 2^32 * (a6 + 2^32 * a7))) := by omega
  rw [e, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt (by omega)]

theorem refl_P (l : Nat → Nat) (hl : ∀ j, j < 8 → l j ≤ 2^31) : reflF (P 8 l) = P 8 fun j => l (7 - j) := by
  have hl' : ∀ j, l (j % 8) < 2^32 := fun j => by have := hl (j % 8) (Nat.mod_lt _ (by decide)); omega
  unfold reflF
  rw [rot l hl, sw64 _ (fun j _ => hl' _), sw32 (fun j => l ((p64 j + 4) % 8)) (fun j _ => hl' _)]
  apply P_congr
  exact lt8 rfl rfl rfl rfl rfl rfl rfl rfl

/-- The sum: y1 and y2 have lanes at most B, and c is B in each field of 16 bits. -/
def dotF (c y1 y2 : Nat) : Nat :=
  wshr 224 (wadd (wmul (wand M16 (reflF (wsub c (y1 ||| wshl 16 y2)))) y1) (wmul (wand M16 (wshr 16 (reflF (wsub c (y1 ||| wshl 16 y2))))) y2))

theorem pack (B y1 y2 : Nat) (hB : B ≤ 12288) (h1 : y1 < 2^256) (h2 : y2 < 2^256) (l1 : ∀ j, j < 8 → dg y1 j ≤ B) (l2 : ∀ j, j < 8 → dg y2 j ≤ B) :
    wsub (rep (B * 65537)) (y1 ||| wshl 16 y2) = P 8 fun j => (B - dg y1 j) + 2^16 * (B - dg y2 j) := by
  have e1 : wshl 16 y2 = P 8 fun j => 2^16 * dg y2 j := by
    have e : wshl 16 y2 = y2 * 2^16 % 2^256 := ite_eq_left (by decide)
    have q : y2 * 2^16 = P 8 fun j => 2^16 * dg y2 j := by rw [← P_mul, P_dg 8 y2 h2, Nat.mul_comm]
    rw [e, q, Nat.mod_eq_of_lt (P_lt 8 _ fun j hj => by have := l2 j hj; omega)]
  have e2 : y1 ||| wshl 16 y2 = P 8 fun j => dg y1 j + 2^16 * dg y2 j := by
    rw [e1]
    conv => lhs; rw [← P_dg 8 y1 h1]
    rw [P_or 8 _ _ (fun j _ => dg_lt _ _) (fun j hj => by have := l2 j hj; omega)]
    apply P_congr; intro j hj
    have := l1 j hj
    rw [Nat.or_comm, ← Nat.two_pow_add_eq_or_of_lt (show dg y1 j < 2^16 by omega), Nat.add_comm]
  have b : (P 8 fun j => dg y1 j + 2^16 * dg y2 j) + (P 8 fun j => (B - dg y1 j) + 2^16 * (B - dg y2 j)) = rep (B * 65537) := by
    rw [P_add, R1_P]
    apply P_congr; intro j hj
    have := l1 j hj; have := l2 j hj; omega
  have l := P_lt 8 (fun j => (B - dg y1 j) + 2^16 * (B - dg y2 j)) (fun j hj => by omega)
  rw [e2, ← b]
  show (_ + (2^256 - _ % 2^256)) % 2^256 = _
  omega

/-- The sum of y (B - y) over the lanes of y1 and y2. -/
def qs (B y : Nat) : Nat := rsum (fun j => dg y j * (B - dg y j)) 8

theorem dotF_ok (B y1 y2 : Nat) (hB : B ≤ 12288) (h1 : y1 < 2^256) (h2 : y2 < 2^256) (l1 : ∀ j, j < 8 → dg y1 j ≤ B) (l2 : ∀ j, j < 8 → dg y2 j ≤ B) :
    dotF (rep (B * 65537)) y1 y2 = qs B y1 + qs B y2 := by
  unfold dotF
  rw [pack B y1 y2 hB h1 h2 l1 l2, refl_P _ (fun j hj => by omega)]
  have b : ∀ j, j < 8 → (fun j => (B - dg y1 (7 - j)) + 2^16 * (B - dg y2 (7 - j))) j < 2^32 := by intro j _; simp only; omega
  rw [low_ok _ b, high_ok _ b]
  have e1 : (P 8 fun j => ((B - dg y1 (7 - j)) + 2^16 * (B - dg y2 (7 - j))) % 2^16) = P 8 fun j => B - dg y1 (7 - j) := by
    apply P_congr; intro j _; omega
  have e2 : (P 8 fun j => ((B - dg y1 (7 - j)) + 2^16 * (B - dg y2 (7 - j))) / 2^16) = P 8 fun j => B - dg y2 (7 - j) := by
    apply P_congr; intro j _; omega
  rw [e1, e2]
  have m : ∀ y, y < 2^256 → (∀ j, j < 8 → dg y j ≤ B) → wmul (P 8 fun j => B - dg y (7 - j)) y = P 8 (T (fun j => B - dg y (7 - j)) (dg y)) ∧
      ∀ j, T (fun j => B - dg y (7 - j)) (dg y) j ≤ 1207959552 := by
    intro y hy ly
    have t := fun j => T_le (fun j => B - dg y (7 - j)) (dg y) 12288 12288 j (fun j _ => by show B - _ ≤ _; omega) (fun j hj => Nat.le_trans (ly j hj) hB)
    refine ⟨?_, fun j => Nat.le_trans (t j) (by decide)⟩
    have q : ∀ x : Nat, wmul x y = (x * P 8 (dg y)) % 2^256 := fun x => by rw [P_dg 8 y hy]; rfl
    rw [q, P_prod, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt (P_lt 8 _ (fun j _ => Nat.lt_of_le_of_lt (t j) (by decide)))]
  obtain ⟨a1, a2⟩ := m y1 h1 l1
  obtain ⟨b1, b2⟩ := m y2 h2 l2
  rw [a1, b1]
  generalize hT1 : T (fun j => B - dg y1 (7 - j)) (dg y1) = T1 at *
  generalize hT2 : T (fun j => B - dg y2 (7 - j)) (dg y2) = T2 at *
  have l : ∀ j, j < 8 → T1 j + T2 j < 2^32 := by intro j _; have := a2 j; have := b2 j; omega
  have e : wadd (P 8 T1) (P 8 T2) = P 8 fun j => T1 j + T2 j := by
    show (_ + _) % 2^256 = _
    rw [P_add, Nat.mod_eq_of_lt (P_lt 8 _ l)]
  have sh : ∀ v : Nat, wshr 224 v = v / 2^224 := fun v => ite_eq_left (by decide)
  rw [e, sh, P_top _ l, ← hT1, ← hT2, T7, T7]
  simp only [qs, rsum, Nat.sub_zero, Nat.reduceSub, Nat.mul_comm]
  omega

end Falcon512
