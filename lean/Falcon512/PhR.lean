/- SPDX-License-Identifier: MIT
   Carries between lanes, and the recovery of the residues from the phases. -/
import Falcon512.Ph
set_option autoImplicit false

namespace Falcon512
open Falcon4x MLDSA.KS.Evm MLDSA.KS.Evm3
open MLDSA.KS (wadd wmul wsub wshr wshl wand wmulmod)
open MLDSA.KS.H4 (fN fN_eq)
open MLDSA.KS.H4.Sim (pv)

theorem mkLp_eq {β : Type} (f : Fm) (lp ln hp hn : Nat) (c : List Nat) (n : Nat) (k : Lp → β) :
    mkLp f lp ln hp hn c n k = k ⟨f, lp, ln, hp, hn, c, n⟩ := by simp only [mkLp, fN_eq]

theorem mkPp_eq {β : Type} (f : Fm) (ap an lp ln hp hn : Nat) (c : List Nat) (n : Nat) (k : Pp → β) :
    mkPp f ap an lp ln hp hn c n k = k ⟨f, ap, an, lp, ln, hp, hn, c, n⟩ := by simp only [mkPp, fN_eq]

/-! Carries, and the recovery. -/

/-- The lanes of a word that is a sum of large signed lanes: each is its lane plus a carry, modulo 2^32. -/
theorem carry (u d : Nat) (hu : u ≤ 2^32) (hd : d ≤ 2^32) : ∀ (n v : Nat) (c : Int) (A : Nat → Int) (k : Int), v < 2^(32 * n) →
    (v : Int) = c + PI n A + 2^(32 * n) * k → -(d : Int) ≤ c → c ≤ u →
    (∀ j, j < n → -(2^32 * ((d : Int) - 1)) < A j ∧ A j < 2^32 * u) →
    ∀ j, j < n → ∃ C t : Int, (dg v j : Int) = A j + C + 2^32 * t ∧ -(d : Int) ≤ C ∧ C ≤ u
  | 0, _, _, _, _, _, _, _, _, _ => fun j h => absurd h (by omega)
  | n + 1, v, c, A, k, hv, e, c1, c2, hA => by
    intro j hj
    have h0 := hA 0 (by omega)
    have p1 : (2 : Nat)^(32 * (n + 1)) = 2^32 * 2^(32 * n) := by rw [Nat.mul_add, Nat.pow_add]; omega
    have p2 : (2 : Int)^(32 * (n + 1)) = 2^32 * 2^(32 * n) := by rw [Nat.mul_add, Int.pow_add]; omega
    simp only [PI] at e
    rw [p2, Int.mul_assoc] at e
    rw [p1] at hv
    generalize hK : (2 : Int)^(32 * n) * k = K at e
    generalize hQ : PI n (fun j => A (j + 1)) = Q at e
    cases j with
    | zero =>
      refine ⟨c, -((A 0 + c) / 2^32), ?_, c1, c2⟩
      have : dg v 0 = v % 2^32 := by simp [dg]
      rw [this]; omega
    | succ j =>
      rw [dg_succ]
      refine carry u d hu hd n (v / 2^32) ((A 0 + c) / 2^32) (fun j => A (j + 1)) k (by omega) ?_ ?_ ?_ (fun j hj => hA (j + 1) (by omega)) j (by omega)
      · rw [hQ, hK]; omega
      · omega
      · omega

theorem and_hi (l : Nat) (h : l < 2^32) : 0xffffc000 &&& l = l / 2^14 * 2^14 := by
  apply Nat.eq_of_testBit_eq
  intro i
  rw [show (0xffffc000 : Nat) = (2^18 - 1) * 2^14 by decide, Nat.testBit_and, Nat.testBit_mul_two_pow, Nat.testBit_mul_two_pow, Nat.testBit_two_pow_sub_one,
    Nat.testBit_div_two_pow]
  by_cases h1 : 14 ≤ i
  · rw [show i - 14 + 14 = i by omega]
    by_cases h2 : i < 32
    · simp [h1, show i - 14 < 18 by omega]
    · rw [Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le h (Nat.pow_le_pow_right (by decide) (by omega)))]; simp
  · simp [h1]

theorem P_and_rep (c v : Nat) (hc : c < 2^32) (hv : v < 2^256) : rep c &&& v = P 8 fun j => c &&& dg v j := by
  have e : v = P 8 (dg v) := (P_dg 8 v hv).symm
  conv => lhs; rw [e, R1_P]
  exact P_and 8 _ _ (fun _ _ => hc) (fun j _ => dg_lt v j)

/-- The multiplication by SCALE modulo 2^256 - 1 puts the quotients by 2^32 in the lanes, and the remainders one lane below. -/
theorem scale (r e : Nat → Nat) (hr : ∀ j, j < 8 → r j ≤ 12288) (he : ∀ j, j < 8 → e j < 2^32 ∧ e j % 2^14 = 0) :
    (2^224 * P 8 fun j => 2^32 * r j + e j) % (2^256 - 1) = P 8 fun j => r j + e ((j + 1) % 8) := by
  have b : ∀ j, j < 8 → r j + e ((j + 1) % 8) < 2^32 - 1 := by
    intro j hj
    have := hr j hj; have := he ((j + 1) % 8) (Nat.mod_lt _ (by decide)); omega
  have c : ∀ a b : Nat, 2^224 * (a + 2^32 * b) = 2^224 * a + 2^256 * b := by intro a b; omega
  have e1 : (2^224 * P 8 fun j => 2^32 * r j + e j) = (P 8 fun j => r j + e ((j + 1) % 8)) +
      (2^256 - 1) * ((P 8 r) + (e 1 + 2^32 * (e 2 + 2^32 * (e 3 + 2^32 * (e 4 + 2^32 * (e 5 + 2^32 * (e 6 + 2^32 * e 7))))))) := by
    simp only [P, Nat.zero_add, Nat.reduceAdd, Nat.reduceMod]
    grind
  have l : (P 8 fun j => r j + e ((j + 1) % 8)) < 2^256 - 1 := by
    have h := b 0 (by decide)
    have h' := P_lt 7 (fun j => r (j + 1) + e ((j + 1 + 1) % 8)) (fun j hj => by have := b (j + 1) (by omega); omega)
    rw [P]
    generalize P 7 (fun j => r (j + 1) + e ((j + 1 + 1) % 8)) = y at *
    omega
  rw [e1, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt l]

theorem m_hi (v : Nat) (hv : v < 2^256) : wand MHI v = P 8 fun j => dg v j / 2^14 * 2^14 := by
  have h : MHI = rep 0xffffc000 := rfl
  show MHI &&& v = _
  rw [h, P_and_rep _ v (by decide) hv]
  exact P_congr 8 _ _ fun j _ => and_hi _ (dg_lt v j)

theorem wm_all (x y : Nat) : wmulmod x y ALL = (x * y) % (2^256 - 1) := by
  have h : ALL = 2^256 - 1 := rfl
  unfold wmulmod
  rw [h, ite_eq_right (by decide)]

theorem scale_mul (y : Nat) : SCALE * y = 2^224 * (12289 * y) := by
  have h : SCALE = 12289 * 2^224 := rfl
  rw [h]; generalize (2 : Nat)^224 = a
  rw [Nat.mul_comm 12289 a, Nat.mul_assoc]

theorem m_lo (w : Nat → Nat) (b : ∀ j, j < 8 → w j < 2^32) : wand M14 (P 8 w) = P 8 fun j => w j % 2^14 := by
  have h : M14 = P 8 fun _ => 0x3fff := R1_P _
  show M14 &&& P 8 w = _
  rw [h, P_and 8 _ _ (fun _ _ => by decide) b]
  apply P_congr
  intro j _
  show 0x3fff &&& _ = _
  rw [Nat.and_comm, show (0x3fff : Nat) = 2^14 - 1 by decide, Nat.and_two_pow_sub_one_eq_mod]

theorem split1 (l z : Nat) (e : Int) (hl : l < 2^32) (h1 : 12289 * (l : Int) = 2^32 * (z : Int) + e) (h2 : 16383 * 12289 ≤ e) (h3 : e < 2^32) :
   ∃ x : Nat, 12289 * (l / 2^14 * 2^14) = 2^32 * z + x ∧ z ≤ 12288 ∧ x < 2^32 ∧ x % 2^14 = 0 := by
  obtain ⟨e, rfl⟩ := Int.eq_ofNat_of_zero_le (show 0 ≤ e by omega)
  have h1 : 12289 * l = 2^32 * z + e := by omega
  have h2 : 16383 * 12289 ≤ e := by omega
  have h3 : e < 2^32 := by omega
  have h4 : z ≤ 12288 := by omega
  have h5 : l = 2^14 * (l / 2^14) + l % 2^14 := by omega
  have h6 : l % 2^14 < 2^14 := by omega
  generalize l / 2^14 = a at *
  generalize l % 2^14 = b at *
  subst h5
  refine ⟨e - 12289 * b, by omega, h4, by omega, ?_⟩
  have : e = 2^14 * (12289 * a - 2^18 * z) + 12289 * b := by omega
  rw [this]; omega

theorem recover (v : Nat) (hv : v < 2^256) (R : Nat → Int)
    (H : ∀ j, j < 8 → ∃ t e : Int, 12289 * (dg v j : Int) = 2^32 * (R j + 12289 * t) + e ∧ 16383 * 12289 ≤ e ∧ e < 2^32) :
    ∃ r : Nat → Nat, wand M14 (wmulmod SCALE (wand MHI v) ALL) = P 8 r ∧ ∀ j, j < 8 → r j ≤ 12288 ∧ Mq (r j) (R j) := by
  have H2 : ∀ j, ∃ x : Nat × Nat, j < 8 → 12289 * (dg v j / 2^14 * 2^14) = 2^32 * x.1 + x.2 ∧ x.1 ≤ 12288 ∧ x.2 < 2^32 ∧ x.2 % 2^14 = 0 ∧ Mq (x.1 : Nat) (R j) := by
    intro j
    by_cases hj : j < 8
    · obtain ⟨t, e, h1, h2, h3⟩ := H j hj
      have hl := dg_lt v j
      generalize hy : R j + 12289 * t = y at h1
      obtain ⟨z, rfl⟩ := Int.eq_ofNat_of_zero_le (show 0 ≤ y by omega)
      obtain ⟨x, g1, g2, g3, g4⟩ := split1 _ z _ hl h1 h2 h3
      exact ⟨(z, x), fun _ => ⟨g1, g2, g3, g4, t, hy.symm⟩⟩
    · exact ⟨(0, 0), fun h => absurd h hj⟩
  obtain ⟨x, hx⟩ := Classical.axiomOfChoice H2
  refine ⟨fun j => (x j).1, ?_, fun j hj => ⟨(hx j hj).2.1, (hx j hj).2.2.2.2⟩⟩
  rw [m_hi v hv, wm_all, scale_mul, P_mul, P_congr 8 _ (fun j => 2^32 * (x j).1 + (x j).2) fun j hj => (hx j hj).1,
    scale (fun j => (x j).1) (fun j => (x j).2) (fun j hj => (hx j hj).2.1) (fun j hj => ⟨(hx j hj).2.2.1, (hx j hj).2.2.2.1⟩),
    m_lo _ (fun j hj => by
      have := hx j hj; have := hx ((j + 1) % 8) (Nat.mod_lt _ (by decide)); omega)]
  apply P_congr
  intro j hj
  have h1 := hx j hj
  have h2 := hx ((j + 1) % 8) (Nat.mod_lt _ (by decide))
  show ((x j).1 + (x ((j + 1) % 8)).2) % 2^14 = (x j).1
  omega

end Falcon512
