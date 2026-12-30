/- SPDX-License-Identifier: MIT
   Soundness of `Falcon4x/Bits.lean`. -/
import Falcon4x.Bits
import Falcon4x.LinT
set_option autoImplicit false

namespace Falcon4x
open MLDSA.KS.Evm MLDSA.KS.Evm3
open MLDSA.KS (wadd wmul wsub wshr wshl wand wor wmulmod)
open MLDSA.KS.H4 (fN fN_eq)
open MLDSA.KS.H4.Sim (pv)

section
variable (ρ : Va)

/-- Bit k of a term. -/
def Tm.bit (t : Tm) (k : Nat) : Bool := t.m.testBit k && decide (t.l ≤ k) && (ρ.n t.a).testBit (k - t.l + t.r)

def BOK (L : List Tm) (v : Nat) : Prop := ∀ k, v.testBit k = L.any (Tm.bit ρ · k)

variable {ρ}

theorem con_eq {β : Type} (a r l m : Nat) (L : List Tm) (k : List Tm → β) : con a r l m L k = k (con a r l m L id) := by
  unfold con; simp only [fN_eq]; split <;> rfl

theorem con_ok (a r l m : Nat) (L : List Tm) (k : Nat) :
    (con a r l m L id).any (Tm.bit ρ · k) = (Tm.bit ρ ⟨a, r, l, m⟩ k || L.any (Tm.bit ρ · k)) := by
  unfold con; simp only [fN_eq]; split
  · simp [Tm.bit]
  · simp only [fN_eq, id, List.any_cons]

theorem bAnd_eq {β : Type} (c : Nat) : ∀ (L : List Tm) (k : List Tm → β), bAnd c L k = k (bAnd c L id)
  | [], _ => rfl
  | t :: L, k => by
    simp only [bAnd]
    rw [bAnd_eq c L, bAnd_eq c L (fun L => con _ _ _ _ L id), con_eq]

theorem bAnd_ok {c : Nat} : ∀ {L : List Tm} {v : Nat}, BOK ρ L v → BOK ρ (bAnd c L id) (c &&& v) := by
  intro L v H k
  rw [Nat.testBit_and, H k]
  clear H
  induction L with
  | nil => simp [bAnd]
  | cons t L ih =>
    simp only [bAnd]
    rw [bAnd_eq, con_ok, ← ih, List.any_cons]
    have : Tm.bit ρ ⟨t.a, t.r, t.l, Nat.land t.m c⟩ k = (c.testBit k && Tm.bit ρ t k) := by
      show ((t.m &&& c).testBit k && _ && _) = _
      rw [Nat.testBit_and]; unfold Tm.bit
      cases t.m.testBit k <;> cases c.testBit k <;> simp
    rw [this]
    cases c.testBit k <;> simp

theorem bShl_eq {β : Type} (s : Nat) : ∀ (L : List Tm) (k : List Tm → β), bShl s L k = k (bShl s L id)
  | [], _ => rfl
  | t :: L, k => by
    simp only [bShl]
    rw [bShl_eq s L, bShl_eq s L (fun L => con _ _ _ _ L id), con_eq]

theorem bShl_ok {s : Nat} {L : List Tm} {v : Nat} (H : BOK ρ L v) : BOK ρ (bShl s L id) (v * 2^s % 2^256) := by
  intro k
  rw [Nat.testBit_mod_two_pow, Nat.testBit_mul_two_pow]
  have e : (decide (s ≤ k) && v.testBit (k - s)) = (decide (s ≤ k) && L.any (Tm.bit ρ · (k - s))) := by rw [H]
  rw [e]
  clear H e
  induction L with
  | nil => simp [bShl]
  | cons t L ih =>
    simp only [bShl]
    rw [bShl_eq, con_ok, ← ih, List.any_cons]
    have : Tm.bit ρ ⟨t.a, t.r, t.l + s, t.m * 2^s % 2^256⟩ k = (decide (k < 256) && (decide (s ≤ k) && Tm.bit ρ t (k - s))) := by
      unfold Tm.bit
      simp only
      rw [Nat.testBit_mod_two_pow, Nat.testBit_mul_two_pow]
      by_cases h1 : s ≤ k
      · have e : decide (t.l + s ≤ k) = decide (t.l ≤ k - s) := decide_eq_decide.mpr (by omega)
        rw [show k - (t.l + s) = k - s - t.l by omega, e]
        cases t.m.testBit (k - s) <;> simp [h1, Bool.and_assoc]
      · simp [h1]
    rw [this]
    cases decide (k < 256) <;> cases decide (s ≤ k) <;> simp

theorem bShr_eq {β : Type} (s : Nat) : ∀ (L : List Tm) (k : List Tm → β), bShr s L k = k (bShr s L id)
  | [], _ => rfl
  | t :: L, k => by
    simp only [bShr]
    rw [bShr_eq s L, bShr_eq s L (fun L => con _ _ _ _ L id), con_eq]

theorem bShr_ok {s : Nat} {L : List Tm} {v : Nat} (H : BOK ρ L v) : BOK ρ (bShr s L id) (v / 2^s) := by
  intro k
  rw [Nat.testBit_div_two_pow, H]
  clear H
  induction L with
  | nil => simp [bShr]
  | cons t L ih =>
    simp only [bShr]
    rw [bShr_eq, con_ok, ← ih, List.any_cons]
    congr 1
    unfold Tm.bit
    simp only
    rw [Nat.testBit_div_two_pow]
    have e1 : decide (t.l - s ≤ k) = decide (t.l ≤ k + s) := decide_eq_decide.mpr (by omega)
    rw [e1]
    by_cases h1 : t.l ≤ k + s
    · rw [show k + s - t.l + t.r = k - (t.l - s) + (t.r + (s - t.l)) by omega]
    · simp [h1]

theorem bOr_eq {β : Type} : ∀ (L M : List Tm) (k : List Tm → β), bOr L M k = k (L ++ M)
  | [], _, _ => rfl
  | t :: L, M, k => by simp only [bOr]; rw [bOr_eq L M]; rfl

theorem bOr_ok {L M : List Tm} {v w : Nat} (H : BOK ρ L v) (G : BOK ρ M w) : BOK ρ (L ++ M) (v ||| w) := by
  intro k; rw [Nat.testBit_or, H, G, List.any_append]

/-- A single term covers the field. -/
theorem fld_ok {L : List Tm} {v pos n a p w : Nat} (H : BOK ρ L v) (h : fld L pos n = some (a, p, w)) :
    v / 2^pos % 2^n = ρ.n a / 2^p % 2^w := by
  unfold fld at h
  rw [bAnd_eq] at h
  have G := bAnd_ok (c := (2^n - 1) * 2^pos) H
  split at h
  · rename_i t ht
    rw [ht] at G
    simp only [fN_eq] at h
    generalize Nat.log2 (t.m / 2^pos + 1) = w' at h
    cases c : (Nat.beq (t.m / 2^pos + 1) (2^w') && Nat.ble t.l pos && Nat.ble w' n)
    · rw [c] at h; cases h
    rw [c, Bool.cond_true] at h
    simp only [Option.some.injEq, Prod.mk.injEq] at h
    obtain ⟨rfl, rfl, rfl⟩ := h
    simp only [Bool.and_eq_true, Nat.ble_eq] at c
    obtain ⟨⟨c1, c2⟩, c3⟩ := c
    have c1 := Nat.eq_of_beq_eq_true c1
    have c1 : t.m / 2^pos = 2^w' - 1 := Nat.eq_sub_of_add_eq c1
    apply Nat.eq_of_testBit_eq
    intro k
    rw [Nat.testBit_mod_two_pow, Nat.testBit_mod_two_pow, Nat.testBit_div_two_pow, Nat.testBit_div_two_pow]
    by_cases hk : k < n
    · have g := G (k + pos)
      rw [Nat.testBit_and, Nat.testBit_mul_two_pow, Nat.testBit_two_pow_sub_one] at g
      simp only [List.any_cons, List.any_nil, Bool.or_false, Tm.bit] at g
      have m : t.m.testBit (k + pos) = decide (k < w') := by
        rw [← Nat.testBit_div_two_pow, c1, Nat.testBit_two_pow_sub_one]
      rw [m, show k + pos - pos = k by omega, show k + pos - t.l + t.r = k + (pos - t.l + t.r) by omega] at g
      simp only [hk, decide_true, Bool.true_and, show t.l ≤ k + pos by omega, show pos ≤ k + pos by omega, Bool.and_true] at g
      rw [g]; simp only [hk, decide_true, Bool.true_and]
    · rw [decide_eq_false hk, decide_eq_false (show ¬ k < w' by omega)]; rfl
  · cases h

theorem emp_ok {L : List Tm} {v pos n : Nat} (H : BOK ρ L v) (h : emp L pos n = true) : v / 2^pos % 2^n = 0 := by
  unfold emp at h
  rw [bAnd_eq] at h
  have G := bAnd_ok (c := (2^n - 1) * 2^pos) H
  rw [List.isEmpty_iff.mp h] at G
  apply Nat.eq_of_testBit_eq
  intro k
  rw [Nat.testBit_mod_two_pow, Nat.testBit_div_two_pow, Nat.zero_testBit]
  by_cases hk : k < n
  · have g := G (k + pos)
    rw [Nat.testBit_and, Nat.testBit_mul_two_pow, Nat.testBit_two_pow_sub_one, show k + pos - pos = k by omega] at g
    simp only [hk, decide_true, Bool.true_and, show pos ≤ k + pos by omega] at g
    simp only [hk, decide_true, Bool.true_and]
    exact g
  · rw [decide_eq_false hk]; rfl

/-! The pass. -/

variable {E : Env3} {xs xp : Nat → Nat → Nat}

theorem low16 {v h : Nat} (hv : v < 2^256) (hl : ∀ j, j < 8 → dg v j ≤ h) (hh : h < 2^16) : M16 &&& v = v := by
  have M : M16 = P 8 fun _ => 0xffff := R1_P _
  have e0 : v = P 8 (dg v) := (P_dg 8 v hv).symm
  rw [Nat.and_comm, M]
  conv => lhs; rw [e0]
  rw [P_mask16 8 _ (fun j _ => dg_lt v j)]
  conv => rhs; rw [e0]
  exact P_congr 8 _ _ fun j hj => Nat.mod_eq_of_lt (Nat.lt_of_le_of_lt (hl j hj) hh)

theorem full_ok (i : Nat) (hv : ρ.n i < 2^256) : BOK ρ [⟨i, 0, 0, 2^256 - 1⟩] (ρ.n i) := by
  intro k
  simp only [List.any_cons, List.any_nil, Bool.or_false, Tm.bit]
  rw [Nat.testBit_two_pow_sub_one]
  by_cases hk : k < 256
  · simp [hk]
  · rw [Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hv (Nat.pow_le_pow_right (by decide) (by omega)))]
    simp [hk]

theorem atm_ok {t : Tt} (H : TOK E xs xp ρ t) (hv : ∀ i, ρ.n i < 2^256) (i : Nat) : BOK ρ (atm t i) (ρ.n i) := by
  have f := fct_ok (xs := xs) (xp := xp) H (.v i)
  unfold atm
  split
  · rename_i L hL
    rw [hL] at f
    split
    · rename_i h hh
      cases c : Nat.blt h (2^16)
      · exact full_ok i (hv i)
      · obtain ⟨p, _⟩ := LinOK.proper f hh (hv i)
        have e := low16 (hv i) (fun j hj => (p j hj).1) (Nat.blt_eq.mp c)
        intro k
        show _ = List.any [_] _
        simp only [List.any_cons, List.any_nil, Bool.or_false, Tm.bit]
        conv => lhs; rw [← e]
        rw [Nat.testBit_and]; simp
    · exact full_ok i (hv i)
  · exact full_ok i (hv i)

theorem brule_eq {β : Type} (g : V → Option (List Tm)) (o : Nat) (a : List V) (k : Option (List Tm) → β) :
    brule g o a k = k (brule g o a id) := by
  unfold brule
  split
  · simp only [bif_beq]
    split
    · split
      · rw [bAnd_eq, bAnd_eq _ _ (fun L => id (some L))]; rfl
      · rfl
    split
    · split
      · rw [bOr_eq, bOr_eq]; rfl
      · rfl
    split
    · split
      · rename_i s L _
        cases Nat.blt s 256
        · rfl
        · rw [Bool.cond_true, Bool.cond_true, bShl_eq, bShl_eq _ _ (fun L => id (some L))]; rfl
      · rfl
    split
    · split
      · rename_i s L _
        cases Nat.blt s 256
        · rfl
        · rw [Bool.cond_true, Bool.cond_true, bShr_eq, bShr_eq _ _ (fun L => id (some L))]; rfl
      · rfl
    · rfl
  · rfl

theorem brule_ok {g : V → Option (List Tm)} (G : ∀ x L, g x = some L → BOK ρ L (x.val ρ)) {o : Nat} {a : List V}
    {L : List Tm} (h : brule g o a id = some L) : BOK ρ L (pv E o (vals ρ a) (fun _ => 0) 0) := by
  unfold brule at h
  split at h
  · simp only [bif_beq] at h
    split at h
    · rename_i ho; subst ho
      split at h
      · rename_i c M hM
        rw [bAnd_eq] at h; cases h
        exact bAnd_ok (G _ _ hM)
      · cases h
    split at h
    · rename_i ho; subst ho
      split at h
      · rename_i M N hM hN
        rw [bOr_eq] at h; cases h
        exact bOr_ok (G _ _ hM) (G _ _ hN)
      · cases h
    split at h
    · rename_i ho; subst ho
      split at h
      · rename_i s M hM
        cases c : Nat.blt s 256
        · rw [c] at h; cases h
        rw [c, Bool.cond_true, bShl_eq] at h; cases h
        show BOK ρ _ (if s < 256 then _ else _)
        rw [if_pos (Nat.blt_eq.mp c)]
        exact bShl_ok (G _ _ hM)
      · cases h
    split at h
    · rename_i ho; subst ho
      split at h
      · rename_i s M hM
        cases c : Nat.blt s 256
        · rw [c] at h; cases h
        rw [c, Bool.cond_true, bShr_eq] at h; cases h
        show BOK ρ _ (if s < 256 then _ else _)
        rw [if_pos (Nat.blt_eq.mp c)]
        exact bShr_ok (G _ _ hM)
      · cases h
    · cases h
  · cases h

theorem form_ok {t0 t : Tt} (H0 : TOK E xs xp ρ t0) (H : TOK E xs xp ρ t) (hv : ∀ i, ρ.n i < 2^256) : ∀ (f : Nat) (x : V) (L : List Tm),
    form t0 t f x = some L → BOK ρ L (x.val ρ)
  | 0, _, _, h => by cases h
  | f + 1, x, L, h => by
    unfold form at h
    split at h
    · contradiction
    · cases h; intro k; simp [V.val]
    · rename_i f0 i hf
      cases hf
      split at h
      · rename_i e he
        rw [brule_eq] at h
        split at h
        · rename_i M hM
          cases h
          show BOK ρ _ (ρ.n i)
          rw [(H0 i e he).1]
          exact brule_ok (fun x L h => form_ok H0 H hv f x L h) hM
        · cases h; exact atm_ok H hv _
      · cases h; exact atm_ok H hv _
    · cases h

end
end Falcon4x
