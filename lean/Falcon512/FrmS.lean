/- SPDX-License-Identifier: MIT
   Soundness of the readings of Falcon512/Chk.lean: forms, fields of s2, of the key and of the hashed point. -/
import Falcon512.Chk
import Falcon4x.ChkB
import Falcon4x.ChkA
set_option autoImplicit false

namespace Falcon512
open Falcon4x MLDSA.KS.Evm MLDSA.KS.Evm3
open MLDSA.KS (wadd wmul wsub wshr wshl wand wor wmulmod)
open MLDSA.KS.H4 (fN fN_eq)
open MLDSA.KS.H4.Sim (pv)

/-- Coefficient i of the hashed point in the calldata. -/
def cF (cd : Nat → UInt8) (i : Nat) : Nat := cdword cd (992 - 32 * (i / 16)) / 2^(16 * (i % 16)) % 2^16

/-- The coefficients of s2, plus 2048, and of the key in the calldata of the kernel. -/
abbrev sC (cd : Nat → UInt8) (i : Nat) : Nat := sF cd 1880 i
abbrev kC (cd : Nat → UInt8) (i : Nat) : Nat := kF cd 1024 i

section
variable {E : Env3} {ρ : Va} {t : Tt} {b : Fo}

theorem xor_and (x c : Nat) (hc : c < 2^256) (hx : x < 2^256) : x ^^^ (c &&& x) = (ALL - c) &&& x := by
  apply Nat.eq_of_testBit_eq; intro i
  rw [Nat.testBit_xor, Nat.testBit_and, Nat.testBit_and]
  by_cases hi : i < 256
  · have : (ALL - c).testBit i = !c.testBit i := by
      rw [show ALL - c = 2^256 - (c + 1) by unfold ALL; omega, Nat.testBit_two_pow_sub_succ hc]; simp [hi]
    rw [this]; cases c.testBit i <;> cases x.testBit i <;> rfl
  · rw [Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hx (Nat.pow_le_pow_right (by decide) (by omega)))]; simp

theorem xorC_ok (H : OpT E ρ t) (hv : ∀ i, ρ.n i < 2^256) {o : Nat} {a : List V} {x c : Nat} (h : xorC t o a = some (x, c)) :
    pv E o (vals ρ a) (fun _ => 0) 0 = c &&& ρ.n x := by
  have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
  unfold xorC at h
  split at h
  · rename_i x y
    rw [bif_beq] at h
    split at h
    · rename_i ho; subst ho
      have key : ∀ x y c z, ar t 0x16 (.v x) = [.c c, .v z] → Nat.beq z y = true → ρ.n x ^^^ ρ.n y = (ALL - c) &&& ρ.n y := by
        intro x y c z h1 h2
        have := Nat.eq_of_beq_eq_true h2
        subst this
        have e : ρ.n x = c &&& ρ.n z := ar_ok tk h1 (by simp)
        have l : c < 2^256 := ar_lt H h1 (.c c) (by simp)
        rw [e, Nat.xor_comm, xor_and _ _ l (hv z)]
      show ρ.n x ^^^ ρ.n y = _
      split at h
      · rename_i c z h1
        cases q : Nat.beq z y
        · rw [q] at h; cases h
        · rw [q] at h; cases h; exact key _ _ _ _ h1 q
      · rename_i c z h1 _
        cases q : Nat.beq z x
        · rw [q] at h; cases h
        · rw [q] at h; cases h; rw [Nat.xor_comm]; exact key _ _ _ _ h1 q
      · cases h
    · cases h
  · cases h

theorem frm_ok (H : OpT E ρ t) (hv : ∀ i, ρ.n i < 2^256) : ∀ (f : Nat), FoOK ρ (frm t f)
  | 0, _, _, h => by cases h
  | f + 1, x, L, h => by
    have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
    have at0 : ∀ i, BOK ρ (atm .l i) (ρ.n i) := fun i => atm_ok (E := E) (xs := fun _ _ => 0) (xp := fun _ _ => 0) (t := .l) (fun _ _ h => by cases h) hv i
    unfold frm at h
    split at h
    · contradiction
    · cases h; intro k; simp [V.val]
    · rename_i f0 i hf
      cases hf
      split at h
      · rename_i e he
        have ev := (H i e he).2.1
        split at h
        · rename_i x c hx
          split at h
          · rename_i M hM
            rw [bAnd_eq] at h
            cases h
            show BOK ρ _ (ρ.n i)
            rw [ev, xorC_ok H hv hx]
            exact bAnd_ok (frm_ok H hv f _ _ hM)
          · cases h; exact at0 _
        · rw [brule_eq] at h
          split at h
          · rename_i M hM
            cases h
            show BOK ρ _ (ρ.n i)
            rw [ev]
            exact brule_ok (fun x L h => frm_ok H hv f x L h) hM
          · cases h; exact at0 _
      · cases h; exact at0 _
    · cases h

theorem sIdC_ok (H : OpT E ρ t) (B : FoOK ρ b) {v : V} {pos n i : Nat} (h : sIdC t (fv b v pos n) = some i) :
    v.val ρ / 2^pos % 2^n = sC E.toEnv.cd i := by
  generalize hx : fv b v pos n = x at h
  unfold sIdC at h
  split at h
  · rename_i a p w
    split at h
    · rename_i o k f he
      cases c : (Nat.beq o 0x35 && Nat.beq w 12 && Nat.ble 1920 k && Nat.beq ((k - 1920) % 12) 0 && Nat.ble 160 p && Nat.beq ((p - 160) % 12) 0 && Nat.blt p 256)
      · rw [c] at h; cases h
      rw [c, Bool.cond_true] at h
      cases h
      simp only [Bool.and_eq_true, Nat.ble_eq, Nat.blt_eq] at c
      obtain ⟨⟨⟨⟨⟨⟨c1, c2⟩, c3⟩, c4⟩, c5⟩, c6⟩, c7⟩ := c
      have c1 := Nat.eq_of_beq_eq_true c1
      have c2 := Nat.eq_of_beq_eq_true c2
      have c4 := Nat.eq_of_beq_eq_true c4
      have c6 := Nat.eq_of_beq_eq_true c6
      subst c1 c2
      rw [fv_ok B hx, (H a _ he).2.1]
      show cdword E.toEnv.cd k / _ % _ = _
      unfold sC sF
      have e1 : (8 * ((k - 1920) / 12) + (p - 160) / 12) / 8 = (k - 1920) / 12 := by omega
      have e2 : (8 * ((k - 1920) / 12) + (p - 160) / 12) % 8 = (p - 160) / 12 := by omega
      rw [e1, e2, show 1880 + (40 + 12 * ((k - 1920) / 12)) = k by omega, show 160 + 12 * ((p - 160) / 12) = p by omega]
    · cases h
  · cases h

theorem hIdC_ok (H : OpT E ρ t) (B : FoOK ρ b) {v : V} {pos n i : Nat} (h : hIdC t (fv b v pos n) = some i) :
    v.val ρ / 2^pos % 2^n = cF E.toEnv.cd i := by
  generalize hx : fv b v pos n = x at h
  unfold hIdC at h
  split at h
  · rename_i a p w
    split at h
    · rename_i o k f he
      cases c : (Nat.beq o 0x35 && Nat.beq w 16 && Nat.ble k 992 && Nat.beq (k % 32) 0 && Nat.beq (p % 16) 0 && Nat.blt p 256)
      · rw [c] at h; cases h
      rw [c, Bool.cond_true] at h
      cases h
      simp only [Bool.and_eq_true, Nat.ble_eq, Nat.blt_eq] at c
      obtain ⟨⟨⟨⟨⟨c1, c2⟩, c3⟩, c4⟩, c5⟩, c6⟩ := c
      have c1 := Nat.eq_of_beq_eq_true c1
      have c2 := Nat.eq_of_beq_eq_true c2
      have c4 := Nat.eq_of_beq_eq_true c4
      have c5 := Nat.eq_of_beq_eq_true c5
      subst c1 c2
      rw [fv_ok B hx, (H a _ he).2.1]
      show cdword E.toEnv.cd k / _ % _ = _
      unfold cF
      have e1 : (16 * ((992 - k) / 32) + p / 16) / 16 = (992 - k) / 32 := by omega
      have e2 : (16 * ((992 - k) / 32) + p / 16) % 16 = p / 16 := by omega
      rw [e1, e2, show 992 - 32 * ((992 - k) / 32) = k by omega, show 16 * (p / 16) = p by omega]
    · cases h
  · cases h

theorem cdC_ok (H : OpT E ρ t) {a c : Nat} (h : cdC t a c = true) : ρ.n a = cdword E.toEnv.cd (1024 + 32 * c) := by
  unfold cdC at h
  split at h
  · rename_i o k f he
    rw [Bool.and_eq_true] at h
    have h1 := Nat.eq_of_beq_eq_true h.1
    have h2 := Nat.eq_of_beq_eq_true h.2
    subst h1 h2
    rw [(H a _ he).2.1]; rfl
  · cases h

theorem kcC_ok (H : OpT E ρ t) {L : List Tm} {v pos w i : Nat} (hw : 14 ≤ w) (hL : BOK ρ L v) (h : kcC t L pos w i = true) :
    v / 2^pos % 2^w = kC E.toEnv.cd i := by
  unfold kcC at h
  simp only [fN_eq] at h
  unfold kC kF
  cases c : Nat.blt (i / 16 % 8) 7
  · rw [c, Bool.cond_false, Bool.and_eq_true] at h
    rw [if_neg (by intro x; rw [Nat.blt_eq.mpr x] at c; cases c)]
    obtain ⟨h1, h2⟩ := h
    have g : ∀ e, e < 7 → v / 2^(pos + 2 * e) % 4 = cdword E.toEnv.cd (1024 + 32 * (7 * (i / 16 / 8) + e)) / 2^(16 * (i % 16) + 14) % 4 := by
      intro e he
      have q := List.all_eq_true.mp h1 e (List.mem_range.mpr he)
      split at q
      · rename_i a p hf
        rw [Bool.and_eq_true] at q
        have q1 := Nat.eq_of_beq_eq_true q.1
        rw [← cdC_ok H q.2, ← q1]
        exact fld_ok hL hf
      · cases q
    have z := emp_ok hL h2
    have g' : ∀ e, e < 7 → v / 2^pos / 2^(2 * e) % 4 = cdword E.toEnv.cd (1024 + 32 * (7 * (i / 16 / 8) + e)) / 2^(16 * (i % 16) + 14) % 4 := by
      intro e he; rw [Nat.div_div_eq_div_mul, ← Nat.pow_add]; exact g e he
    rw [Nat.pow_add, ← Nat.div_div_eq_div_mul] at z
    have g0 := g' 0 (by omega); have g1 := g' 1 (by omega); have g2 := g' 2 (by omega); have g3 := g' 3 (by omega)
    have g4 := g' 4 (by omega); have g5 := g' 5 (by omega); have g6 := g' 6 (by omega)
    simp only [List.range, List.range.loop, List.foldr]
    rw [← g0, ← g1, ← g2, ← g3, ← g4, ← g5, ← g6]
    clear g g' g0 g1 g2 g3 g4 g5 g6 h1 h2
    generalize v / 2^pos = x at *
    obtain ⟨u, rfl⟩ : ∃ u, w = 14 + u := ⟨w - 14, by omega⟩
    rw [show 14 + u - 14 = u by omega] at z
    rw [Nat.pow_add, Nat.mod_mul, z]
    omega
  · rw [c, Bool.cond_true] at h
    rw [if_pos (Nat.blt_eq.mp c)]
    split at h
    · rename_i a p hf
      rw [Bool.and_eq_true] at h
      rw [← cdC_ok H h.2, ← Nat.eq_of_beq_eq_true h.1]
      exact fld_ok hL hf
    · cases h

theorem lan8_ok {id : Option (Nat × Nat × Nat) → Option Nat} {F : Nat → Nat} {v : V} (hid : ∀ pos n i, id (fv b v pos n) = some i → v.val ρ / 2^pos % 2^n = F i)
    {k : Nat} (h : lan8 id b v k = true) : ∀ j, j < 8 → dg (v.val ρ) j = F (8 * k + j) := by
  intro j hj
  have := List.all_eq_true.mp h j (List.mem_range.mpr hj)
  split at this
  · rename_i x hx
    rw [← Nat.eq_of_beq_eq_true this]; exact hid _ _ _ hx
  · cases this

theorem lanC_ok (H : OpT E ρ t) (B : FoOK ρ b) {a w : Nat} (h : lanC t b a w = true) : ∀ j, j < 8 → dg (ρ.n a) j = kC E.toEnv.cd (kix w j) := by
  intro j hj
  unfold lanC at h
  split at h
  · rename_i L hL
    have := List.all_eq_true.mp h j (List.mem_range.mpr hj)
    rw [fN_eq] at this
    exact kcC_ok H (by decide) (B _ _ hL) this
  · cases h

end
end Falcon512
