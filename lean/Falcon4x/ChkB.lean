/- SPDX-License-Identifier: MIT
   Soundness of the range checks and of the reading of the key. -/
import Falcon4x.ChkS
set_option autoImplicit false

namespace Falcon4x
open MLDSA.KS.Evm MLDSA.KS.Evm3
open MLDSA.KS (wadd wmul wsub wshr wshl wand wor wmulmod)
open MLDSA.KS.H4 (fN fN_eq)
open MLDSA.KS.H4.Sim (pv)

theorem kF_lt (cd : Nat → UInt8) (kp i : Nat) : kF cd kp i < 2^14 := by
  unfold kF
  split
  · exact Nat.mod_lt _ (by decide)
  · simp only [List.range, List.range.loop, List.foldr]; omega

section
variable {E : Env3} {ρ : Va} {t : Tt} {b : Fo}

theorem cdK_ok (H : OpT E ρ t) {a c : Nat} (h : cdK t a c = true) : ρ.n a = cdword E.toEnv.cd (ρ.b 2 + 32 * c) := by
  unfold cdK at h
  split at h
  · rename_i o k f he
    rw [Bool.and_eq_true] at h
    have h1 := Nat.eq_of_beq_eq_true h.1
    have h2 := Nat.eq_of_beq_eq_true h.2
    subst h1 h2
    rw [(H a _ he).2.1]; rfl
  · cases h

theorem kcOK_ok (H : OpT E ρ t) {L : List Tm} {v pos w i : Nat} (hw : 14 ≤ w) (hL : BOK ρ L v) (h : kcOK t L pos w i = true) :
    v / 2^pos % 2^w = kF E.toEnv.cd (ρ.b 2) i := by
  unfold kcOK at h
  simp only [fN_eq] at h
  unfold kF
  cases c : Nat.blt (i / 16 % 8) 7
  · rw [c, Bool.cond_false, Bool.and_eq_true] at h
    rw [if_neg (by intro x; rw [Nat.blt_eq.mpr x] at c; cases c)]
    obtain ⟨h1, h2⟩ := h
    have g : ∀ e, e < 7 → v / 2^(pos + 2 * e) % 4 = cdword E.toEnv.cd (ρ.b 2 + 32 * (7 * (i / 16 / 8) + e)) / 2^(16 * (i % 16) + 14) % 4 := by
      intro e he
      have q := List.all_eq_true.mp h1 e (List.mem_range.mpr he)
      split at q
      · rename_i a p hf
        rw [Bool.and_eq_true] at q
        have q1 := Nat.eq_of_beq_eq_true q.1
        rw [← cdK_ok H q.2, ← q1]
        exact fld_ok hL hf
      · cases q
    have z := emp_ok hL h2
    have g' : ∀ e, e < 7 → v / 2^pos / 2^(2 * e) % 4 = cdword E.toEnv.cd (ρ.b 2 + 32 * (7 * (i / 16 / 8) + e)) / 2^(16 * (i % 16) + 14) % 4 := by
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
      rw [← cdK_ok H h.2, ← Nat.eq_of_beq_eq_true h.1]
      exact fld_ok hL hf
    · cases h

theorem mask_iff (c x : Nat) (hc : c < 2^16) (hx : x < 2^256) : P16 16 (fun _ => c) &&& x = 0 ↔ ∀ m, m < 16 → c &&& d16 x m = 0 := by
  rw [zero_iff _ (Nat.and_lt_two_pow _ hx)]
  have e : ∀ m, m < 16 → d16 (P16 16 (fun _ => c) &&& x) m = c &&& d16 x m := by
    intro m hm; rw [d16_and, d16_P 16 _ (fun _ _ => hc) m hm]
  exact ⟨fun h m hm => by rw [← e m hm]; exact h m hm, fun h m hm => by rw [e m hm]; exact h m hm⟩

def mkd (mk x : Nat) : Nat := if mk = 0 then x else mk &&& x

theorem or_zero (a b : Nat) : a ||| b = 0 ↔ a = 0 ∧ b = 0 := by
  constructor
  · intro h
    have k : ∀ i, a.testBit i = false ∧ b.testBit i = false := by
      intro i
      have := congrArg (·.testBit i) h
      simpa [Nat.testBit_or] using this
    exact ⟨Nat.eq_of_testBit_eq fun i => by rw [(k i).1, Nat.zero_testBit], Nat.eq_of_testBit_eq fun i => by rw [(k i).2, Nat.zero_testBit]⟩
  · rintro ⟨rfl, rfl⟩; rfl

theorem orT_ok (H : OpT E ρ t) : ∀ (f mk : Nat) (v : V) (l : List (Nat × V)), orT t f mk v = some l →
    (mkd mk (v.val ρ) = 0 ↔ ∀ e ∈ l, mkd e.1 (e.2.val ρ) = 0)
  | 0, _, _, _, h => by cases h
  | f + 1, mk, v, l, h => by
    have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
    unfold orT at h
    split at h
    · rename_i x y hx
      split at h
      · cases h; simp
      · split at h
        · rename_i l1 l2 h1 h2
          cases h
          have e : v.val ρ = x.val ρ ||| y.val ρ := ar_ok tk hx (by simp)
          have i1 := orT_ok H f mk x l1 h1
          have i2 := orT_ok H f mk y l2 h2
          have : mkd mk (v.val ρ) = mkd mk (x.val ρ) ||| mkd mk (y.val ρ) := by
            unfold mkd; rw [e]; split
            · rfl
            · rw [Nat.and_or_distrib_left]
          rw [this, or_zero, i1, i2]
          simp only [List.mem_append]
          exact ⟨fun h e he => he.elim (h.1 e) (h.2 e), fun h => ⟨fun e he => h e (Or.inl he), fun e he => h e (Or.inr he)⟩⟩
        · cases h
    · split at h
      · rename_i c x hx
        cases q : (Nat.beq mk 0 && !Nat.beq c 0)
        · rw [q] at h; cases h
        rw [q, Bool.cond_true] at h
        rw [Bool.and_eq_true] at q
        have q1 := Nat.eq_of_beq_eq_true q.1
        subst q1
        have q2 : c ≠ 0 := by rintro rfl; simp at q
        have e : v.val ρ = c &&& x.val ρ := ar_ok tk hx (by simp)
        have i1 := orT_ok H f c x l h
        rw [← i1]
        unfold mkd
        rw [if_pos rfl, if_neg q2, e]
      · cases h; simp

theorem val_lt (hv : ∀ i, ρ.n i < 2^256) {a : List V} {o : Nat} {x : V} (h : ar t o x = a) (ha : a ≠ []) : x.val ρ < 2^256 := by
  unfold ar at h
  split at h
  · exact hv _
  · exact absurd h.symm ha

theorem gleaf (H : OpT E ρ t) (B : FoOK ρ b) (hv : ∀ i, ρ.n i < 2^256) {a : Nat} {l : List Nat} (h : gAll t b a = some l) :
    mkd k1000 (ρ.n a) = 0 ↔ ∀ i ∈ l, sF E.toEnv.cd (ρ.b 1) i ≠ 0 := by
  obtain ⟨f, e1, e2⟩ := gAll_ok H B h
  unfold mkd
  rw [if_neg (by decide), k1000_P, mask_iff _ _ (by decide) (hv a)]
  have k : ∀ m, m < 16 → (4096 &&& d16 (ρ.n a) m = 0 ↔ sF E.toEnv.cd (ρ.b 1) (f m) ≠ 0) := by
    intro m hm; rw [e2 m hm]; exact s2_bit _ (sF_lt _ _ _)
  rw [e1]
  simp only [List.mem_reverse, List.mem_map, List.mem_range]
  constructor
  · rintro h i ⟨m, hm, rfl⟩; exact (k m hm).mp (h m hm)
  · intro h m hm; exact (k m hm).mpr (h _ ⟨m, hm, rfl⟩)

theorem L16_ok (H : OpT E ρ t) (B : FoOK ρ b) (hv : ∀ i, ρ.n i < 2^256) : ∀ (l : List (Nat × V)) (r : List Nat), L16 t b l = some r →
    (∀ e ∈ l, e.1 = k1000) → ((∀ e ∈ l, mkd e.1 (e.2.val ρ) = 0) ↔ ∀ i ∈ r, sF E.toEnv.cd (ρ.b 1) i ≠ 0)
  | [], r, h, _ => by cases h; simp
  | (mk, v) :: l, r, h, hk => by
    unfold L16 at h
    split at h
    · contradiction
    · rename_i a l' heq
      cases heq
      split at h
      · rename_i x y hx hy
        cases h
        have ih := L16_ok H B hv l y hy (fun e he => hk e (List.mem_cons_of_mem _ he))
        have g := gleaf H B hv hx
        have := hk _ (List.mem_cons_self ..)
        simp only at this
        subst this
        rw [List.forall_mem_cons, ih]
        show (mkd k1000 (ρ.n a) = 0 ∧ _) ↔ _
        rw [g]
        simp only [List.mem_append]
        exact ⟨fun h e he => he.elim (h.1 e) (h.2 e), fun h => ⟨fun e he => h e (Or.inl he), fun e he => h e (Or.inr he)⟩⟩
      · cases h
    · cases h

theorem kBad_ok (H : OpT E ρ t) (B : FoOK ρ b) (hv : ∀ i, ρ.n i < 2^256) {i : Nat} {v : V} (h : kBad t b i v = true) :
    mkd k8000 (v.val ρ) = 0 ↔ ∀ m, m < 16 → kF E.toEnv.cd (ρ.b 2) (16 * i + m) ≤ 12288 := by
  have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
  unfold kBad at h
  split at h
  · rename_i x y hx
    split at h
    · rename_i c x' L hy hL
      simp only [Bool.and_eq_true] at h
      obtain ⟨⟨h1, h2⟩, h3⟩ := h
      have h1 := Nat.eq_of_beq_eq_true h1
      have h2 := veq_sound h2
      subst h1 h2
      have e1 : v.val ρ = x.val ρ ||| y.val ρ := ar_ok tk hx (by simp)
      have e2 : y.val ρ = (k4fff + x.val ρ) % 2^256 := ar_ok tk hy (by simp)
      have xl := ar_lt H hx x (by simp)
      have vl := val_lt hv hx (by simp)
      have k : ∀ m, m < 16 → d16 (x.val ρ) m = kF E.toEnv.cd (ρ.b 2) (16 * i + m) := fun m hm =>
        kcOK_ok H (by decide) (B _ _ hL) (List.all_eq_true.mp h3 m (List.mem_range.mpr hm))
      have kl : ∀ m, m < 16 → d16 (x.val ρ) m < 2^14 := fun m hm => by rw [k m hm]; exact kF_lt _ _ _
      unfold mkd
      rw [if_neg (by decide), k8000_P, mask_iff _ _ (by decide) vl]
      have g : ∀ m, m < 16 → (0x8000 &&& d16 (v.val ρ) m = 0 ↔ kF E.toEnv.cd (ρ.b 2) (16 * i + m) ≤ 12288) := by
        intro m hm
        rw [e1, d16_or, e2, k4fff_P, add_4fff _ xl kl m hm, key_bit _ (kl m hm), k m hm]
      exact ⟨fun h m hm => (g m hm).mp (h m hm), fun h m hm => (g m hm).mpr (h m hm)⟩
    · cases h
  · cases h

theorem kBads_ok (H : OpT E ρ t) (B : FoOK ρ b) (hv : ∀ i, ρ.n i < 2^256) : ∀ (l : List (Nat × V)) (n : Nat), kBads t b l n = true →
    ((∀ e ∈ l, mkd e.1 (e.2.val ρ) = 0) ↔ ∀ i, i < 16 * n → kF E.toEnv.cd (ρ.b 2) i ≤ 12288)
  | [], n, h => by
    have := Nat.eq_of_beq_eq_true h
    subst this; simp
  | (mk, v) :: l, 0, h => by cases h
  | (mk, v) :: l, n + 1, h => by
    simp only [kBads, Bool.and_eq_true] at h
    obtain ⟨⟨h1, h2⟩, h3⟩ := h
    have h1 := Nat.eq_of_beq_eq_true h1
    subst h1
    rw [List.forall_mem_cons, kBads_ok H B hv l n h3, kBad_ok H B hv h2]
    constructor
    · rintro ⟨a, b⟩ i hi
      by_cases c : i < 16 * n
      · exact b i c
      · have := a (i - 16 * n) (by omega)
        rw [show 16 * n + (i - 16 * n) = i by omega] at this; exact this
    · intro h; exact ⟨fun m hm => h _ (by omega), fun i hi => h i (by omega)⟩

/-- The word `bad` is 0 when no coefficient of s2 is -2048 and, for a key in the calldata, every coefficient is below q. -/
theorem chkB_ok (H : OpT E ρ t) (B : FoOK ρ b) (hv : ∀ i, ρ.n i < 2^256) (C : Cf) (hM : C.M % 2 = 0) (h : chkB C t b = true) :
    ρ.n C.bad = 0 ↔ (∀ i, i < 8 * C.M → sF E.toEnv.cd (ρ.b 1) i ≠ 0) ∧
      (C.st = false → ∀ i, i < 8 * C.M → kF E.toEnv.cd (ρ.b 2) i ≤ 12288) := by
  unfold chkB at h
  split at h
  · rename_i l hl
    have o := orT_ok H _ _ _ _ hl
    have o : ρ.n C.bad = 0 ↔ ∀ e ∈ l, mkd e.1 (e.2.val ρ) = 0 := o
    simp only [Bool.and_eq_true] at h
    obtain ⟨h1, h2⟩ := h
    split at h1
    · rename_i r hr
      obtain ⟨_, p2⟩ := perm_ok h1
      have a1 := L16_ok H B hv _ r hr (by
        intro e he
        exact Nat.eq_of_beq_eq_true (List.mem_filter.mp he).2)
      have a2 : ((∀ e ∈ (l.filter fun e => !isC0 e.2).filter (fun e => !Nat.beq e.1 k1000), mkd e.1 (e.2.val ρ) = 0) ↔
          (C.st = false → ∀ i, i < 8 * C.M → kF E.toEnv.cd (ρ.b 2) i ≤ 12288)) := by
        cases hs : C.st
        · rw [hs, Bool.cond_false] at h2
          have := kBads_ok H B hv _ _ h2
          rw [this, show 16 * (C.M / 2) = 8 * C.M by omega]; simp
        · rw [hs, Bool.cond_true] at h2
          rw [List.isEmpty_iff.mp h2]; simp
      rw [o, ← a2]
      have a3 : (∀ i, i < 8 * C.M → sF E.toEnv.cd (ρ.b 1) i ≠ 0) ↔ ∀ i ∈ r, sF E.toEnv.cd (ρ.b 1) i ≠ 0 :=
        ⟨fun h i hi => h i ((p2 i).mp hi), fun h i hi => h i ((p2 i).mpr hi)⟩
      rw [a3, ← a1]
      constructor
      · intro h
        exact ⟨fun e he => h e (List.mem_filter.mp (List.mem_filter.mp he).1).1, fun e he => h e (List.mem_filter.mp (List.mem_filter.mp he).1).1⟩
      · rintro ⟨g1, g2⟩ e he
        by_cases z : isC0 e.2 = true
        · have : e.2 = .c 0 := by
            unfold isC0 at z; split at z
            · assumption
            · cases z
          rw [this]; unfold mkd V.val; split
          · rfl
          · exact Nat.and_zero _
        · have m1 : e ∈ l.filter fun e => !isC0 e.2 := List.mem_filter.mpr ⟨he, by simpa using z⟩
          by_cases y : Nat.beq e.1 k1000 = true
          · exact g1 e (List.mem_filter.mpr ⟨m1, y⟩)
          · exact g2 e (List.mem_filter.mpr ⟨m1, by cases q : Nat.beq e.1 k1000; rfl; exact absurd q y⟩)
    · cases h1
  · cases h

/-- What a lane of a word of the key is: d = 1, the multiple by zeta. -/
def kL (st : Bool) (E : Env3) (ρ : Va) (d i : Nat) : Nat :=
  if st then ρ.n (2 + 2 * (i / 16) + d) / 2^(16 * (i % 16)) % 2^16 else kF E.toEnv.cd (ρ.b 2) i

theorem lanK_ok (H : OpT E ρ t) (B : FoOK ρ b) {st : Bool} {a w d : Nat} (h : lanK st t b a w d = true) :
    ∀ j, j < 8 → dg (ρ.n a) j = kL st E ρ d (kix w j) := by
  intro j hj
  unfold lanK at h
  split at h
  · rename_i L hL
    have := List.all_eq_true.mp h j (List.mem_range.mpr hj)
    rw [fN_eq] at this
    unfold kL
    cases st
    · exact kcOK_ok H (by decide) (B _ _ hL) this
    · rw [Bool.cond_true] at this
      unfold ksOK at this
      split at this
      · rename_i a p hf
        rw [Bool.and_eq_true] at this
        rw [if_pos rfl, ← Nat.eq_of_beq_eq_true this.1, ← Nat.eq_of_beq_eq_true this.2]
        exact fld_ok (B _ _ hL) hf
      · cases this
  · cases h

end
end Falcon4x
