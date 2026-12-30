/- SPDX-License-Identifier: MIT
   Soundness of `Falcon4x/Chk.lean`: fields of s2 and of the key, squared norm, range checks. -/
import Falcon4x.Chk
import Falcon4x.BitsS
import Falcon4x.PB
set_option autoImplicit false

namespace Falcon4x
open MLDSA.KS.Evm MLDSA.KS.Evm3
open MLDSA.KS (wadd wmul wsub wshr wshl wand wor wmulmod)
open MLDSA.KS.H4 (fN fN_eq)
open MLDSA.KS.H4.Sim (pv)

/-- Coefficient i of s2 plus 2048, sp: address of the 12-bit fields in the calldata. -/
def sF (cd : Nat → UInt8) (sp i : Nat) : Nat := cdword cd (sp + (40 + 12 * (i / 8))) / 2^(160 + 12 * (i % 8)) % 2^12

/-- Coefficient i of the key in the calldata at kp. -/
def kF (cd : Nat → UInt8) (kp i : Nat) : Nat :=
  if i / 16 % 8 < 7 then cdword cd (kp + 32 * (7 * (i / 16 / 8) + i / 16 % 8)) / 2^(16 * (i % 16)) % 2^14
  else (List.range 7).foldr (fun e s => cdword cd (kp + 32 * (7 * (i / 16 / 8) + e)) / 2^(16 * (i % 16) + 14) % 4 + 4 * s) 0

/-! Sums over lists and ranges. -/

def lsum (f : Nat → Nat) : List Nat → Nat
  | [] => 0
  | a :: l => f a + lsum f l

/-- f 0 + ... + f (n - 1). -/
def rsum (f : Nat → Nat) : Nat → Nat
  | 0 => 0
  | n + 1 => rsum f n + f n

theorem lsum_append (f : Nat → Nat) : ∀ l m, lsum f (l ++ m) = lsum f l + lsum f m
  | [], _ => by simp [lsum]
  | a :: l, m => by simp only [List.cons_append, lsum, lsum_append f l m]; omega

theorem lsum_erase (f : Nat → Nat) (n : Nat) : ∀ l : List Nat, n ∈ l → lsum f l = f n + lsum f (l.erase n)
  | [], h => by cases h
  | a :: l, h => by
    by_cases e : a = n
    · subst e; simp [lsum]
    · rw [List.erase_cons_tail (by simpa using e)]
      simp only [lsum]
      rw [lsum_erase f n l (by rcases List.mem_cons.mp h with rfl | h; exact absurd rfl e; exact h)]
      omega

theorem lsum_range (f : Nat → Nat) : ∀ (n : Nat) (l : List Nat), (∀ i, i < n → i ∈ l) → l.length = n → lsum f l = rsum f n
  | 0, l, _, h => by rw [List.length_eq_zero_iff.mp h]; rfl
  | n + 1, l, hm, h => by
    have h1 := hm n (by omega)
    rw [lsum_erase f n l h1, lsum_range f n (l.erase n) (fun i hi => (List.mem_erase_of_ne (by omega)).mpr (hm i (by omega)))
      (by rw [List.length_erase_of_mem h1]; omega)]
    simp only [rsum]; omega

theorem perm_ok {l : List Nat} {n : Nat} (h : perm l n = true) : l.length = n ∧ ∀ i, i ∈ l ↔ i < n := by
  unfold perm at h
  rw [Bool.and_eq_true] at h
  have h2 := Nat.eq_of_beq_eq_true h.2
  refine ⟨Nat.eq_of_beq_eq_true h.1, fun i => ?_⟩
  have key : ∀ (l : List Nat) (a : Nat), (l.foldl (fun a i => fN (Nat.lor a (2^i)) fun a => a) a).testBit i = (a.testBit i || decide (i ∈ l)) := by
    intro l
    induction l with
    | nil => intro a; simp
    | cons b l ih =>
      intro a
      rw [List.foldl_cons, ih, fN_eq]
      show ((a ||| 2^b).testBit i || _) = _
      rw [Nat.testBit_or, Nat.testBit_two_pow]
      by_cases e : b = i
      · subst e; simp
      · have : ¬ i = b := fun h => e h.symm
        simp [e, this]
  have k := key l 0
  rw [h2, Nat.testBit_two_pow_sub_one, Nat.zero_testBit, Bool.false_or] at k
  exact (decide_eq_decide.mp k).symm

/-! Fields. -/

section
variable {E : Env3} {ρ : Va} {t : Tt} {b : Fo}

/-- The operations of the table hold. -/
def OpT (E : Env3) (ρ : Va) (t : Tt) : Prop := ∀ i e, t.get i = some e → e.f = .no ∧ ρ.n i = pv E e.o (vals ρ e.a) (fun _ => 0) 0 ∧
  ∀ v ∈ e.a, v.val ρ < 2^256

theorem OpT.tok (H : OpT E ρ t) (xs xp : Nat → Nat → Nat) : TOK E xs xp ρ t := by
  intro i e h
  obtain ⟨h1, h2, _⟩ := H i e h
  exact ⟨h2, by rw [h1]; trivial⟩

def FoOK (ρ : Va) (b : Fo) : Prop := ∀ x L, b x = some L → BOK ρ L (x.val ρ)

variable (H : OpT E ρ t) (B : FoOK ρ b)

theorem fv_ok (B : FoOK ρ b) {v : V} {pos n a p w : Nat} (h : fv b v pos n = some (a, p, w)) :
    v.val ρ / 2^pos % 2^n = ρ.n a / 2^p % 2^w := by
  unfold fv at h
  split at h
  · rename_i L hL; exact fld_ok (B _ _ hL) h
  · cases h

theorem sId_ok (H : OpT E ρ t) (B : FoOK ρ b) {v : V} {pos n i : Nat} (h : sId t (fv b v pos n) = some i) :
    v.val ρ / 2^pos % 2^n = sF E.toEnv.cd (ρ.b 1) i := by
  generalize hx : fv b v pos n = x at h
  unfold sId at h
  split at h
  · rename_i a p w
    split at h
    · rename_i o k f he
      cases c : (Nat.beq o 0x35 && Nat.beq w 12 && Nat.ble 40 k && Nat.beq ((k - 40) % 12) 0 && Nat.ble 160 p && Nat.beq ((p - 160) % 12) 0 && Nat.blt p 256)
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
      show cdword E.toEnv.cd (ρ.b 1 + k) / _ % _ = _
      unfold sF
      have e1 : (8 * ((k - 40) / 12) + (p - 160) / 12) / 8 = (k - 40) / 12 := by omega
      have e2 : (8 * ((k - 40) / 12) + (p - 160) / 12) % 8 = (p - 160) / 12 := by omega
      rw [e1, e2, show 40 + 12 * ((k - 40) / 12) = k by omega, show 160 + 12 * ((p - 160) / 12) = p by omega]
    · cases h
  · cases h

theorem L8_ok {f : Nat → Option Nat} : ∀ {n : Nat} {l : List Nat}, L8 f n = some l → l.length = n ∧ ∀ m, m < n → l[n - 1 - m]? = f m
  | 0, l, h => by cases h; exact ⟨rfl, fun _ h => by omega⟩
  | n + 1, l, h => by
    unfold L8 at h
    split at h
    · rename_i x r hx hr
      cases h
      obtain ⟨h1, h2⟩ := L8_ok hr
      refine ⟨by simp [h1], fun m hm => ?_⟩
      by_cases e : m = n
      · subst e; simp [hx]
      · rw [show n + 1 - 1 - m = (n - 1 - m) + 1 by omega, List.getElem?_cons_succ]
        exact h2 m (by omega)
    · cases h

theorem L8_some {f : Nat → Option Nat} {n : Nat} {l : List Nat} (h : L8 f n = some l) {m : Nat} (hm : m < n) : ∃ i, f m = some i ∧ i ∈ l := by
  obtain ⟨h1, h2⟩ := L8_ok h
  have := h2 m hm
  rw [List.getElem?_eq_getElem (by omega)] at this
  exact ⟨_, this.symm, List.getElem_mem _⟩

theorem L8_mem {f : Nat → Option Nat} : ∀ {n : Nat} {l : List Nat}, L8 f n = some l → ∀ i ∈ l, ∃ m, m < n ∧ f m = some i
  | 0, l, h, i, hi => by cases h; cases hi
  | n + 1, l, h, i, hi => by
    unfold L8 at h
    split at h
    · rename_i x r hx hr
      cases h
      rcases List.mem_cons.mp hi with rfl | hi
      · exact ⟨n, by omega, hx⟩
      · obtain ⟨m, h1, h2⟩ := L8_mem hr i hi
        exact ⟨m, by omega, h2⟩
    · cases h

theorem ar_lt (H : OpT E ρ t) {o : Nat} {x : V} {a : List V} (h : ar t o x = a) : ∀ v ∈ a, v.val ρ < 2^256 := by
  intro v hv
  unfold ar at h
  split at h
  · rename_i i
    split at h
    · rename_i e he
      rw [bif_beq] at h
      split at h
      · subst h; exact (H i e he).2.2 v hv
      · subst h; cases hv
    · subst h; cases hv
  · subst h; cases hv

theorem k1000_P : k1000 = P16 16 fun _ => 4096 := by decide
theorem k4fff_P : k4fff = P16 16 fun _ => 0x4fff := by decide
theorem k8000_P : k8000 = P16 16 fun _ => 0x8000 := by decide

theorem sF_lt (cd : Nat → UInt8) (sp i : Nat) : sF cd sp i < 2^12 := Nat.mod_lt _ (by decide)

theorem gAll_ok (H : OpT E ρ t) (B : FoOK ρ b)  {a : Nat} {l : List Nat} (h : gAll t b a = some l) :
    ∃ f : Nat → Nat, l = ((List.range 16).map f).reverse ∧ ∀ m, m < 16 → d16 (ρ.n a) m = 4096 - sF E.toEnv.cd (ρ.b 1) (f m) := by
  unfold gAll at h
  split at h
  · rename_i k w hw
    cases c : Nat.beq k k1000
    · rw [c] at h; cases h
    rw [c, Bool.cond_true] at h
    have c := Nat.eq_of_beq_eq_true c
    subst c
    have e1 : ρ.n a = wsub k1000 (w.val ρ) := ar_ok (H.tok (fun _ _ => 0) (fun _ _ => 0)) hw (by simp)
    have wl : w.val ρ < 2^256 := ar_lt H hw w (by simp)
    have hs : ∀ m, m < 16 → ∃ i, l[15 - m]? = some i ∧ d16 (w.val ρ) m = sF E.toEnv.cd (ρ.b 1) i := by
      intro m hm
      obtain ⟨h1, h2⟩ := L8_ok h
      have g := h2 m hm
      obtain ⟨i, h3, _⟩ := L8_some h hm
      exact ⟨i, by rw [← h3]; exact g, sId_ok H B h3⟩
    have hd : ∀ j, j < 16 → d16 (w.val ρ) j ≤ 4096 := by
      intro j hj; obtain ⟨i, _, e⟩ := hs j hj; have := sF_lt E.toEnv.cd (ρ.b 1) i; omega
    refine ⟨fun m => l.getD (15 - m) 0, ?_, ?_⟩
    · have ll := (L8_ok h).1
      apply List.ext_getElem
      · simp [ll]
      · intro i h1 h2
        simp only [List.getElem_reverse, List.getElem_map, List.getElem_range, List.length_map, List.length_range]
        rw [List.getD_eq_getElem?_getD, show 15 - (16 - 1 - i) = i by omega, List.getElem?_eq_getElem h1]; rfl
    · intro m hm
      obtain ⟨i, h3, h4⟩ := hs m hm
      have : wsub k1000 (w.val ρ) = (P16 16 (fun _ => 4096) + (2^256 - w.val ρ % 2^256)) % 2^256 := by rw [← k1000_P]; rfl
      rw [e1, this, sub_1000 _ wl hd m hm, h4]; simp only [List.getD_eq_getElem?_getD, h3]; rfl
  · cases h


/-! The squared norm. -/

/-- y (4096 - y) for the coefficient i. -/
def yy (cd : Nat → UInt8) (sp i : Nat) : Nat := sF cd sp i * (4096 - sF cd sp i)

theorem L8_eight {f : Nat → Option Nat} {l : List Nat} (h : L8 f 8 = some l) :
    ∃ g : Nat → Nat, l = [g 7, g 6, g 5, g 4, g 3, g 2, g 1, g 0] ∧ ∀ m, m < 8 → f m = some (g m) := by
  have k : ∀ {n : Nat} {l : List Nat}, L8 f (n + 1) = some l → ∃ x r, f n = some x ∧ L8 f n = some r ∧ l = x :: r := by
    intro n l h
    unfold L8 at h
    split at h
    · rename_i x r hx hr; cases h; exact ⟨x, r, hx, hr, rfl⟩
    · cases h
  obtain ⟨x7, r7, h7, q7, rfl⟩ := k h
  obtain ⟨x6, r6, h6, q6, rfl⟩ := k q7
  obtain ⟨x5, r5, h5, q5, rfl⟩ := k q6
  obtain ⟨x4, r4, h4, q4, rfl⟩ := k q5
  obtain ⟨x3, r3, h3, q3, rfl⟩ := k q4
  obtain ⟨x2, r2, h2, q2, rfl⟩ := k q3
  obtain ⟨x1, r1, h1, q1, rfl⟩ := k q2
  obtain ⟨x0, r0, h0, q0, rfl⟩ := k q1
  cases q0
  refine ⟨fun m => (f m).getD 0, by simp [h0, h1, h2, h3, h4, h5, h6, h7], ?_⟩
  intro m hm
  rcases (by omega : m = 0 ∨ m = 1 ∨ m = 2 ∨ m = 3 ∨ m = 4 ∨ m = 5 ∨ m = 6 ∨ m = 7) with h | h | h | h | h | h | h | h <;> subst h <;> simp [*]

theorem mP_ok (H : OpT E ρ t) (B : FoOK ρ b) {x z : V} {j i : Nat} (hj : j < 8) (h : mP t b x z j = some i) :
    dg (x.val ρ) j = sF E.toEnv.cd (ρ.b 1) i ∧ dg (z.val ρ) (7 - j) = 4096 - sF E.toEnv.cd (ρ.b 1) i := by
  unfold mP at h
  split at h
  · rename_i i0 a p w hx hz
    cases c : (Nat.beq (p % 16) 0 && Nat.beq w 16 && Nat.blt p 256)
    · rw [c] at h; cases h
    rw [c, Bool.cond_true] at h
    simp only [Bool.and_eq_true, Nat.blt_eq] at c
    obtain ⟨⟨c1, c2⟩, c3⟩ := c
    have c1 := Nat.eq_of_beq_eq_true c1
    have c2 := Nat.eq_of_beq_eq_true c2
    subst c2
    split at h
    · rename_i i' hi'
      rw [bif_beq] at h
      split at h
      · rename_i e; subst e; cases h
        refine ⟨sId_ok H B hx, ?_⟩
        have e := fv_ok B hz
        show z.val ρ / 2^(32 * (7 - j)) % 2^32 = _
        rw [e]
        unfold gId at hi'
        split at hi'
        · rename_i l hl
          obtain ⟨f, e1, e2⟩ := gAll_ok H B hl
          have := e2 (p / 16) (by omega)
          rw [show ρ.n a / 2^p % 2^16 = d16 (ρ.n a) (p / 16) by unfold d16; rw [show 16 * (p / 16) = p by omega], this]
          have : l[15 - p / 16]? = some (f (p / 16)) := by
            rw [e1, List.getElem?_reverse (by simp; omega)]
            simp [show 15 - (15 - p / 16) = p / 16 by omega, show p / 16 < 16 by omega]
          rw [this] at hi'; cases hi'; rfl
        · cases hi'
      · cases h
    · cases h
  · cases h

theorem T7 (a b : Nat → Nat) : T a b 7 = a 0 * b 7 + a 1 * b 6 + a 2 * b 5 + a 3 * b 4 + a 4 * b 3 + a 5 * b 2 + a 6 * b 1 + a 7 * b 0 := by
  simp [T, List.range, List.range.loop]

theorem P_top (l : Nat → Nat) (h : ∀ j, j < 8 → l j < 2^32) : P 8 l / 2^224 = l 7 := by
  have g := dg_P 8 _ h 7 (by omega)
  have b := P_lt 8 _ h
  rw [← g]
  unfold dg
  rw [show 32 * 7 = 224 by rfl, Nat.mod_eq_of_lt]
  apply Nat.div_lt_of_lt_mul
  rw [← Nat.pow_add]; exact b

/-- The top lane of the sum of the products. -/
theorem top_lane (x1 z1 x2 z2 : Nat) (h1 : x1 < 2^256) (h2 : z1 < 2^256) (h3 : x2 < 2^256) (h4 : z2 < 2^256)
    (l1 : ∀ j, j < 8 → dg x1 j ≤ 4096) (l2 : ∀ j, j < 8 → dg z1 j ≤ 4096) (l3 : ∀ j, j < 8 → dg x2 j ≤ 4096) (l4 : ∀ j, j < 8 → dg z2 j ≤ 4096) :
    wshr 224 (wadd (wmul x1 z1) (wmul x2 z2)) = T (dg x1) (dg z1) 7 + T (dg x2) (dg z2) 7 := by
  have m : ∀ x z, x < 2^256 → z < 2^256 → (∀ j, j < 8 → dg x j ≤ 4096) → (∀ j, j < 8 → dg z j ≤ 4096) →
      wmul x z = P 8 (T (dg x) (dg z)) ∧ ∀ j, T (dg x) (dg z) j ≤ 2^27 := by
    intro x z hx hz lx lz
    have t := fun j => T_le (dg x) (dg z) _ _ j lx lz
    refine ⟨?_, fun j => Nat.le_trans (t j) (by decide)⟩
    show x * z % 2^256 = _
    conv => lhs; rw [← P_dg 8 x hx, ← P_dg 8 z hz]
    rw [P_prod, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt (P_lt 8 _ (fun j _ => Nat.lt_of_le_of_lt (t j) (by decide)))]
  obtain ⟨a1, a2⟩ := m x1 z1 h1 h2 l1 l2
  obtain ⟨b1, b2⟩ := m x2 z2 h3 h4 l3 l4
  have l : ∀ j, j < 8 → T (dg x1) (dg z1) j + T (dg x2) (dg z2) j < 2^32 := by
    intro j _; have := a2 j; have := b2 j; omega
  rw [a1, b1]
  have e : wadd (P 8 (T (dg x1) (dg z1))) (P 8 (T (dg x2) (dg z2))) = P 8 fun j => T (dg x1) (dg z1) j + T (dg x2) (dg z2) j := by
    show (_ + _) % 2^256 = _
    rw [P_add, Nat.mod_eq_of_lt (P_lt 8 _ l)]
  rw [e]
  show _ / 2^224 = _
  exact P_top _ l

theorem mPP_ok (H : OpT E ρ t) (B : FoOK ρ b) {x z : V} {l : List Nat} (h : mPP t b x z = some l) :
    (∀ j, j < 8 → dg (x.val ρ) j ≤ 4096) ∧ (∀ j, j < 8 → dg (z.val ρ) j ≤ 4096) ∧
    T (dg (x.val ρ)) (dg (z.val ρ)) 7 = lsum (yy E.toEnv.cd (ρ.b 1)) l := by
  have k : ∀ {x z : V}, L8 (mP t b x z) 8 = some l → (∀ j, j < 8 → dg (x.val ρ) j ≤ 4096) ∧ (∀ j, j < 8 → dg (z.val ρ) j ≤ 4096) ∧
      T (dg (x.val ρ)) (dg (z.val ρ)) 7 = lsum (yy E.toEnv.cd (ρ.b 1)) l := by
    intro x z h
    obtain ⟨g, rfl, hg⟩ := L8_eight h
    have a := fun j hj => mP_ok H B hj (hg j hj)
    have lt := sF_lt E.toEnv.cd (ρ.b 1)
    refine ⟨fun j hj => by rw [(a j hj).1]; have := lt (g j); omega, fun j hj => ?_, ?_⟩
    · have := (a (7 - j) (by omega)).2
      rw [show 7 - (7 - j) = j by omega] at this
      rw [this]; omega
    · rw [T7]
      have a0 := a 0 (by omega); have a1 := a 1 (by omega); have a2 := a 2 (by omega); have a3 := a 3 (by omega)
      have a4 := a 4 (by omega); have a5 := a 5 (by omega); have a6 := a 6 (by omega); have a7 := a 7 (by omega)
      simp only [Nat.sub_zero, show 7 - 1 = 6 by rfl, show 7 - 2 = 5 by rfl, show 7 - 3 = 4 by rfl, show 7 - 4 = 3 by rfl, show 7 - 5 = 2 by rfl,
        show 7 - 6 = 1 by rfl, show 7 - 7 = 0 by rfl] at a0 a1 a2 a3 a4 a5 a6 a7
      rw [a0.1, a0.2, a1.1, a1.2, a2.1, a2.2, a3.1, a3.2, a4.1, a4.2, a5.1, a5.2, a6.1, a6.2, a7.1, a7.2]
      simp only [lsum, yy]; omega
  unfold mPP at h
  split at h
  · rename_i m hm; cases h; exact k hm
  · obtain ⟨h1, h2, h3⟩ := k h
    refine ⟨h2, h1, ?_⟩
    rw [← h3, T7, T7]
    simp only [Nat.mul_comm]
    omega

theorem nrm_ok (H : OpT E ρ t) (B : FoOK ρ b) (C : Nat) : ∀ (f : Nat) (v : V) (l : List Nat), nrm t b C f v = some l →
    (v.val ρ + lsum (yy E.toEnv.cd (ρ.b 1)) l) % 2^256 = C % 2^256
  | 0, _, _, h => by cases h
  | f + 1, v, l, h => by
    unfold nrm at h
    split at h
    · rename_i k
      rw [bif_beq] at h
      split at h
      · rename_i e; subst e; cases h; rfl
      · cases h
    split at h
    · rename_i n y hn
      split at h
      · rename_i z hz
        split at h
        · rename_i m1 m2 hm
          split at h
          · rename_i x1 z1 x2 z2 hx1 hx2
            split at h
            · rename_i l1 l2 r h1 h2 h3
              cases h
              have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
              have ih := nrm_ok H B C f n r h3
              have e1 : v.val ρ = wsub (n.val ρ) (y.val ρ) := ar_ok tk hn (by simp)
              have e2 : y.val ρ = wshr 224 (z.val ρ) := ar_ok tk hz (by simp)
              have e3 : z.val ρ = wadd (m1.val ρ) (m2.val ρ) := ar_ok tk hm (by simp)
              have e4 : m1.val ρ = wmul (x1.val ρ) (z1.val ρ) := ar_ok tk hx1 (by simp)
              have e5 : m2.val ρ = wmul (x2.val ρ) (z2.val ρ) := ar_ok tk hx2 (by simp)
              obtain ⟨p1, p2, p3⟩ := mPP_ok H B h1
              obtain ⟨q1, q2, q3⟩ := mPP_ok H B h2
              have e6 := top_lane _ _ _ _ (ar_lt H hx1 x1 (by simp)) (ar_lt H hx1 z1 (by simp)) (ar_lt H hx2 x2 (by simp)) (ar_lt H hx2 z2 (by simp)) p1 p2 q1 q2
              rw [← e4, ← e5, ← e3, ← e2, p3, q3] at e6
              rw [lsum_append, lsum_append]
              have ws : ∀ x y : Nat, wsub x y = (x + (2^256 - y % 2^256)) % 2^256 := fun _ _ => rfl
              rw [e1, ws]
              omega
            · cases h
          · cases h
        · cases h
      · cases h
    · cases h

/-- The norm that the run gives, as the sum of the y (4096 - y). -/
theorem chkN_ok (H : OpT E ρ t) (B : FoOK ρ b) (C : Cf) (hM : C.M ≤ 128) (hv : ∀ i, ρ.n i < 2^256) (h : chkN C t b = true) :
    ρ.n C.norm + rsum (yy E.toEnv.cd (ρ.b 1)) (8 * C.M) = 8 * C.M * 2^22 := by
  unfold chkN at h
  rw [fN_eq] at h
  split at h
  · rename_i l hl
    obtain ⟨p1, p2⟩ := perm_ok h
    have e := nrm_ok H B _ _ _ _ hl
    rw [lsum_range _ _ l (fun i hi => (p2 i).mpr hi) p1] at e
    have b1 : ∀ n, rsum (yy E.toEnv.cd (ρ.b 1)) n ≤ n * 2^22 := by
      intro n
      induction n with
      | zero => exact Nat.le_refl _
      | succ n ih =>
        have : yy E.toEnv.cd (ρ.b 1) n ≤ 2^22 := by
          unfold yy
          generalize sF E.toEnv.cd (ρ.b 1) n = y
          by_cases hy : y ≤ 4096
          · obtain ⟨d, hd⟩ : ∃ d : Int, (y : Int) = 2048 + d := ⟨y - 2048, by omega⟩
            have q : ((y * (4096 - y) : Nat) : Int) = 2^22 - d * d := by
              rw [Int.natCast_mul, Int.natCast_sub hy, hd]; grind
            have : 0 ≤ d * d := by
              rcases Int.le_total 0 d with h | h
              · exact Int.mul_nonneg h h
              · exact Int.mul_nonneg_of_nonpos_of_nonpos h h
            omega
          · rw [show 4096 - y = 0 by omega]; simp
        simp only [rsum]; omega
    have b2 := b1 (8 * C.M)
    have b3 := hv C.norm
    have b4 : V.val ρ (.v C.norm) = ρ.n C.norm := rfl
    rw [b4] at e
    generalize rsum (yy E.toEnv.cd (ρ.b 1)) (8 * C.M) = x at *
    have : 8 * C.M * 2^22 < 2^33 := by omega
    omega
  · cases h

end
end Falcon4x
