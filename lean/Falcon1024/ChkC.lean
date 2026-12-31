/- SPDX-License-Identifier: MIT
   Checks on the run of the arithmetic of ZKNOX_falcon1024, and their soundness. As in Falcon4x/Chk.lean and Falcon4x/ChkA.lean,
   for another layout: s2 and the key are words of sixteen fields of 16 bits, with any value, and so is the result, in the
   order of the coefficients. -/
import Falcon4x.ChkA
import Falcon4x.Arith
set_option autoImplicit false

namespace Falcon1024
open Falcon4x MLDSA.KS.Evm MLDSA.KS.Evm3
open MLDSA.KS.H4 (fN fN_eq)
open MLDSA.KS.H4.Sim (pv)

/-- Field i of the words that are the variables a, a + 1, ... -/
def fW (ρ : Va) (a i : Nat) : Nat := d16 (ρ.n (a + i / 16)) (i % 16)

/-- The number of the field of 16 bits that starts at bit p of the variable x, one of the 64 from a on. -/
def fI (a : Nat) : Option (Nat × Nat × Nat) → Option Nat
  | some (x, p, w) => bif Nat.beq w 16 && (Nat.ble a x && (Nat.blt x (a + 64) && (Nat.beq (p % 16) 0 && Nat.blt p 256))) then some (16 * (x - a) + p / 16) else none
  | none => none

/-- The eight lanes of v are the fields f 0, ..., f 7. -/
def lans (a : Nat) (b : Fo) (v : V) (f : Nat → Nat) : Bool :=
  (List.range 8).all fun j => match fI a (fv b v (32 * j) 32) with
    | some x => Nat.beq x (f j)
    | none => false

/-- The table given at the start: nodes that are coefficients 8 k, ..., 8 k + 7 of s2. The entry at i is the one at p i + c in the whole map. -/
def ini (t0 : Tt) (b : Fo) : Tt → Nat → Nat → Bool
  | .l, _, _ => true
  | .n v x y, p, c => (match v with
      | some ⟨o, a, f⟩ => (match t0.get c with
          | some ⟨o', a', _⟩ => Nat.beq o o' && leqV a a'
          | none => false) && match fI 2 (fv b (.v c) 0 32) with
          | some k => fN (k / 8) fun k => feq f (.lin ⟨.s, 0, 0, 12288, 0, unit k, 0, 0, 0⟩) && lans 2 b (.v c) fun j => 8 * k + j
          | none => false
      | none => true) && fN (2 * p) fun p2 => fN (p + c) fun c1 => fN (p2 + c) fun c2 => ini t0 b x p2 c1 && ini t0 b y p2 c2

/-- One product: block w of the key times the transform of s2 at zeta; the value is zeta. -/
def prdC (C : Cf) (t : Tt) (b : Fo) (w : Nat) (L : Lf) : Option Nat :=
  match L.f, L.c, L.n with
  | .t a k k', [c0, c1], 0 => match fct t (.v a) with
    | .lin A => match A.f, A.c with
      | .s, 1 :: z :: _ =>
        bif A.top.isSome && leq A.c (pows z C.M 1) && Nat.beq A.n 0 && Nat.beq c0 2304 &&
          lans 67 b (.v k) (kix w) && lans 67 b (.v k') (kix w) && Nat.beq c1 (2304 * z % 12289) then some z else none
      | _, _ => none
    | _ => none
  | _, _, _ => none

/-- The products, last one first: their zetas, the words of the key, the words of the products. -/
def prdsC (C : Cf) (t : Tt) (b : Fo) : List (Nat × Nat × Lf) → Nat → List Nat → List Nat → List Nat → Option (List Nat × List Nat × List Nat)
  | [], w, zs, ks, ps => match w with
    | 0 => some (zs, ks, ps)
    | _ => none
  | (_, j, L) :: l, w, zs, ks, ps => match w with
    | 0 => none
    | w + 1 => match prdC C t b w L with
      | some z => match L.f with
        | .t _ k k' => prdsC C t b l w (z :: zs) (k :: k' :: ks) (j :: ps)
        | _ => none
      | none => none

def chkPC (C : Cf) (t : Tt) (b0 : Fo) (po : List (Nat × Nat × Lf)) (ks ps : List Nat) : Bool :=
  match prdsC C t b0 po C.M [] [] [] with
  | some (zs, ks', ps') => leq zs C.zs && leq ks ks' && leq ps ps'
  | none => false

def evC (ks ps : List Nat) : Nat × Ev → Bool
  | (_, .s _) => false
  | (j, .k) => ks.any (Nat.beq j)
  | (j, .p k) => match ps[k]? with
    | some i => Nat.beq i j
    | none => false

/-- The word v is x OR (x + 0x4fff in each field), x the word i of the key. -/
def kBadC (t : Tt) (i : Nat) (v : V) : Bool :=
  match ar t 0x17 v with
  | [.v x, y] => match ar t 1 y with
    | [.c c, .v x'] => Nat.beq c k4fff && (Nat.beq x (67 + i) && Nat.beq x' (67 + i))
    | _ => false
  | _ => false

def kBadsC (t : Tt) : List (Nat × V) → Nat → Bool
  | [], i => Nat.beq i 0
  | (mk, v) :: l, i => match i with
    | 0 => false
    | i + 1 => Nat.beq mk k8000 && kBadC t i v && kBadsC t l i

/-- The range check of the key. -/
def chkBC (C : Cf) (t : Tt) : Bool :=
  match orT t 200 0 (.v C.bad) with
    | some l => kBadsC t (l.filter fun e => !isC0 e.2) 64
    | none => false

/-- Where the field of the coefficient i of the result comes from. -/
def dOfC (C : Cf) (b : Fo) (m : Tr) (i : Nat) : Option Nat :=
  match m.get (C.c0 + i / 16) with
  | some v => match fv b v (16 * (i % 16)) 16 with
    | some (d, p, 16) => bif Nat.beq p (32 * (i % 8)) then some d else none
    | _ => none
  | none => none

/-- The block u of the result, with coefficients v. -/
def dOKC (C : Cf) (t : Tt) (b : Fo) (m : Tr) (u : Nat) (v : List Nat) : Bool :=
  match dOfC C b m (8 * u) with
  | some d => (List.range 8).all (fun j => match dOfC C b m (8 * u + j) with
      | some d' => Nat.beq d d'
      | none => false) && match fct t (.v d) with
      | .lin L => famP L.f && Nat.beq L.n 0 && leq L.c v && match L.top with
        | some h => Nat.ble h 24578
        | none => false
      | _ => false
  | none => false

def dsOKC (C : Cf) (t : Tt) (b : Fo) (m : Tr) (zs : List Nat) : Nat → List Nat → Bool
  | 0, _ => true
  | u + 1, v => dOKC C t b m u v && vMul v zs fun v => dsOKC C t b m zs u v

def chkDC (C : Cf) (t : Tt) (b : Fo) (m : Tr) : Bool :=
  vMul (C.zs.map fun _ => C.G) C.zs (fun v => dsOKC C t b m C.zs C.M v)

/-! Soundness. -/

section
variable {E : Env3} {ρ : Va} {t0 : Tt} {b : Fo}

theorem fI_ok (B : FoOK ρ b) {a : Nat} {v : V} {pos n i : Nat} (h : fI a (fv b v pos n) = some i) :
    v.val ρ / 2^pos % 2^n = fW ρ a i ∧ i < 1024 := by
  generalize hx : fv b v pos n = x at h
  unfold fI at h
  split at h
  · rename_i x p w
    cases c : (Nat.beq w 16 && (Nat.ble a x && (Nat.blt x (a + 64) && (Nat.beq (p % 16) 0 && Nat.blt p 256))))
    · rw [c] at h; cases h
    · rw [c] at h; cases h
      simp only [Bool.and_eq_true, Nat.ble_eq, Nat.blt_eq] at c
      obtain ⟨c1, c2, c3, c4, c5⟩ := c
      have c1 := Nat.eq_of_beq_eq_true c1
      have c4 := Nat.eq_of_beq_eq_true c4
      subst c1
      refine ⟨?_, by omega⟩
      rw [fv_ok B hx]
      unfold fW d16
      rw [show a + (16 * (x - a) + p / 16) / 16 = x by omega, show 16 * ((16 * (x - a) + p / 16) % 16) = p by omega]
  · cases h

theorem lans_ok (B : FoOK ρ b) {a : Nat} {v : V} {f : Nat → Nat} (h : lans a b v f = true) : ∀ j, j < 8 → dg (v.val ρ) j = fW ρ a (f j) ∧ f j < 1024 := by
  intro j hj
  have h := List.all_eq_true.mp h j (List.mem_range.mpr hj)
  split at h
  · rename_i x hx
    rw [← Nat.eq_of_beq_eq_true h]
    exact fI_ok B hx
  · cases h

theorem ini_ok (H : OpT E ρ t0) (B : FoOK ρ b) (hv : ∀ i, ρ.n i < 2^256) (xp : Nat → Nat → Nat) (hs : ∀ i, i < 1024 → fW ρ 2 i ≤ 12288) : ∀ (t : Tt) (p c : Nat), ini t0 b t p c = true →
    ∀ i e, t.get i = some e → ρ.n (p * i + c) = pv E e.o (vals ρ e.a) (fun _ => 0) 0 ∧ FOK (fun k j => fW ρ 2 (8 * k + j)) xp ρ e.f (ρ.n (p * i + c))
  | .l, _, _, _ => fun _ _ h => by cases h
  | .n v x y, p, c, h => by
    simp only [ini, fN_eq, Bool.and_eq_true] at h
    obtain ⟨h1, h2, h3⟩ := h
    intro i e hi
    simp only [Tb.get, bif_beq] at hi
    split at hi
    · rename_i i0; subst i0 hi
      simp only [Bool.and_eq_true] at h1
      rw [Nat.mul_zero, Nat.zero_add]
      obtain ⟨o, a, f⟩ := e
      obtain ⟨g1, g2⟩ := h1
      constructor
      · split at g1
        · rename_i o' a' f' he
          rw [Bool.and_eq_true] at g1
          rw [Nat.eq_of_beq_eq_true g1.1, leqV_ok g1.2]
          exact (H c _ he).2.1
        · cases g1
      · split at g2
        · rename_i k hk
          rw [Bool.and_eq_true] at g2
          rw [feq_ok g2.1]
          have l := lans_ok B g2.2
          refine linOK_of (xs := fun k j => fW ρ 2 (8 * k + j)) (xp := xp) (ρ := ρ) (dg (ρ.n c)) (P_dg 8 _ (hv c)).symm fun j hj => ?_
          · obtain ⟨l1, l2⟩ := l j hj
            have l1 : dg (ρ.n c) j = _ := l1
            refine ⟨by rw [l1]; exact hs _ l2, ?_⟩
            rw [dot_unit, Nat.add_zero, l1]
            exact Mq.rfl' _
        · cases g2
    · split at hi
      · have := ini_ok H B hv xp hs x _ _ h2 _ _ hi
        have e : p * i = 2 * p * (i / 2) + p := by
          conv => lhs; rw [show i = 2 * (i / 2) + 1 by omega]
          rw [Nat.mul_add, ← Nat.mul_assoc, Nat.mul_comm p 2, Nat.mul_one]
        rw [show p * i + c = 2 * p * (i / 2) + (p + c) by omega]; exact this
      · have := ini_ok H B hv xp hs y _ _ h3 _ _ hi
        have e : p * i = 2 * p * (i / 2 - 1) + 2 * p := by
          conv => lhs; rw [show i = 2 * (i / 2 - 1) + 2 by omega]
          rw [Nat.mul_add, ← Nat.mul_assoc, Nat.mul_comm p 2]
        rw [show p * i + c = 2 * p * (i / 2 - 1) + (2 * p + c) by omega]; exact this

theorem bit15 (a : Nat) (h : a < 2^16) : 0x8000 &&& a = 0 ↔ a < 2^15 := by
  have e : (0x8000 : Nat) = 2^15 := by decide
  rw [e]
  constructor
  · intro g
    rcases Nat.lt_or_ge a (2^15) with c | c
    · exact c
    · have t := congrArg (·.testBit 15) g
      have d : a.testBit 15 = true := by rw [Nat.testBit_eq_decide_div_mod_eq]; exact decide_eq_true (by omega)
      have t : (2^15 &&& a).testBit 15 = (0 : Nat).testBit 15 := t
      rw [Nat.testBit_and, Nat.testBit_two_pow_self, d, Nat.zero_testBit] at t
      cases t
  · intro c
    apply Nat.eq_of_testBit_eq
    intro i
    rw [Nat.testBit_and, Nat.testBit_two_pow, Nat.zero_testBit]
    by_cases k : 15 = i
    · subst k; rw [Nat.testBit_lt_two_pow c, Bool.and_false]
    · simp [k]

/-- The range check of sixteen fields. -/
theorem word_bad (x : Nat) (hx : x < 2^256) : k8000 &&& (x ||| (k4fff + x) % 2^256) = 0 ↔ ∀ m, m < 16 → d16 x m ≤ 12288 := by
  have hl := d16_lt x
  rw [k8000_P, mask_iff _ _ (by decide) (Nat.or_lt_two_pow hx (Nat.mod_lt _ (by decide)))]
  have key : (∀ m, m < 16 → d16 x m < 2^15) → ∀ m, m < 16 → d16 ((k4fff + x) % 2^256) m = 0x4fff + d16 x m := by
    intro h m hm
    have e : k4fff + x = P16 16 fun m => 0x4fff + d16 x m := by
      conv => lhs; rw [← P_d16 16 x hx, k4fff_P]
      exact P16_add _ _ _
    have b : ∀ j, j < 16 → 0x4fff + d16 x j < 2^16 := fun j hj => by have := h j hj; omega
    rw [e, Nat.mod_eq_of_lt (P16_lt 16 _ b), d16_P 16 _ b m hm]
  constructor
  · intro h
    have a : ∀ m, m < 16 → d16 x m < 2^15 := by
      intro m hm
      have := h m hm
      rw [d16_or, Nat.and_or_distrib_left, or_zero, bit15 _ (hl m)] at this
      exact this.1
    intro m hm
    have := h m hm
    rw [d16_or, Nat.and_or_distrib_left, or_zero, bit15 _ (hl m), bit15 _ (d16_lt _ m), key a m hm] at this
    omega
  · intro h m hm
    have a : ∀ m, m < 16 → d16 x m < 2^15 := fun m hm => by have := h m hm; omega
    rw [d16_or, Nat.and_or_distrib_left, or_zero, bit15 _ (hl m), bit15 _ (d16_lt _ m), key a m hm]
    have := h m hm
    omega

theorem kBadC_ok (H : OpT E ρ t0) (hv : ∀ i, ρ.n i < 2^256) {i : Nat} {v : V} (h : kBadC t0 i v = true) :
    mkd k8000 (v.val ρ) = 0 ↔ ∀ m, m < 16 → fW ρ 67 (16 * i + m) ≤ 12288 := by
  have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
  unfold kBadC at h
  split at h
  · rename_i x y hx
    split at h
    · rename_i c x' hy
      simp only [Bool.and_eq_true] at h
      obtain ⟨h1, h2, h3⟩ := h
      have h1 := Nat.eq_of_beq_eq_true h1
      have h2 := Nat.eq_of_beq_eq_true h2
      have h3 := Nat.eq_of_beq_eq_true h3
      subst h1 h2 h3
      have e1 : v.val ρ = ρ.n (67 + i) ||| y.val ρ := ar_ok tk hx (by simp)
      have e2 : y.val ρ = (k4fff + ρ.n (67 + i)) % 2^256 := ar_ok tk hy (by simp)
      unfold mkd
      rw [if_neg (by decide), e1, e2, word_bad _ (hv _)]
      unfold fW
      constructor
      · intro h m hm; rw [show 67 + (16 * i + m) / 16 = 67 + i by omega, show (16 * i + m) % 16 = m by omega]; exact h m hm
      · intro h m hm; have := h m hm; rw [show 67 + (16 * i + m) / 16 = 67 + i by omega, show (16 * i + m) % 16 = m by omega] at this; exact this
    · cases h
  · cases h

theorem kBadsC_ok (H : OpT E ρ t0) (hv : ∀ i, ρ.n i < 2^256) : ∀ (l : List (Nat × V)) (n : Nat), kBadsC t0 l n = true →
    ((∀ e ∈ l, mkd e.1 (e.2.val ρ) = 0) ↔ ∀ i, i < 16 * n → fW ρ 67 i ≤ 12288)
  | [], n, h => by
    have := Nat.eq_of_beq_eq_true h
    subst this; simp
  | (mk, v) :: l, 0, h => by cases h
  | (mk, v) :: l, n + 1, h => by
    simp only [kBadsC, Bool.and_eq_true] at h
    obtain ⟨⟨h1, h2⟩, h3⟩ := h
    have h1 := Nat.eq_of_beq_eq_true h1
    subst h1
    rw [List.forall_mem_cons, kBadsC_ok H hv l n h3, kBadC_ok H hv h2]
    constructor
    · rintro ⟨a, b⟩ i hi
      by_cases c : i < 16 * n
      · exact b i c
      · have := a (i - 16 * n) (by omega)
        rw [show 16 * n + (i - 16 * n) = i by omega] at this; exact this
    · intro h; exact ⟨fun m hm => h _ (by omega), fun i hi => h i (by omega)⟩

theorem chkBC_ok (H : OpT E ρ t0) (hv : ∀ i, ρ.n i < 2^256) (C : Cf) (h : chkBC C t0 = true) :
    ρ.n C.bad = 0 ↔ ∀ i, i < 1024 → fW ρ 67 i ≤ 12288 := by
  unfold chkBC at h
  split at h
  · rename_i l hl
    have o : ρ.n C.bad = 0 ↔ ∀ e ∈ l, mkd e.1 (e.2.val ρ) = 0 := orT_ok H _ _ _ _ hl
    rw [o, ← kBadsC_ok H hv _ _ h]
    constructor
    · intro h e he; exact h e (List.mem_filter.mp he).1
    · intro g e he
      by_cases z : isC0 e.2 = true
      · have : e.2 = .c 0 := by
          unfold isC0 at z; split at z
          · assumption
          · cases z
        rw [this]; unfold mkd V.val; split
        · rfl
        · exact Nat.and_zero _
      · exact g e (List.mem_filter.mpr ⟨he, by simpa using z⟩)
  · cases h

theorem prdsC_ok (C : Cf) (t : Tt) (b0 : Fo) : ∀ (l : List (Nat × Nat × Lf)) (w : Nat) (zs ks ps zs' ks' ps' : List Nat),
    prdsC C t b0 l w zs ks ps = some (zs', ks', ps') → ∃ za ka pa, zs' = za ++ zs ∧ ks' = ka ++ ks ∧ ps' = pa ++ ps ∧ za.length = w ∧ pa.length = w ∧
      (∀ i, i < w → ∃ x j L a k k', (x, j, L) ∈ l ∧ prdC C t b0 i L = some (za.getD i 0) ∧ pa.getD i 0 = j ∧ L.f = .t a k k') ∧
      ∀ k ∈ ka, ∃ i j L a k1 k2, i < w ∧ (∃ x, (x, j, L) ∈ l) ∧ (∃ z, prdC C t b0 i L = some z) ∧ L.f = .t a k1 k2 ∧ (k = k1 ∨ k = k2)
  | [], w, zs, ks, ps, zs', ks', ps', h => by
    unfold prdsC at h
    split at h
    · cases h; exact ⟨[], [], [], rfl, rfl, rfl, rfl, rfl, fun _ h => by omega, fun _ h => by cases h⟩
    · cases h
  | (x, j, L) :: l, w, zs, ks, ps, zs', ks', ps', h => by
    unfold prdsC at h
    split at h
    · cases h
    rename_i w
    split at h
    · rename_i z hz
      split at h
      · rename_i a k k' hf
        obtain ⟨za, ka, pa, e1, e2, e3, e4, e5, e6, e7⟩ := prdsC_ok C t b0 l w _ _ _ _ _ _ h
        refine ⟨za ++ [z], ka ++ [k, k'], pa ++ [j], by simp [e1], by simp [e2], by simp [e3], by simp [e4], by simp [e5], ?_, ?_⟩
        · intro i hi
          by_cases c : i = w
          · subst c
            exact ⟨x, j, L, a, k, k', List.mem_cons_self .., by rw [hz]; simp [← e4], by simp [← e5], hf⟩
          · obtain ⟨x', j', L', a', k1, k1', q1, q2, q3, q4⟩ := e6 i (by omega)
            refine ⟨x', j', L', a', k1, k1', List.mem_cons_of_mem _ q1, ?_, ?_, q4⟩
            · rw [q2]; simp [List.getElem?_append_left (show i < za.length by omega)]
            · rw [← q3]; simp [List.getElem?_append_left (show i < pa.length by omega)]
        · intro k1 hk
          rcases List.mem_append.mp hk with hk | hk
          · obtain ⟨i, j', L', a', k1, k2, q1, ⟨x', q2⟩, q3, q4, q5⟩ := e7 k1 hk
            exact ⟨i, j', L', a', k1, k2, by omega, ⟨x', List.mem_cons_of_mem _ q2⟩, q3, q4, q5⟩
          · refine ⟨w, j, L, a, k, k', by omega, ⟨x, List.mem_cons_self ..⟩, ⟨z, hz⟩, hf, ?_⟩
            simpa using hk
      · cases h
    · cases h

/-- What `prdC` checks. -/
theorem prdC_inv {C : Cf} {t : Tt} {b0 : Fo} {w : Nat} {L : Lf} {z a k k' : Nat} (h : prdC C t b0 w L = some z) (hf : L.f = .t a k k') :
    ∃ A m, L.c = [2304, 2304 * z % 12289] ∧ L.n = 0 ∧ fct t (.v a) = .lin A ∧ A.f = .s ∧ A.top = some m ∧ A.c = pows z C.M 1 ∧
      A.n = 0 ∧ lans 67 b0 (.v k) (kix w) = true ∧ lans 67 b0 (.v k') (kix w) = true := by
  unfold prdC at h
  split at h
  · rename_i a' k1 k1' c0 c1 hf' hc hn
    rw [hf] at hf'; cases hf'
    split at h
    · rename_i A hA
      split at h
      · rename_i z' r hs hz
        cases c : (A.top.isSome && leq A.c (pows z' C.M 1) && Nat.beq A.n 0 && Nat.beq c0 2304 &&
          lans 67 b0 (.v k) (kix w) && lans 67 b0 (.v k') (kix w) && Nat.beq c1 (2304 * z' % 12289))
        · rw [c] at h; cases h
        rw [c, Bool.cond_true] at h
        cases h
        simp only [Bool.and_eq_true] at c
        obtain ⟨⟨⟨⟨⟨⟨c1', c2⟩, c3⟩, c4⟩, c5⟩, c6⟩, c7⟩ := c
        obtain ⟨m, hm⟩ := Option.isSome_iff_exists.mp c1'
        exact ⟨A, m, by rw [hc, Nat.eq_of_beq_eq_true c4, Nat.eq_of_beq_eq_true c7], hn, hA, hs, hm, leq_ok c2, Nat.eq_of_beq_eq_true c3, c5, c6⟩
      · cases h
    · cases h
  · cases h

/-- One product. -/
theorem blockC_ok (B : FoOK ρ b) (hv : ∀ i, ρ.n i < 2^256) {xp : Nat → Nat → Nat} {t : Tt}
    (F : TOK E (fun k j => fW ρ 2 (8 * k + j)) xp ρ t) {C : Cf} {w : Nat} {L : Lf} {z a k k' p m : Nat}
    (h : prdC C t b w L = some z) (hf : L.f = .t a k k')
    (hp : Proper (fun k j => fW ρ 2 (8 * k + j)) xp ρ L m p) (h' : Nat → Int)
    (hK : ∀ v, v < 8 → Mq (fW ρ 67 (kix w v)) (ss C.M fun l => (z : Int) ^ l * h' (8 * l + v))) (j : Nat) (hj : j < 8) :
    Mq (dg p j) (2304 * mulz z (fun a => ss C.M fun k => (z : Int) ^ k * (fW ρ 2 (8 * k + a) : Nat)) (fun v => ss C.M fun l => (z : Int) ^ l * h' (8 * l + v)) j) := by
  obtain ⟨A, mm, a1, a2, a3, a4, a5, a6, a7, a8, a9⟩ := prdC_inv h hf
  have fA := fct_ok F (.v a)
  rw [a3] at fA
  obtain ⟨pA, _⟩ := LinOK.proper fA a5 (hv a)
  have kA := fun j hj => (lans_ok B a8 j hj).1
  have kB := fun j hj => (lans_ok B a9 j hj).1
  obtain ⟨pl, pr⟩ := pows_ok z C.M 1
  have pr' : ∀ i, i < C.M → Mq ((pows z C.M 1).getD i 0) ((z : Int) ^ i) := fun i hi => (pr i hi).trans (Mq.of_eq (by simp))
  -- the transform of s2
  have eA : ∀ u, u < 8 → Mq (dg (ρ.n a) u) (ss C.M fun k => (z : Int) ^ k * (fW ρ 2 (8 * k + u) : Nat)) := by
    intro u hu
    have q := (pA u hu).2
    rw [a4, a6, a7, Nat.add_zero] at q
    refine q.trans ?_
    rw [dot_ss, pl]
    exact ss_mq fun i hi => (pr' i hi).mul (Mq.rfl' _)
  have eK : ∀ v, v < 8 → Mq (dg (ρ.n k) v) (ss C.M fun l => (z : Int) ^ l * h' (8 * l + v)) := by
    intro v hv; have := kA v hv; rw [show dg (ρ.n k) v = _ from this]; exact hK v hv
  -- the product
  have q := (hp j hj).2
  rw [a1, a2, hf] at q
  obtain ⟨t1, _⟩ := T_ss (dg (ρ.n a)) (dg (ρ.n k)) j hj
  obtain ⟨_, t2⟩ := T_ss (dg (ρ.n a)) (dg (ρ.n k')) j hj
  have q2 : ((dot [2304, 2304 * z % 12289] (fun i => X (fun k j => fW ρ 2 (8 * k + j)) xp ρ (.t a k k') i j) + 0 : Nat) : Int) =
      2304 * (T (dg (ρ.n a)) (dg (ρ.n k)) j : Int) + (2304 * z % 12289 : Nat) * (T (dg (ρ.n a)) (dg (ρ.n k')) (j + 8) : Int) := by
    simp [dot, X]
  rw [q2, t1, t2, ss_mul, ss_mul, ← ss_add] at q
  refine q.trans ?_
  unfold mulz
  rw [ss_mul]
  apply ss_mq
  intro u hu
  obtain ⟨f1, f2⟩ := fin8 j hj u hu
  by_cases c : u ≤ j
  · simp only [if_pos c, Int.mul_zero, Int.add_zero]
    exact (Mq.rfl' _).mul ((eA u hu).mul (eK _ (f1 c)))
  · simp only [if_neg c, Int.mul_zero, Int.zero_add]
    have g : Mq ((2304 * z % 12289 : Nat) * (dg (ρ.n k') (j + 8 - u) : Int)) (2304 * (z * ss C.M fun l => (z : Int) ^ l * h' (8 * l + (j + 8 - u)))) := by
      rw [show dg (ρ.n k') (j + 8 - u) = _ from kB _ (f2 c)]
      refine ((Mq.mod _).mul (hK _ (f2 c))).trans (Mq.of_eq ?_)
      rw [Int.natCast_mul]; grind
    refine Mq.trans (Mq.of_eq ?_) (((eA u hu).mul g).trans (Mq.of_eq ?_)) <;> grind

/-- What the caller said is right. -/
theorem evC_ok (ev : List (Nat × Ev)) (xs : Nat → Nat → Nat) (ks ps : List Nat) (hk : ∀ k ∈ ks, ∀ j, j < 8 → dg (ρ.n k) j ≤ 12288)
    (h : ev.all (evC ks ps) = true) : ∀ e ∈ ev, EvOK (xs := xs) (xp := fun k j => dg (ρ.n (ps.getD k 0)) j) (ρ := ρ) e := by
  intro e he
  have h := List.all_eq_true.mp h e he
  obtain ⟨i, e⟩ := e
  cases e with
  | s k => cases h
  | k =>
    obtain ⟨k, h1, h2⟩ := List.any_eq_true.mp h
    rw [Nat.eq_of_beq_eq_true h2]; exact hk k h1
  | p k =>
    intro j _
    have h : (match ps[k]? with | some x => Nat.beq x i | none => false) = true := h
    split at h
    · rename_i x hx
      rw [← Nat.eq_of_beq_eq_true h]
      show _ = dg (ρ.n (ps.getD k 0)) j
      rw [List.getD_eq_getElem?_getD, hx]; rfl
    · cases h

/-- The words of the key hold numbers below q when the fields do. -/
theorem key_lanesC (B : FoOK ρ b) (C : Cf) {t : Tt} {po : List (Nat × Nat × Lf)} {ks ps : List Nat}
    (h : chkPC C t b po ks ps = true) (hk : ∀ i, i < 1024 → fW ρ 67 i ≤ 12288) :
    ∀ k ∈ ks, ∀ j, j < 8 → dg (ρ.n k) j ≤ 12288 := by
  unfold chkPC at h
  split at h
  · rename_i zs ks' ps' hp
    simp only [Bool.and_eq_true] at h
    obtain ⟨_, ka, _, _, e2, _, _, _, _, e7⟩ := prdsC_ok C t b po _ _ _ _ _ _ _ hp
    rw [leq_ok h.1.2, e2, List.append_nil]
    intro k hk' j hj
    obtain ⟨i, _, L, a, k1, k2, q1, _, ⟨z, q3⟩, q4, q5⟩ := e7 k hk'
    obtain ⟨_, _, _, _, _, _, _, _, _, a8, a9⟩ := prdC_inv q3 q4
    rcases q5 with rfl | rfl
    · obtain ⟨r1, r2⟩ := lans_ok B a8 j hj; rw [show dg (ρ.n k) j = _ from r1]; exact hk _ r2
    · obtain ⟨r1, r2⟩ := lans_ok B a9 j hj; rw [show dg (ρ.n k) j = _ from r1]; exact hk _ r2
  · cases h

theorem dsOKC_ok (C : Cf) (t : Tt) (b : Fo) (m : Tr) (zs : List Nat) (hz : zs.length = C.M) (g : Int) : ∀ (n : Nat) (v : List Nat), n ≤ C.M → v.length = C.M →
    (∀ i, i < C.M → Mq (v.getD i 0) (g * (zs.getD i 0 : Int) ^ (C.M - n + 1))) → dsOKC C t b m zs n v = true →
    ∀ u, u < n → ∃ v, dOKC C t b m u v = true ∧ v.length = C.M ∧ ∀ i, i < C.M → Mq (v.getD i 0) (g * (zs.getD i 0 : Int) ^ (C.M - u))
  | 0, _, _, _, _, _ => fun u hu => by omega
  | n + 1, v, hn, hl, hv, h => by
    simp only [dsOKC, Bool.and_eq_true] at h
    obtain ⟨h1, h2⟩ := h
    rw [show C.M - (n + 1) + 1 = C.M - n by omega] at hv
    obtain ⟨v', e1, e2, e3⟩ := vMul_ok g (C.M - n) v zs (fun v => dsOKC C t b m zs n v) (by rw [hl, hz]) (by rw [hz]; exact hv)
    rw [e1] at h2
    rw [hz] at e2 e3
    intro u hu
    by_cases c : u = n
    · subst c; exact ⟨v, h1, hl, hv⟩
    · exact dsOKC_ok C t b m zs hz g n v' (by omega) e2 e3 h2 u (by omega)

/-- The result: coefficient i is a number of 16 bits at most 2 q, which is -(s2 h) modulo q. -/
theorem resC_ok (C : Cf) (hv : ∀ i, ρ.n i < 2^256) {P : Ps} {ks ps : List Nat} {b' : Fo} (B : FoOK ρ b) (B' : FoOK ρ b')
    (F : PsOK E (fun k j => fW ρ 2 (8 * k + j)) (fun k j => dg (ρ.n (ps.getD k 0)) j) ρ P)
    (hP : chkPC C P.t b P.po ks ps = true) (m : Tr) (hD : chkDC C P.t b' m = true) (hE : chkE C = true) (hz : C.zs.length = C.M)
    (h' : Nat → Int) (hK : ∀ w v, w < C.M → v < 8 → Mq (fW ρ 67 (kix w v)) (ss C.M fun l => (C.zs.getD w 0 : Int) ^ l * h' (8 * l + v))) :
    ∀ i, i < 8 * C.M → ∃ v, m.get (C.c0 + i / 16) = some v ∧ v.val ρ / 2^(16 * (i % 16)) % 2^16 ≤ 24578 ∧
      Mq (v.val ρ / 2^(16 * (i % 16)) % 2^16 : Nat) (- negc (8 * C.M) (fun i => (fW ρ 2 i : Nat)) h' i) := by
  -- the products
  have hB : ∀ w, w < C.M → ∀ j, j < 8 → Mq (dg (ρ.n (ps.getD w 0)) j) (2304 * mulz (C.zs.getD w 0)
      (fun a => ss C.M fun k => (C.zs.getD w 0 : Int) ^ k * (fW ρ 2 (8 * k + a) : Nat)) (fun v => ss C.M fun l => (C.zs.getD w 0 : Int) ^ l * h' (8 * l + v)) j) := by
    unfold chkPC at hP
    split at hP
    · rename_i zs ks' ps' hp
      simp only [Bool.and_eq_true] at hP
      obtain ⟨za, _, pa, e1, _, e3, _, _, e6, _⟩ := prdsC_ok C P.t b P.po _ _ _ _ _ _ _ hp
      rw [List.append_nil] at e1 e3
      have e1 := e1.symm.trans (leq_ok hP.1.1)
      have e3 := e3.symm.trans (leq_ok hP.2).symm
      intro w hw j hj
      obtain ⟨x, j', L, a, k, k', q1, q2, q3, q4⟩ := e6 w hw
      rw [e1] at q2
      rw [e3] at q3
      obtain ⟨mm, _, pr⟩ := F.po _ q1
      rw [← q3] at pr
      exact blockC_ok B hv F.t q2 q4 pr h' (fun v hv => hK w v hw hv) j hj
    · cases hP
  -- the coefficients
  have hS : ∀ t, t < 3 * C.M → Mq (ss C.M fun w => (C.G * 2304 : Int) * (C.zs.getD w 0 : Int) ^ t) (if t % C.M = 0 then if t / C.M % 2 = 1 then -1 else 1 else 0) := by
    intro t ht
    unfold chkE at hE
    rw [fN_eq] at hE
    refine eOK_ok C.M _ C.zs hz (3 * C.M) 0 _ (by simp [hz]) ?_ hE t (by omega) (by omega)
    intro i hi
    have : ((C.zs.map fun _ => C.G * 2304 % 12289).getD i 0) = C.G * 2304 % 12289 := by simp [show i < C.zs.length by omega]
    rw [this]
    exact (Mq.mod _).trans (Mq.of_eq (by rw [Int.natCast_mul]; simp))
  intro i hi
  unfold chkDC at hD
  obtain ⟨v0, e1, e2, e3⟩ := vMul_ok (C.G : Int) 0 (C.zs.map fun _ => C.G) C.zs (fun v => dsOKC C P.t b' m C.zs C.M v) (by simp) (by
    intro i hi; simp [hi]; exact Mq.rfl' _)
  rw [e1] at hD
  rw [hz] at e2 e3
  obtain ⟨v, d1, d2, d3⟩ := dsOKC_ok C P.t b' m C.zs hz C.G C.M v0 (Nat.le_refl _) e2 (by rw [Nat.sub_self]; exact e3) hD (i / 8) (by omega)
  unfold dOKC at d1
  split at d1
  · rename_i d hd
    rw [Bool.and_eq_true] at d1
    obtain ⟨g1, g2⟩ := d1
    have g1 := List.all_eq_true.mp g1 (i % 8) (List.mem_range.mpr (by omega))
    rw [show 8 * (i / 8) + i % 8 = i by omega] at g1
    split at g1
    · rename_i d' hd'
      have := Nat.eq_of_beq_eq_true g1
      subst this
      -- the cell
      have g3 : ∃ v, m.get (C.c0 + i / 16) = some v ∧ v.val ρ / 2^(16 * (i % 16)) % 2^16 = dg (ρ.n d) (i % 8) % 2^16 := by
        unfold dOfC at hd'
        split at hd'
        · rename_i v hv'
          refine ⟨v, hv', ?_⟩
          split at hd'
          · rename_i d1 p hf
            rw [bif_beq] at hd'
            split at hd'
            · rename_i hp; cases hd'
              rw [fv_ok B' hf, hp]
              unfold dg; omega
            · cases hd'
          · cases hd'
        · cases hd'
      obtain ⟨v1, c1, c2⟩ := g3
      refine ⟨v1, c1, ?_⟩
      rw [c2]
      split at g2
      · rename_i L hL
        simp only [Bool.and_eq_true] at g2
        obtain ⟨⟨⟨f1, f2⟩, f3⟩, f4⟩ := g2
        split at f4
        · rename_i hh ht
          have f4 := Nat.ble_eq.mp f4
          have fD := fct_ok F.t (.v d)
          rw [hL] at fD
          obtain ⟨p1, _⟩ := LinOK.proper fD ht (hv d)
          obtain ⟨p2, p3⟩ := p1 (i % 8) (by omega)
          have p2 : dg (ρ.n d) (i % 8) ≤ hh := p2
          rw [Nat.mod_eq_of_lt (by omega)]
          refine ⟨by omega, ?_⟩
          rw [famP_ok f1, Nat.eq_of_beq_eq_true f2, leq_ok f3, Nat.add_zero] at p3
          have p3 : Mq (dg (ρ.n d) (i % 8)) (dot v fun w => dg (ρ.n (ps.getD w 0)) (i % 8)) := p3
          refine p3.trans ((lin_ss d2 d3 _).trans ?_)
          have rm := ring_main C.M (C.G * 2304) (fun w => C.zs.getD w 0) (fun i => ((fW ρ 2 i : Nat) : Int)) h' hS (i / 8) (i % 8) (by omega) (by omega)
          rw [show 8 * (i / 8) + i % 8 = i by omega] at rm
          refine Mq.trans (ss_mq fun w hw => ?_) rm
          refine ((Mq.rfl' _).mul (hB w hw (i % 8) (by omega))).trans (Mq.of_eq ?_)
          grind
        · cases f4
      · cases g2
    · cases g1
  · cases d1

end
end Falcon1024
