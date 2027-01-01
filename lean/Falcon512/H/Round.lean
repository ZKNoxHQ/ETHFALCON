/- SPDX-License-Identifier: MIT
   From the proof of the SHAKE helper V20 of ETHDILITHIUM (lean/L23a/H), whose 24 rounds are those of this kernel.
   The packed state between the rounds as symbolic words, the check of a round, and what it says of the lanes. -/
import Falcon512.H.Rnd
import MLDSA.KS.Helper.KSpec
import MLDSA.KS.Host.ShakeLink
set_option autoImplicit false

namespace Falcon512.H
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.Host MLDSA.KS.Q MLDSA.KS.Helper

def LAYOUT : List (List Nat) := [[9,6,8,5],[19,11,23,0],[15,12,24,1],[18,10,22,4],[17,14,21,3],[7,9,6,8],[16,13,20,2]]
def dead (t s : Nat) : Bool := t == 0 && (s == 0 || s == 2)

/-- A lane given by its formula at bit 0 and, for lane 0, the round constant. -/
def slotSegs (F : Nat → Form) (rc : Nat) (r l : Nat) : List Seg :=
  if l = 0 then mergeS ((List.range 64).map fun j =>
      (1, cxor (some (rotF ((63 - r) % 64) (F 0))) (some (.lin 0 (rc.testBit ((127 - j - r) % 64))))))
  else [(64, some (rotF ((63 - r) % 64) (F l)))]

def tmplW (F : Nat → Form) (rc r t : Nat) : Word :=
  mergeS (((LAYOUT.getD t []).zipIdx).flatMap fun (l, s) => if dead t s then [(64, none)] else slotSegs F rc r l)

def atomF (l : Nat) : Form := .lin (2 ^ (64 * l)) false

def kRhoN : List Nat := [0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14]
def piSrc : List Nat := (List.range 25).map fun j =>
  ((List.range 25).find? fun i => (i / 5) + 5 * ((2 * (i % 5) + 3 * (i / 5)) % 5) == j).getD 0
def colMask (x k : Nat) : Nat :=
  2^(64*x+k) ^^^ 2^(64*(x+5)+k) ^^^ 2^(64*(x+10)+k) ^^^ 2^(64*(x+15)+k) ^^^ 2^(64*(x+20)+k)
/-- Bit i of lane j after theta, rho and pi, as a set of atoms. -/
def bMask (j i : Nat) : Nat :=
  let src := piSrc.getD j 0
  let i' := (i + 64 - kRhoN.getD src 0) % 64
  let x := src % 5
  2^(64*src+i') ^^^ colMask ((x+4)%5) i' ^^^ colMask ((x+1)%5) ((i'+63)%64)
/-- Bit 0 of lane l after chi (without iota). -/
def chiF (l : Nat) : Form :=
  let x := l % 5; let y := l / 5
  .xor (.lin (bMask l 0) false) (.and (.lin (bMask ((x+1)%5 + 5*y) 0) true) (.lin (bMask ((x+2)%5 + 5*y) 0) false))

def W256 : Nat := 2^256 - 1
def PAIR : Nat := 1 + 2^64
def M64 : Nat := 2^64 - 1
def REP : Nat := 1 + 2^64 + 2^128 + 2^192
def K8 : Nat := 0xFF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00
def K16 : Nat := 0xFFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000
def M02 : Nat := M64 ||| (M64 <<< 128)
def cvals : List Nat := [PAIR <<< 2, M64 <<< 128, K8, REP, W256 ^^^ K16, M64 <<< 192, REP ^^^ W256, W256 ^^^ (PAIR <<< 129), M02]
def rotK (k : Nat) : Nat := if k = 0 then 32 else (32 + 10 + 64 * 4 - 6 * (k - 1)) % 64

def RCs : List Nat := [0x1,0x8082,0x800000000000808A,0x8000000080008000,0x808B,0x80000001,0x8000000080008081,0x8000000000008009,
0x8A,0x88,0x80008009,0x8000000A,0x8000808B,0x800000000000008B,0x8000000000008089,0x8000000000008003,
0x8000000000008002,0x8000000000000080,0x800A,0x800000008000000A,0x8000000080008081,0x8000000000008080,0x80000001,0x8000000080008008]

def stateK (F : Nat → Form) (rc r : Nat) (order : List Nat) : List Word := order.reverse.map fun t => tmplW F rc r t
def ordIn : List Nat := [0,1,2,3,4,5,6]
def ordOut (k : Nat) : List Nat := if k = 23 then [0,4,1,2,3,5,6] else ordIn

/-! The check and its soundness. -/

def wordsLe : List Word → List Word → Bool
  | [], [] => true
  | a :: as, e :: es => leS 1024 a e && wlen e == 256 && wordsLe as es
  | _, _ => false

theorem wordsLe_ok (ρ : Nat → Bool) : ∀ (xs : List Nat) (as es : List Word), WordsOK ρ xs as → wordsLe as es = true →
    WordsOK ρ xs es
  | [], [], [], _, _ => trivial
  | x :: xs, a :: as, e :: es, ⟨h1, h2⟩, h => by
    simp only [wordsLe, Bool.and_eq_true, beq_iff_eq] at h
    exact ⟨⟨h1.1, h.1.2, leS_ok ρ _ 1024 a e 0 h.1.1 h1.2.2⟩, wordsLe_ok ρ xs as es h2 h.2⟩
  | [], _ :: _, _, h, _ | _ :: _, [], _, h, _ => by simp [WordsOK] at h
  | _, [], _ :: _, _, h | _, _ :: _, [], _, h => by simp [wordsLe] at h

/-- Run the pieces from `pc` on `s0` and compare with the expected state. -/
def stepCheck (C : SCtx) (jds : List Nat) (ps : List Piece) (pc pc' : Nat) (s0 : SState) (es : List Word)
    (em : List Seg) : Bool :=
  match pRun C jds ps pc s0 with
  | some (q, s) => q == pc' && wordsLe s.stack es && leS 8192 s.mem em
  | none => false

theorem stepCheck_ok (ρ : Nat → Bool) (E : Env3) (C : SCtx) (jds : List Nat) (hE : HCode E jds) (hC : CtxOK ρ E C)
    (ps : List Piece) (pc pc' : Nat) (s0 : SState) (es : List Word) (em : List Seg)
    (h : stepCheck C jds ps pc pc' s0 es em = true)
    (st : List Nat) (mem : Nat → Nat) (rds : Nat) (buf : List Nat) (hs : StOK ρ st mem s0) :
    ∃ st' mem', StOK ρ st' mem' ⟨es, em⟩ ∧ Keeps (wlen s0.mem) mem mem' ∧ Run E ⟨pc, st, mem, rds⟩ buf ⟨pc', st', mem', rds⟩ buf := by
  unfold stepCheck at h
  split at h
  · next q s hr =>
    simp only [Bool.and_eq_true, beq_iff_eq] at h
    obtain ⟨⟨hq, hw⟩, hm⟩ := h
    subst hq
    obtain ⟨st', mem', ⟨h1, h2⟩, kp, hrun⟩ := pRun_ok ρ E C jds hE hC ps pc q s0 s st mem rds buf hs hr
    exact ⟨st', mem', ⟨wordsLe_ok ρ st' _ _ h1 hw, h2.1, leS_ok ρ _ 8192 _ _ 0 hm h2.2⟩, kp.2, hrun⟩
  · cases h

/-- The context of the rounds: no calldata is read. -/
def C0 : SCtx := ⟨fun _ => none, none⟩

theorem C0_ok (ρ : Nat → Bool) (E : Env3) : CtxOK ρ E C0 := by
  refine ⟨fun n h => ?_, fun a w h => ?_⟩ <;> simp [C0] at h

/-- Atom 64 s + b is bit b of lane s. -/
def ρA (A : Nat → Nat) (a : Nat) : Bool := (A (a / 64)).testBit (a % 64)

theorem xorL_single {α} (f : α → Bool) (x0 : α) : ∀ (L : List α), L.Nodup → x0 ∈ L →
    (∀ x ∈ L, x ≠ x0 → f x = false) → xorL (L.map f) = f x0
  | [], _, h, _ => by simp at h
  | x :: L, hn, hm, hf => by
    rw [List.map_cons, xorL_cons]
    have hn' := List.nodup_cons.1 hn
    by_cases hx : x = x0
    · subst hx
      have : xorL (L.map f) = false := by
        rw [← xorL_map_false L]
        exact xorL_map_congr L f _ (fun y hy => hf y (List.mem_cons_of_mem _ hy) (fun e => hn'.1 (e ▸ hy)))
      rw [this, Bool.xor_false]
    · rw [hf x (by simp) hx, Bool.false_xor]
      exact xorL_single f x0 L hn'.2 (by simpa [Ne.symm hx] using hm) (fun y hy => hf y (List.mem_cons_of_mem _ hy))

theorem par_pow (σ : Nat → Bool) (a : Nat) (ha : a < 64 * NB) : par σ (2 ^ a) = σ a := by
  unfold par
  rw [xorL_single _ (a / 64) _ List.nodup_range (List.mem_range.2 (by unfold NB at ha ⊢; omega))]
  · unfold parB
    rw [xorL_single _ (a % 64) _ List.nodup_range (List.mem_range.2 (by omega))]
    · rw [Nat.testBit_two_pow, show 64 * (a / 64) + a % 64 = a by omega]; simp
    · intro i _ hi
      rw [Nat.testBit_two_pow]
      have : a ≠ 64 * (a / 64) + i := by omega
      simp [this]
  · intro b _ hb
    unfold parB
    rw [← xorL_map_false (List.range 64)]
    apply xorL_map_congr
    intro i hi
    rw [Nat.testBit_two_pow]
    have : a ≠ 64 * b + i := by simp at hi; omega
    simp [this]

theorem rotV_atom (A : Nat → Nat) (e s b : Nat) (hb : b < 64) :
    rotV e (ρA A) (64 * s + b) = (A s).testBit ((b + e) % 64) := by
  unfold rotV ρA
  have h1 : (64 * s + b) / 64 = s := by omega
  have h2 : (64 * s + b) % 64 = b := by omega
  rw [h1, h2]
  have h3 : (64 * s + (b + e) % 64) / 64 = s := by omega
  have h4 : (64 * s + (b + e) % 64) % 64 = (b + e) % 64 := by omega
  rw [h3, h4]

theorem par_atom (A : Nat → Nat) (e s b : Nat) (hb : b < 64) (hs : s < 64) :
    par (rotV e (ρA A)) (2 ^ (64 * s + b)) = (A s).testBit ((b + e) % 64) := by
  rw [par_pow _ _ (by unfold NB; omega), rotV_atom A e s b hb]

theorem par_col (A : Nat → Nat) (e x k : Nat) (hx : x < 5) (hk : k < 64) :
    par (rotV e (ρA A)) (colMask x k) = kcol A x ((k + e) % 64) := by
  unfold colMask kcol
  simp only [par_xor]
  rw [show 64 * x + k = 64 * x + k from rfl, par_atom A e x k hk (by omega), par_atom A e (x + 5) k hk (by omega),
    par_atom A e (x + 10) k hk (by omega), par_atom A e (x + 15) k hk (by omega), par_atom A e (x + 20) k hk (by omega)]

theorem piSrc_eq : piSrc = piT := by decide
theorem kRhoN_eq : kRhoN = rhoT := rfl
theorem piT_lt (j : Nat) : piT.getD j 0 < 25 := by
  by_cases hj : j < 25
  · revert j; decide
  · simp [piT, hj]
theorem rhoT_lt (i : Nat) : rhoT.getD i 0 < 64 := by
  by_cases hi : i < 25
  · revert i; decide
  · simp [rhoT, hi]

theorem par_bMask (A : Nat → Nat) (j e : Nat) (he : e < 64) :
    par (rotV e (ρA A)) (bMask j 0) = kB A j e := by
  unfold bMask kB
  simp only [piSrc_eq, kRhoN_eq]
  have hs := piT_lt j
  have hn := rhoT_lt (piT.getD j 0)
  generalize piT.getD j 0 = s at hs hn ⊢
  generalize rhoT.getD s 0 = n at hn ⊢
  simp only [par_xor]
  rw [par_atom A e s _ (Nat.mod_lt _ (by decide)) (by omega), par_col A e _ _ (by omega) (Nat.mod_lt _ (by decide)),
    par_col A e _ _ (by omega) (Nat.mod_lt _ (by decide))]
  by_cases h0 : n = 0
  · subst h0
    simp only [if_true]
    have e1 : ((0 + 64 - 0) % 64 + e) % 64 = e := by omega
    have e2 : ((0 + 64 - 0) % 64 + 63) % 64 + e = e + 64 - 1 := by omega
    rw [e1, e2, Bool.xor_assoc]
  · rw [if_neg h0]
    have e1 : ((0 + 64 - n) % 64 + e) % 64 = (e + 64 - n) % 64 := by omega
    have e2 : (((0 + 64 - n) % 64 + 63) % 64 + e) % 64 = ((e + 64 - n) % 64 + 64 - 1) % 64 := by omega
    rw [e1, e2, Bool.xor_assoc]

def cellAt : List Seg → Nat → Cell
  | [], _ => none
  | (n, c) :: w, p => if p < n then c else cellAt w (p - n)

theorem segsOK_iff (ρ : Nat → Bool) (bit : Nat → Bool) : ∀ (w : List Seg) (q : Nat),
    SegsOK ρ bit q w ↔ ∀ p, p < wlen w → cellOK (posV ρ (q + p)) (bit (q + p)) (cellAt w p)
  | [], q => by simp [SegsOK, wlen]
  | (n, c) :: w, q => by
    rw [SegsOK, segsOK_iff ρ bit w (q + n), wlen_cons]
    constructor
    · rintro ⟨h1, h2⟩ p hp
      simp only [cellAt]
      split
      · exact h1 p (by assumption)
      · have := h2 (p - n) (by simp only at hp; omega)
        rwa [show q + n + (p - n) = q + p by omega] at this
    · intro h
      refine ⟨fun j hj => ?_, fun p hp => ?_⟩
      · have := h j (by simp only; omega)
        simpa [cellAt, hj] using this
      · have := h (n + p) (by simp only; omega)
        simp only [cellAt, show ¬ (n + p < n) by omega, if_false, Nat.add_sub_cancel_left] at this
        rwa [show q + n + p = q + (n + p) by omega]

theorem wlen_mergeS : ∀ w : List Seg, wlen (mergeS w) = wlen w
  | [] => rfl
  | (a, x) :: w => by
    have ih := wlen_mergeS w
    unfold mergeS
    cases hm : mergeS w with
    | nil => rw [hm] at ih; rw [wlen_cons, wlen_cons, ← ih]
    | cons p r =>
      obtain ⟨b, y⟩ := p
      rw [hm] at ih
      simp only
      split <;> (simp only [wlen_cons] at ih ⊢; omega)

theorem wlen_units (g : Nat → Cell) : ∀ L : List Nat, wlen (L.map fun j => (1, g j)) = L.length
  | [] => rfl
  | j :: L => by rw [List.map_cons, wlen_cons, wlen_units g L]; simp; omega

theorem cellAt_mergeS : ∀ (w : List Seg) (p : Nat), cellAt (mergeS w) p = cellAt w p
  | [], _ => rfl
  | (a, x) :: w, p => by
    have ih := cellAt_mergeS w
    unfold mergeS
    cases hm : mergeS w with
    | nil =>
      simp only [cellAt]
      split
      · rfl
      · rw [← ih, hm]; rfl
    | cons q r =>
      obtain ⟨b, y⟩ := q
      simp only
      split
      · next hxy =>
        have := Cell.beq_eq x y hxy
        subst this
        simp only [cellAt]
        rw [← ih, hm]
        simp only [cellAt]
        by_cases h1 : p < a
        · rw [if_pos (by omega), if_pos h1]
        · rw [if_neg h1]
          by_cases h2 : p - a < b
          · rw [if_pos (by omega), if_pos h2]
          · rw [if_neg (by omega), if_neg h2, Nat.sub_sub]
      · simp only [cellAt]
        rw [← ih, hm]
        simp only [cellAt]

theorem cellAt_append (u v : List Seg) (p : Nat) :
    cellAt (u ++ v) p = if p < wlen u then cellAt u p else cellAt v (p - wlen u) := by
  induction u generalizing p with
  | nil => simp [wlen]
  | cons s u ih =>
    obtain ⟨n, c⟩ := s
    simp only [List.cons_append, cellAt, wlen_cons, ih]
    by_cases h1 : p < n
    · simp [h1, show p < n + wlen u by omega]
    · by_cases h2 : p - n < wlen u
      · simp [h1, h2, show p < n + wlen u by omega]
      · simp [h1, h2, show ¬ p < n + wlen u by omega, Nat.sub_sub]

theorem cellAt_units (g : Nat → Cell) : ∀ (L : List Nat) (p : Nat) (hp : p < L.length),
    cellAt (L.map fun j => (1, g j)) p = g L[p]
  | [], _, hp => by simp at hp
  | j :: L, p, hp => by
    simp only [List.map_cons, cellAt]
    cases p with
    | zero => simp
    | succ p =>
      rw [if_neg (by omega), show p + 1 - 1 = p by omega, cellAt_units g L p (by simp at hp; omega)]
      simp

/-- The cell of slot position j of a lane l of a template. -/
def slotCell (F : Nat → Form) (rc r l : Nat) (j : Nat) : Cell :=
  if l = 0 then cxor (some (rotF ((63 - r) % 64) (F 0))) (some (.lin 0 (rc.testBit ((127 - j - r) % 64))))
  else some (rotF ((63 - r) % 64) (F l))

def blk (F : Nat → Form) (rc r t s : Nat) : List Seg :=
  if dead t s then [(64, none)] else slotSegs F rc r ((LAYOUT.getD t []).getD s 0)

theorem wlen_blk (F : Nat → Form) (rc r t s : Nat) : wlen (blk F rc r t s) = 64 := by
  unfold blk slotSegs
  split
  · rfl
  · split
    · rw [wlen_mergeS, wlen_units]; simp
    · rfl

theorem cellAt_blk (F : Nat → Form) (rc r t s j : Nat) (hj : j < 64) :
    cellAt (blk F rc r t s) j = if dead t s then none else slotCell F rc r ((LAYOUT.getD t []).getD s 0) j := by
  unfold blk slotSegs slotCell
  split
  · simp [cellAt, hj]
  · split
    · rw [cellAt_mergeS, cellAt_units _ _ j (by simp [hj])]
      simp
    · simp [cellAt, hj]

theorem tmplW_blk (F : Nat → Form) (rc r t : Nat) (ht : t < 7) :
    tmplW F rc r t = mergeS (blk F rc r t 0 ++ blk F rc r t 1 ++ blk F rc r t 2 ++ blk F rc r t 3) := by
  unfold tmplW
  match t, ht with
  | 0, _ | 1, _ | 2, _ | 3, _ | 4, _ | 5, _ | 6, _ => simp [blk, LAYOUT, List.zipIdx, dead]

theorem wlen_tmplW (F : Nat → Form) (rc r t : Nat) (ht : t < 7) : wlen (tmplW F rc r t) = 256 := by
  rw [tmplW_blk F rc r t ht, wlen_mergeS, wlen_append, wlen_append, wlen_append, wlen_blk, wlen_blk, wlen_blk, wlen_blk]

theorem cellAt_tmplW (F : Nat → Form) (rc r t p : Nat) (ht : t < 7) (hp : p < 256) :
    cellAt (tmplW F rc r t) p =
      if dead t (p / 64) then none else slotCell F rc r ((LAYOUT.getD t []).getD (p / 64) 0) (p % 64) := by
  rw [tmplW_blk F rc r t ht, cellAt_mergeS]
  simp only [cellAt_append, wlen_append, wlen_blk]
  rw [← cellAt_blk F rc r t (p / 64) (p % 64) (Nat.mod_lt _ (by decide))]
  by_cases h0 : p < 64
  · rw [if_pos (by omega), if_pos (by omega), if_pos h0, show p / 64 = 0 by omega, Nat.mod_eq_of_lt h0]
  · by_cases h1 : p < 128
    · rw [if_pos (by omega), if_pos (by omega), if_neg h0, show p / 64 = 1 by omega, show p % 64 = p - 64 by omega]
    · by_cases h2 : p < 192
      · rw [if_pos (by omega), if_neg h1, show p / 64 = 2 by omega, show p % 64 = p - (64 + 64) by omega]
      · rw [if_neg (by omega), show p / 64 = 3 by omega, show p % 64 = p - (64 + 64 + 64) by omega]

theorem cxor_some (f g : Form) : ∃ h, cxor (some f) (some g) = some h := by
  unfold cxor
  split <;> simp_all [cnot]

theorem cxor_inv (σ : Nat → Bool) (b : Bool) (f g : Form) (h : cellOK σ b (cxor (some f) (some g))) :
    b = (evalF σ f ^^ evalF σ g) := by
  have h2 := cxor_ok σ (evalF σ f) (evalF σ g) (some f) (some g) rfl rfl
  obtain ⟨k, hk⟩ := cxor_some f g
  rw [hk] at h h2
  simp only [cellOK] at h h2
  rw [← h, ← h2]

theorem eval_slot (σ : Nat → Bool) (r j : Nat) (f : Form) (hr : r < 64) (hj : j < 64) :
    evalF (rotV (64 - j) σ) (rotF ((63 - r) % 64) f) = evalF (rotV ((127 - j - r) % 64) σ) f := by
  rw [evalF_rotF, rotV_rotV, ← rotV_mod, show ((63 - r) % 64 + (64 - j)) % 64 = (127 - j - r) % 64 by omega]

theorem posV_eq (ρ : Nat → Bool) (p : Nat) : posV ρ p = rotV (64 - p % 64) ρ := rfl

theorem eval_chiF (A : Nat → Nat) (l e : Nat) (he : e < 64) :
    evalF (rotV e (ρA A)) (chiF l) =
      (kB A l e ^^ (!kB A ((l % 5 + 1) % 5 + 5 * (l / 5)) e && kB A ((l % 5 + 2) % 5 + 5 * (l / 5)) e)) := by
  simp only [chiF, evalF, par_bMask A _ e he, Bool.xor_false, Bool.xor_true]

theorem eval_atomF (A : Nat → Nat) (l e : Nat) (hl : l < 25) (he : e < 64) :
    evalF (rotV e (ρA A)) (atomF l) = (A l).testBit e := by
  simp only [atomF, evalF, Bool.xor_false]
  have := par_atom A e l 0 (by decide) (by omega)
  rw [Nat.add_zero, Nat.zero_add, Nat.mod_eq_of_lt he] at this
  exact this

/-- The cell of one lane: from the output of the round to the input of the next. -/
theorem slot_trans (a : Array UInt64) (c : UInt64) (r l p : Nat) (b : Bool) (hr : r < 64) (hl : l < 25)
    (h : cellOK (posV (ρA fun s => (a[s]!).toNat) p) b (slotCell chiF c.toNat r l (p % 64))) :
    cellOK (posV (ρA fun s => ((kRound a c)[s]!).toNat) p) b (slotCell atomF 0 r l (p % 64)) := by
  have hj : p % 64 < 64 := Nat.mod_lt _ (by decide)
  have he : (127 - p % 64 - r) % 64 < 64 := Nat.mod_lt _ (by decide)
  have key := kRound_bit a c l _ hl he
  unfold slotCell at h ⊢
  rw [posV_eq] at h ⊢
  split
  · next hl0 =>
    subst hl0
    rw [if_pos rfl] at h
    have hb := cxor_inv _ _ _ _ h
    rw [eval_slot _ r _ _ hr hj, eval_chiF _ _ _ he] at hb
    simp only [evalF_const] at hb
    have := cxor_ok (rotV (64 - p % 64) (ρA fun s => ((kRound a c)[s]!).toNat))
      (((kRound a c)[0]!).toNat.testBit ((127 - p % 64 - r) % 64)) false (some (rotF ((63 - r) % 64) (atomF 0)))
      (some (Form.lin 0 ((0 : Nat).testBit ((127 - p % 64 - r) % 64))))
      (by simp only [cellOK]; rw [eval_slot _ r _ _ hr hj, eval_atomF _ 0 _ (by decide) he])
      (by simp only [cellOK, evalF_const, Nat.zero_testBit])
    rw [Bool.xor_false, key] at this
    rw [hb]
    simpa [kO] using this
  · next hl0 =>
    rw [if_neg hl0] at h
    simp only [cellOK] at h ⊢
    rw [eval_slot _ r _ _ hr hj] at h ⊢
    rw [eval_atomF _ l _ hl he, key, ← h, eval_chiF _ _ _ he]
    have h0 : (l == 0) = false := by simp [hl0]
    simp only [kO, h0, Bool.false_and, Bool.xor_false]

theorem getD_lt (L : List Nat) (s : Nat) (h : ∀ x ∈ L, x < 25) : L.getD s 0 < 25 := by
  rw [List.getD_eq_getElem?_getD]
  cases hs : L[s]? with
  | none => simp
  | some v => simpa using h v (List.mem_of_getElem? hs)

theorem layout_lt (t s : Nat) : (LAYOUT.getD t []).getD s 0 < 25 := by
  apply getD_lt
  intro x hx
  rw [List.getD_eq_getElem?_getD] at hx
  cases ht : LAYOUT[t]? with
  | none => simp [ht] at hx
  | some L =>
    rw [ht, Option.getD_some] at hx
    have hL := List.mem_of_getElem? ht
    have : ∀ L ∈ LAYOUT, ∀ x ∈ L, x < 25 := by decide
    exact this L hL x hx

theorem word_trans (a : Array UInt64) (c : UInt64) (r t x : Nat) (hr : r < 64) (ht : t < 7)
    (h : WordOK (ρA fun s => (a[s]!).toNat) x (tmplW chiF c.toNat r t)) :
    WordOK (ρA fun s => ((kRound a c)[s]!).toNat) x (tmplW atomF 0 r t) := by
  obtain ⟨h1, h2, h3⟩ := h
  refine ⟨h1, wlen_tmplW _ _ _ _ ht, ?_⟩
  rw [segsOK_iff] at h3 ⊢
  intro p hp
  rw [wlen_tmplW _ _ _ _ ht] at hp
  have := h3 p (by rw [wlen_tmplW _ _ _ _ ht]; exact hp)
  rw [Nat.zero_add] at this ⊢
  rw [cellAt_tmplW _ _ _ _ _ ht hp] at this ⊢
  split
  · trivial
  · next hd =>
    rw [if_neg hd] at this
    exact slot_trans a c r _ p _ hr (layout_lt t _) this

/-! Cells that do not depend on the valuation. -/

def cst3 : Cell → Bool
  | none => true
  | some (.lin 0 _) => true
  | _ => false

theorem cst3_ok (σ σ' : Nat → Bool) (b : Bool) (c : Cell) (hc : cst3 c = true) (h : cellOK σ b c) : cellOK σ' b c := by
  match c, hc with
  | none, _ => trivial
  | some (.lin 0 d), _ => simp only [cellOK, evalF_const] at h ⊢; exact h

theorem segs_free (ρ ρ' : Nat → Bool) (bit : Nat → Bool) :
    ∀ (w : List Seg) (q : Nat), w.all (fun s => cst3 s.2) = true → SegsOK ρ bit q w → SegsOK ρ' bit q w
  | [], _, _, _ => trivial
  | (n, c) :: w, q, hw, ⟨h1, h2⟩ => by
    simp only [List.all_cons, Bool.and_eq_true] at hw
    exact ⟨fun j hj => cst3_ok _ _ _ c hw.1 (h1 j hj), segs_free ρ ρ' bit w (q + n) hw.2 h2⟩

theorem words_free (ρ ρ' : Nat → Bool) : ∀ (xs : List Nat) (ws : List Word),
    ws.all (fun w => w.all fun s => cst3 s.2) = true → WordsOK ρ xs ws → WordsOK ρ' xs ws
  | [], [], _, _ => trivial
  | x :: xs, w :: ws, hw, ⟨h1, h2⟩ => by
    simp only [List.all_cons, Bool.and_eq_true] at hw
    exact ⟨⟨h1.1, h1.2.1, segs_free ρ ρ' _ w 0 hw.1 h1.2.2⟩, words_free ρ ρ' xs ws hw.2 h2⟩
  | [], _ :: _, _, h | _ :: _, [], _, h => by simp [WordsOK] at h

theorem words_map (ρ ρ' : Nat → Bool) (f g : Nat → Word) (rest : List Word)
    (hfg : ∀ t ∈ (List.range 7), ∀ x, WordOK ρ x (f t) → WordOK ρ' x (g t))
    (hr : ∀ xs, WordsOK ρ xs rest → WordsOK ρ' xs rest) :
    ∀ (L : List Nat) (xs : List Nat), (∀ t ∈ L, t < 7) → WordsOK ρ xs (L.map f ++ rest) → WordsOK ρ' xs (L.map g ++ rest)
  | [], xs, _, h => hr xs h
  | t :: L, [], _, h => by simp [WordsOK] at h
  | t :: L, x :: xs, hL, ⟨h1, h2⟩ =>
    ⟨hfg t (List.mem_range.2 (hL t (by simp))) x h1, words_map ρ ρ' f g rest hfg hr L xs (fun u hu => hL u (by simp [hu])) h2⟩

/-- The lanes after k rounds. -/
def aK (a0 : Array UInt64) (k : Nat) : Array UInt64 := (kRC.toList.take k).foldl kRound a0

theorem aK_succ (a0 : Array UInt64) (k : Nat) (hk : k < 24) :
    aK a0 (k + 1) = kRound (aK a0 k) (kRC.toList.getD k 0) := by
  unfold aK
  have hl : kRC.toList.length = 24 := rfl
  rw [List.take_succ, List.foldl_append, List.getElem?_eq_getElem (by omega)]
  simp [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (show k < kRC.toList.length by omega)]

theorem aK_24 (a0 : Array UInt64) : aK a0 24 = kRC.foldl kRound a0 := by
  unfold aK
  rw [← Array.foldl_toList]
  rfl

theorem rc_eq (k : Nat) (hk : k < 24) : (kRC.toList.getD k 0).toNat = RCs.getD k 0 := by
  revert k; decide

theorem start_end (k : Nat) (hk : k < 23) : roundEnd k = roundStart (k + 1) := by
  revert k; decide

theorem rotK_lt (k : Nat) : rotK k < 64 := by unfold rotK; split <;> omega

def lanesOf (a : Array UInt64) : Nat → Nat := fun s => (a[s]!).toNat

theorem testBit_hi (x n i : Nat) (hx : x < 2 ^ n) (hi : n ≤ i) : x.testBit i = false :=
  Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hx (Nat.pow_le_pow_right (by decide) hi))

/-- The initial lanes of `keccakL`. -/
def a0Of (S : Nat → Nat) : Array UInt64 := (Array.range 25).map fun i => UInt64.ofNat (((List.range 25).map S).getD i 0)

theorem lanes_a0 (S : Nat → Nat) (hS : ∀ i, i < 25 → S i < 2 ^ 64) (l : Nat) (hl : l < 25) :
    lanesOf (a0Of S) l = S l := by
  unfold lanesOf a0Of
  rw [getElem!_pos _ _ (by simp; omega)]
  simp [hl, Nat.mod_eq_of_lt (hS l hl)]

theorem lanes_fin (S : Nat → Nat) (l : Nat) : lanesOf (kRC.foldl kRound (a0Of S)) l = keccakF S l := by
  unfold lanesOf keccakF fnOf keccakL a0Of
  generalize kRC.foldl kRound _ = arr
  rw [List.getD_eq_getElem?_getD, List.getElem?_map, Array.getElem?_toList]
  by_cases h : l < arr.size
  · rw [getElem!_pos arr l h, Array.getElem?_eq_getElem h]; rfl
  · rw [getElem!_neg arr l h, Array.getElem?_eq_none (by omega)]; rfl

/-- A 64-bit block read big-endian: the run of lane L. -/
def chunkS (L : Nat) : Seg := (64, some (.lin (2 ^ (64 * L + 63)) false))

/-- The return label: lanes 57 to 60, the highest first. -/
def labelW : Word := (List.range 4).map fun i => chunkS (57 + i)

/-- Memory [288, 544): lanes 25 to 56. -/
def frameS : List Seg := (List.range 32).map fun c => chunkS (25 + c)

/-- Memory [0, 288) between rounds: unknown, except zero at [48, 64) and the sentinel 0x80 at 64. -/
def memLo : List Seg := [(384, none), (128, c0), (1, c1), (63, c0), (1728, none)]

def memS : List Seg := memLo ++ frameS

def lowStackS : List Word := labelW :: (cvals.reverse.map constW)

def inStateS (k : Nat) : SState := ⟨stateK atomF 0 (rotK k) ordIn ++ lowStackS, memS⟩
def outStackS (k : Nat) : List Word := stateK chiF (RCs.getD k 0) (rotK (k + 1)) (ordOut k) ++ lowStackS

def roundOKS (k : Nat) : Bool :=
  stepCheck C0 sJds (roundPieces k) (roundStart k) (roundEnd k) (inStateS k) (outStackS k) memS

theorem roundOKS_run (k : Nat) (hk : roundOKS k = true) (ρ : Nat → Bool) (E : Env3) (hE : HCode E sJds)
    (st : List Nat) (mem : Nat → Nat) (rds : Nat) (buf : List Nat) (hs : StOK ρ st mem (inStateS k)) :
    ∃ st' mem', StOK ρ st' mem' ⟨outStackS k, memS⟩ ∧ Keeps 4352 mem mem' ∧
      Run E ⟨roundStart k, st, mem, rds⟩ buf ⟨roundEnd k, st', mem', rds⟩ buf :=
  stepCheck_ok ρ E C0 sJds hE (C0_ok ρ E) _ _ _ _ _ _ hk st mem rds buf hs

end Falcon512.H
