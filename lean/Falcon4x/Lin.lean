/- SPDX-License-Identifier: MIT
   Analysis of the operations of a symbolic run: words of eight 32-bit lanes that are linear in the inputs
   modulo q = 12289, with the bounds of the lanes.

   A fact says that lane j of a word is, modulo q, the combination `c` of the lanes j of a family of
   words, plus n, and that lane j, as a signed number, is between lp - ln and hp - hn + u * j + d * (7 - j). The families:
   `s`, the 64 or 128 input words; `t a b c`, the low half of the product of the words a and b
   and the high half of the product of a and c; `p`, words that
   the caller names among the results.
   The rules: addition, subtraction, product by a constant, Montgomery and Barrett reductions, and
   the product of 512 bits done with MUL and MULMOD. Each is used only when the bounds exclude a carry. -/
import Falcon4x.Exec
import Falcon4x.Lanes
set_option autoImplicit false

open MLDSA.KS.H4 (fN fN_eq)

namespace Falcon4x

/-! A map from numbers to anything. -/

inductive Tb (α : Type) where
  | l
  | n (v : Option α) (a b : Tb α)

def Tb.get {α : Type} : Tb α → Nat → Option α
  | .l, _ => none
  | .n v a b, i => bif Nat.beq i 0 then v else bif Nat.beq (i % 2) 1 then a.get (i / 2) else b.get (i / 2 - 1)

def Tb.set {α β : Type} : Nat → Tb α → Nat → α → (Tb α → β) → β
  | 0, _, _, _, k => k .l
  | f + 1, .l, i, v, k =>
    bif Nat.beq i 0 then k (.n (some v) .l .l) else
    bif Nat.beq (i % 2) 1 then fN (i / 2) fun j => Tb.set f .l j v fun a => k (.n none a .l)
    else fN (i / 2 - 1) fun j => Tb.set f .l j v fun b => k (.n none .l b)
  | f + 1, .n w a b, i, v, k =>
    bif Nat.beq i 0 then k (.n (some v) a b) else
    bif Nat.beq (i % 2) 1 then fN (i / 2) fun j => Tb.set f a j v fun a => k (.n w a b)
    else fN (i / 2 - 1) fun j => Tb.set f b j v fun b => k (.n w a b)

def Tb.put {α : Type} : Nat → Tb α → Nat → α → Tb α
  | 0, _, _, _ => .l
  | f + 1, .l, i, v =>
    if i = 0 then .n (some v) .l .l else if i % 2 = 1 then .n none (Tb.put f .l (i / 2) v) .l
    else .n none .l (Tb.put f .l (i / 2 - 1) v)
  | f + 1, .n w a b, i, v =>
    if i = 0 then .n (some v) a b else if i % 2 = 1 then .n w (Tb.put f a (i / 2) v) b
    else .n w a (Tb.put f b (i / 2 - 1) v)

theorem Tb.set_eq {α β : Type} : ∀ (f : Nat) (t : Tb α) (i : Nat) (v : α) (k : Tb α → β), t.set f i v k = k (t.put f i v) := by
  intro f
  induction f with
  | zero => intros; rfl
  | succ f ih =>
    intro t i v k
    cases t <;> simp only [Tb.set, Tb.put, fN_eq, ih, bif_beq] <;> split <;> (try split) <;> rfl

theorem Tb.get_put {α : Type} (f : Nat) : ∀ (t : Tb α) (i : Nat) (v : α) (j : Nat) (w : α), (t.put f i v).get j = some w →
    (j = i ∧ w = v) ∨ (j ≠ i ∧ t.get j = some w) := by
  induction f with
  | zero => intro t i v j w h; cases h
  | succ f ih =>
    intro t i v j w h
    cases t with
    | l =>
      simp only [Tb.put] at h
      split at h
      · subst i
        simp only [Tb.get, bif_beq] at h
        split at h
        · cases h; exact Or.inl ⟨by assumption, rfl⟩
        · split at h <;> cases h
      split at h <;> simp only [Tb.get, bif_beq] at h <;> split at h <;> (try cases h) <;> split at h <;> (try cases h)
      all_goals
        rcases ih _ _ _ _ _ h with ⟨e, e'⟩ | ⟨_, e⟩
        · exact Or.inl ⟨by omega, e'⟩
        · cases e
    | n u a b =>
      simp only [Tb.put] at h
      split at h
      · subst i
        simp only [Tb.get, bif_beq] at h ⊢
        split at h
        · cases h; exact Or.inl ⟨by assumption, rfl⟩
        · rename_i h0; exact Or.inr ⟨h0, by rw [if_neg h0]; exact h⟩
      split at h <;> simp only [Tb.get, bif_beq] at h ⊢ <;> split at h
      · rename_i j0; rw [if_pos j0]; exact Or.inr ⟨by omega, h⟩
      · rename_i j0; rw [if_neg j0]; split at h
        · rename_i j1; rw [if_pos j1]
          rcases ih _ _ _ _ _ h with ⟨e, e'⟩ | ⟨e, e'⟩
          · exact Or.inl ⟨by omega, e'⟩
          · exact Or.inr ⟨by intro x; subst x; exact e rfl, e'⟩
        · rename_i j1; rw [if_neg j1]; exact Or.inr ⟨by intro x; subst x; omega, h⟩
      · rename_i j0; rw [if_pos j0]; exact Or.inr ⟨by omega, h⟩
      · rename_i j0; rw [if_neg j0]; split at h
        · rename_i j1; rw [if_pos j1]; exact Or.inr ⟨by intro x; subst x; omega, h⟩
        · rename_i j1; rw [if_neg j1]
          rcases ih _ _ _ _ _ h with ⟨e, e'⟩ | ⟨e, e'⟩
          · exact Or.inl ⟨by omega, e'⟩
          · exact Or.inr ⟨by intro x; subst x; exact e rfl, e'⟩

/-! Facts. -/

inductive Fam where
  | s
  | p
  | t (a b c : Nat)

def Fam.eq : Fam → Fam → Bool
  | .s, .s => true
  | .p, .p => true
  | .t a b x, .t c d y => Nat.beq a c && Nat.beq b d && Nat.beq x y
  | _, _ => false

theorem Fam.eq_sound : ∀ {f g : Fam}, f.eq g = true → f = g
  | .s, .s, _ => rfl
  | .p, .p, _ => rfl
  | .t a b x, .t c d y, h => by
    simp only [Fam.eq, Bool.and_eq_true] at h
    rw [Nat.eq_of_beq_eq_true h.1.1, Nat.eq_of_beq_eq_true h.1.2, Nat.eq_of_beq_eq_true h.2]
  | .s, .p, h | .s, .t _ _ _, h | .p, .s, h | .p, .t _ _ _, h | .t _ _ _, .s, h | .t _ _ _, .p, h => by cases h

structure Lf where
  f : Fam
  lp : Nat
  ln : Nat
  hp : Nat
  hn : Nat
  c : List Nat
  n : Nat
  u : Nat := 0
  d : Nat := 0

inductive F where
  | no
  | key
  | lin (L : Lf)

/-- A node of the table: operation and fact. -/
structure En where
  o : Nat
  a : List V
  f : F

def fam (f g : Fam) (c d : List Nat) : Option Fam :=
  match c, d with
  | [], _ => some g
  | _, [] => some f
  | x :: c, y :: d => bif f.eq g then some f else
    match f, g with
    | .t a b b', .t a' e e' =>
      bif Nat.beq a a' then
        bif c.isEmpty && Nat.beq y 0 then some (.t a b e') else bif d.isEmpty && Nat.beq x 0 then some (.t a e b') else none
      else none
    | _, _ => none

def cAdd {β : Type} : List Nat → List Nat → (List Nat → β) → β
  | [], d, k => k d
  | c, [], k => k c
  | a :: c, b :: d, k => fN ((a + b) % 12289) fun x => cAdd c d fun l => k (x :: l)

def cMul {β : Type} (m : Nat) : List Nat → (List Nat → β) → β
  | [], k => k []
  | a :: c, k => fN (m * a % 12289) fun x => cMul m c fun l => k (x :: l)

/-- A word with eight equal lanes. -/
def R1 : Nat := 0x100000001000000010000000100000001000000010000000100000001
def rep (d : Nat) : Nat := d * R1

def mkL {β : Type} (f : Fam) (lp ln hp hn : Nat) (c : List Nat) (n u d : Nat) (k : Lf → β) : β :=
  fN lp fun lp => fN ln fun ln => fN hp fun hp => fN hn fun hn => fN n fun n => fN u fun u => fN d fun d => k ⟨f, lp, ln, hp, hn, c, n, u, d⟩

def cf (k : Nat) : F :=
  fN (k % 2^32) fun d => bif Nat.beq (rep d) k then fN (d % 12289) fun n => .lin ⟨.s, d, 0, d, 0, [], n, 0, 0⟩ else .no

abbrev Tt := Tb En

def fct (t : Tt) : V → F
  | .v i => match t.get i with
    | some e => e.f
    | none => .no
  | .c k => cf k
  | .p _ _ => .no

/-- The arguments of x when it is an operation of opcode o. -/
def ar (t : Tt) (o : Nat) : V → List V
  | .v i => match t.get i with
    | some e => bif Nat.beq e.o o then e.a else []
    | none => []
  | _ => []

def veq : V → V → Bool
  | .v a, .v b => Nat.beq a b
  | _, _ => false

theorem veq_sound {a b : V} (h : veq a b = true) : a = b := by
  cases a <;> cases b <;> simp only [veq] at h <;> first | cases h | skip
  rw [Nat.eq_of_beq_eq_true h]

/-- c * x, for a given constant c. -/
def byC (t : Tt) (o c : Nat) (x : V) : Option V :=
  match ar t o x with
  | [.c d, y] => bif Nat.beq c d then some y else none
  | _ => none

def M16 : Nat := rep 0xffff

/-- u = q * (((q' * (y & M16)) & M16)): y. -/
def mt (t : Tt) (u : V) : Option V :=
  match byC t 2 12289 u with
  | none => none
  | some u => match byC t 0x16 M16 u with
    | none => none
    | some u => match byC t 2 12287 u with
      | none => none
      | some u => byC t 0x16 M16 u

/-- x = y + q * (...): y. -/
def mont (t : Tt) (x : V) : Option V :=
  match ar t 1 x with
  | [u, w] => match mt t u with
    | some y => bif veq y w then some w else none
    | none => match mt t w with
      | some y => bif veq y u then some u else none
      | none => none
  | _ => none

/-- u = q * ((21 * y >> 18) & 31): y. -/
def barr (t : Tt) (u : V) : Option V :=
  match byC t 2 12289 u with
  | none => none
  | some u => match byC t 0x16 (rep 31) u with
    | none => none
    | some u => match byC t 0x1c 18 u with
      | none => none
      | some u => byC t 2 21 u

/-- d - w is the high half of a * b: a and b. -/
def high (t : Tt) (d w : V) : Option (Nat × Nat) :=
  match ar t 3 d, ar t 0x10 w with
  | [m, l], [m', l'] => bif veq m m' && veq l l' then
      match ar t 9 m, ar t 2 l with
      | [.v a, .v b, .c k], [.v a', .v b'] => bif Nat.beq a a' && Nat.beq b b' && Nat.beq k (2^256 - 1) then some (a, b) else none
      | _, _ => none
    else none
  | _, _ => none

/-- The bound of the lanes of a word whose lanes are proper. -/
def Lf.top (L : Lf) : Option Nat :=
  bif Nat.ble L.ln L.lp && Nat.ble L.hn (L.hp + 7 * max L.u L.d) && Nat.blt (L.hp + 7 * max L.u L.d - L.hn) (2^32) then
    some (L.hp + 7 * max L.u L.d - L.hn) else none

/-- Bound of the products of two lanes of a and b, when b is a word of the key and the lanes of a * b are proper. -/
def pb (t : Tt) (a b : Nat) : Option Nat :=
  match fct t (.v a), fct t (.v b) with
  | .lin L, .key => match L.top with
    | some h => bif Nat.blt (8 * (h * 12288)) (2^32) then some (h * 12288) else none
    | none => none
  | _, _ => none

def rAdd (x y : F) : F :=
  match x, y with
  | .lin L, .lin M => match fam L.f M.f L.c M.c with
    | some f => cAdd L.c M.c fun c => mkL f (L.lp + M.lp) (L.ln + M.ln) (L.hp + M.hp) (L.hn + M.hn) c ((L.n + M.n) % 12289) (L.u + M.u) (L.d + M.d) .lin
    | none => .no
  | _, _ => .no

def rSub (L M : Lf) : F :=
  match fam L.f M.f L.c M.c with
  | some f => cMul 12288 M.c fun d => cAdd L.c d fun c =>
      mkL f (L.lp + M.hn) (L.ln + M.hp + 7 * max M.u M.d) (L.hp + M.ln) (L.hn + M.lp) c ((L.n + 12288 * M.n) % 12289) L.u L.d .lin
  | none => .no

def rMul (k : Nat) (L : Lf) : F := cMul k L.c fun c => mkL L.f (k * L.lp) (k * L.ln) (k * L.hp) (k * L.hn) c (k * L.n % 12289) (k * L.u) (k * L.d) .lin

def rMont (L : Lf) : F :=
  match L.top with
  | some h => bif Nat.blt (h + 805359615) (2^32) then
      cMul 2304 L.c fun c => bif Nat.beq L.hp L.hn && Nat.beq L.u 0 then
        mkL L.f 0 0 0 0 c (2304 * L.n % 12289) 0 ((L.d + 805359615) / 2^16 + 1) .lin else
      mkL L.f 0 0 ((L.hp - L.hn + 805359615 + 7 * (L.u % 2^16) + 7 * (L.d % 2^16)) / 2^16) 0 c
        (2304 * L.n % 12289) (L.u / 2^16) (L.d / 2^16) .lin else .no
  | none => .no

def rBar (L : Lf) : F :=
  match L.top with
  | some h => bif Nat.blt (21 * h) (2^23) then fN (21 * h / 2^18) fun m =>
      mkL L.f 0 0 (bif Nat.beq m 0 then h else max (h - 12289 * m) ((2^18 * m - 1) / 21 - 12289 * (m - 1))) 0 L.c L.n 0 0 .lin else .no
  | none => .no

/-- The fact of an operation: t0 has the operations before it, t the facts. -/
def rule (t0 t : Tt) (o : Nat) (a : List V) : F :=
  match a with
  | [x, y] =>
    bif Nat.beq o 1 then rAdd (fct t x) (fct t y)
    else bif Nat.beq o 3 then
      match fct t x, fct t y with
      | .lin L, .lin M => rSub L M
      | .lin L, .no => match barr t0 y with
        | some z => bif veq z x then rBar L else .no
        | none => .no
      | .no, .no => match high t0 x y with
        | some (a, b) => match pb t a b with
          | some h => .lin ⟨.t a b b, 0, 0, 0, 0, [0, 1], 0, 0, h⟩
          | none => .no
        | none => .no
      | _, _ => .no
    else bif Nat.beq o 2 then
      match x, y with
      | .c k, y => match fct t y with
        | .lin L => rMul k L
        | _ => .no
      | .v a, .v b => match pb t a b with
        | some h => .lin ⟨.t a b b, 0, 0, h, 0, [1], 0, h, 0⟩
        | none => match pb t b a with
          | some h => .lin ⟨.t b a a, 0, 0, h, 0, [1], 0, h, 0⟩
          | none => .no
      | _, _ => .no
    else bif Nat.beq o 0x1c then
      match x with
      | .c 16 => match mont t0 y with
        | some z => match fct t z with
          | .lin L => rMont L
          | _ => .no
        | none => .no
      | _ => .no
    else .no
  | _ => .no

/-- What the caller says of a word: input word k, word of the key, result k. -/
inductive Ev where
  | s (k : Nat)
  | k
  | p (k : Nat)

def unit : Nat → List Nat
  | 0 => [1]
  | k + 1 => 0 :: unit k

def fL' {β : Type} : List Nat → (List Nat → β) → β
  | [], k => k []
  | a :: l, k => fN a fun a => fL' l fun l => k (a :: l)

theorem fL'_eq {β : Type} (l : List Nat) : ∀ k : List Nat → β, fL' l k = k l := by
  induction l with
  | nil => intro k; rfl
  | cons a l ih => intro k; simp only [fL', fN_eq, ih]

/-- State of the pass: next number, table, what is left of the list of the caller, facts of the results. -/
structure Ps where
  i : Nat
  t : Tt
  ev : List (Nat × Ev)
  po : List (Nat × Nat × Lf)

def put1 (s : Ps) (d : Nd) (f : F) (ev : List (Nat × Ev)) (po : List (Nat × Nat × Lf)) : Option Ps :=
  match f with
  | .no => fN (s.i + 1) fun i => some ⟨i, s.t, ev, po⟩
  | f => s.t.set 40 s.i ⟨d.o, d.a, f⟩ fun t => fN (s.i + 1) fun i => some ⟨i, t, ev, po⟩

/-- The value of F with a constructor at its head. -/
def fF {β : Type} : F → (F → β) → β
  | .no, k => k .no
  | .key, k => k .key
  | .lin L, k => k (.lin L)

theorem fF_eq {β : Type} (f : F) (k : F → β) : fF f k = k f := by cases f <;> rfl

def one (t0 : Tt) (s : Ps) (d : Nd) : Option Ps :=
  match s.ev with
  | (j, e) :: ev => bif Nat.beq j s.i then
      match e with
      | .s k => fL' (unit k) fun u => put1 s d (.lin ⟨.s, 0, 0, 4095, 0, u, 0, 0, 0⟩) ev s.po
      | .k => put1 s d .key ev s.po
      | .p k => match rule t0 s.t d.o d.a with
        | .lin L => match L.top with
          | some h => fL' (unit k) fun u => fN h fun h => put1 s d (.lin ⟨.p, 0, 0, h, 0, u, 0, 0, 0⟩) ev ((k, j, L) :: s.po)
          | none => none
        | _ => none
    else fF (rule t0 s.t d.o d.a) fun f => put1 s d f s.ev s.po
  | [] => fF (rule t0 s.t d.o d.a) fun f => put1 s d f [] s.po

def pass (t0 : Tt) : List Nd → Ps → Option Ps
  | [], s => some s
  | d :: l, s => match one t0 s d with
    | some s => pass t0 l s
    | none => none

end Falcon4x
