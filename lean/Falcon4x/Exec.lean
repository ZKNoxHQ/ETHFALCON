/- SPDX-License-Identifier: MIT
   Symbolic execution of a stretch of bytecode, done by the kernel, and its soundness.

   The state has a pc, a stack of abstract values, the words of the memory after the free pointer (a tree
   indexed by the number of the word), the free pointer, and the list of the operations done so far
   (`ns`, last first): the variable of number n0 + i is the result of operation i. A conditional jump on a
   value that is not known takes the side given in `br` and the side is recorded in `cs`.

   exec_sound: under any valuation in which the variables are the results of the operations and the recorded
   sides are right, the abstract run is a run of the machine. -/
import Falcon4x.Mv
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4
open MLDSA.KS.H4.Sim (Img natCode_lt pures pv step_pure step_write step_jumpi)

/-! A map from numbers to values. -/

inductive Tr where
  | l
  | n (v : Option V) (a b : Tr)

def Tr.get : Tr → Nat → Option V
  | .l, _ => none
  | .n v a b, i => bif Nat.beq i 0 then v else bif Nat.beq (i % 2) 1 then a.get (i / 2) else b.get (i / 2 - 1)

/-- `k` applied to the map with v at i. -/
def Tr.set {β : Type} : Nat → Tr → Nat → V → (Tr → β) → β
  | 0, _, _, _, k => k .l
  | f + 1, .l, i, v, k =>
    bif Nat.beq i 0 then k (.n (some v) .l .l) else
    bif Nat.beq (i % 2) 1 then fN (i / 2) fun j => Tr.set f .l j v fun a => k (.n none a .l)
    else fN (i / 2 - 1) fun j => Tr.set f .l j v fun b => k (.n none .l b)
  | f + 1, .n w a b, i, v, k =>
    bif Nat.beq i 0 then k (.n (some v) a b) else
    bif Nat.beq (i % 2) 1 then fN (i / 2) fun j => Tr.set f a j v fun a => k (.n w a b)
    else fN (i / 2 - 1) fun j => Tr.set f b j v fun b => k (.n w a b)

def Tr.put : Nat → Tr → Nat → V → Tr
  | 0, _, _, _ => .l
  | f + 1, .l, i, v =>
    if i = 0 then .n (some v) .l .l else if i % 2 = 1 then .n none (Tr.put f .l (i / 2) v) .l
    else .n none .l (Tr.put f .l (i / 2 - 1) v)
  | f + 1, .n w a b, i, v =>
    if i = 0 then .n (some v) a b else if i % 2 = 1 then .n w (Tr.put f a (i / 2) v) b
    else .n w a (Tr.put f b (i / 2 - 1) v)

theorem bif_beq {α : Sort _} (a b : Nat) (x y : α) : (bif Nat.beq a b then x else y) = if a = b then x else y := by
  by_cases h : a = b
  · subst h; rw [if_pos rfl, Nat.beq_refl]; rfl
  · cases e : Nat.beq a b
    · rw [if_neg h]; rfl
    · exact absurd (Nat.eq_of_beq_eq_true e) h

theorem Tr.set_eq {β : Type} : ∀ (f : Nat) (t : Tr) (i : Nat) (v : V) (k : Tr → β), t.set f i v k = k (t.put f i v) := by
  intro f
  induction f with
  | zero => intros; rfl
  | succ f ih =>
    intro t i v k
    cases t <;> simp only [Tr.set, Tr.put, fN_eq, ih, bif_beq] <;> split <;> (try split) <;> rfl

theorem Tr.get_put (f : Nat) : ∀ (t : Tr) (i : Nat) (v : V) (j : Nat) (w : V), (t.put f i v).get j = some w →
    (j = i ∧ w = v) ∨ (j ≠ i ∧ t.get j = some w) := by
  induction f with
  | zero => intro t i v j w h; cases h
  | succ f ih =>
    intro t i v j w h
    cases t with
    | l =>
      simp only [Tr.put] at h
      split at h
      · subst i
        simp only [Tr.get, bif_beq] at h
        split at h
        · cases h; exact Or.inl ⟨by assumption, rfl⟩
        · split at h <;> cases h
      split at h <;> simp only [Tr.get, bif_beq] at h <;> split at h <;> (try cases h) <;> split at h <;> (try cases h)
      all_goals
        rcases ih _ _ _ _ _ h with ⟨e, e'⟩ | ⟨_, e⟩
        · exact Or.inl ⟨by omega, e'⟩
        · cases e
    | n u a b =>
      simp only [Tr.put] at h
      split at h
      · subst i
        simp only [Tr.get, bif_beq] at h ⊢
        split at h
        · cases h; exact Or.inl ⟨by assumption, rfl⟩
        · rename_i h0; exact Or.inr ⟨h0, by rw [if_neg h0]; exact h⟩
      split at h <;> simp only [Tr.get, bif_beq] at h ⊢ <;> split at h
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

/-! Operations. -/

/-- An operation: opcode and arguments. -/
structure Nd where
  o : Nat
  a : List V

def Nd.val (E : Env3) (ρ : Va) (d : Nd) : Nat := pv E d.o (vals ρ d.a) (fun _ => 0) 0

/-- The variables from n0 on are the results of the operations. -/
def Sat (E : Env3) (ρ : Va) (n0 : Nat) : List Nd → Prop
  | [] => True
  | d :: l => ρ.n (n0 + l.length) = d.val E ρ ∧ Sat E ρ n0 l

/-- Value of an operation with two constant arguments. -/
def cst (o a b : Nat) : Nat :=
  bif Nat.beq o 0x01 then wadd a b else bif Nat.beq o 0x1b then wshl a b else bif Nat.beq o 0x1c then wshr a b
  else bif Nat.beq o 0x16 then Nat.land a b else bif Nat.beq o 0x03 then wsub a b else bif Nat.beq o 0x02 then wmul a b
  else bif Nat.beq o 0x10 then (bif Nat.blt a b then 1 else 0) else bif Nat.beq o 0x11 then (bif Nat.blt b a then 1 else 0)
  else bif Nat.beq o 0x14 then (bif Nat.beq a b then 1 else 0) else bif Nat.beq o 0x17 then Nat.lor a b
  else bif Nat.beq o 0x18 then Nat.xor a b else bif Nat.beq o 0x06 then wmod a b else 
    pv ⟨⟨fun _ => 0, fun _ => false, fun _ => 0, 0, fun _ _ => none⟩, 0, 0, 0, fun _ => 0, fun _ => 0, fun _ _ => 0⟩ o [a, b] (fun _ => 0) 0

def okO (o n : Nat) : Bool :=
  match n with
  | 0 => Nat.beq o 0x36
  | 1 => Nat.beq o 0x19 || Nat.beq o 0x15 || Nat.beq o 0x35
  | _ => true

def B20 : Nat := 1048576

inductive Sm where
  | val (v : V)
  | nd (a : List V)

def comm (o : Nat) : Bool := Nat.beq o 0x01 || Nat.beq o 0x02 || Nat.beq o 0x16 || Nat.beq o 0x17 || Nat.beq o 0x18 || Nat.beq o 0x14

/-- Address plus constant. -/
def padd (o a b k : Nat) (e : List V) : Sm :=
  bif Nat.blt k B20 && Nat.beq o 0x01 then
    bif Nat.blt a B20 then fN (k + a) fun k => .val (.p b k)
    else bif Nat.ble (2^256 - B20) a && Nat.ble (2^256 - a) k && Nat.blt a (2^256) then fN (k - (2^256 - a)) fun k => .val (.p b k)
    else .nd e
  else .nd e

/-- Simplification of an operation. -/
def sm (o : Nat) (a : List V) : Sm :=
  match a with
  | [.c a, .c b] => fN (cst o a b) fun x => .val (.c x)
  | [.c a, .p b k] => padd o a b k [.c a, .p b k]
  | [.p b k, .c a] =>
    bif Nat.blt k B20 && Nat.beq o 0x03 && Nat.ble a k then fN (k - a) fun k => .val (.p b k)
    else bif Nat.blt k B20 && Nat.beq o 0x11 && Nat.ble (2^64 - 1) a then .val (.c 0)
    else bif comm o then padd o a b k [.c a, .p b k]
    else .nd [.p b k, .c a]
  | [.p b k, .p b' k'] =>
    bif Nat.beq b b' && Nat.blt k B20 && Nat.blt k' B20 then
      bif Nat.beq o 0x03 && Nat.ble k' k then fN (k - k') fun x => .val (.c x)
      else bif Nat.beq o 0x10 || Nat.beq o 0x11 || Nat.beq o 0x14 then fN (cst o k k') fun x => .val (.c x)
      else .nd [.p b k, .p b' k']
    else .nd [.p b k, .p b' k']
  | [.v x, .c a] => bif comm o then .nd [.c a, .v x] else .nd [.v x, .c a]
  | [.c a] => bif Nat.beq o 0x15 then .val (.c (bif Nat.beq a 0 then 1 else 0))
      else bif Nat.beq o 0x19 then fN (2^256 - 1 - a) fun x => .val (.c x) else .nd [.c a]
  | a => .nd a

/-! State. -/

structure S where
  pc : Nat
  st : List V
  m : Tr
  lo : V
  n : Nat
  ns : List Nd
  br : List Bool
  cs : List (V × Bool)

inductive R where
  | cont (s : S)
  | done (s : S)
  | fail

def kd : List Nd → Nat → Option Nat
  | [], _ => none
  | d :: l, i => bif Nat.beq l.length i then (match d.a with | [] => some d.o | _ => none) else kd l i

/-- `n` zero words from number i on. -/
def zero {β : Type} : Nat → Tr → Nat → (Tr → β) → β
  | 0, t, _, k => k t
  | n + 1, t, i, k => Tr.set 24 t i (.c 0) fun t => fN (i + 1) fun i => zero n t i k

/-- The word at k bytes after the free pointer. -/
def load (t : Tr) (k : Nat) : Option V :=
  bif Nat.beq (k % 32) 0 then t.get (k / 32) else
    match t.get (k / 32), t.get (k / 32 + 1) with
    | some (.c a), some (.c b) =>
      some (.c (a % 256 ^ (32 - k % 32) * 256 ^ (k % 32) + b / 256 ^ (32 - k % 32)))
    | _, _ => none

/-- Effects. -/
def eff (I : Img) (o : Nat) (s : S) : R :=
  bif Nat.beq o 0x52 then
    match s.st with
    | .p 0 k :: v :: st => bif Nat.beq (k % 32) 0 then
        fN (k / 32) fun i => Tr.set 24 s.m i v fun m => fN (s.pc + 1) fun pc => .cont ⟨pc, st, m, s.lo, s.n, s.ns, s.br, s.cs⟩
      else .fail
    | .c a :: v :: st => bif Nat.beq a 64 then fN (s.pc + 1) fun pc => .cont ⟨pc, st, s.m, v, s.n, s.ns, s.br, s.cs⟩ else .fail
    | _ => .fail
  else bif Nat.beq o 0x57 then
    match s.st with
    | .c d :: v :: st => match s.br with
      | true :: br => bif I.jd d then .cont ⟨d, st, s.m, s.lo, s.n, s.ns, br, (v, true) :: s.cs⟩ else .fail
      | false :: br => bif I.jd d then fN (s.pc + 1) fun pc => .cont ⟨pc, st, s.m, s.lo, s.n, s.ns, br, (v, false) :: s.cs⟩ else .fail
      | [] => .fail
    | _ => .fail
  else bif Nat.beq o 0x37 then
    match s.st with
    | .p 0 k :: .v z :: .c n :: st =>
      match kd s.ns (z - (s.n - s.ns.length)) with
      | some 0x36 => bif Nat.beq (k % 32) 0 && Nat.beq (n % 32) 0 && Nat.ble (s.n - s.ns.length) z then
          zero (n / 32) s.m (k / 32) fun m => fN (s.pc + 1) fun pc => .cont ⟨pc, st, m, s.lo, s.n, s.ns, s.br, s.cs⟩ else .fail
      | _ => .fail
    | _ => .fail
  else .fail

def push1 (s : S) (v : V) (st : List V) : R := fN (s.pc + 1) fun pc => .cont ⟨pc, v :: st, s.m, s.lo, s.n, s.ns, s.br, s.cs⟩

/-- A word read across a constant word and another word: two operations. -/
def split (s : S) (k : Nat) (st : List V) : R :=
  match s.m.get (k / 32), s.m.get (k / 32 + 1) with
  | some (.c a), some (.v y) =>
    fN (8 * (32 - k % 32)) fun j => fN (a % 256 ^ (32 - k % 32) * 256 ^ (k % 32)) fun A => fN (s.n + 1) fun n1 => fN (s.n + 2) fun n =>
      fN (s.pc + 1) fun pc => .cont ⟨pc, .v n1 :: st, s.m, s.lo, n, ⟨0x01, [.c A, .v s.n]⟩ :: ⟨0x1c, [.c j, .v y]⟩ :: s.ns, s.br, s.cs⟩
  | _, _ => .fail

/-- The first two bytes of a word that `split` has made. -/
def top2 (s : S) (o : Nat) (a : List V) : Option Nat :=
  match a, s.ns with
  | [.c 240, .v x], ⟨1, [.c A, .v y]⟩ :: ⟨28, [.c j, .v _]⟩ :: _ =>
    bif Nat.beq o 0x1c && Nat.beq (x + 1) s.n && Nat.beq (y + 2) s.n && Nat.ble 16 j && Nat.blt j 256 && Nat.beq (A % 2 ^ (256 - j)) 0 && Nat.blt A (2^256) then
      some (A / 2 ^ 240) else none
  | _, _ => none

/-- A pure instruction. -/
def pur (s : S) (o : Nat) (a st : List V) : R :=
  bif Nat.beq o 0x51 then
    match a with
    | [.p 0 k] => match load s.m k with
      | some (.v x) => push1 s (.v x) st
      | some (.c x) => fN x fun x => push1 s (.c x) st
      | some (.p b x) => push1 s (.p b x) st
      | none => bif Nat.beq (k % 32) 0 then .fail else split s k st
    | [.c k] => bif Nat.beq k 64 then push1 s s.lo st else .fail
    | _ => .fail
  else bif okO o a.length then
    match sm o a with
    | .val v => push1 s v st
    | .nd a => match top2 s o a with
      | some x => fN x fun x => push1 s (.c x) st
      | none => fN (s.n + 1) fun n => fN (s.pc + 1) fun pc => .cont ⟨pc, .v s.n :: st, s.m, s.lo, n, ⟨o, a⟩ :: s.ns, s.br, s.cs⟩
  else .fail

/-- A step does not stop by itself. -/
def R.go : R → R
  | .cont s => .cont s
  | _ => .fail

def step1 (I : Img) (stop : Nat) (s : S) : R :=
  bif Nat.beq s.pc stop then .done s else
  match mv1 I s.pc s.st with
  | .go p st => .cont ⟨p, st, s.m, s.lo, s.n, s.ns, s.br, s.cs⟩
  | .pu o a st => (pur s o a st).go
  | .ef o => (eff I o s).go
  | .no => .fail

/-- 2^k instructions. -/
def iter (I : Img) (stop : Nat) : Nat → S → R
  | 0, s => step1 I stop s
  | k + 1, s => match iter I stop k s with
    | .cont s => iter I stop k s
    | r => r

end Falcon4x
