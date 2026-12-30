/- SPDX-License-Identifier: MIT
   Second analysis of the operations of a run: words whose bits are bits of other words.

   A form is a list of terms; bit k of the word is set when bit k of the mask of a term is set and bit k - l + r of its
   atom is set, for one of the terms. AND with a constant, OR and shifts by a constant keep this shape. An atom is any word
   made by another operation; when the first analysis knows that its lanes are below 2^16, its mask says so. -/
import Falcon4x.Lin
set_option autoImplicit false

open MLDSA.KS.H4 (fN fN_eq)

namespace Falcon4x

structure Tm where
  a : Nat
  r : Nat
  l : Nat
  m : Nat

/-- `k` applied to t :: L, without t when its mask is 0. -/
def con {β : Type} (a r l m : Nat) (L : List Tm) (k : List Tm → β) : β :=
  fN r fun r => fN l fun l => fN m fun m => match m with
    | 0 => k L
    | m + 1 => fN (m + 1) fun m => k (⟨a, r, l, m⟩ :: L)

def bAnd {β : Type} (c : Nat) : List Tm → (List Tm → β) → β
  | [], k => k []
  | t :: L, k => bAnd c L fun L => con t.a t.r t.l (Nat.land t.m c) L k

def bShl {β : Type} (s : Nat) : List Tm → (List Tm → β) → β
  | [], k => k []
  | t :: L, k => bShl s L fun L => con t.a t.r (t.l + s) (t.m * 2^s % 2^256) L k

def bShr {β : Type} (s : Nat) : List Tm → (List Tm → β) → β
  | [], k => k []
  | t :: L, k => bShr s L fun L => con t.a (t.r + (s - t.l)) (t.l - s) (t.m / 2^s) L k

def bOr {β : Type} : List Tm → List Tm → (List Tm → β) → β
  | [], M, k => k M
  | t :: L, M, k => bOr L M fun L => k (t :: L)

def atm (t : Tt) (i : Nat) : List Tm :=
  match fct t (.v i) with
  | .lin L => match L.top with
    | some h => bif Nat.blt h (2^16) then [⟨i, 0, 0, M16⟩] else [⟨i, 0, 0, 2^256 - 1⟩]
    | none => [⟨i, 0, 0, 2^256 - 1⟩]
  | _ => [⟨i, 0, 0, 2^256 - 1⟩]

/-- The form of the result of an operation; none: it is an atom. -/
def brule {β : Type} (g : V → Option (List Tm)) (o : Nat) (a : List V) (k : Option (List Tm) → β) : β :=
  match a with
  | [x, y] =>
    bif Nat.beq o 0x16 then
      match x, g y with
      | .c c, some L => bAnd c L fun L => k (some L)
      | _, _ => k none
    else bif Nat.beq o 0x17 then
      match g x, g y with
      | some L, some M => bOr L M fun L => k (some L)
      | _, _ => k none
    else bif Nat.beq o 0x1b then
      match x, g y with
      | .c s, some L => bif Nat.blt s 256 then bShl s L fun L => k (some L) else k none
      | _, _ => k none
    else bif Nat.beq o 0x1c then
      match x, g y with
      | .c s, some L => bif Nat.blt s 256 then bShr s L fun L => k (some L) else k none
      | _, _ => k none
    else k none
  | _ => k none

/-- The form of a value: t0 has the operations, t the facts on the atoms. -/
def form (t0 t : Tt) : Nat → V → Option (List Tm)
  | 0, _ => none
  | _ + 1, .c 0 => some []
  | f + 1, .v i => match t0.get i with
    | some e => brule (form t0 t f) e.o e.a fun r => match r with
      | some L => some L
      | none => some (atm t i)
    | none => some (atm t i)
  | _ + 1, _ => none

/-- Bits pos to pos + 2^w - 1 of a form, when a single term covers the part of them that can be set, from its first bit:
    atom, place of the first bit in the atom, number of bits. -/
def fld (L : List Tm) (pos n : Nat) : Option (Nat × Nat × Nat) :=
  bAnd ((2^n - 1) * 2^pos) L fun L => match L with
    | [t] => fN (t.m / 2^pos) fun m => fN (Nat.log2 (m + 1)) fun w =>
      bif Nat.beq (m + 1) (2^w) && Nat.ble t.l pos && Nat.ble w n then some (t.a, pos - t.l + t.r, w) else none
    | _ => none

/-- Bits pos to pos + n - 1 are 0. -/
def emp (L : List Tm) (pos n : Nat) : Bool := bAnd ((2^n - 1) * 2^pos) L fun L => L.isEmpty

end Falcon4x
