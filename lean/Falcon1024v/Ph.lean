/- SPDX-License-Identifier: MIT
   Analysis of the operations of the two arithmetic kernels of ZKNOX_falcon1024_verity: the method of Falcon512/Ph.lean, with the
   wider bounds of these kernels (a factor of a product is below 2 q, not q) and their inputs.

   Two kinds of facts on a word of eight lanes of 32 bits. `lin`: lane j is, as a signed number, between lp - ln and hp - hn and is,
   modulo q = 12289, the combination c of the lanes j of a family of words, plus n. `ph`: the word is a sum of lanes A_j, with the
   carries that this makes, and q A_j = 2^32 R_j + E_j, where R_j is such a combination modulo q and A_j, E_j are bounded.
   The families: `s` and `p`, words that the caller names (see `Eh`); `t a k`, the four parts of 16 bits of the product of the words a
   and k: low half, its low and high parts, then high half. -/
import Falcon512.PhR
set_option autoImplicit false

namespace Falcon1024v
open Falcon4x
open MLDSA.KS.H4 (fN fN_eq)
open Falcon512 (MHI M14 SCALE ALL)

inductive Fm where
  | s
  | p
  | t (a k : Nat)

def Fm.eq : Fm → Fm → Bool
  | .s, .s => true
  | .p, .p => true
  | .t a b, .t c d => Nat.beq a c && Nat.beq b d
  | _, _ => false

theorem Fm.eq_sound : ∀ {f g : Fm}, f.eq g = true → f = g
  | .s, .s, _ => rfl
  | .p, .p, _ => rfl
  | .t a b, .t c d, h => by
    simp only [Fm.eq, Bool.and_eq_true] at h
    rw [Nat.eq_of_beq_eq_true h.1, Nat.eq_of_beq_eq_true h.2]
  | .s, .p, h | .s, .t _ _, h | .p, .s, h | .p, .t _ _, h | .t _ _, .s, h | .t _ _, .p, h => by cases h

structure Lp where
  f : Fm
  lp : Nat
  ln : Nat
  hp : Nat
  hn : Nat
  c : List Nat
  n : Nat

structure Pp where
  f : Fm
  ap : Nat
  an : Nat
  lp : Nat
  ln : Nat
  hp : Nat
  hn : Nat
  c : List Nat
  n : Nat

inductive G where
  | no
  | key
  | lo (a k : Nat)
  | hi (a k : Nat)
  | lin (L : Lp)
  | ph (P : Pp)

structure Eg where
  o : Nat
  a : List V
  f : G

abbrev Tg := Tb Eg

def fm (f g : Fm) (c d : List Nat) : Option Fm :=
  match c, d with
  | [], _ => some g
  | _, [] => some f
  | _, _ => bif f.eq g then some f else none

def mkLp {β : Type} (f : Fm) (lp ln hp hn : Nat) (c : List Nat) (n : Nat) (k : Lp → β) : β :=
  fN lp fun lp => fN ln fun ln => fN hp fun hp => fN hn fun hn => fN n fun n => k ⟨f, lp, ln, hp, hn, c, n⟩

def mkPp {β : Type} (f : Fm) (ap an lp ln hp hn : Nat) (c : List Nat) (n : Nat) (k : Pp → β) : β :=
  fN ap fun ap => fN an fun an => fN lp fun lp => fN ln fun ln => fN hp fun hp => fN hn fun hn => fN n fun n => k ⟨f, ap, an, lp, ln, hp, hn, c, n⟩

def cfG (k : Nat) : G :=
  fN (k % 2^32) fun d => bif Nat.beq (rep d) k then fN (d % 12289) fun n => .lin ⟨.s, d, 0, d, 0, [], n⟩ else .no

def fctG (t : Tg) : V → G
  | .v i => match t.get i with
    | some e => e.f
    | none => .no
  | .c k => cfG k
  | .p _ _ => .no

def lAdd (L M : Lp) : G :=
  match fm L.f M.f L.c M.c with
  | some f => cAdd L.c M.c fun c => mkLp f (L.lp + M.lp) (L.ln + M.ln) (L.hp + M.hp) (L.hn + M.hn) c ((L.n + M.n) % 12289) .lin
  | none => .no

def lSub (L M : Lp) : G :=
  match fm L.f M.f L.c M.c with
  | some f => cMul 12288 M.c fun d => cAdd L.c d fun c =>
      mkLp f (L.lp + M.hn) (L.ln + M.hp) (L.hp + M.ln) (L.hn + M.lp) c ((L.n + 12288 * M.n) % 12289) .lin
  | none => .no

/-- k times a word. -/
def pMul (k : Nat) (L : Lp) : G :=
  fN (12289 * k / 2^32) fun w => fN (12289 * k % 2^32) fun e => cMul w L.c fun c =>
    mkPp L.f (k * (L.hp - L.hn)) (k * (L.ln - L.lp)) (e * L.lp) (e * L.ln) (e * L.hp) (e * L.hn) c (w * L.n % 12289) .ph

def pAdd (L M : Pp) : G :=
  match fm L.f M.f L.c M.c with
  | some f => cAdd L.c M.c fun c =>
      mkPp f (L.ap + M.ap) (L.an + M.an) (L.lp + M.lp) (L.ln + M.ln) (L.hp + M.hp) (L.hn + M.hn) c ((L.n + M.n) % 12289) .ph
  | none => .no

def pSub (L M : Pp) : G :=
  match fm L.f M.f L.c M.c with
  | some f => cMul 12288 M.c fun d => cAdd L.c d fun c =>
      mkPp f (L.ap + M.an) (L.an + M.ap) (L.lp + M.hn) (L.ln + M.hp) (L.hp + M.ln) (L.hn + M.lp) c ((L.n + 12288 * M.n) % 12289) .ph
  | none => .no

/-- A constant with eight equal lanes added to a phase. -/
def pCst (k : Nat) (P : Pp) : G :=
  fN (k % 2^32) fun d => bif Nat.beq (rep d) k then fN (12289 * d / 2^32) fun w => fN (12289 * d % 2^32) fun e =>
    mkPp P.f (P.ap + d) P.an (P.lp + e) P.ln (P.hp + e) P.hn P.c ((P.n + w) % 12289) .ph else .no

/-- The recovery. -/
def pRec (P : Pp) : G :=
  fN (P.ap / 2^32 + 1) fun u => fN (P.an / 2^32 + 2) fun d =>
  bif Nat.ble u (2^32) && Nat.ble d (2^32) && Nat.ble (P.ln + 12289 * d + 16383 * 12289) P.lp && Nat.blt (P.hp + 12289 * u) (2^32 + P.hn) then
    .lin ⟨P.f, 0, 0, 12288, 0, P.c, P.n⟩ else .no

/-- x = ((y & MHI) * SCALE) mod 2^256 - 1: y. -/
def recv (t : Tt) (x : V) : Option V :=
  match ar t 9 x with
  | [.c s, u, .c m] => bif Nat.beq s SCALE && Nat.beq m ALL then byC t 0x16 MHI u else none
  | _ => none

/-- Residues below q. -/
def can (L : Lp) : Bool := Nat.ble L.ln L.lp && Nat.ble L.hp (12288 + L.hn)

/-- Factors of a product: at most 2 q - 1. -/
def cad (L : Lp) : Bool := Nat.ble L.ln L.lp && Nat.ble L.hp (24577 + L.hn)

/-- a k, for a word a of residues and a word k of the key. -/
def prK (t : Tg) (a b : Nat) : G :=
  match fctG t (.v a), fctG t (.v b) with
  | .lin L, .key => bif cad L then .lo a b else .no
  | .key, .lin L => bif cad L then .lo b a else .no
  | _, _ => .no

def pieceO (f : Nat) (g : G) : G :=
  match g with
  | .lo a k => bif Nat.beq f 0 then .lin ⟨.t a k, 0, 0, 65535, 0, [1], 0⟩ else .lin ⟨.t a k, 0, 0, 36865, 0, [0, 1], 0⟩
  | .hi a k => bif Nat.beq f 0 then .lin ⟨.t a k, 0, 0, 65535, 0, [0, 0, 1], 0⟩ else .lin ⟨.t a k, 0, 0, 36865, 0, [0, 0, 0, 1], 0⟩
  | _ => .no

def ruleG (t0 : Tt) (t : Tg) (o : Nat) (a : List V) : G :=
  match a with
  | [x, y] =>
    bif Nat.beq o 1 then
      match fctG t x, fctG t y with
      | .lin L, .lin M => lAdd L M
      | .ph L, .ph M => pAdd L M
      | _, .ph M => match x with
        | .c k => pCst k M
        | _ => .no
      | _, _ => .no
    else bif Nat.beq o 3 then
      match fctG t x, fctG t y with
      | .lin L, .lin M => lSub L M
      | .ph L, .ph M => pSub L M
      | _, .lo a k => match ar t0 9 x with
        | [.v a', .v k', .c m] => bif Nat.beq m ALL && ((Nat.beq a a' && Nat.beq k k') || (Nat.beq a k' && Nat.beq k a')) then .hi a k else .no
        | _ => .no
      | _, _ => .no
    else bif Nat.beq o 2 then
      match x, y with
      | .c k, y => match fctG t y with
        | .lin L => pMul k L
        | _ => .no
      | .v a, .v b => prK t a b
      | _, _ => .no
    else bif Nat.beq o 0x16 then
      match x with
      | .c c => bif Nat.beq c M14 then
          match recv t0 y with
          | some z => match fctG t z with
            | .ph P => pRec P
            | _ => .no
          | none => .no
        else bif Nat.beq c M16 then
          match ar t0 0x1c y with
          | [.c 16, z] => pieceO 1 (fctG t z)
          | _ => pieceO 0 (fctG t y)
        else .no
      | _ => .no
    else .no
  | _ => .no

/-- What the caller says of a word: word k of the family s or p, with lanes up to 12288, word k of the key, product k (in the family p),
    or word 128 + k of the family p, with lanes up to 65535. -/
inductive Eh where
  | s (k : Nat)
  | r (k : Nat)
  | k
  | p (k : Nat)
  | h (k : Nat)

structure Qs where
  i : Nat
  t : Tg
  ev : List (Nat × Eh)
  po : List (Nat × Nat × Lp)

def put2 (s : Qs) (d : Nd) (f : G) (ev : List (Nat × Eh)) (po : List (Nat × Nat × Lp)) : Option Qs :=
  match f with
  | .no => fN (s.i + 1) fun i => some ⟨i, s.t, ev, po⟩
  | f => s.t.set 40 s.i ⟨d.o, d.a, f⟩ fun t => fN (s.i + 1) fun i => some ⟨i, t, ev, po⟩

def fG {β : Type} : G → (G → β) → β
  | .no, k => k .no
  | .key, k => k .key
  | .lo a b, k => k (.lo a b)
  | .hi a b, k => k (.hi a b)
  | .lin L, k => k (.lin L)
  | .ph L, k => k (.ph L)

theorem fG_eq {β : Type} (f : G) (k : G → β) : fG f k = k f := by cases f <;> rfl

def oneG (t0 : Tt) (s : Qs) (d : Nd) : Option Qs :=
  match s.ev with
  | (j, e) :: ev => bif Nat.beq j s.i then
      match e with
      | .s k => fL' (unit k) fun u => put2 s d (.lin ⟨.s, 0, 0, 12288, 0, u, 0⟩) ev s.po
      | .r k => fL' (unit k) fun u => put2 s d (.lin ⟨.p, 0, 0, 12288, 0, u, 0⟩) ev s.po
      | .h k => fL' (unit (128 + k)) fun u => put2 s d (.lin ⟨.p, 0, 0, 65535, 0, u, 0⟩) ev s.po
      | .k => put2 s d .key ev s.po
      | .p k => match ruleG t0 s.t d.o d.a with
        | .lin L => bif can L then
            fL' (unit k) fun u => put2 s d (.lin ⟨.p, 0, 0, 12288, 0, u, 0⟩) ev ((k, j, L) :: s.po) else none
        | _ => none
    else fG (ruleG t0 s.t d.o d.a) fun f => put2 s d f s.ev s.po
  | [] => fG (ruleG t0 s.t d.o d.a) fun f => put2 s d f [] s.po

def passG (t0 : Tt) : List Nd → Qs → Option Qs
  | [], s => some s
  | d :: l, s => match oneG t0 s d with
    | some s => passG t0 l s
    | none => none

end Falcon1024v
