/- SPDX-License-Identifier: MIT
   The runs of the two arithmetic kernels: states at the cuts, operations, facts, configuration of the checks. Everything is computed by
   the compiled code and written as constants; nothing here is trusted, the kernel checks the theorems of the files F/A*.lean and I/A*.lean. -/
import Falcon4x.Lit
import Falcon1024v.Pcs
import Falcon1024v.F.Img
import Falcon1024v.I.Img
set_option autoImplicit false

namespace Falcon1024v
open Falcon4x Lean
open Falcon512 (iterK)

deriving instance ToExpr for Fm
deriving instance ToExpr for Lp
deriving instance ToExpr for Pp
deriving instance ToExpr for G
deriving instance ToExpr for Eg
deriving instance ToExpr for Eh
deriving instance ToExpr for Qs
deriving instance ToExpr for Cf
deriving instance ToExpr for Ci
instance : Inhabited Qs := ⟨⟨0, .l, [], []⟩⟩

def start : S := ⟨0, [], .l, .c 0, 0, [], [], []⟩

/-- States after k = 1, 2, ... pieces of 2^f instructions; the operations are those of the last piece. -/
def cutK (img : Im) (stop f : Nat) : Nat → S → List S
  | 0, _ => []
  | k + 1, s => match iterK img stop f { s with ns := [] } with
    | .cont s => s :: cutK img stop f k s
    | .done s => [s]
    | .fail => []

def mkT1 (l : List Nd) : Tt := (l.foldl (fun (t, i) d => (t.put 40 i ⟨d.o, d.a, .no⟩, i + 1)) (Tb.l, 0)).1

/-- The values whose facts the rule of an operation reads. -/
def usedG (t0 : Tt) (d : Nd) : List Nat :=
  vsOf d.a ++ match d.a with
    | [.c _, y] => (match recv t0 y with | some z => vsOf [z] | _ => []) ++ (match ar t0 0x1c y with | [_, z] => vsOf [z] | _ => [])
    | _ => []

def keepG (t : Tg) (l : List Nat) : Tg :=
  l.foldl (fun r i => match r.get i, t.get i with
    | none, some e => r.put 40 i e
    | _, _ => r) .l

/-- States of the pass at the cuts, reduced to what is used afterwards. -/
def cutQ (ev : List (Nat × Eh)) (os : List Nat) (t0 : Tt) (ls : List (List Nd)) : List Qs := Id.run do
  let mut s : Qs := ⟨0, .l, ev, []⟩
  let mut r := []
  let mut u := #[]
  let mut a := os
  for l in ls.reverse do
    u := u.push a
    a := a ++ l.flatMap (usedG t0)
  u := u.reverse
  let mut k := 0
  for l in ls do
    s := (passG t0 l s).getD default
    let as := s.po.flatMap fun (_, _, L) => match L.f with | .t a _ => [a] | _ => []
    let at' := (u[k]!).flatMap fun i => match s.t.get i with | some ⟨_, _, .lin L⟩ => (match L.f with | .t a _ => [a] | _ => []) | some ⟨_, _, .lo a _⟩ => [a] | some ⟨_, _, .hi a _⟩ => [a] | some ⟨_, _, .ph L⟩ => (match L.f with | .t a _ => [a] | _ => []) | _ => []
    s := { s with t := keepG s.t (u[k]! ++ as ++ at') }
    r := r ++ [s]
    k := k + 1
  return r

def srt (n : Nat) (a : Array (Nat × Nat)) : List Nat := (List.range n).map fun k => ((a.find? fun x => x.1 == k).map (·.2)).getD 0
def cell (m : Tr) (i : Nat) : Nat := match m.get i with | some (.v j) => j | _ => 0
/-- The offset of the word of the calldata, and whether it is its high half or shifted. -/
def cdOf (t : Tt) (s : Nat) (x : V) : Option (Nat × Nat) :=
  match ar t 0x35 x with
  | [.c k] => some (k, 0)
  | _ => match byC t 0x1c s x with
    | some y => match ar t 0x35 y with
      | [.c k] => some (k, 1)
      | _ => none
    | none => none

def findF (t0 : Tt) (l : List Nd) (m : Tr) : Cf := Id.run do
  let mut i := 0
  let mut ev := #[]
  for d in l do
    if d.o == 0x17 then
      match s14P t0 (.v i) with
      | some x => match cdOf t0 128 x with
        | some (k, 0) => ev := ev.push (i, Eh.s (k / 32))
        | some (k, _) => ev := ev.push (i, Eh.r (k / 32))
        | none => pure ()
      | none => pure ()
    i := i + 1
  return ⟨ev.toList, (List.range 128).map (cell m), cell m 128, cell m 129, (List.range 64).map fun u => zeta1024.getD (2 * u) 0 ^ 2 % 12289⟩

def findI (t0 : Tt) (l : List Nd) (m : Tr) : Ci := Id.run do
  let mut s : Qs := ⟨0, .l, [], []⟩
  let mut ks := #[]
  let mut ps := #[]
  let mut ev := #[]
  let mut os := #[]
  for d in l do
    let i := s.i
    let mut e : Option Eh := none
    if d.o == 0x35 then
      match d.a with
      | [.c k] => if k < 4096 then e := some (.s (k / 32))
      | _ => pure ()
    if d.o == 1 then
      match s16P t0 (.v i) with
      | some x => match byC t0 0x16 L128 x, byC t0 0x1c 128 x with
        | some y, _ => match cdOf t0 128 y with
          | some (k, _) => e := some (.h (2 * ((8160 - k) / 32)))
          | none => pure ()
        | _, some y => match cdOf t0 128 y with
          | some (k, _) => e := some (.h (2 * ((8160 - k) / 32) + 1))
          | none => pure ()
        | _, _ => pure ()
      | none => pure ()
    if d.o == 0x16 then
      match d.a with
      | [.c c, x] =>
        if c == M16 then
          match cdOf t0 16 x with
          | some (_, _) => e := some .k; ks := ks.push i
          | none => pure ()
        if c == Falcon512.M14 then
          match ruleG t0 s.t d.o d.a with
          | .lin ⟨.t _ _, _, _, _, _, _, _⟩ => e := some (.p ps.size); ps := ps.push i
          | .lin ⟨.p, _, _, _, _, c, _⟩ => if c.length > 128 then os := os.push (c.length - 129, i)
          | _ => pure ()
      | _ => pure ()
    match e with
    | some y => ev := ev.push (i, y); s := (oneG t0 { s with ev := [(i, y)] } d).getD default
    | none => s := (oneG t0 s d).getD default
  let kw := (List.range ps.size).map fun w => (ks.toList.find? fun i => kwC t0 (sg w) (.v i)).getD 0
  return ⟨ev.toList, kw, ps.toList, srt 128 os, cell m 128, cell m 129, (List.range 128).map fun w => zeta1024.getD (sg w) 0⟩

/-- s1, s2, ...: states of the run; l1, l2, ...: operations of the pieces; t0: all of them; q1, q2, ...: states of the pass; cfg. -/
def certsK (img : Im) (stop f K : Nat) (cf : Tt → List Nd → Tr → (List (Nat × Eh) × List Nat) × Lt) : List Lt :=
  let ss := cutK img stop f K start
  let ls := ss.map fun s => s.ns.reverse
  let t0 := mkT1 ls.flatten
  let C := cf t0 ls.flatten (ss.getLast?.getD default).m
  ss.mapIdx (fun i s => lit s!"s{i + 1}" s) ++ ls.mapIdx (fun i s => lit s!"l{i + 1}" s) ++ (cutQ C.1.1 C.1.2 t0 ls).mapIdx (fun i s => lit s!"q{i + 1}" s) ++
    [lit "t0" t0, C.2]

def certsF : List Lt := certsK F.img 20576 12 4 fun t l m => let C := findF t l m; ((C.ev, C.os), lit "cfg" C)
def certsI : List Lt := certsK I.img 20135 12 7 fun t l m => let C := findI t l m; ((C.ev, C.os), lit "cfg" C)

end Falcon1024v
