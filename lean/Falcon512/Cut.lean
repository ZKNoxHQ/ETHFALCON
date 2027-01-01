/- SPDX-License-Identifier: MIT
   The run of the arithmetic kernel: states at the cuts, operations, facts, configuration of the checks. Everything is computed by the
   compiled code and written as constants; nothing here is trusted, the kernel checks the theorems of the files A*.lean. -/
import Falcon4x.Lit
import Falcon512.Chk
import Falcon512.RunK
import Falcon512.Img
set_option autoImplicit false

namespace Falcon512
open Falcon4x Lean

deriving instance ToExpr for Fm
deriving instance ToExpr for Lp
deriving instance ToExpr for Pp
deriving instance ToExpr for G
deriving instance ToExpr for Eg
deriving instance ToExpr for Eh
deriving instance ToExpr for Qs
deriving instance ToExpr for Cg
instance : Inhabited Qs := ⟨⟨0, .l, [], []⟩⟩
instance : Inhabited Cg := ⟨⟨[], [], [], [], 0, 0, 0, [], []⟩⟩

def start : S := ⟨0, [], .l, .c 0, 0, [], [], []⟩

/-- The RETURN. -/
def stop : Nat := 24255

/-- States after k = 1, 2, ... pieces of 2^f instructions; the operations are those of the last piece. -/
def cutK (stop f : Nat) : Nat → S → List S
  | 0, _ => []
  | k + 1, s => match iterK img stop f { s with ns := [] } with
    | .cont s => s :: cutK stop f k s
    | .done s => [s]
    | .fail => []

def mkT1 (l : List Nd) : Tt := (l.foldl (fun (t, i) d => (t.put 40 i ⟨d.o, d.a, .no⟩, i + 1)) (Tb.l, 0)).1

/-- The words of s2, of the key and of the hashed point, the products and the words of the result. -/
def findCg (t0 : Tt) (l : List Nd) (r : Nat) : Cg := Id.run do
  let b := frm t0 64
  let mut s : Qs := ⟨0, .l, [], []⟩
  let mut sv := #[]
  let mut ks := #[]
  let mut ps := #[]
  let mut ev := #[]
  let mut os := #[]
  for d in l do
    let i := s.i
    let mut e : Option Eh := none
    if d.o == 0x16 then
      match d.a with
      | [.c c, _] =>
        if c == rep 0xfff then
          match sIdC t0 (fv b (.v i) 0 32) with
          | some k => e := some (.s (k / 8)); sv := sv.push (k / 8, i)
          | none => pure ()
        if c == M16 then
          match hIdC t0 (fv b (.v i) 0 32) with
          | some k => e := some (.h (k / 8))
          | none => if ks.size < 64 ∧ lanC t0 b i ks.size then e := some .k; ks := ks.push i
        if c == M14 then
          match ruleG t0 s.t d.o d.a with
          | .lin ⟨.t _ _, _, _, _, _, _, _⟩ => e := some (.p ps.size); ps := ps.push i
          | .lin ⟨.p, _, _, _, _, c, _⟩ => if c.length > 64 then os := os.push (c.length - 65, i)
          | _ => pure ()
      | _ => pure ()
    match e with
    | some y => ev := ev.push (i, y); s := (oneG t0 { s with ev := [(i, y)] } d).getD default
    | none => s := (oneG t0 s d).getD default
  let srt := fun (a : Array (Nat × Nat)) => (List.range 64).map fun k => ((a.find? fun x => x.1 == k).map (·.2)).getD 0
  let va := fun (x : V) => match x with | .v i => i | _ => 0
  let (nrm, bad) := match ar t0 0x16 (.v r) with
    | [x, y] => (match byC t0 0x11 34034727 y with | some z => va z | none => 0, match ar t0 0x15 x with | [z] => va z | _ => 0)
    | _ => (0, 0)
  return ⟨srt sv, ks.toList, ps.toList, srt os, nrm, bad, r, zeta512, ev.toList⟩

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
def cutQ (C : Cg) (t0 : Tt) (ls : List (List Nd)) : List Qs := Id.run do
  let mut s : Qs := ⟨0, .l, C.ev, []⟩
  let mut r := []
  let mut u := #[]
  let mut a := C.os
  for l in ls.reverse do
    u := u.push a
    a := a ++ l.flatMap (usedG t0)
  u := u.reverse
  let mut k := 0
  for l in ls do
    s := (passG t0 l s).getD default
    let as := s.po.flatMap fun (_, _, L) => match L.f with | .t a _ => [a] | _ => []
    let at' := (u[k]!).flatMap fun i => match s.t.get i with | some ⟨_, _, .lin L⟩ => (match L.f with | .t a _ => [a] | _ => []) | some ⟨_, _, .lo a _⟩ => [a] | some ⟨_, _, .hi a _⟩ => [a] | _ => []
    s := { s with t := keepG s.t (u[k]! ++ as ++ at') }
    r := r ++ [s]
    k := k + 1
  return r

/-- s1, s2, ...: states of the run; l1, l2, ...: operations of the pieces; t0: all of them; q1, q2, ...: states of the pass. -/
def certsK (f K : Nat) : List Lt :=
  let ss := cutK stop f K start
  let ls := ss.map fun s => s.ns.reverse
  let t0 := mkT1 ls.flatten
  let C := findCg t0 ls.flatten (match (ss.getLast?.getD default).m.get 0 with | some (.v r) => r | _ => 0)
  ss.mapIdx (fun i s => lit s!"s{i + 1}" s) ++ ls.mapIdx (fun i s => lit s!"l{i + 1}" s) ++ (cutQ C t0 ls).mapIdx (fun i s => lit s!"q{i + 1}" s) ++
    [lit "t0" t0, lit "cfg" C]

end Falcon512
