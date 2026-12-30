/- SPDX-License-Identifier: MIT
   Certificates computed by the compiled code. Nothing here is trusted: `literal x : T := e` evaluates e and defines x as the
   constant it finds, and the theorems about x are checked by the kernel. -/
import Lean
import Falcon4x.Start
import Falcon4x.Chk
import Falcon4x.Zeta
set_option autoImplicit false

namespace Falcon4x
open Lean Elab Command Term Meta

deriving instance ToExpr for V
deriving instance ToExpr for Nd
deriving instance ToExpr for Tr
deriving instance ToExpr for S
deriving instance ToExpr for Fam
deriving instance ToExpr for Lf
deriving instance ToExpr for F
deriving instance ToExpr for En
deriving instance ToExpr for Tb
deriving instance ToExpr for Ev
deriving instance ToExpr for Ps
instance : Inhabited S := ⟨⟨0, [], .l, .c 0, 0, [], [], []⟩⟩
instance : Inhabited Ps := ⟨⟨0, .l, [], []⟩⟩

/-- A constant to define: name, type, value. -/
abbrev Lt := String × Expr × Expr

def lit {α : Type} [ToExpr α] (n : String) (x : α) : Lt := (n, toTypeExpr α, toExpr x)

elab "certificates " e:term : command => liftTermElabM do
  let f ← elabTermEnsuringType e (some (mkApp (mkConst ``List [.zero]) (mkConst ``Lt)))
  synthesizeSyntheticMVarsNoPostponing
  let l ← unsafe evalExpr (List Lt) (mkApp (mkConst ``List [.zero]) (mkConst ``Lt)) (← instantiateMVars f)
  for (n, t, v) in l do
    addDecl (.defnDecl { name := (← getCurrNamespace) ++ .mkSimple n, levelParams := [], type := t, value := v, hints := .regular 0, safety := .safe })

/-! The cuts of a run. -/

abbrev Im := MLDSA.KS.H4.Sim.Img

/-- States after k = 1, 2, ... pieces of 2^f instructions; the operations are those of the last piece. -/
def cutS (I : Im) (stop f : Nat) : Nat → S → List S
  | 0, _ => []
  | k + 1, s => match iter I stop f { s with ns := [] } with
    | .cont s | .done s => s :: cutS I stop f k s
    | .fail => []

def mkT (l : List Nd) (n0 : Nat) : Tt := (l.foldl (fun (t, i) d => (t.put 40 i ⟨d.o, d.a, .no⟩, i + 1)) (Tb.l, n0)).1

def vsOf (l : List V) : List Nat := l.filterMap fun | .v i => some i | _ => none

/-- The values whose facts the rule of an operation reads. -/
def used (t0 : Tt) (d : Nd) : List Nat :=
  vsOf d.a ++ match d.a with
    | [x, y] => (match mont t0 y with | some (.v z) => [z] | _ => []) ++ (match high t0 x y with | some (a, b) => [a, b] | none => [])
    | _ => []

def keep (t : Tt) (l : List Nat) : Tt :=
  l.foldl (fun r i => match r.get i, t.get i with
    | none, some e => r.put 40 i e
    | _, _ => r) .l

/-- The values that the result is made of. -/
def outD (C : Cf) (t0 : Tt) (m : Tr) : List Nat :=
  let w := (List.range (C.M / 2)).filterMap fun k => m.get (C.c0 + k)
  (w.filterMap fun v => form t0 .l 64 v).flatMap fun L => L.map (·.a)

/-- States of the pass at the cuts, reduced to what is used afterwards. -/
def cutP (C : Cf) (t0 : Tt) (ls : List (List Nd)) (m : Tr) : List Ps := Id.run do
  let mut s : Ps := ⟨C.n0, .l, C.ev, []⟩
  let mut r := [s]
  let fin := outD C t0 m
  let mut u := #[]
  let mut a := fin
  for l in ls.reverse do
    u := u.push a
    a := a ++ l.flatMap (used t0)
  u := u.reverse
  let mut k := 0
  for l in ls do
    s := (pass t0 l s).getD default
    let as := s.po.flatMap fun (_, _, L) => match L.f with | .t a _ _ => [a] | _ => []
    let at' := (u[k]!).flatMap fun i => match s.t.get i with | some ⟨_, _, .lin L⟩ => (match L.f with | .t a _ _ => [a] | _ => []) | _ => []
    s := { s with t := keep s.t (u[k]! ++ as ++ at') }
    r := r ++ [s]
    k := k + 1
  return r

/-- s1, s2, ...: states of the run; l1, l2, ...: operations of the pieces; t0: all of them; p1, p2, ...: states of the pass;
    ks: the words of the key; ps: the products. -/
def certs (C : Cf) (I : Im) (stop f K : Nat) (s0 : S) : List Lt :=
  let ss := cutS I stop f K s0
  let ls := ss.map fun s => s.ns.reverse
  let t0 := mkT ls.flatten C.n0
  let pp := (cutP C t0 ls (ss.getLast?.getD default).m).tail
  let P := pp.getLast?.getD default
  let r := (prds C P.t t0 (form t0 .l 64) P.po C.M [] [] []).getD default
  ss.mapIdx (fun i s => lit s!"s{i + 1}" s) ++ ls.mapIdx (fun i s => lit s!"l{i + 1}" s) ++ pp.mapIdx (fun i s => lit s!"p{i + 1}" s) ++
    [lit "t0" t0, lit "ks" r.2.1, lit "ps" r.2.2]

end Falcon4x
