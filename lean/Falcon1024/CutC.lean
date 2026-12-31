/- SPDX-License-Identifier: MIT
   The run of the arithmetic of ZKNOX_falcon1024: configuration of the checks, states at the cuts, operations. Everything is computed by the
   compiled code and written as constants; nothing here is trusted, the kernel checks the theorems of the files A*.lean. -/
import Falcon4x.Lit
import Falcon1024.ChkC
import Falcon1024.RunC
import Falcon1024.Img
set_option autoImplicit false

namespace Falcon1024
open Falcon4x

/-- Before the arithmetic. Variables: 0 the helper, 1 the squared norm of s2, 2 to 65 the words of s2, 67 to 130 the words of the key. -/
def startC : S := ⟨1511, [.c 128, .c 2208, .c 160, .v 1, .c 4288, .c 1344, .c 4384, .v 0], .l, .p 0 0, 131, [], [], []⟩

def cutSC (I : Im) (stop f : Nat) : Nat → S → List S
  | 0, _ => []
  | k + 1, s => match iterM I stop f { s with ns := [] } with
    | .cont s | .done s => s :: cutSC I stop f k s
    | .fail => []

/-- The nodes that are coefficients of s2, words of the key and products. -/
def findEv (t0 : Tt) (l : List Nd) (n0 : Nat) : Tt × List (Nat × Ev) := Id.run do
  let b := form t0 .l 64
  let mut s : Ps := ⟨n0, .l, [], []⟩
  let mut tz : Tt := .l
  let mut ev := #[]
  let mut w := 0
  for d in l do
    let i := s.i
    let mut e : Option Ev := none
    if d.o == 0x17 ∧ i < n0 + 4000 then
      match fI 2 (fv b (.v i) 0 32) with
      | some k => if lans 2 b (.v i) fun j => 8 * (k / 8) + j then
          let x : En := ⟨d.o, d.a, .lin ⟨.s, 0, 0, 12288, 0, unit (k / 8), 0, 0, 0⟩⟩
          tz := tz.put 40 i x
          s := { s with t := s.t.put 40 i x }
      | none => pure ()
    if d.o == 0x16 ∧ d.a.any (fun | .c k => k == M16 | _ => false) ∧ i > n0 + 4000 then
      match fI 67 (fv b (.v i) 0 32) with
      | some k => if lans 67 b (.v i) (kix (2 * (k / 16) + k % 2)) then e := some .k
      | none => pure ()
    if d.o == 0x1c then
      match rule t0 s.t d.o d.a with
      | .lin ⟨.t _ _ _, _, _, _, _, [2304, _], _, _, _⟩ => e := some (.p w); w := w + 1
      | _ => pure ()
    match e with
    | some y => ev := ev.push (i, y); s := (one t0 { s with ev := [(i, y)] } d).getD default
    | none => s := (one t0 s d).getD default
  return (tz, ev.toList)

/-- States of the pass at the cuts, reduced to what is used afterwards. -/
def cutPC (C : Cf) (t0 tz : Tt) (ls : List (List Nd)) (m : Tr) : List Ps := Id.run do
  let mut s : Ps := ⟨C.n0, tz, C.ev, []⟩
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

def certsC (M c0 G bad : Nat) (zs : List Nat) (I : Im) (stop f K : Nat) (s0 : S) : List Lt :=
  let ss := cutSC I stop f K s0
  let ls := ss.map fun s => s.ns.reverse
  let t0 := mkT ls.flatten s0.n
  let (tz, ev) := findEv t0 ls.flatten s0.n
  let C : Cf := ⟨M, s0.n, c0, G, false, bad, 0, zs, ev⟩
  let pp := (cutPC C t0 tz ls (ss.getLast?.getD default).m).tail
  let P := pp.getLast?.getD default
  let r := (prdsC C P.t (form t0 .l 64) P.po C.M [] [] []).getD default
  ss.mapIdx (fun i s => lit s!"s{i + 1}" s) ++ ls.mapIdx (fun i s => lit s!"l{i + 1}" s) ++ pp.mapIdx (fun i s => lit s!"p{i + 1}" s) ++
    [lit "t0" t0, lit "tz" tz, lit "ev" ev, lit "zs" r.1, lit "ks" r.2.1, lit "ps" r.2.2]

def stop : Nat := 7221

certificates certsC 128 267 512 17141 zeta1024 img stop 13 7 startC

noncomputable def cf : Cf := ⟨128, 131, 267, 512, false, 17141, 0, zeta1024, ev⟩

end Falcon1024
