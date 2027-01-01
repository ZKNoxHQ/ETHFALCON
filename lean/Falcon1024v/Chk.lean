/- SPDX-License-Identifier: MIT
   Checks on the runs of the two arithmetic kernels of ZKNOX_falcon1024_verity. The patterns of the scalar products and of the chains of
   OR are those of Falcon512/Chk.lean; the moves of fields to lanes are the templates of Falcon1024v/Spr.lean. -/
import Falcon1024v.Ph
import Falcon1024v.Spr
import Falcon512.Chk
set_option autoImplicit false

namespace Falcon1024v
open Falcon4x
open MLDSA.KS.H4 (fN fN_eq)
open Falcon512 (ALL swP reP pkP doP chn COMP)

/-! The inputs. -/

/-- v is the word of the calldata at k. -/
def cdW (t : Tt) (k : Nat) (v : V) : Bool :=
  match ar t 0x35 v with
  | [.c k'] => Nat.beq k k'
  | _ => false

/-- v = s14 x: x. -/
def s14P (t : Tt) (v : V) : Option V :=
  match ar t 0x17 v with
  | [b, a] => match byC t 0x16 POST2 b, byC t 0x16 POST1 a with
    | some b, some a => match byC t 2 K2 b, byC t 2 K1 a with
      | some b, some a => match byC t 0x16 PRE2 b, byC t 0x16 PRE1 a with
        | some x, some y => bif veq x y then some x else none
        | _, _ => none
      | _, _ => none
    | _, _ => none
  | _ => none

/-- v = mv m c x: x. -/
def mvP (t : Tt) (m c : Nat) (v : V) : Option V :=
  match ar t 1 v with
  | [u, x] => match byC t 2 c u with
    | some u => match byC t 0x16 m u with
      | some x' => bif veq x x' then some x else none
      | none => none
    | none => none
  | _ => none

/-- v = s16 x: x. -/
def s16P (t : Tt) (v : V) : Option V :=
  match mvP t SPC 0xffff v with
  | some v => match mvP t SPB 0xffffffff v with
    | some v => mvP t SPA 0xffffffffffffffff v
    | none => none
  | none => none

def L128 : Nat := 0xffffffffffffffffffffffffffffffff

/-- v has the eight coefficients of the block w of s2: the half w % 2 of the word w / 2 of the calldata. -/
def swC (t : Tt) (w : Nat) (v : V) : Bool :=
  match s14P t v with
  | some x => bif Nat.beq (w % 2) 0 then cdW t (32 * (w / 2)) x else match byC t 0x1c 128 x with
    | some y => cdW t (32 * (w / 2)) y
    | none => false
  | none => false

/-- v has the eight coefficients of the block w of the hashed point. -/
def hwC (t : Tt) (w : Nat) (v : V) : Bool :=
  match s16P t v with
  | some x => match (bif Nat.beq (w % 2) 0 then byC t 0x16 L128 x else byC t 0x1c 128 x) with
    | some y => cdW t (8160 - 32 * (w / 2)) y
    | none => false
  | none => false

/-- v has the eight coefficients of the block w of the key. -/
def kwC (t : Tt) (w : Nat) (v : V) : Bool :=
  match byC t 0x16 M16 v with
  | some x => bif Nat.beq (w % 2) 0 then cdW t (4096 + 32 * (w / 2)) x else match byC t 0x1c 16 x with
    | some y => cdW t (4096 + 32 * (w / 2)) y
    | none => false
  | none => false

/-! The ranges. -/

/-- v = x | (x + 2^15 - q), x the word of the calldata at k. -/
def lfW (t : Tt) (k : Nat) (v : V) : Bool :=
  match ar t 0x17 v with
  | [g, x] => match byC t 1 k4fff g with
    | some x' => veq x x' && cdW t k x
    | none => false
  | _ => false

/-- The word i has the bits 15 of these for the 64 words from o on. -/
def flC (t : Tt) (o i : Nat) : Bool :=
  match byC t 0x16 k8000 (.v i) with
  | some c => chn t (fun n v => lfW t (o + 32 * n) v) 64 c
  | none => false

/-! The squared norms. -/

/-- v = yF x: x. -/
def yP (t : Tt) (v : V) : Option V :=
  match ar t 3 v with
  | [h, m] => match byC t 2 12289 m with
    | some a => match byC t 0x1c 15 a with
      | some b => match byC t 0x16 k8000 b with
        | some c => match byC t 1 k4fff c with
          | some h' => bif veq h h' then byC t 1 H16 h else none
          | none => none
        | none => none
      | none => none
    | none => none
  | _ => none

/-- v = dotF COMP y1 y2, y1 and y2 the even and the odd fields of y: y. -/
def dyP (t : Tt) (v : V) : Option V :=
  match byC t 0x1c 224 v with
  | some z => match ar t 1 z with
    | [m1, m2] => match ar t 2 m1, ar t 2 m2 with
      | [a1, z1], [a2, z2] => match byC t 0x16 M16 a1, byC t 0x16 M16 a2, byC t 0x16 M16 z1, byC t 0x16 M16 z2 with
        | some r1, some a2, some y1, some z2 => match byC t 0x1c 16 a2, byC t 0x1c 16 z2, reP t r1 with
          | some r2, some y2, some f => match byC t 3 COMP f with
            | some y => bif veq r1 r2 && veq y y1 && veq y y2 then some y else none
            | none => none
          | _, _, _ => none
        | _, _, _, _ => none
      | _, _ => none
    | _ => none
  | none => none

def NHH : Nat := 1024 * 37748736

/-- v = N H^2 - the sums of the words 0, ..., n - 1 of the calldata. -/
def nsC (t : Tt) : Nat → V → Bool
  | 0, v => match v with
    | .c k => Nat.beq k NHH
    | _ => false
  | n + 1, v => match ar t 3 v with
    | [p, d] => (match dyP t d with
      | some y => match yP t y with
        | some x => cdW t (32 * n) x
        | none => false
      | none => false) && nsC t n p
    | _ => false

/-- v = 0 + the sums of the words os w and os (w + 64), w < n. -/
def nrC (t : Tt) (os : List Nat) : Nat → V → Bool
  | 0, v => isC0 v
  | n + 1, v => match ar t 1 v with
    | [a, b] => (doP t COMP a (os.getD n 0) (os.getD (n + 64) 0) && nrC t os n b) || (doP t COMP b (os.getD n 0) (os.getD (n + 64) 0) && nrC t os n a)
    | _ => false

/-! The forward kernel: the events, the 128 words of the result, and z^2 for the roots z of the last layer. -/

structure Cf where
  ev : List (Nat × Eh)
  os : List Nat
  bad : Nat
  nrm : Nat
  zs : List Nat

def evF (t : Tt) : Nat × Eh → Bool
  | (j, .s k) => Nat.blt k 64 && swC t (2 * k) (.v j)
  | (j, .r k) => Nat.blt k 64 && swC t (2 * k + 1) (.v j)
  | _ => false

def fmS : Fm → Bool
  | .s => true
  | _ => false
def fmP : Fm → Bool
  | .p => true
  | _ => false

/-- The word w of the result: the half w % 2 of s2 at z^2. -/
def oF (C : Cf) (t : Tg) (w : Nat) : Bool :=
  match fctG t (.v (C.os.getD w 0)) with
  | .lin L => (bif Nat.beq (w % 2) 0 then fmS L.f else fmP L.f) && Nat.beq L.n 0 && leq L.c (pows (C.zs.getD (w / 2) 0) 64 1) && can L
  | _ => false

def chkF (C : Cf) (t : Tg) : Bool := (List.range 128).all (oF C t)

/-! The inverse kernel: the events, the words of the key, the products, the words of the result, the flags, the norm, the roots. -/

structure Ci where
  ev : List (Nat × Eh)
  ks : List Nat
  ps : List Nat
  os : List Nat
  bad : Nat
  nrm : Nat
  zs : List Nat

def evI (t : Tt) (ks ps : List Nat) : Nat × Eh → Bool
  | (j, .s w) => Nat.blt w 128 && cdW t (32 * w) (.v j)
  | (j, .h w) => Nat.blt w 128 && hwC t w (.v j)
  | (j, .k) => ks.any (Nat.beq j)
  | (j, .p k) => Nat.blt k 128 && match ps[k]? with
    | some i => Nat.beq i j
    | none => false
  | (_, .r _) => false

/-- The product w, in the order of the kernel, uses the block `sg w` of the key. -/
def sg (w : Nat) : Nat := w + 1 - 2 * (w % 2)

/-- One product: a + z b, for the words a and b of numbers w - w % 2 and this plus 1, times the block `sg w` of the key; the value is z. -/
def prdG (t : Tg) (t0 : Tt) (w : Nat) (L : Lp) : Option Nat :=
  match L.f, L.c, L.n with
  | .t a k, [1, 4091, z, c3], 0 => match fctG t (.v a) with
    | .lin A => bif fmS A.f && cad A && Nat.beq A.n 0 && leq A.c (unit (2 * (w / 2)) ++ [z]) && kwC t0 (sg w) (.v k) && Nat.beq c3 (65536 * z % 12289) then some z else none
    | _ => none
  | _, _, _ => none

/-- The products, last one first: their roots, the words of the key, the words of the products. -/
def prdsG (t : Tg) (t0 : Tt) : List (Nat × Nat × Lp) → Nat → List Nat → List Nat → List Nat → Option (List Nat × List Nat × List Nat)
  | [], w, zs, ks, ps => match w with
    | 0 => some (zs, ks, ps)
    | _ => none
  | (_, j, L) :: l, w, zs, ks, ps => match w with
    | 0 => none
    | w + 1 => match prdG t t0 w L with
      | some z => match L.f with
        | .t _ k => prdsG t t0 l w (z :: zs) (k :: ks) (j :: ps)
        | _ => none
      | none => none

def chkP (C : Ci) (t : Tg) (t0 : Tt) (po : List (Nat × Nat × Lp)) : Bool :=
  match prdsG t t0 po 128 [] [] [] with
  | some (zs, ks', ps') => leq zs C.zs && leq C.ks ks' && leq C.ps ps'
  | none => false

/-- The block u of the result: 6144 + the hashed point + the combination v of the products. -/
def dOG (C : Ci) (t : Tg) (u : Nat) (v : List Nat) : Bool :=
  match fctG t (.v (C.os.getD u 0)) with
  | .lin L => fmP L.f && Nat.beq L.n 6144 && leq L.c (v ++ unit u) && can L
  | _ => false

def dsG (C : Ci) (t : Tg) (zs : List Nat) : Nat → List Nat → Bool
  | 0, _ => true
  | u + 1, v => dOG C t u v && vMul v zs fun v => dsG C t zs u v

def chkD (C : Ci) (t : Tg) : Bool :=
  vMul (C.zs.map fun _ => 12193) C.zs (fun v => dsG C t C.zs 128 v)

def chkE (C : Ci) : Bool := eOK 128 C.zs 384 0 (C.zs.map fun _ => 12193)

/-- The squared norm. -/
def chkN (C : Ci) (t : Tt) : Bool :=
  match byC t 3 NHH (.v C.nrm) with
  | some s => nrC t C.os 64 s
  | none => false

/-! The pass, cut in pieces that share the operations t0. -/

def geq : G → G → Bool
  | .no, .no => true
  | .key, .key => true
  | .lo a b, .lo c d => Nat.beq a c && Nat.beq b d
  | .hi a b, .hi c d => Nat.beq a c && Nat.beq b d
  | .lin L, .lin M => L.f.eq M.f && Nat.beq L.lp M.lp && Nat.beq L.ln M.ln && Nat.beq L.hp M.hp && Nat.beq L.hn M.hn && leq L.c M.c && Nat.beq L.n M.n
  | .ph L, .ph M => L.f.eq M.f && Nat.beq L.ap M.ap && Nat.beq L.an M.an && Nat.beq L.lp M.lp && Nat.beq L.ln M.ln && Nat.beq L.hp M.hp && Nat.beq L.hn M.hn &&
      leq L.c M.c && Nat.beq L.n M.n
  | _, _ => false

/-- The facts of the first map are in the second one. -/
def subG : Tg → Tg → Bool
  | .l, _ => true
  | .n v a b, .n w c d => (match v, w with
      | none, _ => true
      | some e, some e' => geq e.f e'.f
      | some _, none => false) && subG a c && subG b d
  | .n _ _ _, .l => false

def leqH : List (Nat × Eh) → List (Nat × Eh) → Bool
  | [], [] => true
  | (i, e) :: l, (j, e') :: m => Nat.beq i j && (match e, e' with
      | .s a, .s b => Nat.beq a b
      | .r a, .r b => Nat.beq a b
      | .k, .k => true
      | .p a, .p b => Nat.beq a b
      | .h a, .h b => Nat.beq a b
      | _, _ => false) && leqH l m
  | _, _ => false

def leqO : List (Nat × Nat × Lp) → List (Nat × Nat × Lp) → Bool
  | [], [] => true
  | (i, j, L) :: l, (i', j', L') :: m => Nat.beq i i' && Nat.beq j j' && geq (.lin L) (.lin L') && leqO l m
  | _, _ => false

/-- The pass over l takes s to a state that has all that s' has. -/
def stepQ (t0 : Tt) (l : List Nd) (s s' : Qs) : Bool :=
  match passG t0 l s with
  | some r => Nat.beq r.i s'.i && subG s'.t r.t && leqH s'.ev r.ev && leqO s'.po r.po
  | none => false

end Falcon1024v
