/- SPDX-License-Identifier: MIT
   Checks on the run of the arithmetic kernel: where the fields of s2, of the key and of the hashed point are read, the two squared
   norms, the range checks, the products, the coefficients of the result and the decision. -/
import Falcon512.Refl
import Falcon4x.Chk
set_option autoImplicit false

namespace Falcon512
open Falcon4x
open MLDSA.KS.H4 (fN fN_eq)

/-! Forms: Falcon4x/Bits.lean, and x xor (x & c). -/

/-- x xor y with y = x & c, in this order or the other one: x and the mask of the other bits. -/
def xorC (t : Tt) (o : Nat) (a : List V) : Option (Nat × Nat) :=
  match a with
  | [.v x, .v y] => bif Nat.beq o 0x18 then
      match ar t 0x16 (.v x), ar t 0x16 (.v y) with
      | [.c c, .v z], _ => bif Nat.beq z y then some (y, ALL - c) else none
      | _, [.c c, .v z] => bif Nat.beq z x then some (x, ALL - c) else none
      | _, _ => none
    else none
  | _ => none

/-- The form of a value: t has the operations; the other words are atoms. -/
def frm (t : Tt) : Nat → V → Option (List Tm)
  | 0, _ => none
  | _ + 1, .c 0 => some []
  | f + 1, .v i => match t.get i with
    | some e => match xorC t e.o e.a with
      | some (x, c) => match frm t f (.v x) with
        | some L => bAnd c L fun L => some L
        | none => some (atm .l i)
      | none => brule (frm t f) e.o e.a fun r => match r with
        | some L => some L
        | none => some (atm .l i)
    | none => some (atm .l i)
  | _ + 1, _ => none

/-! The inputs. -/

/-- Number of the coefficient of s2 whose 12 bits start at bit p of the word a. -/
def sIdC (t : Tt) : Option (Nat × Nat × Nat) → Option Nat
  | some (a, p, w) => match t.get a with
    | some ⟨o, [.c k], _⟩ =>
      bif Nat.beq o 0x35 && Nat.beq w 12 && Nat.ble 1920 k && Nat.beq ((k - 1920) % 12) 0 && Nat.ble 160 p && Nat.beq ((p - 160) % 12) 0 && Nat.blt p 256 then
        some (8 * ((k - 1920) / 12) + (p - 160) / 12) else none
    | _ => none
  | none => none

/-- Number of the coefficient of the hashed point whose 16 bits start at bit p of the word a. -/
def hIdC (t : Tt) : Option (Nat × Nat × Nat) → Option Nat
  | some (a, p, w) => match t.get a with
    | some ⟨o, [.c k], _⟩ =>
      bif Nat.beq o 0x35 && Nat.beq w 16 && Nat.ble k 992 && Nat.beq (k % 32) 0 && Nat.beq (p % 16) 0 && Nat.blt p 256 then
        some (16 * ((992 - k) / 32) + p / 16) else none
    | _ => none
  | none => none

/-- The word c of the key. -/
def cdC (t : Tt) (a c : Nat) : Bool :=
  match t.get a with
  | some ⟨o, [.c k], _⟩ => Nat.beq o 0x35 && Nat.beq k (1024 + 32 * c)
  | _ => false

/-- w bits of the form L from bit pos on are the coefficient i of the key. -/
def kcC (t : Tt) (L : List Tm) (pos w i : Nat) : Bool :=
  fN (i / 16) fun x => fN (i % 16) fun m =>
  bif Nat.blt (x % 8) 7 then
    match fld L pos w with
    | some (a, p, 14) => Nat.beq p (16 * m) && cdC t a (7 * (x / 8) + x % 8)
    | _ => false
  else (List.range 7).all (fun e => match fld L (pos + 2 * e) 2 with
      | some (a, p, 2) => Nat.beq p (16 * m + 14) && cdC t a (7 * (x / 8) + e)
      | _ => false) && emp L (pos + 14) (w - 14)

def lan8 (id : Option (Nat × Nat × Nat) → Option Nat) (b : Fo) (v : V) (k : Nat) : Bool :=
  (List.range 8).all fun j => match id (fv b v (32 * j) 32) with
    | some x => Nat.beq x (8 * k + j)
    | none => false

/-- The lanes of the word a are the coefficients of the block w of the key. -/
def lanC (t : Tt) (b : Fo) (a w : Nat) : Bool :=
  match b (.v a) with
  | some L => (List.range 8).all fun j => fN (kix w j) fun i => kcC t L (32 * j) 32 i
  | none => false

/-! The squared norms. -/

/-- r' = swF s m r: r. -/
def swP (t : Tt) (s m : Nat) (v : V) : Option V :=
  match ar t 0x18 v with
  | [u, r] => match byC t 2 (2^s + 1) u with
    | some u => match byC t 0x16 m u with
      | some u => match ar t 0x18 u with
        | [x, r'] => match byC t 0x1c s x with
          | some r'' => bif veq r r' && veq r r'' then some r else none
          | none => none
        | _ => none
      | none => none
    | none => none
  | _ => none

/-- v = reflF f: f. -/
def reP (t : Tt) (v : V) : Option V :=
  match swP t 32 X32 v with
  | some v => match swP t 64 X64 v with
    | some v => match ar t 9 v with
      | [.c a, f, .c m] => bif Nat.beq a (2^128) && Nat.beq m ALL then some f else none
      | _ => none
    | none => none
  | none => none

/-- v = c - (y1 | y2 << 16). -/
def pkP (t : Tt) (c : Nat) (v : V) (y1 y2 : Nat) : Bool :=
  match byC t 3 c v with
  | some o => match ar t 0x17 o with
    | [a, s] => veq a (.v y1) && match byC t 0x1b 16 s with
      | some z => veq z (.v y2)
      | none => false
    | _ => false
  | none => false

/-- v = dotF c y1 y2. -/
def doP (t : Tt) (c : Nat) (v : V) (y1 y2 : Nat) : Bool :=
  match byC t 0x1c 224 v with
  | some z => match ar t 1 z with
    | [m1, m2] => match ar t 2 m1, ar t 2 m2 with
      | [a1, z1], [a2, z2] => match byC t 0x16 M16 a1, byC t 0x16 M16 a2 with
        | some r1, some a2 => match byC t 0x1c 16 a2 with
          | some r2 => veq z1 (.v y1) && veq z2 (.v y2) && veq r1 r2 && match reP t r1 with
            | some f => pkP t c f y1 y2
            | none => false
          | none => false
        | _, _ => false
      | _, _ => false
    | _ => false
  | none => false

/-- v = 0 + the sums of the words os w and os (w + 32), w < n. -/
def nrC (t : Tt) (c : Nat) (os : List Nat) : Nat → V → Bool
  | 0, v => isC0 v
  | n + 1, v => match ar t 1 v with
    | [a, b] => (doP t c a (os.getD n 0) (os.getD (n + 32) 0) && nrC t c os n b) || (doP t c b (os.getD n 0) (os.getD (n + 32) 0) && nrC t c os n a)
    | _ => false

/-! The ranges. -/

/-- v is an OR of words of numbers n - 1, ..., 0 and of 0. -/
def chn (t : Tt) (lf : Nat → V → Bool) : Nat → V → Bool
  | 0, v => isC0 v
  | n + 1, v => match ar t 0x17 v with
    | [a, b] => (lf n a && chn t lf n b) || (lf n b && chn t lf n a)
    | _ => false

def S4096 : Nat := rep (4096 * 65537)
def COMP : Nat := rep (12288 * 65537)
def BIT14 : Nat := rep (16384 * 65537)
def K14Q : Nat := rep (4095 * 65537)

/-- The word n of the key plus 2^14 - q in each field. -/
def lfK (t : Tt) (b : Fo) (n : Nat) (v : V) : Bool :=
  match byC t 1 K14Q v with
  | some x => match b x with
    | some L => (List.range 16).all fun m => kcC t L (16 * m) 16 (16 * n + m)
    | none => false
  | none => false

/-! The configuration of the checks: words of s2, words of the key, products, words of the result, norm of s2, norm of s1, flags, roots, events. -/

structure Cg where
  sv : List Nat
  ks : List Nat
  ps : List Nat
  os : List Nat
  nrm : Nat
  bad : Nat
  res : Nat
  zs : List Nat
  ev : List (Nat × Eh)

/-- The squared norm. -/
def chkN (C : Cg) (t : Tt) (b : Fo) : Bool :=
  (match ar t 3 (.v C.nrm) with
  | [x, s] => nrC t COMP C.os 32 s && match byC t 1 (512 * 37748736) x with
    | some x => match byC t 3 (512 * 4194304) x with
      | some s => nrC t S4096 C.sv 32 s
      | none => false
    | none => false
  | _ => false) && (List.range 64).all fun k => lan8 (sIdC t) b (.v (C.sv.getD k 0)) k

/-- The range checks. -/
def chkB (C : Cg) (t : Tt) (b : Fo) : Bool :=
  match ar t 0x17 (.v C.bad) with
  | [x, y] => match byC t 0x16 S4096 x, byC t 0x16 BIT14 y with
    | some x, some y => chn t (fun n v => pkP t S4096 v (C.sv.getD n 0) (C.sv.getD (n + 32) 0)) 32 x && chn t (lfK t b) 32 y
    | _, _ => false
  | _ => false

/-- The decision. -/
def chkR (C : Cg) (t : Tt) : Bool :=
  match ar t 0x16 (.v C.res) with
  | [x, y] => (match ar t 0x15 x with
    | [z] => veq z (.v C.bad)
    | _ => false) && match byC t 0x11 34034727 y with
      | some z => veq z (.v C.nrm)
      | none => false
  | _ => false

def evG (t : Tt) (b : Fo) (ks ps : List Nat) : Nat × Eh → Bool
  | (j, .s k) => lan8 (sIdC t) b (.v j) k
  | (j, .h k) => lan8 (hIdC t) b (.v j) k
  | (j, .k) => ks.any (Nat.beq j)
  | (j, .p k) => match ps[k]? with
    | some i => Nat.beq i j
    | none => false

/-- One product: block w of the key times the transform of s2 at zeta; the value is zeta. -/
def prdG (t : Tg) (t0 : Tt) (b : Fo) (w : Nat) (L : Lp) : Option Nat :=
  match L.f, L.c, L.n with
  | .t a k, [1, 4091, z, c3], 0 => match fctG t (.v a) with
    | .lin A => match A.f with
      | .s => bif can A && leq A.c (pows z 64 1) && Nat.beq ((A.n + 2048 * sumL A.c 0) % 12289) 0 && lanC t0 b k w && Nat.beq c3 (65536 * z % 12289) then some z else none
      | _ => none
    | _ => none
  | _, _, _ => none

/-- The products, last one first: their zetas, the words of the key, the words of the products. -/
def prdsG (t : Tg) (t0 : Tt) (b : Fo) : List (Nat × Nat × Lp) → Nat → List Nat → List Nat → List Nat → Option (List Nat × List Nat × List Nat)
  | [], w, zs, ks, ps => match w with
    | 0 => some (zs, ks, ps)
    | _ => none
  | (_, j, L) :: l, w, zs, ks, ps => match w with
    | 0 => none
    | w + 1 => match prdG t t0 b w L with
      | some z => match L.f with
        | .t _ k => prdsG t t0 b l w (z :: zs) (k :: ks) (j :: ps)
        | _ => none
      | none => none

def chkP (C : Cg) (t : Tg) (t0 : Tt) (b : Fo) (po : List (Nat × Nat × Lp)) : Bool :=
  match prdsG t t0 b po 64 [] [] [] with
  | some (zs, ks', ps') => leq zs C.zs && leq C.ks ks' && leq C.ps ps'
  | none => false

def fmP : Fm → Bool
  | .p => true
  | _ => false

/-- The block u of the result: 6144 + the hashed point + the combination v of the products. -/
def dOG (C : Cg) (t : Tg) (u : Nat) (v : List Nat) : Bool :=
  match fctG t (.v (C.os.getD u 0)) with
  | .lin L => fmP L.f && Nat.beq L.n 6144 && leq L.c (v ++ unit u) && can L
  | _ => false

def dsG (C : Cg) (t : Tg) (zs : List Nat) : Nat → List Nat → Bool
  | 0, _ => true
  | u + 1, v => dOG C t u v && vMul v zs fun v => dsG C t zs u v

def chkD (C : Cg) (t : Tg) : Bool :=
  vMul (C.zs.map fun _ => 12097) C.zs (fun v => dsG C t C.zs 64 v)

def chkE (C : Cg) : Bool := eOK 64 C.zs 192 0 (C.zs.map fun _ => 12097)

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

end Falcon512
