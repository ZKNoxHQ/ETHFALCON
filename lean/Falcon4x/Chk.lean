/- SPDX-License-Identifier: MIT
   Final checks on the run of the arithmetic of a verifier: where the fields of s2 and of the key are read, the squared
   norm, the range checks, the coefficients of the two transforms and the layout of the result. -/
import Falcon4x.Bits
import Falcon4x.Wf
set_option autoImplicit false

open MLDSA.KS.H4 (fN fN_eq)

namespace Falcon4x

abbrev Fo := V → Option (List Tm)

/-- n bits of v from bit pos: the bits of one word. b gives the forms. -/
def fv (b : Fo) (v : V) (pos n : Nat) : Option (Nat × Nat × Nat) :=
  match b v with
  | some L => fld L pos n
  | none => none

/-- Number of the coefficient of s2 whose 12 bits start at bit p of the word a. -/
def sId (t : Tt) : Option (Nat × Nat × Nat) → Option Nat
  | some (a, p, w) => match t.get a with
    | some ⟨o, [.p 1 k], _⟩ =>
      bif Nat.beq o 0x35 && Nat.beq w 12 && Nat.ble 40 k && Nat.beq ((k - 40) % 12) 0 && Nat.ble 160 p && Nat.beq ((p - 160) % 12) 0 && Nat.blt p 256 then
        some (8 * ((k - 40) / 12) + (p - 160) / 12) else none
    | _ => none
  | none => none

def k1000 : Nat := 0x1000100010001000100010001000100010001000100010001000100010001000
def k4fff : Nat := 0x4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff
def k8000 : Nat := 0x8000800080008000800080008000800080008000800080008000800080008000

def L8 (f : Nat → Option Nat) : Nat → Option (List Nat)
  | 0 => some []
  | n + 1 => match f n, L8 f n with
    | some x, some l => some (x :: l)
    | _, _ => none

/-- The word a is 4096 - (coefficients of s2) in 16-bit fields: the numbers, last field first. -/
def gAll (t : Tt) (b : Fo) (a : Nat) : Option (List Nat) :=
  match ar t 3 (.v a) with
  | [.c k, w] => bif Nat.beq k k1000 then L8 (fun m => sId t (fv b w (16 * m) 16)) 16 else none
  | _ => none

def gId (t : Tt) (b : Fo) (a m : Nat) : Option Nat :=
  match gAll t b a with
  | some l => l[15 - m]?
  | none => none

/-- Lane j of x is a coefficient y of s2 and lane 7 - j of z is 4096 - y. -/
def mP (t : Tt) (b : Fo) (x z : V) (j : Nat) : Option Nat :=
  match sId t (fv b x (32 * j) 32), fv b z (32 * (7 - j)) 32 with
  | some i, some (a, p, w) => bif Nat.beq (p % 16) 0 && Nat.beq w 16 && Nat.blt p 256 then
      match gId t b a (p / 16) with
      | some i' => bif Nat.beq i i' then some i else none
      | none => none
    else none
  | _, _ => none

def mPP (t : Tt) (b : Fo) (x z : V) : Option (List Nat) :=
  match L8 (mP t b x z) 8 with
  | some l => some l
  | none => L8 (mP t b z x) 8

/-- The numbers of the coefficients y whose y (4096 - y) are subtracted from C along the chain that ends at v. -/
def nrm (t : Tt) (b : Fo) (C : Nat) : Nat → V → Option (List Nat)
  | 0, _ => none
  | f + 1, v => match v with
    | .c k => bif Nat.beq k C then some [] else none
    | v => match ar t 3 v with
      | [n, y] => match ar t 0x1c y with
        | [.c 224, z] => match ar t 1 z with
          | [m1, m2] => match ar t 2 m1, ar t 2 m2 with
            | [x1, z1], [x2, z2] => match mPP t b x1 z1, mPP t b x2 z2, nrm t b C f n with
              | some l, some m, some r => some (l ++ (m ++ r))
              | _, _, _ => none
            | _, _ => none
          | _ => none
        | _ => none
      | _ => none

/-- Every number below n is in the list, which has n elements. -/
def perm (l : List Nat) (n : Nat) : Bool :=
  Nat.beq l.length n && Nat.beq (l.foldl (fun a i => fN (Nat.lor a (2^i)) fun a => a) 0) (2^n - 1)

/-- The word v is an OR of words of the two shapes: the numbers of the first ones and the second ones. mk: the mask. -/
def orT (t : Tt) : Nat → Nat → V → Option (List (Nat × V))
  | 0, _, _ => none
  | f + 1, mk, v =>
    match ar t 0x17 v with
    | [x, y] => match ar t 1 y with
      | [.c _, _] => some [(mk, v)]
      | _ => match orT t f mk x, orT t f mk y with
        | some l, some m => some (l ++ m)
        | _, _ => none
    | _ => match ar t 0x16 v with
      | [.c c, x] => bif Nat.beq mk 0 && !Nat.beq c 0 then orT t f c x else none
      | _ => some [(mk, v)]

/-- The words of the calldata that hold a word of the key, by the first bytes. -/
def cdK (t : Tt) (a c : Nat) : Bool :=
  match t.get a with
  | some ⟨o, [.p 2 k], _⟩ => Nat.beq o 0x35 && Nat.beq k (32 * c)
  | _ => false

/-- w bits of the form L from bit pos on are the coefficient i of the key in the calldata. -/
def kcOK (t : Tt) (L : List Tm) (pos w i : Nat) : Bool :=
  fN (i / 16) fun x => fN (i % 16) fun m =>
  bif Nat.blt (x % 8) 7 then
    match fld L pos w with
    | some (a, p, 14) => Nat.beq p (16 * m) && cdK t a (7 * (x / 8) + x % 8)
    | _ => false
  else (List.range 7).all (fun e => match fld L (pos + 2 * e) 2 with
      | some (a, p, 2) => Nat.beq p (16 * m + 14) && cdK t a (7 * (x / 8) + e)
      | _ => false) && emp L (pos + 14) (w - 14)

/-- The same for a stored key: the words are the variables 2, 3, ...; d = 1: the multiple by zeta. -/
def ksOK (L : List Tm) (pos w d i : Nat) : Bool :=
  match fld L pos w with
  | some (a, p, 16) => Nat.beq a (2 + 2 * (i / 16) + d) && Nat.beq p (16 * (i % 16))
  | _ => false

/-- Lanes of the key: coefficient of lane j of block w. -/
def kix (w j : Nat) : Nat := 16 * (w / 2) + 2 * j + w % 2

structure Cf where
  M : Nat
  n0 : Nat
  c0 : Nat
  G : Nat
  st : Bool
  bad : Nat
  norm : Nat
  zs : List Nat
  ev : List (Nat × Ev)

def lanK (st : Bool) (t : Tt) (b : Fo) (a w d : Nat) : Bool :=
  match b (.v a) with
  | some L => (List.range 8).all fun j => fN (kix w j) fun i => bif st then ksOK L (32 * j) 32 d i else kcOK t L (32 * j) 32 i
  | none => false

def isC0 : V → Bool
  | .c 0 => true
  | _ => false

def L16 (t : Tt) (b : Fo) : List (Nat × V) → Option (List Nat)
  | [] => some []
  | (_, .v a) :: l => match gAll t b a, L16 t b l with
    | some x, some y => some (x ++ y)
    | _, _ => none
  | _ => none

/-- The word v is k OR (k + 0x4fff in each field), k the word i of the key. -/
def kBad (t : Tt) (b : Fo) (i : Nat) (v : V) : Bool :=
  match ar t 0x17 v with
  | [x, y] => match ar t 1 y, b x with
    | [.c c, x'], some L => Nat.beq c k4fff && veq x x' && (List.range 16).all fun m => kcOK t L (16 * m) 16 (16 * i + m)
    | _, _ => false
  | _ => false

def kBads (t : Tt) (b : Fo) : List (Nat × V) → Nat → Bool
  | [], i => Nat.beq i 0
  | (mk, v) :: l, i => match i with
    | 0 => false
    | i + 1 => Nat.beq mk k8000 && kBad t b i v && kBads t b l i

/-- The squared norm of s2. -/
def chkN (C : Cf) (t : Tt) (b : Fo) : Bool :=
  fN (8 * C.M) fun n => match nrm t b (n * 2^22) 100 (.v C.norm) with
    | some l => perm l n
    | none => false

/-- The range checks. -/
def chkB (C : Cf) (t : Tt) (b : Fo) : Bool :=
  match orT t 200 0 (.v C.bad) with
    | some l => match l.filter fun e => !isC0 e.2 with
      | l => match l.filter (fun e => Nat.beq e.1 k1000), l.filter (fun e => !Nat.beq e.1 k1000) with
        | l1, l2 => (match L16 t b l1 with
            | some l => perm l (8 * C.M)
            | none => false) && bif C.st then l2.isEmpty else kBads t b l2 (C.M / 2)
    | none => false

/-! The arithmetic. -/

def leq : List Nat → List Nat → Bool
  | [], [] => true
  | a :: l, b :: m => Nat.beq a b && leq l m
  | _, _ => false

/-- x, x z, x z^2, ...: n terms. -/
def pows (z : Nat) : Nat → Nat → List Nat
  | 0, _ => []
  | n + 1, x => x :: fN (x * z % 12289) fun x => pows z n x

def sumL : List Nat → Nat → Nat
  | [], a => a
  | x :: l, a => fN (a + x) fun a => sumL l a

/-- Product of the vectors x and z. -/
def vMul {β : Type} : List Nat → List Nat → (List Nat → β) → β
  | x :: l, z :: m, k => fN (x * z % 12289) fun y => vMul l m fun r => k (y :: r)
  | _, _, k => k []

/-- One product: block w of the key times the transform of s2 at zeta; the value is zeta. -/
def prd (C : Cf) (t t0 : Tt) (b : Fo) (w : Nat) (L : Lf) : Option Nat :=
  match L.f, L.c, L.n with
  | .t a k k', [c0, c1], 0 => match fct t (.v a) with
    | .lin A => match A.f, A.c with
      | .s, 1 :: z :: _ =>
        bif A.top.isSome && leq A.c (pows z C.M 1) && Nat.beq ((A.n + 2048 * sumL A.c 0) % 12289) 0 && Nat.beq c0 2304 &&
          lanK C.st t0 b k w 0 && lanK C.st t0 b k' w 1 && (bif C.st then Nat.beq c1 2304 else Nat.beq c1 (2304 * z % 12289)) then some z else none
      | _, _ => none
    | _ => none
  | _, _, _ => none

/-- The products, last one first: their zetas, the words of the key, the words of the products. -/
def prds (C : Cf) (t t0 : Tt) (b : Fo) : List (Nat × Nat × Lf) → Nat → List Nat → List Nat → List Nat → Option (List Nat × List Nat × List Nat)
  | [], w, zs, ks, ps => match w with
    | 0 => some (zs, ks, ps)
    | _ => none
  | (_, j, L) :: l, w, zs, ks, ps => match w with
    | 0 => none
    | w + 1 => match prd C t t0 b w L with
      | some z => match L.f with
        | .t _ k k' => prds C t t0 b l w (z :: zs) (k :: k' :: ks) (j :: ps)
        | _ => none
      | none => none

def evK (t : Tt) (b : Fo) (ks ps : List Nat) : Nat × Ev → Bool
  | (j, .s k) => (List.range 8).all fun i => match sId t (fv b (.v j) (32 * i) 32) with
    | some x => Nat.beq x (8 * k + i)
    | none => false
  | (j, .k) => ks.any (Nat.beq j)
  | (j, .p k) => match ps[k]? with
    | some i => Nat.beq i j
    | none => false

/-- Where the field of the coefficient i of the result comes from. -/
def dOf (C : Cf) (t : Tt) (b : Fo) (m : Tr) (i : Nat) : Option Nat :=
  match m.get (C.c0 + (C.M / 2 - 1 - i / 16)) with
  | some v => match fv b v (16 * (i % 16)) 16 with
    | some (d, p, 16) => bif Nat.beq p (32 * (i % 8)) then some d else none
    | _ => none
  | none => none

def famP : Fam → Bool
  | .p => true
  | _ => false

/-- The block u of the result, with coefficients v. -/
def dOK (C : Cf) (t : Tt) (b : Fo) (m : Tr) (u : Nat) (v : List Nat) : Bool :=
  match dOf C t b m (8 * u) with
  | some d => (List.range 8).all (fun j => match dOf C t b m (8 * u + j) with
      | some d' => Nat.beq d d'
      | none => false) && match fct t (.v d) with
      | .lin L => famP L.f && Nat.beq L.n 0 && leq L.c v && match L.top with
        | some h => Nat.ble h 24578
        | none => false
      | _ => false
  | none => false

def dsOK (C : Cf) (t : Tt) (b : Fo) (m : Tr) (zs : List Nat) : Nat → List Nat → Bool
  | 0, _ => true
  | u + 1, v => dOK C t b m u v && vMul v zs fun v => dsOK C t b m zs u v

/-- Sums of the powers of the zetas, exponents t on, n of them. -/
def eOK (M : Nat) (zs : List Nat) : Nat → Nat → List Nat → Bool
  | 0, _, _ => true
  | n + 1, t, v => fN (sumL v 0 % 12289) fun x =>
    (bif Nat.beq (t % M) 0 then Nat.beq x (bif Nat.beq (t / M % 2) 1 then 12288 else 1) else Nat.beq x 0) &&
    vMul v zs fun v => fN (t + 1) fun t => eOK M zs n t v

/-- The products and the words of the key. -/
def chkP (C : Cf) (t t0 : Tt) (b0 : Fo) (po : List (Nat × Nat × Lf)) (ks ps : List Nat) : Bool :=
  match prds C t t0 b0 po C.M [] [] [] with
  | some (zs, ks', ps') => leq zs C.zs && leq ks ks' && leq ps ps'
  | none => false

/-- The coefficients of the result and the sums of powers. -/
def chkD (C : Cf) (t : Tt) (b : Fo) (m : Tr) : Bool :=
  vMul (C.zs.map fun _ => C.G) C.zs (fun v => dsOK C t b m C.zs C.M v)

def chkE (C : Cf) : Bool :=
  fN (C.G * 2304 % 12289) fun g => eOK C.M C.zs (3 * C.M) 0 (C.zs.map fun _ => g)

/-! The run and the pass, cut in pieces that share the operations t0. -/

/-- The entries of t have numbers from n0 to N - 1; the entry at i in t is the one at p i + c in the whole map. -/
def rng (n0 N : Nat) : Tt → Nat → Nat → Bool
  | .l, _, _ => true
  | .n v a b, p, c => (match v with
      | some _ => Nat.ble n0 c && Nat.blt c N
      | none => true) && fN (2 * p) fun p2 => fN (p + c) fun c1 => fN (p2 + c) fun c2 => rng n0 N a p2 c1 && rng n0 N b p2 c2

def veqV : V → V → Bool
  | .v a, .v b => Nat.beq a b
  | .c a, .c b => Nat.beq a b
  | .p a b, .p c d => Nat.beq a c && Nat.beq b d
  | _, _ => false

def leqV : List V → List V → Bool
  | [], [] => true
  | a :: l, b :: m => veqV a b && leqV l m
  | _, _ => false

/-- t0 has the operations of l from number i on. -/
def tabOK (t0 : Tt) : List Nd → Nat → Bool
  | [], _ => true
  | d :: l, i => (match t0.get i with
    | some ⟨o, a, .no⟩ => Nat.beq o d.o && leqV a d.a
    | _ => false) && fN (i + 1) fun i => tabOK t0 l i

def feq : F → F → Bool
  | .no, .no => true
  | .key, .key => true
  | .lin L, .lin M => L.f.eq M.f && Nat.beq L.lp M.lp && Nat.beq L.ln M.ln && Nat.beq L.hp M.hp && Nat.beq L.hn M.hn && leq L.c M.c &&
      Nat.beq L.n M.n && Nat.beq L.u M.u && Nat.beq L.d M.d
  | _, _ => false

/-- Every entry of the first map is in the second one. -/
def subT : Tt → Tt → Bool
  | .l, _ => true
  | .n v a b, .n w c d => (match v, w with
      | none, _ => true
      | some e, some e' => Nat.beq e.o e'.o && leqV e.a e'.a && feq e.f e'.f
      | some _, none => false) && subT a c && subT b d
  | .n _ _ _, .l => false

def leqE : List (Nat × Ev) → List (Nat × Ev) → Bool
  | [], [] => true
  | (i, e) :: l, (j, e') :: m => Nat.beq i j && (match e, e' with
      | .s a, .s b => Nat.beq a b
      | .k, .k => true
      | .p a, .p b => Nat.beq a b
      | _, _ => false) && leqE l m
  | _, _ => false

def leqP : List (Nat × Nat × Lf) → List (Nat × Nat × Lf) → Bool
  | [], [] => true
  | (i, j, L) :: l, (i', j', L') :: m => Nat.beq i i' && Nat.beq j j' && feq (.lin L) (.lin L') && leqP l m
  | _, _ => false

/-- The pass over l takes s to a state that has all that s' has. -/
def stepP (t0 : Tt) (l : List Nd) (s s' : Ps) : Bool :=
  match pass t0 l s with
  | some r => Nat.beq r.i s'.i && subT s'.t r.t && leqE s'.ev r.ev && leqP s'.po r.po
  | none => false

def leqN : List Nd → List Nd → Bool
  | [], [] => true
  | a :: l, b :: m => Nat.beq a.o b.o && leqV a.a b.a && leqN l m
  | _, _ => false

def eqTr : Tr → Tr → Bool
  | .l, .l => true
  | .n v a b, .n w c d => (match v, w with
      | none, none => true
      | some x, some y => veqV x y
      | _, _ => false) && eqTr a c && eqTr b d
  | _, _ => false

/-- The run of 2^f instructions at most from s goes to s' without a branch. -/
def stepI (I : MLDSA.KS.H4.Sim.Img) (stop f : Nat) (s s' : S) : Bool :=
  match iter I stop f s with
  | .cont r | .done r => Nat.beq r.pc s'.pc && leqV r.st s'.st && eqTr r.m s'.m && veqV r.lo s'.lo && Nat.beq r.n s'.n && leqN r.ns s'.ns &&
      s'.br.isEmpty && r.br.isEmpty && s'.cs.isEmpty && r.cs.isEmpty
  | .fail => false

end Falcon4x
