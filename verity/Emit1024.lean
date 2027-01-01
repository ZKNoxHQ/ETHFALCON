-- SPDX-License-Identifier: MIT
-- Copyright (C) 2026 - ZKNOX
import Asm

/-! The two arithmetic kernels of the Falcon-1024 Verity verifier.

    Layout: eight 32-bit lanes per word, coefficient 8w + j in lane j of word w,
    psi_rev tables of ZKNOX_NTT_falcon1024.sol. A product by a constant w is the
    word multiplied by C(w) = ceil(2^32 w / q): each lane then holds the phase
    2^32 (x w mod q) / q plus an error, sums of products are sums of words, and
    a recovery (`recPre`, `recPost`) turns the lanes back into residues: top 18
    bits times q, top 14 bits of that product, through one MULMOD by 2^256 - 1.
    `checkRec` bounds the error of every recovery for the worst inputs, carries
    between lanes included, before the instruction is emitted.

    forward kernel   s2 (64 compact words) -> range flag, squared norm, the 128
                     words after six layers (two radix-8 passes)
    inverse kernel   those words, the key, the hashed point -> key range flag,
                     squared norm of hashed - s1 (layer seven and the products
                     in X^8 - zeta, two radix-8 passes, last layer with the norm) -/
namespace Falcon1024
open Asm

def Q : Nat := 12289
def HALF : Nat := 6144
def NN : Nat := 1024
def ALL : Nat := 2^256 - 1
def L8 : Nat := ALL / (2^32 - 1)
def F16 : Nat := ALL / (2^16 - 1)
def MHI : Nat := 0xFFFFC000 * L8
def M14 : Nat := 0x3FFF * L8
def M16 : Nat := 0xFFFF * L8
def SCALE : Nat := Q <<< 224
def Q8 : Nat := Q * L8
def GUARD : Nat := (2^15 - Q) * F16
def BIT15 : Nat := 0x8000 * F16
def H16 : Nat := HALF * F16
def COMP : Nat := 2 * HALF * F16
def X64 : Nat := (2^64 - 1) * (1 + 2^128)
def X32 : Nat := (2^32 - 1) * (ALL / (2^64 - 1))
def LOW128 : Nat := 2^128 - 1
/-- Bias of the forward groups, where phases are also subtracted. -/
def BIAS_F : Nat := 185088
/-- Bias of every other recovery (sums only). -/
def BIAS_I : Nat := 65536

def powMod (b e m : Nat) : Nat := Id.run do
  let mut r := 1
  let mut x := b % m
  let mut k := e
  for _ in [0:64] do
    if k % 2 == 1 then r := r * x % m
    x := x * x % m
    k := k / 2
  return r

def brv (bits i : Nat) : Nat :=
  (List.range bits).foldl (fun acc b => acc * 2 + (i >>> b) % 2) 0

/-- psi_rev[i] = 7^brv10(i) mod q and its inverses. -/
structure Tables where
  fw : Array Nat
  inv : Array Nat

def tables : Tables :=
  let fw := (Array.range NN).map fun i => powMod 7 (brv 10 i) Q
  ⟨fw, fw.map fun x => powMod x (Q - 2) Q⟩

/-- 1/128: the product in X^8 - zeta leaves seven inverse layers to scale. -/
def NAINV : Nat := powMod 128 (Q - 2) Q
def C216 : Nat := 2^16 % Q
def neg (w : Nat) : Nat := (Q - w % Q) % Q

/-- C(w) = ceil(2^32 w / q). -/
def Cc (w : Nat) : Nat := ((w % Q) * 2^32 + Q - 1) / Q
/-- q C(w) - 2^32 w, in [0, q). -/
def theta (w : Nat) : Nat := Cc w * Q - (w % Q) * 2^32

structure Term where
  pos : Bool
  xmax : Nat
  w : Nat

/-- Range of q * lane - 2^32 * residue at a recovery: errors of the constants,
    carries from the lane below (floor of the lower lane sum over 2^32), bias. -/
def interval (terms : List Term) (bias : Nat) : Int × Int := Id.run do
  let up : Nat := (terms.filter (·.pos)).foldl (fun a t => a + t.xmax * Cc t.w) 0
  let down : Nat := (terms.filter (!·.pos)).foldl (fun a t => a + t.xmax * Cc t.w) 0
  let amax : Int := up + bias
  let amin : Int := (bias : Int) - down
  let mut cmax : Int := 0
  let mut cmin : Int := 0
  let mut cM : Int := 0
  let mut cm : Int := 0
  for _ in [0:8] do
    cmax := Int.fdiv (amax + cmax) (2^32)
    cmin := Int.fdiv (amin + cmin) (2^32)
    cM := max cM cmax
    cm := min cm cmin
  let eup : Nat := (terms.filter (·.pos)).foldl (fun a t => a + t.xmax * theta t.w) 0
  let edown : Nat := (terms.filter (!·.pos)).foldl (fun a t => a + t.xmax * theta t.w) 0
  return ((cm + bias) * Q - edown, (cM + bias) * Q + eup)

def WINDOW_LO : Int := (2^14 - 1) * Q
def WINDOW_HI : Int := 2^32

def checkRec (tag : String) (terms : List Term) (bias : Nat) : Gen Unit := do
  let (lo, hi) := interval terms bias
  require (WINDOW_LO ≤ lo && hi < WINDOW_HI) s!"recovery {tag} leaves its window: [{lo}, {hi}]"
  noteBound tag lo hi

/-! Elementary sequences. -/

def mload (addr : Nat) : Gen Unit := do push addr; op "mload"
def mstore (addr : Nat) : Gen Unit := do push addr; op "mstore"
def cload (off : Nat) : Gen Unit := do push off; op "calldataload"

def mulC (w : Nat) : Gen Unit := do
  require (Cc w != 0) "zero constant"
  push (Cc w); op "mul"

/-- [ALL, X] -> [residues]: the divisor was stacked before X was formed. -/
def recPre : Gen Unit := do
  fetch "MHI"; op "and"; fetch "SCALE"; op "mulmod"; fetch "M14"; op "and"

/-- [X] -> [residues]. -/
def recPost : Gen Unit := do
  fetch "MHI"; op "and"; fetch "ALL"; swap 1; fetch "SCALE"; op "mulmod"; fetch "M14"; op "and"

/-- [a, b] -> [a + b, a - b]. -/
def pairSD : Gen Unit := do dup 2; dup 2; op "add"; swap 2; op "sub"

/-- Where a group reads its eight words and writes them back. -/
structure Port where
  ld : Nat → Gen Unit
  st : Nat → Gen Unit

def fixedPort (addr : Nat → Nat) : Port :=
  { ld := fun k => mload (addr k), st := fun k => mstore (addr k) }

/-- Words at `reg + off k`, for the passes written as loops. -/
def indexedPort (reg : String) (off : Nat → Nat) : Port :=
  let at_ := fun (k : Nat) => do
    fetch reg
    if off k != 0 then do push (off k); op "add"
  { ld := fun k => do at_ k; op "mload", st := fun k => do at_ k; op "mstore" }

/-! Forward radix-8 group: three Cooley-Tukey layers on eight canonical words.
    The 22 products apply to the inputs, the sums are sums of phases, and each
    of the eight outputs is recovered once. -/

structure TwF where
  al : Nat
  b0 : Nat
  b1 : Nat
  g : Array Nat

/-- Output o of a forward group as a combination of its eight inputs, for the
    roots (al; b0, b1; g0..g3) of the three layers: (input, added, root). The
    outputs 2k and 2k + 1 share their even part and differ by the sign of the
    odd part. -/
def fwTerms (t : TwF) : Array (List (Nat × Bool × Nat)) := Id.run do
  let al := t.al % Q
  let flip := fun (l : List (Nat × Bool × Nat)) => l.map fun (i, s, w) => (i, !s, w)
  let mut out := #[]
  for k in [0:4] do
    let b := (if k < 2 then t.b0 else t.b1) % Q
    let g := t.g[k]! % Q
    -- signs of alpha and of beta on branch k
    let sa := if k < 2 then 1 else Q - 1
    let sb := if k % 2 == 0 then 1 else Q - 1
    let even := [(0, true, 1), (4, k < 2, al), (2, k % 2 == 0, b), (6, k % 2 == 0, sa * al % Q * b % Q)]
    let odd := [(1, true, g), (5, true, sa * g % Q * al % Q), (3, true, sb * g % Q * b % Q),
                (7, true, sa * sb % Q * g % Q * b % Q * al % Q)]
    out := (out.push (even ++ odd)).push (even ++ flip odd)
  return out

def fwGroup (port : Port) (t : TwF) : Gen Unit := do
  let terms := fwTerms t
  -- root of input i in output o
  let root := fun (o i : Nat) => ((terms[o]!.find? (·.1 == i)).map (·.2.2)).getD 0
  let bound := fun (o : Nat) => terms[o]!.map fun (_, s, w) => (⟨s, Q - 1, w⟩ : Term)
  for k in [1, 3, 5, 7] do
    port.ld k; bind s!"x{k}"
  port.ld 2; mulC (root 0 2); port.ld 6; mulC (root 0 6); op "add"     -- G0
  port.ld 2; mulC (root 4 2); port.ld 6; mulC (root 4 6); op "add"     -- G1
  port.ld 0; mulC (root 0 0); fetch "BIAS"; op "add"; port.ld 4; mulC (root 0 4); pairSD
  swap 3                                  -- Em, G1, Ep, G0
  -- one pair of outputs from its even part: [V] -> []
  let outPair := fun (k : Nat) (last : Bool) => do
    for i in (if last then [1, 7, 5, 3] else [1, 5, 3, 7]) do
      if last then take s!"x{i}" else fetch s!"x{i}"
      mulC (root (2 * k) i)
      if i != 1 then op "add"
    checkRec "forward" (bound (2 * k)) BIAS_F
    fetch "ALL"; dup 3; dup 3; op "add"; recPre; port.st (2 * k)
    checkRec "forward" (bound (2 * k + 1)) BIAS_F
    swap 1; op "sub"; recPost; port.st (2 * k + 1)
  pairSD                                  -- Em, G1, Ep + G0, Ep - G0
  outPair 1 false
  outPair 0 false
  pairSD                                  -- Em + G1, Em - G1
  outPair 3 false
  outPair 2 true

/-! Inverse radix-8 group: three Gentleman-Sande layers. The sums and
    differences of the first two layers are integers (below 2q, 4q, 10q), the
    22 products apply to them. -/

structure TwI where
  g : Array Nat
  b0 : Nat
  b1 : Nat
  al : Nat

/-- Operands of an inverse group, sums and differences of its inputs kept
    positive by multiples of q: 0..3 the differences D_k = x_2k + q - x_2k+1,
    4 and 5 the half differences SD_h = S_2h + 2q - S_2h+1 (S_k = x_2k + x_2k+1),
    6 the difference T- = SS_0 + 4q - SS_1 and 7 the sum T+ = SS_0 + SS_1 of the
    halves (SS_h = S_2h + S_2h+1 + q). Bounds of their lanes for inputs below q. -/
def invOperandMax : Array Nat :=
  #[2 * Q - 1, 2 * Q - 1, 2 * Q - 1, 2 * Q - 1, 4 * Q - 2, 4 * Q - 2, 8 * Q - 4, 10 * Q - 8]

/-- Output o of an inverse group as a sum of operand times root, for the
    inverse roots (g0..g3; b0, b1; al) of the three layers. -/
def invTerms (t : TwI) : Array (List (Nat × Nat)) :=
  let g := fun (k : Nat) => t.g[k]! % Q
  let m := fun (a b : Nat) => a * b % Q
  let al := t.al % Q
  let b0 := t.b0 % Q
  let b1 := t.b1 % Q
  #[[(7, 1)],
    [(0, g 0), (1, g 1), (2, g 2), (3, g 3)],
    [(4, b0), (5, b1)],
    [(0, m (g 0) b0), (1, neg (m (g 1) b0)), (2, m (g 2) b1), (3, neg (m (g 3) b1))],
    [(6, al)],
    [(0, m (g 0) al), (1, m (g 1) al), (2, neg (m (g 2) al)), (3, neg (m (g 3) al))],
    [(4, m b0 al), (5, neg (m b1 al))],
    [(0, m (m (g 0) b0) al), (1, neg (m (m (g 1) b0) al)), (2, neg (m (m (g 2) b1) al)),
     (3, m (m (g 3) b1) al)]]

def invGroup (port : Port) (t : TwI) : Gen Unit := do
  let terms := invTerms t
  let root := fun (o k : Nat) => ((terms[o]!.find? (·.1 == k)).map (·.2)).getD 0
  let bound := fun (o : Nat) => terms[o]!.map fun (k, w) => (⟨true, invOperandMax[k]!, w⟩ : Term)
  -- four inputs a, b, c, d -> a + q - b, c + q - d, a + b + c + d + q, a + b + 2q - c - d
  let half := fun (k : Nat) => do
    port.ld (4 * k); fetch "Q8"; op "add"; port.ld (4 * k + 1)
    dup 1; dup 3; op "sub"; swap 2; op "add"                       -- D, S + q
    port.ld (4 * k + 2); port.ld (4 * k + 3)
    dup 2; dup 2; op "add"; swap 2; fetch "Q8"; op "add"; op "sub" -- D, S + q, S', D'
    swap 2                                                         -- D, D', S', S + q
    dup 2; dup 2; op "add"; swap 2; swap 1; fetch "Q8"; op "add"; op "sub"
  half 0
  bindAll ["SD0", "SS0", "D1", "D0"]
  half 1
  bindAll ["SD1", "SS1", "D3", "D2"]
  swap 2                                  -- D0, D1, SS0, SD0, D2, SD1, SS1, D3
  swap 5                                  -- D0, D1, D3, SD0, D2, SD1, SS1, SS0
  unname "SS0"; unname "SS1"
  dup 2; dup 2; op "add"; swap 2; swap 1
  fetch "Q8"; push 2; op "shl"; op "add"; op "sub"   -- T+, T-
  checkRec "inverse" (bound 4) BIAS_I
  mulC (root 4 6); fetch "BIAS"; op "add"; recPost; port.st 4
  checkRec "inverse" (bound 0) BIAS_I
  mulC (root 0 7); fetch "BIAS"; op "add"; recPost; port.st 0
  swap 1                                  -- D0, D1, D3, SD0, SD1, D2
  swap 2                                  -- D0, D1, D3, D2, SD1, SD0
  unname "SD0"; unname "SD1"
  checkRec "inverse" (bound 2) BIAS_I
  fetch "ALL"; dup 2; mulC (root 2 4); dup 4; mulC (root 2 5); op "add"
  fetch "BIAS"; op "add"; recPre; port.st 2
  checkRec "inverse" (bound 6) BIAS_I
  mulC (root 6 4); swap 1; mulC (root 6 5); op "add"
  fetch "BIAS"; op "add"; recPost; port.st 6
  -- D0, D1, D3, D2: the four combinations of the differences
  for o in [1, 5, 3] do
    checkRec "inverse" (bound o) BIAS_I
    fetch "ALL"
    for k in [0, 1, 2, 3] do
      fetch s!"D{k}"; mulC (root o k)
      if k != 0 then op "add"
    fetch "BIAS"; op "add"; recPre; port.st o
  checkRec "inverse" (bound 7) BIAS_I
  for k in [2, 3, 1, 0] do
    take s!"D{k}"; mulC (root 7 k)
    if k != 2 then op "add"
  fetch "BIAS"; op "add"; recPost; port.st 7

/-! Squared norm on 16-bit fields: for sixteen values y in [0, q), the sum of
    y (2H - y), H = (q - 1) / 2. The complement word is reflected lane by lane
    so that lane 7 of each product is a scalar product. -/

/-- [u] -> [u with its eight 32-bit lanes in reverse order]. `x64`, `x32` and
    `p128` push the two masks and 2^128. -/
def reflectLanes (x64 x32 p128 : Gen Unit) : Gen Unit := do
  fetch "ALL"; swap 1; p128; op "mulmod"
  dup 1; dup 1; push 64; op "shr"; op "xor"; x64; op "and"; push (2^64 + 1); op "mul"; op "xor"
  dup 1; dup 1; push 32; op "shr"; op "xor"; x32; op "and"; push (2^32 + 1); op "mul"; op "xor"

/-- [ye, yo, ur] -> [sum]: ye, yo two lane words, ur the reflected complement of ye | yo << 16. -/
def dotLanes (m16 : Gen Unit) : Gen Unit := do
  swap 1                                  -- ye, ur, yo
  dup 2; push 16; op "shr"; m16; op "and"; op "mul"
  swap 2                                  -- po, ur, ye
  swap 1; m16; op "and"; op "mul"
  op "add"; push 224; op "shr"

/-! Subring product: [W, K] -> [W K mod (X^8 - zeta)], W below 2q, K below q,
    canonical result. The 512-bit product is MUL (lanes 0..7) and MULMOD by
    2^256 - 1 (lanes 0..7 plus lanes 8..14); each half is split in 16-bit
    pieces, which are small enough to enter a phase sum. -/
def product (zeta : Nat) : Gen Unit := do
  let lmax := 8 * (2 * Q - 1) * (Q - 1)
  let hmax := 7 * (2 * Q - 1) * (Q - 1)
  checkRec "product" [⟨true, 0xFFFF, 1⟩, ⟨true, lmax / 2^16, C216⟩,
                      ⟨true, 0xFFFF, zeta % Q⟩, ⟨true, hmax / 2^16, zeta * C216 % Q⟩] BIAS_I
  dup 2; dup 2; op "mul"                  -- W, K, lo
  swap 2; fetch "ALL"; swap 2; op "mulmod" -- lo, lo + hi
  dup 2; swap 1; op "sub"                 -- lo, hi
  dup 1; fetch "M16"; op "and"; mulC zeta
  swap 1; push 16; op "shr"; fetch "M16"; op "and"; mulC (zeta * C216); op "add"
  swap 1                                  -- hi part, lo
  dup 1; fetch "M16"; op "and"; mulC 1
  swap 1; push 16; op "shr"; fetch "M16"; op "and"; mulC C216; op "add"; op "add"
  fetch "BIAS"; op "add"; recPost

/-- Push constants and name them; `dropFrame` removes them in reverse order. -/
def frame (consts : List (String × Nat)) : Gen Unit := do
  for (name, value) in consts do
    push value; bind name

def dropFrame (names : List String) : Gen Unit := do
  for name in names.reverse do
    release name; op "pop"

/-! Forward kernel. Calldata: s2, 64 compact words. Returns 4,160 bytes: the
    128 lane words after six layers, then the range flag (nonzero iff a field
    of s2 is not below q) and the squared norm of s2. -/
def FWD_OUT : Nat := 4096

def spreadSets : List (List Nat) := [[0, 2, 5, 7], [1, 3, 4, 6]]
def setMask (fields : List Nat) (width : Nat) : Nat :=
  fields.foldl (fun a j => a + 0xFFFF * 2^(width * j)) 0
def setShift (fields : List Nat) : Nat := fields.foldl (fun a j => a + 2^(16 * j)) 0

/-- [x] -> [lanes]: eight fields below 2^14 in the low half, spread by two
    products. A field of a set lands at twice its slot, no other product of
    the set lands there and at most four fields share a slot. -/
def spread14 : Gen Unit := do
  dup 1; fetch "PRE1"; op "and"; fetch "K1"; op "mul"; fetch "POST1"; op "and"
  swap 1; fetch "PRE2"; op "and"; fetch "K2"; op "mul"; fetch "POST2"; op "and"; op "or"

def kernelForward (tb : Tables) : Gen Unit := do
  let fw := tb.fw
  -- range flags: a field is not below q iff bit 15 of x | (x + 2^15 - q) is set
  frame [("GUARD", GUARD)]
  push 0
  for c in [0:64] do
    cload (32 * c); dup 1; fetch "GUARD"; op "add"; op "or"; op "or"
  push BIT15; op "and"; mstore FWD_OUT
  dropFrame ["GUARD"]
  mark "range of s2"
  -- squared norm: y = (x + H) mod q on the sixteen fields, then the scalar products
  let nf := [("GUARD", GUARD), ("H16", H16), ("BIT15", BIT15), ("COMP", COMP), ("X64", X64),
             ("X32", X32), ("M16", M16), ("ALL", ALL), ("P128", 2^128)]
  frame nf
  push (NN * HALF * HALF)
  for c in [0:64] do
    cload (32 * c); fetch "H16"; op "add"
    dup 1; fetch "GUARD"; op "add"; fetch "BIT15"; op "and"; push 15; op "shr"; push Q; op "mul"
    swap 1; op "sub"                      -- y
    dup 1; fetch "M16"; op "and"; swap 1  -- ye, y
    dup 1; push 16; op "shr"; fetch "M16"; op "and"; swap 1 -- ye, yo, y
    fetch "COMP"; op "sub"
    reflectLanes (fetch "X64") (fetch "X32") (fetch "P128")
    dotLanes (fetch "M16")
    swap 1; op "sub"
  mstore (FWD_OUT + 32)
  dropFrame (nf.map (·.1))
  mark "norm of s2"
  -- lane words
  let sets := spreadSets
  let sf := [("PRE1", setMask sets[0]! 16), ("K1", setShift sets[0]!), ("POST1", setMask sets[0]! 32),
             ("PRE2", setMask sets[1]! 16), ("K2", setShift sets[1]!), ("POST2", setMask sets[1]! 32)]
  frame sf
  for c in [0:64] do
    cload (32 * c); dup 1
    spread14; mstore (64 * c)
    push 128; op "shr"; spread14; mstore (64 * c + 32)
  dropFrame (sf.map (·.1))
  mark "spread to lanes"
  -- six layers
  let gf := [("M14", M14), ("ALL", ALL), ("SCALE", SCALE), ("MHI", MHI), ("BIAS", BIAS_F * L8)]
  frame gf
  for g in [0:16] do
    fwGroup (fixedPort fun k => 32 * (g + 16 * k))
      ⟨fw[1]!, fw[2]!, fw[3]!, #[fw[4]!, fw[5]!, fw[6]!, fw[7]!]⟩
  for gg in [0:8] do
    for r in [0:2] do
      fwGroup (fixedPort fun k => 32 * (16 * gg + r + 2 * k))
        ⟨fw[8 + gg]!, fw[16 + 2 * gg]!, fw[17 + 2 * gg]!,
         #[fw[32 + 4 * gg]!, fw[33 + 4 * gg]!, fw[34 + 4 * gg]!, fw[35 + 4 * gg]!]⟩
  mark "two radix-8 passes"
  push (FWD_OUT + 64); push 0; op "return"

/-! Inverse kernel. Calldata: the 128 words of the forward kernel, the key
    (64 words, subring form), the hashed point (64 compact words in the
    backward order of the hash-to-point kernel: word c at 2016 - 32c).
    Returns the key range flag and the squared norm of hashed - s1. -/
def INV_KEY : Nat := 4096
def INV_HASH : Nat := 6144
def INV_OUT : Nat := 4096

/-- [x] -> [lanes]: eight full 16-bit fields in the low half, three moves. -/
def spread16 : Gen Unit := do
  dup 1; push ((2^64 - 1) * 2^64); op "and"; push (2^64 - 1); op "mul"; op "add"
  dup 1; push ((2^32 - 1) * 2^32 * (1 + 2^128)); op "and"; push (2^32 - 1); op "mul"; op "add"
  dup 1; push (0xFFFF * 2^16 * (ALL / (2^64 - 1))); op "and"; push (2^16 - 1); op "mul"; op "add"

def kernelInverse (tb : Tables) : Gen Unit := do
  let fw := tb.fw
  let inv := tb.inv
  frame [("GUARD", GUARD)]
  push 0
  for u in [0:64] do
    cload (INV_KEY + 32 * u); dup 1; fetch "GUARD"; op "add"; op "or"; op "or"
  push BIT15; op "and"; mstore INV_OUT
  dropFrame ["GUARD"]
  mark "range of the key"
  let gf := [("M14", M14), ("ALL", ALL), ("SCALE", SCALE), ("MHI", MHI), ("BIAS", BIAS_I * L8),
             ("Q8", Q8), ("M16", M16)]
  frame gf
  -- layer seven and the products
  for u in [0:64] do
    let z := fw[64 + u]!
    cload (64 * u)
    checkRec "layer7" [⟨true, Q - 1, z⟩] BIAS_I
    fetch "ALL"; cload (64 * u + 32); mulC z; fetch "BIAS"; op "add"; recPre
    dup 2; dup 2; op "add"; swap 2; fetch "Q8"; op "add"; op "sub" -- a + t, a + q - t
    cload (INV_KEY + 32 * u)
    swap 1                                -- r+, key, r-
    dup 2; push 16; op "shr"; fetch "M16"; op "and"
    product (neg z); mstore (64 * u + 32)
    fetch "M16"; op "and"
    product z; mstore (64 * u)
  mark "layer seven and products"
  -- layers t = 8, 16, 32 in words of eight
  for gg in [0:16] do
    invGroup (fixedPort fun k => 32 * (8 * gg + k))
      ⟨#[inv[64 + 4 * gg]!, inv[65 + 4 * gg]!, inv[66 + 4 * gg]!, inv[67 + 4 * gg]!],
       inv[32 + 2 * gg]!, inv[33 + 2 * gg]!, inv[16 + gg]!⟩
  mark "pass t = 8..32"
  -- layers t = 64, 128, 256: two loops of eight groups
  for hh in [0:2] do
    push (2048 * hh); bind "p"
    label s!"D{hh}"
    invGroup (indexedPort "p" fun k => 256 * k)
      ⟨#[inv[8 + 4 * hh]!, inv[9 + 4 * hh]!, inv[10 + 4 * hh]!, inv[11 + 4 * hh]!],
       inv[4 + 2 * hh]!, inv[5 + 2 * hh]!, inv[2 + hh]!⟩
    release "p"; push 32; op "add"; bind "p"
    fetch "p"; push (2048 * hh + 256); op "gt"; pushLabel s!"D{hh}"; op "jumpi"
    release "p"; op "pop"
  mark "passes t = 64..256 (two of 16 groups)"
  -- last layer, scaling by 128^-1 and norm: y = (c - s1 + H) mod q
  let kap := neg NAINV
  let kap1 := neg (NAINV * inv[1]!)
  let biasH := (BIAS_I + HALF * Cc 1) * L8
  push 0; bind "pm"
  push 0
  label "FIN"
  fetch "pm"; push 1; op "shr"; push (INV_HASH + 2016); op "sub"; bind "pc"
  swap 1                                  -- pm, pc, acc
  for h in [0:2] do
    fetch "pm"
    if h == 1 then do push 32; op "add"
    op "mload"
    fetch "pm"; push (2048 + 32 * h); op "add"; op "mload"
    dup 2; dup 2; op "add"; swap 2; fetch "Q8"; op "add"; op "sub" -- a + b, a + q - b
    swap 1
    for (j, k) in [(0, kap), (1, kap1)] do
      checkRec "final" [⟨true, 0xFFFF, 1⟩, ⟨true, 2 * Q - 1, k⟩, ⟨true, HALF, 1⟩] BIAS_I
      mulC k
      if j == 0 then fetch "pc" else do push 1024; fetch "pc"; op "sub"
      op "calldataload"
      if h == 0 then do push LOW128; op "and" else do push 128; op "shr"
      spread16; mulC 1; op "add"; push biasH; op "add"; recPost
      if j == 0 then swap 1
    -- y0, y1
    dup 1; push 16; op "shl"; dup 3; op "or"; push COMP; op "sub"
    reflectLanes (push X64) (push X32) (push (2^128))
    dotLanes (fetch "M16")
    op "add"
  swap 1; release "pc"; op "pop"
  swap 1; release "pm"; push 64; op "add"; bind "pm"; swap 1
  fetch "pm"; push 2048; op "gt"; pushLabel "FIN"; op "jumpi"
  push (NN * HALF * HALF); op "sub"; mstore (INV_OUT + 32)
  mark "last layer and norm (one of 32 iterations)"
  push 64; push INV_OUT; op "return"

/-! Output. -/

/-- The bytes of a kernel and the state of its emission. -/
def render (name : String) (prog : Gen Unit) : IO (List Nat × State) := do
  match prog.run {} with
  | .error e => throw (IO.userError s!"{name}: {e}")
  | .ok (_, st) =>
    match assemble st.code with
    | .error e => throw (IO.userError s!"{name}: {e}")
    | .ok bytes => return (bytes, st)

def summary (st : State) : List String := Id.run do
  let mut tags : List (String × Int × Int × Nat) := []
  for (tag, lo, hi) in st.bounds do
    match tags.find? (·.1 == tag) with
    | some (_, a, b, n) => tags := (tag, min a lo, max b hi, n + 1) :: tags.filter (·.1 != tag)
    | none => tags := (tag, lo, hi, 1) :: tags
  let mut out := tags.reverse.map fun (tag, lo, hi, n) =>
    s!"{tag}: {n} recoveries, error * q in [{lo}, {hi}], window [{WINDOW_LO}, {WINDOW_HI})"
  let mut last := (0, 0)
  for (name, gas, size) in st.marks do
    out := out ++ [s!"{name}: {gas - last.1} gas, {size - last.2} bytes"]
    last := (gas, size)
  return out

end Falcon1024
