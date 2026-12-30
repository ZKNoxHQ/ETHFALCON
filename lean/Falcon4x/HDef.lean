/- SPDX-License-Identifier: MIT
   The straight segments of the helpers of Falcon, with what each of them must leave (pythonref/keccak4x/falcon_helper.py).

   The words of the four states are at 1248, bit z of lane i of state k at bit 4 z + k of word i. A block of 136 bytes is
   written for the sampler: its byte x is the byte (135 - x) xor 1 of the squeezed state. -/
import Falcon4x.HSeg
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.H4

/-- The hint at 1 in the calldata; the states at 1248, the kept words of the hint at 0, the last block of the input at 416. -/
def LF : Lay := ⟨1, 0, 1248, 0, 416, 0, 0, 0⟩

/-- The places of a helper. -/
structure HP where
  setup : Nat
  buf : Nat
  emit : Nat
  emit1 : Nat
  emit2 : Nat
  cmp : Nat
  cmp1 : Nat
  pe : Nat
  /-- return of the first call of the permutation, and of the next ones. -/
  r1 : Nat
  r2 : Nat
  state3 : Nat
  squeeze : Nat
  sq0 : Nat
  sq1 : Nat
  sq2 : Nat

/-- The first pass enters: the last block of the input in state 0, the hint in the others. -/
def gA (i k z : Nat) : List Nat := if k = 0 then trB LF i z else hCd LF i k z

/-- The difference of state k with the hint k + 1. -/
def gD (i k z : Nat) : List Nat := if k = 3 then [] else hKept LF i (k + 1) z ++ sA LF i k z

/-- Bit q of the word at `off` of the block of state s. -/
def blW (s off q : Nat) : List Nat :=
  let y := Nat.xor (135 - (off + 31 - q / 8)) 1
  [sMemW (1248 + 32 * (y / 8)) (4 * (8 * (y % 8) + q % 8) + s)]

/-- The first word written: lane 16 of state s in its 8 high bytes, then what the next stores cover. -/
def blW0 (s q : Nat) : List Nat :=
  let w := q + 64 * Nat.xor s 2
  if w < 192 then [] else blW (Nat.xor ((w - 192) / 64) 2) 0 (192 + q % 64)

/-- The address of the block that state s writes in pass j. -/
def ptr (L j s : Nat) : Nat := 1912 + 544 * L - 136 * L * s - 136 * j

/-- The words in memory during pass j. -/
def knP (L j : Nat) : Kn := [(256, ptr L j 0), (288, ptr L j 1), (320, ptr L j 2), (352, ptr L j 3), (384, L - j)]

def outR (L j : Nat) (a b : Nat) : List (Nat × Nat) := (256, 416) :: (List.range 4).map fun s => (ptr L j s + a, ptr L j s + b)

/-- From the setup of the pointers to the copy of the input: the constants. -/
def sgK (P : HP) (K : List Nat) : Sg :=
  { pc := P.setup, st := [], br := [false], stop := P.buf, st' := K, hyp := [(.lt 728, false)], goals := [], ors := [], rng := [] }

def sgA (P : HP) (K : List Nat) : Sg :=
  { pc := P.buf + 22, st := K, br := [false], stop := P.pe, st' := P.r1 :: K, hyp := [(.lt 728, false)],
    goals := lanesG LF gA ++ keptG LF, ors := [], rng := [(0, 256), (1248, 2048)] }

def sgE0 (P : HP) (K : List Nat) (L j : Nat) : Sg :=
  { pc := P.emit + 1, st := K, br := [], stop := P.emit1, st' := K, hyp := [],
    goals := (List.range 4).map fun s => ⟨ptr L j s, blW0 s⟩, ors := [], rng := outR L j 0 32 }

def sgE1 (P : HP) (K : List Nat) (L j : Nat) : Sg :=
  { pc := P.emit1, st := K, br := [], stop := P.emit2, st' := K, hyp := [],
    goals := (List.range 16).map fun n => ⟨ptr L j (n / 4) + (104 - 32 * (n % 4)), blW (n / 4) (104 - 32 * (n % 4))⟩, ors := [], rng := outR L j 8 136 }

def sgC (P : HP) (K : List Nat) : Sg :=
  { pc := P.cmp, st := K, br := [], stop := P.cmp1, st' := K, hyp := [], goals := [],
    ors := [{ a := 1216, n := 25, e := fun i => wordE (gD i), ord := (List.range 25).reverse }], rng := [(1216, 1248)] }

/-! One more permutation: a state in clean lanes at 2048, then a block at 2848. -/

/-- Lane i of state 3 of the interleaved words at 1 in the calldata. -/
def sgS (P : HP) (K : List Nat) : Sg :=
  { pc := P.state3 + 1, st := [], br := [], stop := P.squeeze, st' := K, hyp := [],
    goals := (List.range 25).map fun i => ⟨2048 + 32 * i, fun p => if p < 64 then [sCdW (1 + 32 * i) (4 * p + 3)] else []⟩,
    ors := [], rng := [(2048, 2848)] }

/-- The same bytes from clean lanes: bit b of lane i is bit b of the word i. -/
def clW (off q : Nat) : List Nat :=
  let y := Nat.xor (135 - (off + 31 - q / 8)) 1
  [sMemW (2048 + 32 * (y / 8)) (8 * (y % 8) + q % 8)]

def sgQ0 (P : HP) : Sg :=
  { pc := P.sq0, st := [], br := [], stop := P.sq1, st' := [], hyp := [],
    goals := [⟨2848, fun q => if q < 192 then [] else clW 0 q⟩], ors := [], rng := [(2848, 2880)] }

def sgQ1 (P : HP) : Sg :=
  { pc := P.sq1, st := [], br := [], stop := P.sq2, st' := [], hyp := [],
    goals := (List.range 4).map fun n => ⟨2848 + (104 - 32 * (n % 4)), clW (104 - 32 * (n % 4))⟩, ors := [], rng := [(2048, 2848), (2856, 2984)] }

/-- The 25 clean lanes. -/
def clA : List Nat := (List.range 25).map fun i => 2048 + 32 * i

end Falcon4x
