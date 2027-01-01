/- SPDX-License-Identifier: MIT
   Keccak-256 of a code given byte by byte, one block of 136 bytes after the other. Written by tools/f512_khash.py. -/
import MLDSA.KS.Host.Keccak
set_option autoImplicit false
set_option maxRecDepth 10000

namespace Falcon512.KH
open MLDSA.KS

/-- The last block of Keccak-256: the bytes, 0x01, zeros, and 0x80 in the last byte. -/
def pad01 (B : List Nat) : List Nat :=
  (List.range 136).map fun j => (if j < B.length then B.getD j 0 else if j = B.length then 0x01 else 0) ^^^ (if j = 135 then 0x80 else 0)

def absorbK : Nat → List Nat → List Nat → List Nat
  | 0, S, I => Host.keccakL (Host.xorBlockL S (pad01 I))
  | n + 1, S, I => absorbK n (Host.keccakL (Host.xorBlockL S (I.take 136))) (I.drop 136)

/-- Keccak-256 of a list of bytes, as a big-endian number. -/
def keccak256 (I : List Nat) : Nat :=
  let S := absorbK (I.length / 136) (List.replicate 25 0) I
  (List.range 32).foldl (fun a j => a * 256 + S.getD (j / 8) 0 / 256 ^ (j % 8) % 256) 0

/-- The code f of l bytes from the byte 136 k. -/
def fromB (f : Nat → Nat) (l k : Nat) : List Nat := (List.range' (136 * k) (l - 136 * k)).map f

theorem fromB_split (f : Nat → Nat) (l k : Nat) (h : 136 * (k + 1) ≤ l) : fromB f l k = (List.range' (136 * k) 136).map f ++ fromB f l (k + 1) := by
  unfold fromB
  rw [← List.map_append, show 136 * (k + 1) = 136 * k + 136 by omega, List.range'_append_1, show 136 + (l - (136 * k + 136)) = l - 136 * k by omega]

theorem blk_len (f : Nat → Nat) (k : Nat) : ((List.range' (136 * k) 136).map f).length = 136 := by rw [List.length_map, List.length_range']

theorem step {f : Nat → Nat} {l n k : Nat} {S S' : List Nat} (h : 136 * (k + 1) ≤ l) (e : Host.keccakL (Host.xorBlockL S ((List.range' (136 * k) 136).map f)) = S') :
    absorbK (n + 1) S (fromB f l k) = absorbK n S' (fromB f l (k + 1)) := by
  rw [absorbK, fromB_split f l k h, List.take_left' (blk_len f k), List.drop_left' (blk_len f k), e]

end Falcon512.KH
