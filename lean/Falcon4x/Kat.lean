/- SPDX-License-Identifier: MIT
   The specification run on the known answer tests of NIST (test/falcon4x_vectors.json, made from the two .rsp files).
   lake env lean --run Falcon4x/Kat.lean ../test/falcon4x_vectors.json [step] [first]

   For each vector: the residues of h (the public key of the .rsp file), encoded as the verifiers read them, give h back; the
   600 bytes are `hintF`; the fields are in range; `Spec.norm2` is under the bound; with another salt it is not. -/
import Falcon4x.Acc
import Falcon4x.Shake
import Lean.Data.Json
set_option autoImplicit false

namespace Falcon4x.Kat
open MLDSA MLDSA.KS MLDSA.KS.H4

def permL : Nat → List Nat → List Nat
  | 0, S => S
  | n + 1, S => Host.keccakL (permL n S)

theorem permL_eq (S : H4.State) : ∀ n i, i < 25 → (permL n ((List.range 25).map S)).getD i 0 = pw n S i
  | 0, i, h => Host.getD_range_map 25 _ i h
  | n + 1, i, _ => by
    show (Host.keccakL (permL n ((List.range 25).map S))).getD i 0 = (Host.keccakL ((List.range 25).map (pw n S))).getD i 0
    unfold Host.keccakL
    have : ((Array.range 25).map fun i => UInt64.ofNat ((permL n ((List.range 25).map S)).getD i 0)) = (Array.range 25).map fun i => UInt64.ofNat (((List.range 25).map (pw n S)).getD i 0) := by
      apply Array.map_congr_left; intro i hi
      have hi : i < 25 := by simpa using hi
      rw [permL_eq S n i hi, Host.getD_range_map 25 _ i hi]
    rw [this]

/-- The state after the full blocks, then the last one, before its permutation. For less than 136 bytes: `blkS (padBlock T)`. -/
def lastS : Nat → List Nat → List Nat → List Nat
  | 0, S, T => Host.xorBlockL S (Host.padBlock T)
  | n + 1, S, T => lastS n (Host.keccakL (Host.xorBlockL S (T.take 136))) (T.drop 136)

/-- The hint, on arrays; `hintF` when T has less than 136 bytes. -/
def hintA (L : Nat) (T : List Nat) : List Nat :=
  let S := lastS (T.length / 136) (List.replicate 25 0) T
  let a := (Array.range 4).map fun k => (permL (L * k) S).toArray
  H4.encHint fun k i => (a.getD k #[]).getD i 0

def hexD (c : Char) : Nat := if c.isDigit then c.toNat - 48 else (c.toLower.toNat - 87)
def hex (s : String) : List Nat :=
  let rec go : List Char → List Nat | a :: b :: l => (16 * hexD a + hexD b) :: go l | _ => []
  go (if s.startsWith "0x" then (s.toList.drop 2) else s.toList)

/-- The public key of NIST: a byte 0, then n numbers of 14 bits, the high bits first. -/
def pkH (n : Nat) (b : Array Nat) : Array Int := (Array.range n).map fun i =>
  let p := 14 * i
  let w := (List.range 4).foldl (fun a j => a * 256 + b.getD (1 + p / 8 + j) 0) 0
  ((w / 2 ^ (32 - 14 - p % 8) % 2 ^ 14 : Nat) : Int)

/-- The answer of the specification on (h, salt || msg, s2). -/
def accepts (n b : Nat) (T : List Nat) (h s2 : Array Int) : Bool :=
  let s := (xofL b T).toArray
  let c := (Spec.kept (fun x => s.getD x 0) (68 * (b + 1))).toArray
  decide (n ≤ c.size) && decide (Spec.norm2 n (fun i => ((c.getD i 0 : Nat) : Int)) (fun i => h.getD i 0) (fun i => s2.getD i 0) ≤ Spec.bound n)

def one (n M L W o g : Nat) (zs : List Nat) (pk msg sig : List Nat) : List Bool :=
  let h := pkH n pk.toArray
  let sa := sig.toArray
  let cd : Nat → UInt8 := fun x => UInt8.ofNat (sa.getD x 0)
  let salt := sig.take 40
  let T := salt ++ msg
  -- the key, written then read as in the calldata
  let kn := (Array.range n).map (kNat M zs fun i => h.getD i 0)
  let kb := ((List.range (32 * (7 * W))).map (dByte (wD fun i => kn.getD i 0))).toArray
  let kr := (Array.range n).map (kF (fun x => UInt8.ofNat (kb.getD x 0)) 0)
  let hr := (Array.range n).map (keyPoly M g zs fun w v => (kr.getD (kix w v) 0 : Nat))
  let s2 := (Array.range n).map (Falcon4x.s2 cd 0)
  [ decide (sig.length = o + 600),
    (List.range n).all fun i => decide ((hr.getD i 0 - h.getD i 0) % 12289 = 0),
    (List.range n).all fun i => decide (sF cd 0 i ≠ 0),
    decide (((sig.drop o).take 600) = hintA L T),
    accepts n (n / 32) T h s2,
    !accepts n (n / 32) (T.map fun x => Nat.xor x 1) h s2 ]

end Falcon4x.Kat

open Falcon4x Falcon4x.Kat in
def main (args : List String) : IO UInt32 := do
  let .ok j := Lean.Json.parse (← IO.FS.readFile args.head!) | throw (.userError "json")
  let mut bad := 0
  let step := (args.getD 1 "1").toNat!
  for (key, n, M, L, W, o, g, zs) in [("kat512", 512, 64, 2, 4, 808, 192, zeta512), ("kat1024", 1024, 128, 4, 8, 1576, 96, zeta1024)] do
    let .ok a := j.getObjVal? key >>= Lean.Json.getArr? | throw (.userError key)
    let mut n_ok := 0
    for i in [0:(a.size - 1) / step + 1] do
      let i := i * step + (args.getD 2 "0").toNat!
      if i ≥ a.size then continue
      let f := fun (k : String) => match a[i]!.getObjValAs? String k with | .ok s => hex s | .error _ => []
      let r := one n M L W o g zs (f "pk") (f "msg") (f "sig")
      if r.all id then n_ok := n_ok + 1 else bad := bad + 1; IO.println s!"{key} {i}: {r}"
    IO.println s!"{key}: {n_ok} vectors accepted by the specification"
  return if bad = 0 then 0 else 1
