/- SPDX-License-Identifier: MIT
   The specification run on the known answer tests of NIST (test/falcon1024_vectors.json, made from falcon1024-KAT.rsp).
   lake env lean --run Falcon1024/Kat.lean ../test/falcon1024_vectors.json [step] [first]

   For each vector: the words of the key, read as the contract reads them, denote the h of the public key of NIST; the words of s2
   denote the s2 of the compressed signature of NIST; every field is in range; `Spec.norm2` is the norm of the file, under the
   bound; with one bit of the salt changed it is above. For the 12 random inputs of the file: `Spec.norm2` is the norm of the file. -/
import Falcon1024.Final
import Falcon4x.Shake
import Lean.Data.Json
set_option autoImplicit false

namespace Falcon1024.Kat
open Falcon4x MLDSA MLDSA.KS

def hexD (c : Char) : Nat := if c.isDigit then c.toNat - 48 else (c.toLower.toNat - 87)
def hex (s : String) : List Nat :=
  let rec go : List Char → List Nat | a :: b :: l => (16 * hexD a + hexD b) :: go l | _ => []
  go (if s.startsWith "0x" then (s.toList.drop 2) else s.toList)

/-- The public key of NIST: a byte 0x0a, then 1024 numbers of 14 bits, the high bits first. -/
def pkH (b : Array Nat) : Array Int := (Array.range 1024).map fun i =>
  let p := 14 * i
  let w := (List.range 4).foldl (fun a j => a * 256 + b.getD (1 + p / 8 + j) 0) 0
  ((w / 2 ^ (32 - 14 - p % 8) % 2 ^ 14 : Nat) : Int)

/-- The compressed s2 of NIST: a sign, 7 low bits, then the high bits in unary. -/
def decomp (b : Array Nat) : Array Int := Id.run do
  let bit := fun p => b.getD (p / 8) 0 / 2 ^ (7 - p % 8) % 2
  let mut p := 0
  let mut r : Array Int := #[]
  for _ in [0:1024] do
    let s := bit p
    let lo := (List.range 7).foldl (fun a j => 2 * a + bit (p + 1 + j)) 0
    p := p + 8
    let mut k := 0
    for _ in [0:20] do
      if bit p = 0 then k := k + 1; p := p + 1
    p := p + 1
    let v : Int := 128 * k + lo
    r := r.push (if s = 1 then -v else v)
  return r

/-- The norm of the specification on (h, salt || msg, s2), if 34 blocks hold the point. -/
def norm (T : List Nat) (h s2 : Array Int) : Option Int :=
  let s := (xofL 33 T).toArray
  let c := (Spec.kept (fun x => s.getD x 0) (68 * 34)).toArray
  if 1024 ≤ c.size then some (Spec.norm2 1024 (fun i => ((c.getD i 0 : Nat) : Int)) (fun i => h.getD i 0) (fun i => s2.getD i 0)) else none

/-- The fields, h and s2 of the words of a vector, by the definitions of the final theorems. -/
def readW (z k : List Nat) : Bool × Array Int × Array Int :=
  let za := z.toArray
  let ka := k.toArray
  let cz : Nat → UInt8 := fun x => UInt8.ofNat (za.getD x 0)
  let kr := (Array.range 1024).map (cF (fun x => UInt8.ofNat (ka.getD x 0)) 0)
  let h := (Array.range 1024).map (keyPoly 128 96 zeta1024 fun w v => (kr.getD (kix w v) 0 : Nat))
  ((List.range 1024).all (fun i => decide (cF cz 0 i ≤ 12288) && decide (kr.getD i 0 ≤ 12288)), h.map (· % 12289), (Array.range 1024).map (s2W cz 0))

end Falcon1024.Kat

open Falcon1024 Falcon1024.Kat in
def main (args : List String) : IO UInt32 := do
  let .ok j := Lean.Json.parse (← IO.FS.readFile args.head!) | throw (.userError "json")
  let mut bad := 0
  for key in ["kat", "random"] do
    let .ok a := j.getObjVal? key >>= Lean.Json.getArr? | throw (.userError key)
    let step := if key = "kat" then (args.getD 1 "1").toNat! else 1
    let mut ok := 0
    for i in [0:(a.size - 1) / step + 1] do
      let i := i * step + (if key = "kat" then (args.getD 2 "0").toNat! else 0)
      if i ≥ a.size then continue
      let f := fun (k : String) => match a[i]!.getObjValAs? String k with | .ok s => hex s | .error _ => []
      let w := fun (k : String) => match a[i]!.getObjValAs? (Array String) k with | .ok s => s.toList.flatMap hex | .error _ => []
      let .ok nm := a[i]!.getObjValAs? Int "norm" | throw (.userError "norm")
      let (rg, h, s2) := readW (w "s2") (w "ntth")
      let salt := f "salt"
      let T := salt ++ f "msg"
      let sig := f "sig"
      let r := if key = "kat" then
        [ decide (salt.length = 40 ∧ (w "s2").length = 2048 ∧ (w "ntth").length = 2048), rg, decide (h = pkH (f "pk").toArray),
          decide ((sig.drop 1).take 40 = salt), decide (s2 = decomp (sig.drop 41).toArray), decide (norm T h s2 = some nm ∧ nm ≤ Falcon4x.Spec.bound 1024),
          match norm (T.map fun x => Nat.xor x 1) h s2 with | some x => decide (Falcon4x.Spec.bound 1024 < x) | none => false ]
        else [rg, decide (norm T h s2 = some nm)]
      if r.all id then ok := ok + 1 else bad := bad + 1; IO.println s!"{key} {i}: {r}"
    IO.println s!"{key}: {ok} vectors, the specification answers as the file says"
  return if bad = 0 then 0 else 1
