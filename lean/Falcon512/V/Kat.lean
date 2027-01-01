/- SPDX-License-Identifier: MIT
   The specification run on the known answer tests of NIST for Falcon-512: test/falcon4x_vectors.json (key, message, salt and s2 as the contract
   reads them, checked against falcon512-KAT.rsp by tools/kat_check.py) and the norms of test/falcon512_vectors.json.
   lake env lean --run Falcon512/V/Kat.lean ../test/falcon4x_vectors.json ../test/falcon512_vectors.json [step] [first]

   For each vector: the public key of NIST, encoded by `keyB` and read by the definitions of the final theorems, gives h back; the fields of s2
   are in range; `Spec.norm2` is the norm of the file, under the bound; with one bit of the salt changed it is above. -/
import Falcon512.V.Wit
import Falcon4x.Shake
import Lean.Data.Json
set_option autoImplicit false

namespace Falcon512.V.Kat
open Falcon4x MLDSA MLDSA.KS

def hexD (c : Char) : Nat := if c.isDigit then c.toNat - 48 else (c.toLower.toNat - 87)
def hex (s : String) : List Nat :=
  let rec go : List Char → List Nat | a :: b :: l => (16 * hexD a + hexD b) :: go l | _ => []
  go (if s.startsWith "0x" then (s.toList.drop 2) else s.toList)

/-- The public key of NIST: a byte 0, then n numbers of 14 bits, the high bits first. -/
def pkH (n : Nat) (b : Array Nat) : Array Int := (Array.range n).map fun i =>
  let p := 14 * i
  let w := (List.range 4).foldl (fun a j => a * 256 + b.getD (1 + p / 8 + j) 0) 0
  ((w / 2 ^ (32 - 14 - p % 8) % 2 ^ 14 : Nat) : Int)

/-- The norm of the specification on (h, salt || msg, s2), if 17 blocks hold the point. -/
def norm (T : List Nat) (h s2 : Array Int) : Option Int :=
  let s := (xofL 16 T).toArray
  let c := (Spec.kept (fun x => s.getD x 0) (68 * 17)).toArray
  if 512 ≤ c.size then some (Spec.norm2 512 (fun i => ((c.getD i 0 : Nat) : Int)) (fun i => h.getD i 0) (fun i => s2.getD i 0)) else none

def one (pk msg sig : List Nat) (nm : Int) : List Bool :=
  let h := pkH 512 pk.toArray
  let sa := (sig.take 808).toArray
  let cd : Nat → UInt8 := fun x => UInt8.ofNat (sa.getD x 0)
  let T := sig.take 40 ++ msg
  -- the key, written then read as in the calldata
  let kn := (Array.range 512).map (kNat fun i => h.getD i 0)
  let kb := ((List.range 896).map (dByte (wD fun i => kn.getD i 0))).toArray
  let kr := (Array.range 512).map (Falcon4x.kF (fun x => UInt8.ofNat (kb.getD x 0)) 0)
  let hr := (Array.range 512).map (keyPoly 64 192 zeta512 fun w v => (kr.getD (kix w v) 0 : Nat))
  let s2 := (Array.range 512).map (Falcon4x.s2 cd 0)
  [ (List.range 512).all fun i => decide ((hr.getD i 0 - h.getD i 0) % 12289 = 0) && decide (kr.getD i 0 ≤ 12288),
    (List.range 512).all fun i => decide (sF cd 0 i ≠ 0),
    decide (norm T h s2 = some nm ∧ nm ≤ Spec.bound 512),
    match norm (T.map fun x => Nat.xor x 1) h s2 with | some x => decide (Spec.bound 512 < x) | none => false ]

end Falcon512.V.Kat

open Falcon512.V.Kat in
def main (args : List String) : IO UInt32 := do
  let rd := fun (p key : String) => do
    let .ok j := Lean.Json.parse (← IO.FS.readFile p) | throw (IO.userError "json")
    let .ok a := j.getObjVal? key >>= Lean.Json.getArr? | throw (IO.userError key)
    return a
  let a ← rd (args.getD 0 "") "kat512"
  let b ← rd (args.getD 1 "") "kat"
  let step := (args.getD 2 "1").toNat!
  let mut bad := 0
  let mut ok := 0
  if a.size ≠ b.size then throw (IO.userError "sizes")
  for i in [0:(a.size - 1) / step + 1] do
    let i := i * step + (args.getD 3 "0").toNat!
    if i ≥ a.size then continue
    let f := fun (k : String) => match a[i]!.getObjValAs? String k with | .ok s => hex s | .error _ => []
    let .ok nm := b[i]!.getObjValAs? Int "norm" | throw (IO.userError "norm")
    let .ok m := b[i]!.getObjValAs? String "msg" | throw (IO.userError "msg")
    let r := decide (hex m = f "msg") :: one (f "pk") (f "msg") (f "sig") nm
    if r.all id then ok := ok + 1 else bad := bad + 1; IO.println s!"{i}: {r}"
  IO.println s!"Falcon-512: {ok} vectors accepted by the specification, with the norms of the file"
  return if bad = 0 then 0 else 1
