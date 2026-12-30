/- SPDX-License-Identifier: MIT
   Falcon signature verification (round 3 submission of NIST, algorithms 3 and 16), written for proofs and for execution.

   Polynomials are functions Nat → Int, read at 0 ≤ i < n. The hash is given as the stream of bytes of
   SHAKE256(salt || message): `Helper.lean` instantiates it with the sponge of ETHDILITHIUM. -/
import Falcon4x.Ring
set_option autoImplicit false

namespace Falcon4x.Spec
open Falcon4x

/-- The modulus. -/
def q : Int := 12289

/-- The candidate number t: 16 bits of the stream, the high byte first (algorithm 3, line 5). -/
def cand (s : Nat → Nat) (t : Nat) : Nat := 256 * s (2 * t) + s (2 * t + 1)

/-- The candidates kept among the first k: those under 5 q, reduced mod q (algorithm 3, lines 6 and 7). -/
def kept (s : Nat → Nat) (k : Nat) : List Nat := (((List.range k).map (cand s)).filter (· < 5 * 12289)).map (· % 12289)

/-- HashToPoint (algorithm 3): c is made of the n first candidates kept. -/
def HashToPoint (s : Nat → Nat) (n : Nat) (c : Nat → Int) : Prop :=
  ∃ k, n ≤ (kept s k).length ∧ ∀ i, i < n → c i = (kept s k).getD i 0

/-- The representative in {-6144, ..., 6144}. -/
def centred (x : Int) : Int := (x + 6144) % 12289 - 6144

/-- s1 = c - s2 h mod q, centred (algorithm 16, line 5); s2 h in Z[X] / (X^n + 1). -/
def s1 (n : Nat) (c h s2 : Nat → Int) (i : Nat) : Int := centred (c i - negc n s2 h i)

/-- The squared norm of (s1, s2). -/
def norm2 (n : Nat) (c h s2 : Nat → Int) : Int := ss n (fun i => s1 n c h s2 i * s1 n c h s2 i) + ss n (fun i => s2 i * s2 i)

/-- The bounds of the round 3 submission, table 3.3 (floor of beta squared). -/
def bound (n : Nat) : Int := if n = 512 then 34034726 else 70265242

/-- Verify (algorithm 16), once the signature is decoded: s the stream of SHAKE256(salt || message). -/
def Verify (n : Nat) (s : Nat → Nat) (h s2 : Nat → Int) : Prop :=
  ∃ c, HashToPoint s n c ∧ norm2 n c h s2 ≤ bound n

end Falcon4x.Spec
