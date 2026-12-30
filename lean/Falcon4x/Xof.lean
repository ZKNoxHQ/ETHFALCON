/- SPDX-License-Identifier: MIT
   SHAKE256 as a stream of bytes of any length, on the sponge of ETHDILITHIUM, and the 600-byte hint of the 4-way helper. -/
import Falcon4x.Spec
import H4.Hint
import H4.Pass
set_option autoImplicit false

namespace Falcon4x
open MLDSA.KS.H4 MLDSA.KS.Host

/-- n permutations. -/
def pw : Nat → MLDSA.KS.H4.State → MLDSA.KS.H4.State
  | 0, S => S
  | n + 1, S => keccakF (pw n S)

/-- Byte x of SHAKE256(T): the bytes of the rate, one permutation every 136 bytes. -/
def Spec.xof (T : List Nat) (x : Nat) : Nat := pw (x / 136) (absorb keccakF T) (x % 136 / 8) / 256 ^ (x % 136 % 8) % 256

/-- The hint for an input T shorter than 136 bytes: the states after L, 2 L and 3 L permutations, bits interleaved.
    L = 2 for Falcon-512, L = 4 for Falcon-1024. -/
def hintF (L : Nat) (T : List Nat) : List Nat := encHint fun k => pw (L * k) (blkS (padBlock T))

end Falcon4x
