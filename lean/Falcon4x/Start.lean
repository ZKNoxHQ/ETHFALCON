/- SPDX-License-Identifier: MIT
   Where the arithmetic of the four verifiers starts and stops.

   Bases: 0 the free pointer, 1 the signature in the calldata, 2 the key in the calldata. Variables: 0 the address of
   the Keccak helper, 1 the length of its input, then (stored key) the words of the key that EXTCODECOPY has put
   after the free pointer. -/
import Falcon4x.Img512
import Falcon4x.Img1024
import Falcon4x.Img512p
import Falcon4x.Img1024p
set_option autoImplicit false

namespace Falcon4x

/-- n words after the free pointer: variables 2, 3, ... -/
def cells : Nat → Tr
  | 0 => .l
  | n + 1 => (cells n).put 24 n (.v (n + 2))

def start512 : S := ⟨1816, [.p 2 0, .c 160, .p 1 0, .v 1], .l, .p 0 0, 2, [], [], []⟩
def start1024 : S := ⟨1815, [.p 1 0, .c 160, .p 2 0, .v 1], .l, .p 0 0, 2, [], [], []⟩
def start512p : S := ⟨1780, [.p 1 0, .c 40, .p 0 0, .c 1785, .c 160, .v 1], cells 64, .p 0 2048, 66, [], [], []⟩
def start1024p : S := ⟨1780, [.p 1 0, .c 40, .p 0 0, .c 1785, .c 160, .v 1], cells 128, .p 0 4096, 130, [], [], []⟩

end Falcon4x
