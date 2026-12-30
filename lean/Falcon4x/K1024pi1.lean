/- SPDX-License-Identifier: MIT
   Piece 1 of the run. -/
import Falcon4x.Cut1024p
set_option autoImplicit false

namespace Falcon4x.F1024p
open Falcon4x

theorem i1 : stepI img stop 13 start1024p s1 = true := by decide +kernel

end Falcon4x.F1024p
