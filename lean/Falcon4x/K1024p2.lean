/- SPDX-License-Identifier: MIT
   Piece 2 of the pass. -/
import Falcon4x.Cut1024
set_option autoImplicit false

namespace Falcon4x.F1024
open Falcon4x

theorem p2_ok : stepP t0 l2 p1 p2 = true := by decide +kernel

end Falcon4x.F1024
