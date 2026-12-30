/- SPDX-License-Identifier: MIT
   Piece 3 of the pass. -/
import Falcon4x.Cut512p
set_option autoImplicit false

namespace Falcon4x.F512p
open Falcon4x

theorem p3_ok : stepP t0 l3 p2 p3 = true := by decide +kernel

end Falcon4x.F512p
