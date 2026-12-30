/- SPDX-License-Identifier: MIT
   Piece 7 of the pass. -/
import Falcon4x.Cut1024
set_option autoImplicit false

namespace Falcon4x.F1024
open Falcon4x

theorem p7_ok : stepP t0 l7 p6 p7 = true := by decide +kernel

end Falcon4x.F1024
