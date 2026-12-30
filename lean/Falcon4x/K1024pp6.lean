/- SPDX-License-Identifier: MIT
   Piece 6 of the pass. -/
import Falcon4x.Cut1024p
set_option autoImplicit false

namespace Falcon4x.F1024p
open Falcon4x

theorem p6_ok : stepP t0 l6 p5 p6 = true := by decide +kernel

end Falcon4x.F1024p
