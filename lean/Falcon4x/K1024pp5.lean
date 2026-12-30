/- SPDX-License-Identifier: MIT
   Piece 5 of the pass. -/
import Falcon4x.Cut1024p
set_option autoImplicit false

namespace Falcon4x.F1024p
open Falcon4x

theorem p5_ok : stepP t0 l5 p4 p5 = true := by decide +kernel

end Falcon4x.F1024p
