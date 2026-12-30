/- SPDX-License-Identifier: MIT
   Piece 4 of the pass. -/
import Falcon4x.Cut1024p
set_option autoImplicit false

namespace Falcon4x.F1024p
open Falcon4x

theorem p4_ok : stepP t0 l4 p3 p4 = true := by decide +kernel

end Falcon4x.F1024p
