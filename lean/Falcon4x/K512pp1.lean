/- SPDX-License-Identifier: MIT
   Piece 1 of the pass. -/
import Falcon4x.Cut512p
set_option autoImplicit false

namespace Falcon4x.F512p
open Falcon4x

theorem p1_ok : stepP t0 l1 ⟨cf.n0, .l, cf.ev, []⟩ p1 = true := by decide +kernel

end Falcon4x.F512p
