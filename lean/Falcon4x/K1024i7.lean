/- SPDX-License-Identifier: MIT
   Piece 7 of the run. -/
import Falcon4x.Cut1024
set_option autoImplicit false

namespace Falcon4x.F1024
open Falcon4x

theorem i7 : stepI img stop 13 { s6 with ns := [] } s7 = true := by decide +kernel

end Falcon4x.F1024
