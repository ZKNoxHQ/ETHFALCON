/- SPDX-License-Identifier: MIT
   Piece 6 of the run. -/
import Falcon4x.Cut1024
set_option autoImplicit false

namespace Falcon4x.F1024
open Falcon4x

theorem i6 : stepI img stop 13 { s5 with ns := [] } s6 = true := by decide +kernel

end Falcon4x.F1024
