/- SPDX-License-Identifier: MIT
   Piece 5 of the run. -/
import Falcon4x.Cut1024p
set_option autoImplicit false

namespace Falcon4x.F1024p
open Falcon4x

theorem i5 : stepI img stop 13 { s4 with ns := [] } s5 = true := by decide +kernel

end Falcon4x.F1024p
