/- SPDX-License-Identifier: MIT
   Piece 2 of the run. -/
import Falcon4x.Cut1024p
set_option autoImplicit false

namespace Falcon4x.F1024p
open Falcon4x

theorem i2 : stepI img stop 13 { s1 with ns := [] } s2 = true := by decide +kernel

end Falcon4x.F1024p
