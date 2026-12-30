/- SPDX-License-Identifier: MIT
   Piece 3 of the run. -/
import Falcon4x.Cut1024p
set_option autoImplicit false

namespace Falcon4x.F1024p
open Falcon4x

theorem i3 : stepI img stop 13 { s2 with ns := [] } s3 = true := by decide +kernel

end Falcon4x.F1024p
