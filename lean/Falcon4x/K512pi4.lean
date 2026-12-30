/- SPDX-License-Identifier: MIT
   Piece 4 of the run. -/
import Falcon4x.Cut512p
set_option autoImplicit false

namespace Falcon4x.F512p
open Falcon4x

theorem i4 : stepI img stop 13 { s3 with ns := [] } s4 = true := by decide +kernel

end Falcon4x.F512p
