/- SPDX-License-Identifier: MIT
   Piece 1 of the run. -/
import Falcon4x.Cut1024
set_option autoImplicit false

namespace Falcon4x.F1024
open Falcon4x

theorem i1 : stepI img stop 13 start1024 s1 = true := by decide +kernel

end Falcon4x.F1024
