/- SPDX-License-Identifier: MIT
   The squared norm. -/
import Falcon4x.Cut1024
set_option autoImplicit false

namespace Falcon4x.F1024
open Falcon4x

theorem norm : chkN cf t0 (form t0 .l 64) = true := by decide +kernel

end Falcon4x.F1024
