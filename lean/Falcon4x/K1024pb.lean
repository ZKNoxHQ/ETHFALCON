/- SPDX-License-Identifier: MIT
   The range checks. -/
import Falcon4x.Cut1024p
set_option autoImplicit false

namespace Falcon4x.F1024p
open Falcon4x

theorem bad : chkB cf t0 (form t0 .l 64) = true := by decide +kernel

end Falcon4x.F1024p
