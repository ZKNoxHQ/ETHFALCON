/- SPDX-License-Identifier: MIT
   Kernel checks of the absorption: the first block of a long input, a full block. -/
import Falcon512.H.Defs
set_option autoImplicit false

namespace Falcon512.H
theorem g0_ok : chkG0 = true := by decide +kernel
theorem full_ok : chkFull = true := by decide +kernel
end Falcon512.H
