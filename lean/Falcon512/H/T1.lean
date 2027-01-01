/- SPDX-License-Identifier: MIT
   Kernel checks of the absorption: a last block of 17 to 33 bytes. -/
import Falcon512.H.Defs
set_option autoImplicit false

namespace Falcon512.H
theorem tail17 : chkTail 17 = true := by decide +kernel
theorem tail18 : chkTail 18 = true := by decide +kernel
theorem tail19 : chkTail 19 = true := by decide +kernel
theorem tail20 : chkTail 20 = true := by decide +kernel
theorem tail21 : chkTail 21 = true := by decide +kernel
theorem tail22 : chkTail 22 = true := by decide +kernel
theorem tail23 : chkTail 23 = true := by decide +kernel
theorem tail24 : chkTail 24 = true := by decide +kernel
theorem tail25 : chkTail 25 = true := by decide +kernel
theorem tail26 : chkTail 26 = true := by decide +kernel
theorem tail27 : chkTail 27 = true := by decide +kernel
theorem tail28 : chkTail 28 = true := by decide +kernel
theorem tail29 : chkTail 29 = true := by decide +kernel
theorem tail30 : chkTail 30 = true := by decide +kernel
theorem tail31 : chkTail 31 = true := by decide +kernel
theorem tail32 : chkTail 32 = true := by decide +kernel
theorem tail33 : chkTail 33 = true := by decide +kernel
end Falcon512.H
