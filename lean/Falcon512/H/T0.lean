/- SPDX-License-Identifier: MIT
   Kernel checks of the absorption: a last block of 0 to 16 bytes. -/
import Falcon512.H.Defs
set_option autoImplicit false

namespace Falcon512.H
theorem tail0 : chkTail 0 = true := by decide +kernel
theorem tail1 : chkTail 1 = true := by decide +kernel
theorem tail2 : chkTail 2 = true := by decide +kernel
theorem tail3 : chkTail 3 = true := by decide +kernel
theorem tail4 : chkTail 4 = true := by decide +kernel
theorem tail5 : chkTail 5 = true := by decide +kernel
theorem tail6 : chkTail 6 = true := by decide +kernel
theorem tail7 : chkTail 7 = true := by decide +kernel
theorem tail8 : chkTail 8 = true := by decide +kernel
theorem tail9 : chkTail 9 = true := by decide +kernel
theorem tail10 : chkTail 10 = true := by decide +kernel
theorem tail11 : chkTail 11 = true := by decide +kernel
theorem tail12 : chkTail 12 = true := by decide +kernel
theorem tail13 : chkTail 13 = true := by decide +kernel
theorem tail14 : chkTail 14 = true := by decide +kernel
theorem tail15 : chkTail 15 = true := by decide +kernel
theorem tail16 : chkTail 16 = true := by decide +kernel
end Falcon512.H
