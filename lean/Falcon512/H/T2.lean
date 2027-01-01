/- SPDX-License-Identifier: MIT
   Kernel checks of the absorption: a last block of 34 to 50 bytes. -/
import Falcon512.H.Defs
set_option autoImplicit false

namespace Falcon512.H
theorem tail34 : chkTail 34 = true := by decide +kernel
theorem tail35 : chkTail 35 = true := by decide +kernel
theorem tail36 : chkTail 36 = true := by decide +kernel
theorem tail37 : chkTail 37 = true := by decide +kernel
theorem tail38 : chkTail 38 = true := by decide +kernel
theorem tail39 : chkTail 39 = true := by decide +kernel
theorem tail40 : chkTail 40 = true := by decide +kernel
theorem tail41 : chkTail 41 = true := by decide +kernel
theorem tail42 : chkTail 42 = true := by decide +kernel
theorem tail43 : chkTail 43 = true := by decide +kernel
theorem tail44 : chkTail 44 = true := by decide +kernel
theorem tail45 : chkTail 45 = true := by decide +kernel
theorem tail46 : chkTail 46 = true := by decide +kernel
theorem tail47 : chkTail 47 = true := by decide +kernel
theorem tail48 : chkTail 48 = true := by decide +kernel
theorem tail49 : chkTail 49 = true := by decide +kernel
theorem tail50 : chkTail 50 = true := by decide +kernel
end Falcon512.H
