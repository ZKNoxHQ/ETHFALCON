/- SPDX-License-Identifier: MIT
   Kernel checks of the absorption: a last block of 85 to 101 bytes. -/
import Falcon512.H.Defs
set_option autoImplicit false

namespace Falcon512.H
theorem tail85 : chkTail 85 = true := by decide +kernel
theorem tail86 : chkTail 86 = true := by decide +kernel
theorem tail87 : chkTail 87 = true := by decide +kernel
theorem tail88 : chkTail 88 = true := by decide +kernel
theorem tail89 : chkTail 89 = true := by decide +kernel
theorem tail90 : chkTail 90 = true := by decide +kernel
theorem tail91 : chkTail 91 = true := by decide +kernel
theorem tail92 : chkTail 92 = true := by decide +kernel
theorem tail93 : chkTail 93 = true := by decide +kernel
theorem tail94 : chkTail 94 = true := by decide +kernel
theorem tail95 : chkTail 95 = true := by decide +kernel
theorem tail96 : chkTail 96 = true := by decide +kernel
theorem tail97 : chkTail 97 = true := by decide +kernel
theorem tail98 : chkTail 98 = true := by decide +kernel
theorem tail99 : chkTail 99 = true := by decide +kernel
theorem tail100 : chkTail 100 = true := by decide +kernel
theorem tail101 : chkTail 101 = true := by decide +kernel
end Falcon512.H
