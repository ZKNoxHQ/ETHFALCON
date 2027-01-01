/- SPDX-License-Identifier: MIT
   Kernel checks of the absorption: a last block of 68 to 84 bytes. -/
import Falcon512.H.Defs
set_option autoImplicit false

namespace Falcon512.H
theorem tail68 : chkTail 68 = true := by decide +kernel
theorem tail69 : chkTail 69 = true := by decide +kernel
theorem tail70 : chkTail 70 = true := by decide +kernel
theorem tail71 : chkTail 71 = true := by decide +kernel
theorem tail72 : chkTail 72 = true := by decide +kernel
theorem tail73 : chkTail 73 = true := by decide +kernel
theorem tail74 : chkTail 74 = true := by decide +kernel
theorem tail75 : chkTail 75 = true := by decide +kernel
theorem tail76 : chkTail 76 = true := by decide +kernel
theorem tail77 : chkTail 77 = true := by decide +kernel
theorem tail78 : chkTail 78 = true := by decide +kernel
theorem tail79 : chkTail 79 = true := by decide +kernel
theorem tail80 : chkTail 80 = true := by decide +kernel
theorem tail81 : chkTail 81 = true := by decide +kernel
theorem tail82 : chkTail 82 = true := by decide +kernel
theorem tail83 : chkTail 83 = true := by decide +kernel
theorem tail84 : chkTail 84 = true := by decide +kernel
end Falcon512.H
