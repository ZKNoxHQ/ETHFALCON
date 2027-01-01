/- SPDX-License-Identifier: MIT
   Kernel checks of the absorption: a last block of 119 to 135 bytes. -/
import Falcon512.H.Defs
set_option autoImplicit false

namespace Falcon512.H
theorem tail119 : chkTail 119 = true := by decide +kernel
theorem tail120 : chkTail 120 = true := by decide +kernel
theorem tail121 : chkTail 121 = true := by decide +kernel
theorem tail122 : chkTail 122 = true := by decide +kernel
theorem tail123 : chkTail 123 = true := by decide +kernel
theorem tail124 : chkTail 124 = true := by decide +kernel
theorem tail125 : chkTail 125 = true := by decide +kernel
theorem tail126 : chkTail 126 = true := by decide +kernel
theorem tail127 : chkTail 127 = true := by decide +kernel
theorem tail128 : chkTail 128 = true := by decide +kernel
theorem tail129 : chkTail 129 = true := by decide +kernel
theorem tail130 : chkTail 130 = true := by decide +kernel
theorem tail131 : chkTail 131 = true := by decide +kernel
theorem tail132 : chkTail 132 = true := by decide +kernel
theorem tail133 : chkTail 133 = true := by decide +kernel
theorem tail134 : chkTail 134 = true := by decide +kernel
theorem tail135 : chkTail 135 = true := by decide +kernel
end Falcon512.H
