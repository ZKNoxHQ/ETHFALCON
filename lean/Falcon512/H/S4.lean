/- SPDX-License-Identifier: MIT
   Kernel checks of the absorption: an input of 104 to 119 bytes. -/
import Falcon512.H.Defs
set_option autoImplicit false

namespace Falcon512.H
theorem short104 : chkShort 104 = true := by decide +kernel
theorem short105 : chkShort 105 = true := by decide +kernel
theorem short106 : chkShort 106 = true := by decide +kernel
theorem short107 : chkShort 107 = true := by decide +kernel
theorem short108 : chkShort 108 = true := by decide +kernel
theorem short109 : chkShort 109 = true := by decide +kernel
theorem short110 : chkShort 110 = true := by decide +kernel
theorem short111 : chkShort 111 = true := by decide +kernel
theorem short112 : chkShort 112 = true := by decide +kernel
theorem short113 : chkShort 113 = true := by decide +kernel
theorem short114 : chkShort 114 = true := by decide +kernel
theorem short115 : chkShort 115 = true := by decide +kernel
theorem short116 : chkShort 116 = true := by decide +kernel
theorem short117 : chkShort 117 = true := by decide +kernel
theorem short118 : chkShort 118 = true := by decide +kernel
theorem short119 : chkShort 119 = true := by decide +kernel
end Falcon512.H
