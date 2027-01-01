/- SPDX-License-Identifier: MIT
   Kernel checks of the absorption: an input of 120 to 135 bytes. -/
import Falcon512.H.Defs
set_option autoImplicit false

namespace Falcon512.H
theorem short120 : chkShort 120 = true := by decide +kernel
theorem short121 : chkShort 121 = true := by decide +kernel
theorem short122 : chkShort 122 = true := by decide +kernel
theorem short123 : chkShort 123 = true := by decide +kernel
theorem short124 : chkShort 124 = true := by decide +kernel
theorem short125 : chkShort 125 = true := by decide +kernel
theorem short126 : chkShort 126 = true := by decide +kernel
theorem short127 : chkShort 127 = true := by decide +kernel
theorem short128 : chkShort 128 = true := by decide +kernel
theorem short129 : chkShort 129 = true := by decide +kernel
theorem short130 : chkShort 130 = true := by decide +kernel
theorem short131 : chkShort 131 = true := by decide +kernel
theorem short132 : chkShort 132 = true := by decide +kernel
theorem short133 : chkShort 133 = true := by decide +kernel
theorem short134 : chkShort 134 = true := by decide +kernel
theorem short135 : chkShort 135 = true := by decide +kernel
end Falcon512.H
