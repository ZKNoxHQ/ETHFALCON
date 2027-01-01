/- SPDX-License-Identifier: MIT
   Kernel checks of the absorption: an input of 72 to 87 bytes. -/
import Falcon512.H.Defs
set_option autoImplicit false

namespace Falcon512.H
theorem short72 : chkShort 72 = true := by decide +kernel
theorem short73 : chkShort 73 = true := by decide +kernel
theorem short74 : chkShort 74 = true := by decide +kernel
theorem short75 : chkShort 75 = true := by decide +kernel
theorem short76 : chkShort 76 = true := by decide +kernel
theorem short77 : chkShort 77 = true := by decide +kernel
theorem short78 : chkShort 78 = true := by decide +kernel
theorem short79 : chkShort 79 = true := by decide +kernel
theorem short80 : chkShort 80 = true := by decide +kernel
theorem short81 : chkShort 81 = true := by decide +kernel
theorem short82 : chkShort 82 = true := by decide +kernel
theorem short83 : chkShort 83 = true := by decide +kernel
theorem short84 : chkShort 84 = true := by decide +kernel
theorem short85 : chkShort 85 = true := by decide +kernel
theorem short86 : chkShort 86 = true := by decide +kernel
theorem short87 : chkShort 87 = true := by decide +kernel
end Falcon512.H
