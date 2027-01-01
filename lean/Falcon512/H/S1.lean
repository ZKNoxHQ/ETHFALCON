/- SPDX-License-Identifier: MIT
   Kernel checks of the absorption: an input of 56 to 71 bytes. -/
import Falcon512.H.Defs
set_option autoImplicit false

namespace Falcon512.H
theorem short56 : chkShort 56 = true := by decide +kernel
theorem short57 : chkShort 57 = true := by decide +kernel
theorem short58 : chkShort 58 = true := by decide +kernel
theorem short59 : chkShort 59 = true := by decide +kernel
theorem short60 : chkShort 60 = true := by decide +kernel
theorem short61 : chkShort 61 = true := by decide +kernel
theorem short62 : chkShort 62 = true := by decide +kernel
theorem short63 : chkShort 63 = true := by decide +kernel
theorem short64 : chkShort 64 = true := by decide +kernel
theorem short65 : chkShort 65 = true := by decide +kernel
theorem short66 : chkShort 66 = true := by decide +kernel
theorem short67 : chkShort 67 = true := by decide +kernel
theorem short68 : chkShort 68 = true := by decide +kernel
theorem short69 : chkShort 69 = true := by decide +kernel
theorem short70 : chkShort 70 = true := by decide +kernel
theorem short71 : chkShort 71 = true := by decide +kernel
end Falcon512.H
