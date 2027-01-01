/- SPDX-License-Identifier: MIT
   Kernel checks of the absorption: an input of 88 to 103 bytes. -/
import Falcon512.H.Defs
set_option autoImplicit false

namespace Falcon512.H
theorem short88 : chkShort 88 = true := by decide +kernel
theorem short89 : chkShort 89 = true := by decide +kernel
theorem short90 : chkShort 90 = true := by decide +kernel
theorem short91 : chkShort 91 = true := by decide +kernel
theorem short92 : chkShort 92 = true := by decide +kernel
theorem short93 : chkShort 93 = true := by decide +kernel
theorem short94 : chkShort 94 = true := by decide +kernel
theorem short95 : chkShort 95 = true := by decide +kernel
theorem short96 : chkShort 96 = true := by decide +kernel
theorem short97 : chkShort 97 = true := by decide +kernel
theorem short98 : chkShort 98 = true := by decide +kernel
theorem short99 : chkShort 99 = true := by decide +kernel
theorem short100 : chkShort 100 = true := by decide +kernel
theorem short101 : chkShort 101 = true := by decide +kernel
theorem short102 : chkShort 102 = true := by decide +kernel
theorem short103 : chkShort 103 = true := by decide +kernel
end Falcon512.H
