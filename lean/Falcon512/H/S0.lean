/- SPDX-License-Identifier: MIT
   Kernel checks of the absorption: an input of 40 to 55 bytes. -/
import Falcon512.H.Defs
set_option autoImplicit false

namespace Falcon512.H
theorem short40 : chkShort 40 = true := by decide +kernel
theorem short41 : chkShort 41 = true := by decide +kernel
theorem short42 : chkShort 42 = true := by decide +kernel
theorem short43 : chkShort 43 = true := by decide +kernel
theorem short44 : chkShort 44 = true := by decide +kernel
theorem short45 : chkShort 45 = true := by decide +kernel
theorem short46 : chkShort 46 = true := by decide +kernel
theorem short47 : chkShort 47 = true := by decide +kernel
theorem short48 : chkShort 48 = true := by decide +kernel
theorem short49 : chkShort 49 = true := by decide +kernel
theorem short50 : chkShort 50 = true := by decide +kernel
theorem short51 : chkShort 51 = true := by decide +kernel
theorem short52 : chkShort 52 = true := by decide +kernel
theorem short53 : chkShort 53 = true := by decide +kernel
theorem short54 : chkShort 54 = true := by decide +kernel
theorem short55 : chkShort 55 = true := by decide +kernel
end Falcon512.H
