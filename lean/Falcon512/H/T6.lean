/- SPDX-License-Identifier: MIT
   Kernel checks of the absorption: a last block of 102 to 118 bytes. -/
import Falcon512.H.Defs
set_option autoImplicit false

namespace Falcon512.H
theorem tail102 : chkTail 102 = true := by decide +kernel
theorem tail103 : chkTail 103 = true := by decide +kernel
theorem tail104 : chkTail 104 = true := by decide +kernel
theorem tail105 : chkTail 105 = true := by decide +kernel
theorem tail106 : chkTail 106 = true := by decide +kernel
theorem tail107 : chkTail 107 = true := by decide +kernel
theorem tail108 : chkTail 108 = true := by decide +kernel
theorem tail109 : chkTail 109 = true := by decide +kernel
theorem tail110 : chkTail 110 = true := by decide +kernel
theorem tail111 : chkTail 111 = true := by decide +kernel
theorem tail112 : chkTail 112 = true := by decide +kernel
theorem tail113 : chkTail 113 = true := by decide +kernel
theorem tail114 : chkTail 114 = true := by decide +kernel
theorem tail115 : chkTail 115 = true := by decide +kernel
theorem tail116 : chkTail 116 = true := by decide +kernel
theorem tail117 : chkTail 117 = true := by decide +kernel
theorem tail118 : chkTail 118 = true := by decide +kernel
end Falcon512.H
