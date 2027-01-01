/- SPDX-License-Identifier: MIT
   Kernel checks of the absorption: a last block of 51 to 67 bytes. -/
import Falcon512.H.Defs
set_option autoImplicit false

namespace Falcon512.H
theorem tail51 : chkTail 51 = true := by decide +kernel
theorem tail52 : chkTail 52 = true := by decide +kernel
theorem tail53 : chkTail 53 = true := by decide +kernel
theorem tail54 : chkTail 54 = true := by decide +kernel
theorem tail55 : chkTail 55 = true := by decide +kernel
theorem tail56 : chkTail 56 = true := by decide +kernel
theorem tail57 : chkTail 57 = true := by decide +kernel
theorem tail58 : chkTail 58 = true := by decide +kernel
theorem tail59 : chkTail 59 = true := by decide +kernel
theorem tail60 : chkTail 60 = true := by decide +kernel
theorem tail61 : chkTail 61 = true := by decide +kernel
theorem tail62 : chkTail 62 = true := by decide +kernel
theorem tail63 : chkTail 63 = true := by decide +kernel
theorem tail64 : chkTail 64 = true := by decide +kernel
theorem tail65 : chkTail 65 = true := by decide +kernel
theorem tail66 : chkTail 66 = true := by decide +kernel
theorem tail67 : chkTail 67 = true := by decide +kernel
end Falcon512.H
