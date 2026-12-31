/- SPDX-License-Identifier: MIT
   Rounds 13 to 18. -/
import Falcon1024.KTmpl
set_option autoImplicit false

namespace Falcon1024.K


theorem round170_13_ok : roundOK170 13 = true := by decide +kernel
theorem round170_14_ok : roundOK170 14 = true := by decide +kernel
theorem round170_15_ok : roundOK170 15 = true := by decide +kernel
theorem round170_16_ok : roundOK170 16 = true := by decide +kernel
theorem round170_17_ok : roundOK170 17 = true := by decide +kernel
theorem round170_18_ok : roundOK170 18 = true := by decide +kernel

end Falcon1024.K
