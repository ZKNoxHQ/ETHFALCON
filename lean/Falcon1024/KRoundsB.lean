/- SPDX-License-Identifier: MIT
   Rounds 7 to 12. -/
import Falcon1024.KTmpl
set_option autoImplicit false

namespace Falcon1024.K


theorem round170_7_ok : roundOK170 7 = true := by decide +kernel
theorem round170_8_ok : roundOK170 8 = true := by decide +kernel
theorem round170_9_ok : roundOK170 9 = true := by decide +kernel
theorem round170_10_ok : roundOK170 10 = true := by decide +kernel
theorem round170_11_ok : roundOK170 11 = true := by decide +kernel
theorem round170_12_ok : roundOK170 12 = true := by decide +kernel

end Falcon1024.K
