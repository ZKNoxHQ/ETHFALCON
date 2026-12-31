/- SPDX-License-Identifier: MIT
   Rounds 19 to 23. -/
import Falcon1024.KTmpl
set_option autoImplicit false

namespace Falcon1024.K


theorem round170_19_ok : roundOK170 19 = true := by decide +kernel
theorem round170_20_ok : roundOK170 20 = true := by decide +kernel
theorem round170_21_ok : roundOK170 21 = true := by decide +kernel
theorem round170_22_ok : roundOK170 22 = true := by decide +kernel
theorem round170_23_ok : roundOK170 23 = true := by decide +kernel

end Falcon1024.K
