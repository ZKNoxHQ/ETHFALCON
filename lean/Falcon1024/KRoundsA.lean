/- SPDX-License-Identifier: MIT
   Rounds 1 to 6. -/
import Falcon1024.KTmpl
set_option autoImplicit false

namespace Falcon1024.K


theorem round170_1_ok : roundOK170 1 = true := by decide +kernel
theorem round170_2_ok : roundOK170 2 = true := by decide +kernel
theorem round170_3_ok : roundOK170 3 = true := by decide +kernel
theorem round170_4_ok : roundOK170 4 = true := by decide +kernel
theorem round170_5_ok : roundOK170 5 = true := by decide +kernel
theorem round170_6_ok : roundOK170 6 = true := by decide +kernel

end Falcon1024.K
