/- SPDX-License-Identifier: MIT
   The entry with round 0, and the exit. -/
import Falcon1024.KTmpl
set_option autoImplicit false

namespace Falcon1024.K


theorem entry170_ok : entry170OK = true := by decide +kernel
theorem finish170_ok : finish170OK = true := by decide +kernel

end Falcon1024.K
