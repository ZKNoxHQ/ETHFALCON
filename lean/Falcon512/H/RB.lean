/- SPDX-License-Identifier: MIT
   Kernel checks of six rounds. -/
import Falcon512.H.Round
set_option autoImplicit false

namespace Falcon512.H
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.Host MLDSA.KS.Q MLDSA.KS.Helper

theorem roundS6_ok : roundOKS 6 = true := by decide +kernel
theorem roundS7_ok : roundOKS 7 = true := by decide +kernel
theorem roundS8_ok : roundOKS 8 = true := by decide +kernel
theorem roundS9_ok : roundOKS 9 = true := by decide +kernel
theorem roundS10_ok : roundOKS 10 = true := by decide +kernel
theorem roundS11_ok : roundOKS 11 = true := by decide +kernel

end Falcon512.H
