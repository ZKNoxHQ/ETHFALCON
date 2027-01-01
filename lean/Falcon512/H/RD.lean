/- SPDX-License-Identifier: MIT
   Kernel checks of six rounds. -/
import Falcon512.H.Round
set_option autoImplicit false

namespace Falcon512.H
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.Host MLDSA.KS.Q MLDSA.KS.Helper

theorem roundS18_ok : roundOKS 18 = true := by decide +kernel
theorem roundS19_ok : roundOKS 19 = true := by decide +kernel
theorem roundS20_ok : roundOKS 20 = true := by decide +kernel
theorem roundS21_ok : roundOKS 21 = true := by decide +kernel
theorem roundS22_ok : roundOKS 22 = true := by decide +kernel
theorem roundS23_ok : roundOKS 23 = true := by decide +kernel

end Falcon512.H
