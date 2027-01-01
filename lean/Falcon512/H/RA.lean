/- SPDX-License-Identifier: MIT
   Kernel checks of six rounds. -/
import Falcon512.H.Round
set_option autoImplicit false

namespace Falcon512.H
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.Host MLDSA.KS.Q MLDSA.KS.Helper

theorem roundS0_ok : roundOKS 0 = true := by decide +kernel
theorem roundS1_ok : roundOKS 1 = true := by decide +kernel
theorem roundS2_ok : roundOKS 2 = true := by decide +kernel
theorem roundS3_ok : roundOKS 3 = true := by decide +kernel
theorem roundS4_ok : roundOKS 4 = true := by decide +kernel
theorem roundS5_ok : roundOKS 5 = true := by decide +kernel

end Falcon512.H
