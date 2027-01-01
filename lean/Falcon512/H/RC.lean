/- SPDX-License-Identifier: MIT
   Kernel checks of six rounds. -/
import Falcon512.H.Round
set_option autoImplicit false

namespace Falcon512.H
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.Host MLDSA.KS.Q MLDSA.KS.Helper

theorem roundS12_ok : roundOKS 12 = true := by decide +kernel
theorem roundS13_ok : roundOKS 13 = true := by decide +kernel
theorem roundS14_ok : roundOKS 14 = true := by decide +kernel
theorem roundS15_ok : roundOKS 15 = true := by decide +kernel
theorem roundS16_ok : roundOKS 16 = true := by decide +kernel
theorem roundS17_ok : roundOKS 17 = true := by decide +kernel

end Falcon512.H
