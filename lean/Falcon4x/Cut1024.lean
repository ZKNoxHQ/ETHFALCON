/- SPDX-License-Identifier: MIT
   The run of the arithmetic of ZKNOX_falcon1024_shake4x: configuration of the checks, states at the cuts, operations. -/
import Falcon4x.Lit
import Falcon4x.Ev1024
set_option autoImplicit false

namespace Falcon4x.F1024
open Falcon4x

def cf : Cf := ⟨128, 2, 217, 512, false, 19363, 4742, zeta1024, ev⟩
def stop : Nat := 2115

certificates certs cf img stop 13 7 start1024

end Falcon4x.F1024
