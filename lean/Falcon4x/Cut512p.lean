/- SPDX-License-Identifier: MIT
   The run of the arithmetic of ZKNOX_falcon512p_shake4x: configuration of the checks, states at the cuts, operations. -/
import Falcon4x.Lit
import Falcon4x.Ev512p
set_option autoImplicit false

namespace Falcon4x.F512p
open Falcon4x

def cf : Cf := ⟨64, 66, 141, 1024, true, 2307, 2294, zeta512, ev⟩
def stop : Nat := 1792

certificates certs cf img stop 13 4 start512p

end Falcon4x.F512p
