/- SPDX-License-Identifier: MIT
   The run of the arithmetic of ZKNOX_falcon512_shake4x: configuration of the checks, states at the cuts, operations. -/
import Falcon4x.Lit
import Falcon4x.Ev512
set_option autoImplicit false

namespace Falcon4x.F512
open Falcon4x

def cf : Cf := ⟨64, 2, 109, 1024, false, 9099, 2366, zeta512, ev⟩
def stop : Nat := 2088

certificates certs cf img stop 13 4 start512

end Falcon4x.F512
