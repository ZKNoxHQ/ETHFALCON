/- SPDX-License-Identifier: MIT
   The run of the arithmetic of ZKNOX_falcon1024p_shake4x: configuration of the checks, states at the cuts, operations. -/
import Falcon4x.Lit
import Falcon4x.Ev1024p
set_option autoImplicit false

namespace Falcon4x.F1024p
open Falcon4x

def cf : Cf := ⟨128, 130, 281, 512, true, 4611, 4598, zeta1024, ev⟩
def stop : Nat := 1792

certificates certs cf img stop 13 7 start1024p

end Falcon4x.F1024p
