/- SPDX-License-Identifier: MIT
   The pieces of the run of ZKNOX_falcon512_shake4x put together. -/
import Falcon4x.Arith
import Falcon4x.K512t
import Falcon4x.K512n
import Falcon4x.K512b
import Falcon4x.K512e
import Falcon4x.K512d
import Falcon4x.K512i1
import Falcon4x.K512i2
import Falcon4x.K512i3
import Falcon4x.K512i4
import Falcon4x.K512p1
import Falcon4x.K512p2
import Falcon4x.K512p3
import Falcon4x.K512p4
set_option autoImplicit false

namespace Falcon4x.F512
open Falcon4x

theorem cert : Cert cf img stop 13 start512 t0 [(s1, l1, p1), (s2, l2, p2), (s3, l3, p3), (s4, l4, p4)] ks ps
    [.c 3367, .v 9099, .p 0 1440, .c 160, .v 2366, .v 1] (.p 0 4512) :=
  ⟨⟨i1, l1_ok, p1_ok, i2, l2_ok, p2_ok, i3, l3_ok, p3_ok, i4, l4_ok, p4_ok, trivial⟩, rfl, t0r, out, norm, bad, evs, prd, pow, res, rfl, by decide⟩

end Falcon4x.F512
