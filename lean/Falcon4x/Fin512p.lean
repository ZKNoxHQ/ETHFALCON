/- SPDX-License-Identifier: MIT
   The pieces of the run of ZKNOX_falcon512p_shake4x put together. -/
import Falcon4x.Arith
import Falcon4x.K512pt
import Falcon4x.K512pn
import Falcon4x.K512pb
import Falcon4x.K512pe
import Falcon4x.K512pd
import Falcon4x.K512pi1
import Falcon4x.K512pi2
import Falcon4x.K512pi3
import Falcon4x.K512pi4
import Falcon4x.K512pp1
import Falcon4x.K512pp2
import Falcon4x.K512pp3
import Falcon4x.K512pp4
set_option autoImplicit false

namespace Falcon4x.F512p
open Falcon4x

theorem cert : Cert cf img stop 13 start512p t0 [(s1, l1, p1), (s2, l2, p2), (s3, l3, p3), (s4, l4, p4)] ks ps
    [.c 1875, .v 2307, .v 1, .p 0 4512, .c 160, .v 2294] (.p 0 5536) :=
  ⟨⟨i1, l1_ok, p1_ok, i2, l2_ok, p2_ok, i3, l3_ok, p3_ok, i4, l4_ok, p4_ok, trivial⟩, rfl, t0r, out, norm, bad, evs, prd, pow, res, rfl, by decide⟩

end Falcon4x.F512p
