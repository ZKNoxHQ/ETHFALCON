/- SPDX-License-Identifier: MIT
   The pieces of the run of ZKNOX_falcon1024_shake4x put together. -/
import Falcon4x.Arith
import Falcon4x.K1024t
import Falcon4x.K1024n
import Falcon4x.K1024b
import Falcon4x.K1024e
import Falcon4x.K1024d
import Falcon4x.K1024i1
import Falcon4x.K1024i2
import Falcon4x.K1024i3
import Falcon4x.K1024i4
import Falcon4x.K1024i5
import Falcon4x.K1024i6
import Falcon4x.K1024i7
import Falcon4x.K1024p1
import Falcon4x.K1024p2
import Falcon4x.K1024p3
import Falcon4x.K1024p4
import Falcon4x.K1024p5
import Falcon4x.K1024p6
import Falcon4x.K1024p7
set_option autoImplicit false

namespace Falcon4x.F1024
open Falcon4x

theorem cert : Cert cf img stop 13 start1024 t0 [(s1, l1, p1), (s2, l2, p2), (s3, l3, p3), (s4, l4, p4), (s5, l5, p5), (s6, l6, p6), (s7, l7, p7)] ks ps
    [.c 3394, .v 19363, .p 0 2848, .c 160, .v 4742, .v 1] (.p 0 8992) :=
  ⟨⟨i1, l1_ok, p1_ok, i2, l2_ok, p2_ok, i3, l3_ok, p3_ok, i4, l4_ok, p4_ok, i5, l5_ok, p5_ok, i6, l6_ok, p6_ok, i7, l7_ok, p7_ok, trivial⟩, rfl, t0r, out, norm, bad, evs, prd, pow, res, rfl, by decide⟩

end Falcon4x.F1024
