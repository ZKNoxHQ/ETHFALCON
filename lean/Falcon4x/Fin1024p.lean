/- SPDX-License-Identifier: MIT
   The pieces of the run of ZKNOX_falcon1024p_shake4x put together. -/
import Falcon4x.Arith
import Falcon4x.K1024pt
import Falcon4x.K1024pn
import Falcon4x.K1024pb
import Falcon4x.K1024pe
import Falcon4x.K1024pd
import Falcon4x.K1024pi1
import Falcon4x.K1024pi2
import Falcon4x.K1024pi3
import Falcon4x.K1024pi4
import Falcon4x.K1024pi5
import Falcon4x.K1024pi6
import Falcon4x.K1024pi7
import Falcon4x.K1024pp1
import Falcon4x.K1024pp2
import Falcon4x.K1024pp3
import Falcon4x.K1024pp4
import Falcon4x.K1024pp5
import Falcon4x.K1024pp6
import Falcon4x.K1024pp7
set_option autoImplicit false

namespace Falcon4x.F1024p
open Falcon4x

theorem cert : Cert cf img stop 13 start1024p t0 [(s1, l1, p1), (s2, l2, p2), (s3, l3, p3), (s4, l4, p4), (s5, l5, p5), (s6, l6, p6), (s7, l7, p7)] ks ps
    [.c 1875, .v 4611, .v 1, .p 0 8992, .c 160, .v 4598] (.p 0 11040) :=
  ⟨⟨i1, l1_ok, p1_ok, i2, l2_ok, p2_ok, i3, l3_ok, p3_ok, i4, l4_ok, p4_ok, i5, l5_ok, p5_ok, i6, l6_ok, p6_ok, i7, l7_ok, p7_ok, trivial⟩, rfl, t0r, out, norm, bad, evs, prd, pow, res, rfl, by decide⟩

end Falcon4x.F1024p
