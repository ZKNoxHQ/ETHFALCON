/- SPDX-License-Identifier: MIT
   The words of s2 and of the key, the products, the sums of powers. -/
import Falcon4x.Cut512p
set_option autoImplicit false

namespace Falcon4x.F512p
open Falcon4x

theorem evs : cf.ev.all (evK t0 (form t0 .l 64) ks ps) = true := by decide +kernel
theorem prd : chkP cf p4.t t0 (form t0 .l 64) p4.po ks ps = true := by decide +kernel
theorem pow : chkE cf = true := by decide +kernel

end Falcon4x.F512p
