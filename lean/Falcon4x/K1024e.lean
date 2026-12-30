/- SPDX-License-Identifier: MIT
   The words of s2 and of the key, the products, the sums of powers. -/
import Falcon4x.Cut1024
set_option autoImplicit false

namespace Falcon4x.F1024
open Falcon4x

theorem evs : cf.ev.all (evK t0 (form t0 .l 64) ks ps) = true := by decide +kernel
theorem prd : chkP cf p7.t t0 (form t0 .l 64) p7.po ks ps = true := by decide +kernel
theorem pow : chkE cf = true := by decide +kernel

end Falcon4x.F1024
