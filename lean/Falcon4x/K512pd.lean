/- SPDX-License-Identifier: MIT
   The coefficients of the result. -/
import Falcon4x.Cut512p
set_option autoImplicit false

namespace Falcon4x.F512p
open Falcon4x

theorem res : chkD cf p4.t (form t0 p4.t 64) s4.m = true := by decide +kernel

end Falcon4x.F512p
