/- SPDX-License-Identifier: MIT
   The coefficients of the result. -/
import Falcon4x.Cut1024p
set_option autoImplicit false

namespace Falcon4x.F1024p
open Falcon4x

theorem res : chkD cf p7.t (form t0 p7.t 64) s7.m = true := by decide +kernel

end Falcon4x.F1024p
