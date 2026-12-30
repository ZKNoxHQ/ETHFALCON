/- SPDX-License-Identifier: MIT
   The sampler in the bytecode of ZKNOX_falcon512_shake4x. -/
import Falcon4x.SampT
import Falcon4x.Img512
set_option autoImplicit false

namespace Falcon4x.F512
open Falcon4x MLDSA.KS.H4.Sim

def sp : SP := ⟨2088, 2318, 2328, 2477, 2204, 272, none, 1088, 512, 2016⟩

theorem sw : SWalk img sp := by constructor <;> decide +kernel

theorem hw : HWalk img sp [.c 3367, .v 1, .v 2, .c 160, .v 3, .v 4] [] := by constructor <;> decide +kernel

/-- The end of the frame, for a call of verify(bytes,bytes32,bytes) (tw1) and of verify(bytes,bytes,bytes) (tw2). -/
theorem tw1 : TWalk img sp 34034726 (some (0x24ad318 * 2^224)) 271 [.c 3367, .v 1, .v 2, .c 160, .v 3, .v 4] [] [.c 1462, .c 230, .c 32] := ⟨by decide +kernel, by decide +kernel, by decide +kernel, by decide +kernel, by decide +kernel⟩

theorem tw2 : TWalk img sp 34034726 none 271 [.c 3367, .v 1, .v 2, .c 160, .v 3, .v 4] [] [.c 1679, .c 230, .c 32] := ⟨by decide +kernel, by decide +kernel, by decide +kernel, by decide +kernel, by decide +kernel⟩

end Falcon4x.F512
