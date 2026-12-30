/- SPDX-License-Identifier: MIT
   The sampler in the bytecode of ZKNOX_falcon1024p_shake4x. -/
import Falcon4x.SampT
import Falcon4x.Img1024p
set_option autoImplicit false

namespace Falcon4x.F1024p
open Falcon4x MLDSA.KS.H4.Sim

def sp : SP := ⟨1792, 4322, 4332, 4481, 1834, 257, (some 1834), 2176, 1024, (2^256 - 32)⟩

theorem sw : SWalk img sp := by constructor <;> decide +kernel

theorem hw : HWalk img sp [.c 1875, .v 1, .v 4, .v 2, .c 160, .v 3] [.v 3] := by constructor <;> decide +kernel

/-- The end of the frame, for a call of verify(bytes,bytes32,bytes) (tw1) and of verify(bytes,bytes,bytes) (tw2). -/
theorem tw1 : TWalk img sp 70265242 (some (0x24ad318 * 2^224)) 256 [.c 1875, .v 1, .v 4, .v 2, .c 160, .v 3] [.v 1] [.c 1197, .c 215, .c 32] := ⟨by decide +kernel, by decide +kernel, by decide +kernel, by decide +kernel, by decide +kernel⟩

theorem tw2 : TWalk img sp 70265242 none 256 [.c 1875, .v 1, .v 4, .v 2, .c 160, .v 3] [.v 1] [.c 1528, .c 215, .c 32] := ⟨by decide +kernel, by decide +kernel, by decide +kernel, by decide +kernel, by decide +kernel⟩

end Falcon4x.F1024p
