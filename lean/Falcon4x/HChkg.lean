/- SPDX-License-Identifier: MIT
   The segments of HDef.lean on the code of test/f1600x4_falcon_8024.hex. -/
import Falcon4x.HDef
import Falcon4x.HImgg
set_option autoImplicit false

namespace Falcon4x.HG
open Falcon4x MLDSA.KS.H4

def hp : HP := ⟨l_setup, l_buf, l_emit, l_emit1, l_emit2, l_cmp, l_cmp1, l_permute, l_emit - 1, l_again1 + 7, l_state3, l_squeeze, l_sq0, l_sq1, l_sq2⟩

theorem kK : segOK B J (sgK hp K) = true := by decide +kernel
theorem kA : segOK B J (sgA hp K) = true := by decide +kernel
theorem kE2 : ((List.range 2).all fun j => segK B J (knP 2 j) (sgE0 hp K 2 j) && segK B J (knP 2 j) (sgE1 hp K 2 j)) = true := by decide +kernel
theorem kE4 : ((List.range 4).all fun j => segK B J (knP 4 j) (sgE0 hp K 4 j) && segK B J (knP 4 j) (sgE1 hp K 4 j)) = true := by decide +kernel
theorem kC : segOK B J (sgC hp K) = true := by decide +kernel
theorem kS : segOK B J (sgS hp K) = true := by decide +kernel
theorem kQ0 : segOK B J (sgQ0 hp) = true := by decide +kernel
theorem kQ1 : segCl B J clA (sgQ1 hp) = true := by decide +kernel

end Falcon4x.HG
