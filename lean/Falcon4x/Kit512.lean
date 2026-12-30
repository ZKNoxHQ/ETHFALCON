/- SPDX-License-Identifier: MIT
   ZKNOX_falcon512_shake4x: the certificate of the arithmetic, the walks of the sampler and of the end, together. -/
import Falcon4x.Core
import Falcon4x.Fin512
import Falcon4x.Sw512
set_option autoImplicit false

namespace Falcon4x.F512
open Falcon4x MLDSA.KS.H4.Sim

theorem kit : Kit cf img sp 13 start512 t0 [(s1, l1, p1), (s2, l2, p2), (s3, l3, p3), (s4, l4, p4)] ks ps
    [.c 3367, .v 9099, .p 0 1440, .c 160, .v 2366, .v 1] 4512 1440 [.c 3367, .v 1, .v 2, .c 160, .v 3, .v 4] [] (fun _ => []) (fun u => u) where
  cert := cert
  H := hw
  W := sw
  V := ⟨by decide +kernel, by decide +kernel⟩
  nf := rfl
  stv := fun _ _ => rfl
  kpe := fun _ => rfl
  xe := fun _ => rfl
  exe := fun _ _ => rfl
  okx := by intro u k h; cases h
  n := rfl
  n0 := by decide
  n0k := by decide
  M0 := by decide
  ga := by
    intro b r h0 h1 h2
    have h2 : r ≤ 512 := h2
    have h0 : b + 1048576 < 2^64 := h0
    show ((b + 1440 + r * 2 ^ 1 % 2^256) % 2^256 + 2016) % 2^256 = b + 32 * 109 + 2 * r - 32
    omega
  tot := by decide
  fit := by decide
  s1 := by decide
  c0 := by decide

/-- verify(bytes,bytes32,bytes). -/
theorem tail1 : Tail img sp 34034726 (some (0x24ad318 * 2^224)) 271 [.c 3367, .v 1, .v 2, .c 160, .v 3, .v 4] [] [.c 1462, .c 230, .c 32] (fun _ => []) [1462, 230, 32] :=
  ⟨tw1, bd_all rfl, bd_all rfl, fun _ => rfl, fun _ _ _ => rfl, by decide⟩

/-- verify(bytes,bytes,bytes). -/
theorem tail2 : Tail img sp 34034726 none 271 [.c 3367, .v 1, .v 2, .c 160, .v 3, .v 4] [] [.c 1679, .c 230, .c 32] (fun _ => []) [1679, 230, 32] :=
  ⟨tw2, bd_all rfl, bd_all rfl, fun _ => rfl, fun _ _ _ => rfl, by decide⟩

end Falcon4x.F512
