/- SPDX-License-Identifier: MIT
   ZKNOX_falcon1024p_shake4x: the certificate of the arithmetic, the walks of the sampler and of the end, together. -/
import Falcon4x.Core
import Falcon4x.Fin1024p
import Falcon4x.Sw1024p
set_option autoImplicit false

namespace Falcon4x.F1024p
open Falcon4x MLDSA.KS.H4.Sim

theorem kit : Kit cf img sp 13 start1024p t0 [(s1, l1, p1), (s2, l2, p2), (s3, l3, p3), (s4, l4, p4), (s5, l5, p5), (s6, l6, p6), (s7, l7, p7)] ks ps
    [.c 1875, .v 4611, .v 1, .p 0 8992, .c 160, .v 4598] 11040 8992 [.c 1875, .v 1, .v 4, .v 2, .c 160, .v 3] [.v 3] (fun u => [u]) (fun _ => 1834) where
  cert := cert
  H := hw
  W := sw
  V := ⟨by decide +kernel, by decide +kernel⟩
  nf := rfl
  stv := fun _ _ => rfl
  kpe := fun _ => rfl
  xe := fun _ => rfl
  exe := fun _ _ => rfl
  okx := by intro u k h; cases h ; rfl
  n := rfl
  n0 := by decide
  n0k := by decide
  M0 := by decide
  ga := by
    intro b r h0 h1 h2
    have h2 : r ≤ 1024 := h2
    have h0 : b + 1048576 < 2^64 := h0
    show ((b + 8992 + r * 2 ^ 1 % 2^256) % 2^256 + (2^256 - 32)) % 2^256 = b + 32 * 281 + 2 * r - 32
    omega
  tot := by decide
  fit := by decide
  s1 := by decide
  c0 := by decide

/-- verify(bytes,bytes32,bytes). -/
theorem tail1 : Tail img sp 70265242 (some (0x24ad318 * 2^224)) 256 [.c 1875, .v 1, .v 4, .v 2, .c 160, .v 3] [.v 1] [.c 1197, .c 215, .c 32] (fun u => [u]) [1197, 215, 32] :=
  ⟨tw1, bd_all rfl, bd_all rfl, fun _ => rfl, fun _ _ _ => rfl, by decide⟩

/-- verify(bytes,bytes,bytes). -/
theorem tail2 : Tail img sp 70265242 none 256 [.c 1875, .v 1, .v 4, .v 2, .c 160, .v 3] [.v 1] [.c 1528, .c 215, .c 32] (fun u => [u]) [1528, 215, 32] :=
  ⟨tw2, bd_all rfl, bd_all rfl, fun _ => rfl, fun _ _ _ => rfl, by decide⟩

end Falcon4x.F1024p
