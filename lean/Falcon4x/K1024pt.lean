/- SPDX-License-Identifier: MIT
   The operations. -/
import Falcon4x.Cut1024p
set_option autoImplicit false

namespace Falcon4x.F1024p
open Falcon4x

theorem out : (leqV s7.st [.c 1875, .v 4611, .v 1, .p 0 8992, .c 160, .v 4598] && veqV s7.lo (.p 0 11040) && Nat.beq s7.pc stop) = true := by decide +kernel
theorem t0r : rng cf.n0 s7.n t0 1 0 = true := by decide +kernel
theorem l1_ok : (leqN s1.ns.reverse l1 && wf l1 cf.n0 && tabOK t0 l1 cf.n0 && Nat.beq s1.n (cf.n0 + l1.length)) = true := by decide +kernel
theorem l2_ok : (leqN s2.ns.reverse l2 && wf l2 s1.n && tabOK t0 l2 s1.n && Nat.beq s2.n (s1.n + l2.length)) = true := by decide +kernel
theorem l3_ok : (leqN s3.ns.reverse l3 && wf l3 s2.n && tabOK t0 l3 s2.n && Nat.beq s3.n (s2.n + l3.length)) = true := by decide +kernel
theorem l4_ok : (leqN s4.ns.reverse l4 && wf l4 s3.n && tabOK t0 l4 s3.n && Nat.beq s4.n (s3.n + l4.length)) = true := by decide +kernel
theorem l5_ok : (leqN s5.ns.reverse l5 && wf l5 s4.n && tabOK t0 l5 s4.n && Nat.beq s5.n (s4.n + l5.length)) = true := by decide +kernel
theorem l6_ok : (leqN s6.ns.reverse l6 && wf l6 s5.n && tabOK t0 l6 s5.n && Nat.beq s6.n (s5.n + l6.length)) = true := by decide +kernel
theorem l7_ok : (leqN s7.ns.reverse l7 && wf l7 s6.n && tabOK t0 l7 s6.n && Nat.beq s7.n (s6.n + l7.length)) = true := by decide +kernel

end Falcon4x.F1024p
