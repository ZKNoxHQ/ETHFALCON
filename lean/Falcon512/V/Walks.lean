/- SPDX-License-Identifier: MIT
   The paths of ZKNOX_falcon512: both entries up to the first call, the refusals of a wrong length, the code between the calls. -/
import Falcon512.V.Img
import Falcon4x.Front
set_option autoImplicit false

namespace Falcon512.V
open Falcon4x MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- Verify(bytes,bytes32,bytes) up to the test of the lengths. -/
def hd1 : List Sim.Ev :=
  [.wr 82 [.c 64, .c 128], .pu 54 [], .pu 16 [.v 2, .c 4], .pu 21 [.v 3], .jz (.v 4) false, .pu 53 [.c 0], .pu 28 [.c 224, .v 5],
  .pu 20 [.c 38458136, .v 6], .jz (.v 7) false, .pu 52 [], .jz (.v 8) true, .pu 54 [], .pu 1 [.v 9, .c M4], .pu 18 [.v 10, .c 96], .jz (.v 11) true,
  .pu 53 [.c 4], .pu 17 [.v 12, .c M64], .jz (.v 13) true, .pu 54 [], .pu 1 [.c 4, .v 12], .pu 1 [.v 15, .c 31], .pu 18 [.v 16, .v 14], .pu 21 [.v 17],
  .jz (.v 18) true, .pu 53 [.v 15], .pu 17 [.v 19, .c M64], .jz (.v 20) true, .pu 1 [.v 15, .c 32], .pu 1 [.v 15, .v 19], .pu 1 [.v 22, .c 32],
  .pu 17 [.v 23, .v 14], .jz (.v 24) true, .pu 53 [.c 68], .pu 17 [.v 25, .c M64], .jz (.v 26) true, .pu 54 [], .pu 1 [.c 4, .v 25],
  .pu 1 [.v 28, .c 31], .pu 18 [.v 29, .v 27], .pu 21 [.v 30], .jz (.v 31) true, .pu 53 [.v 28], .pu 17 [.v 32, .c M64], .jz (.v 33) true,
  .pu 1 [.v 28, .c 32], .pu 1 [.v 28, .v 32], .pu 1 [.v 35, .c 32], .pu 17 [.v 36, .v 27], .jz (.v 37) true, .pu 53 [.c 36], .pu 20 [.c 896, .v 19],
  .pu 21 [.v 39]]
/-- Verify(bytes,bytes,bytes) up to the test of the lengths. -/
def hd2 : List Sim.Ev :=
  [.wr 82 [.c 64, .c 128], .pu 54 [], .pu 16 [.v 2, .c 4], .pu 21 [.v 3], .jz (.v 4) false, .pu 53 [.c 0], .pu 28 [.c 224, .v 5],
  .pu 20 [.c 38458136, .v 6], .jz (.v 7) true, .pu 20 [.c 563003299, .v 6], .jz (.v 8) true, .pu 20 [.c 1874621301, .v 6], .jz (.v 9) true,
  .pu 20 [.c 3567968452, .v 6], .jz (.v 10) true, .pu 20 [.c 3733934241, .v 6], .jz (.v 11) false, .pu 52 [], .jz (.v 12) true, .pu 54 [],
  .pu 1 [.v 13, .c M4], .pu 18 [.v 14, .c 96], .jz (.v 15) true, .pu 53 [.c 4], .pu 17 [.v 16, .c M64], .jz (.v 17) true, .pu 54 [], .pu 1 [.c 4, .v 16],
  .pu 1 [.v 19, .c 31], .pu 18 [.v 20, .v 18], .pu 21 [.v 21], .jz (.v 22) true, .pu 53 [.v 19], .pu 17 [.v 23, .c M64], .jz (.v 24) true,
  .pu 1 [.v 19, .c 32], .pu 1 [.v 19, .v 23], .pu 1 [.v 26, .c 32], .pu 17 [.v 27, .v 18], .jz (.v 28) true, .pu 53 [.c 36], .pu 17 [.v 29, .c M64],
  .jz (.v 30) true, .pu 54 [], .pu 1 [.c 4, .v 29], .pu 1 [.v 32, .c 31], .pu 18 [.v 33, .v 31], .pu 21 [.v 34], .jz (.v 35) true, .pu 53 [.v 32],
  .pu 17 [.v 36, .c M64], .jz (.v 37) true, .pu 1 [.v 32, .c 32], .pu 1 [.v 32, .v 36], .pu 1 [.v 39, .c 32], .pu 17 [.v 40, .v 31], .jz (.v 41) true,
  .pu 53 [.c 68], .pu 17 [.v 42, .c M64], .jz (.v 43) true, .pu 54 [], .pu 1 [.c 4, .v 42], .pu 1 [.v 45, .c 31], .pu 18 [.v 46, .v 44], .pu 21 [.v 47],
  .jz (.v 48) true, .pu 53 [.v 45], .pu 17 [.v 49, .c M64], .jz (.v 50) true, .pu 1 [.v 45, .c 32], .pu 1 [.v 45, .v 49], .pu 1 [.v 52, .c 32],
  .pu 17 [.v 53, .v 44], .jz (.v 54) true, .pu 20 [.c 896, .v 23], .pu 21 [.v 55]]
/-- Then the lengths are right: the input of the first call. -/
def tl1 : List Sim.Ev :=
  [.jz (.v 39) false, .pu 20 [.v 32, .c 808], .pu 21 [.v 41], .jz (.v 42) true, .pu 81 [.c 64], .pu 1 [.v 43, .c 40], .wr 82 [.v 44, .v 38],
  .wr 55 [.v 43, .v 34, .c 40], .pu 90 []]
/-- A signature of another length. -/
def bs1 (f : Nat) : List Sim.Ev :=
  [.jz (.v 39) false, .pu 20 [.v 32, .c 808], .pu 21 [.v 41], .jz (.v 42) false, .pu 81 [.c 64], .pu 22 [.c f, .c f], .wr 82 [.v 43, .v 44]]
/-- A key of another length. -/
def bk1 (f : Nat) : List Sim.Ev :=
  [.jz (.v 39) true, .jz (.v 40) false, .pu 81 [.c 64], .pu 22 [.c f, .c f], .wr 82 [.v 41, .v 42]]
/-- The lengths are right: the input of the first call. -/
def tl2 : List Sim.Ev :=
  [.jz (.v 55) false, .pu 20 [.v 49, .c 808], .pu 21 [.v 57], .jz (.v 58) true, .pu 81 [.c 64], .pu 1 [.v 59, .c 40], .wr 55 [.v 60, .v 38, .v 36],
  .wr 55 [.v 59, .v 51, .c 40], .pu 1 [.v 36, .c 40], .pu 90 []]
/-- A signature of another length. -/
def bs2 (f : Nat) : List Sim.Ev :=
  [.jz (.v 55) false, .pu 20 [.v 49, .c 808], .pu 21 [.v 57], .jz (.v 58) false, .pu 81 [.c 64], .pu 22 [.c f, .c f], .wr 82 [.v 59, .v 60]]
/-- A key of another length. -/
def bk2 (f : Nat) : List Sim.Ev :=
  [.jz (.v 55) true, .jz (.v 56) false, .pu 81 [.c 64], .pu 22 [.c f, .c f], .wr 82 [.v 57, .v 58]]
def br1 : List Bool := [false, false, true, true, true, true, true, true, true, true, true, true]
def br2 : List Bool := [false, true, true, true, true, false, true, true, true, true, true, true, true, true, true, true, true, true, true, true]
theorem w1 : walk img 4502 3000 0 [] 2 (br1 ++ [false, true]) = some (hd1 ++ tl1, 4502, [.v 45, .v 0, .v 43, .c 72, .v 43, .c 1024, .v 21, .v 34, .v 43, .c 241, .c 32, .v 6]) := by decide +kernel
theorem w1s : walk img 282 3000 0 [] 2 (br1 ++ [false, false]) = some (hd1 ++ bs1 FAILW, 282, [.v 43, .c 32, .v 6]) := by decide +kernel
theorem w1k : walk img 282 3000 0 [] 2 (br1 ++ [true, false]) = some (hd1 ++ bk1 FAILW, 282, [.v 41, .c 32, .v 6]) := by decide +kernel
theorem w2 : walk img 4798 3000 0 [] 2 (br2 ++ [false, true]) = some (hd2 ++ tl2, 4798, [.v 62, .v 0, .v 59, .v 61, .v 59, .c 1024, .v 25, .v 51, .v 59, .c 241, .c 32]) := by decide +kernel
theorem w2s : walk img 282 3000 0 [] 2 (br2 ++ [false, false]) = some (hd2 ++ bs2 FAILW, 282, [.v 59, .c 32]) := by decide +kernel
theorem w2k : walk img 282 3000 0 [] 2 (br2 ++ [true, false]) = some (hd2 ++ bk2 FAILW, 282, [.v 57, .c 32]) := by decide +kernel
def ev_a2 : List Sim.Ev :=
  [.pu 61 [], .pu 20 [.v 6, .c 1024], .pu 22 [.v 7, .c 1], .pu 21 [.v 8], .jz (.v 9) true, .pu 1 [.v 4, .c 1024], .wr 55 [.v 10, .v 2, .c 896],
  .pu 1 [.v 3, .c 40], .pu 1 [.v 4, .c 1920], .wr 55 [.v 12, .v 11, .c 768], .pu 90 []]
theorem wa2 : walk img 4578 3000 4503 [.c 1, .v 2, .v 3, .v 4, .c 241, .c 32, .v 5] 6 [true] = some (ev_a2, 4578, [.v 13, .v 1, .v 4, .c 2688, .c 0, .c 32, .c 241, .c 32, .v 5]) := by decide +kernel
def ev_a2f : List Sim.Ev :=
  [.pu 61 [], .pu 20 [.v 6, .c 1024], .pu 22 [.v 7, .c 0], .pu 21 [.v 8], .jz (.v 9) false]
theorem wa2f : walk img 286 3000 4503 [.c 0, .v 2, .v 3, .v 4, .c 241, .c 32, .v 5] 6 [false] = some (ev_a2f, 286, [.c 0, .c 0, .v 2, .v 3, .v 4, .c 241, .c 32, .v 5]) := by decide +kernel
def ev_a3n (f : Nat) : List Sim.Ev :=
  [.pu 61 [], .pu 20 [.v 3, .c 32], .pu 22 [.v 4, .c 1], .pu 21 [.v 5], .jz (.v 6) true, .pu 81 [.c 0], .pu 21 [.v 7], .jz (.v 8) false, .pu 81 [.c 64],
  .pu 22 [.c f, .c f], .wr 82 [.v 9, .v 10]]
theorem wa3n : walk img 282 3000 4579 [.c 1, .c 241, .c 32, .v 2] 3 [true, false] = some (ev_a3n FAILW, 282, [.v 9, .c 32, .v 2]) := by decide +kernel
def ev_a3y (x f : Nat) : List Sim.Ev :=
  [.pu 61 [], .pu 20 [.v 3, .c 32], .pu 22 [.v 4, .c 1], .pu 21 [.v 5], .jz (.v 6) true, .pu 81 [.c 0], .pu 21 [.v 7], .jz (.v 8) true, .pu 81 [.c 64],
  .pu 22 [.c x, .c f], .wr 82 [.v 9, .v 10]]
theorem wa3y : walk img 282 3000 4579 [.c 1, .c 241, .c 32, .v 2] 3 [true, true] = some (ev_a3y (0x24ad318 * 2^224) FAILW, 282, [.v 9, .c 32, .v 2]) := by decide +kernel
def ev_b2 : List Sim.Ev :=
  [.pu 61 [], .pu 20 [.v 5, .c 1024], .pu 22 [.v 6, .c 1], .pu 21 [.v 7], .jz (.v 8) true, .pu 1 [.v 4, .c 1024], .wr 55 [.v 9, .v 2, .c 896],
  .pu 1 [.v 3, .c 40], .pu 1 [.v 4, .c 1920], .wr 55 [.v 11, .v 10, .c 768], .pu 90 []]
theorem wb2 : walk img 4874 3000 4799 [.c 1, .v 2, .v 3, .v 4, .c 241, .c 32] 5 [true] = some (ev_b2, 4874, [.v 12, .v 1, .v 4, .c 2688, .c 0, .c 32, .c 241, .c 32]) := by decide +kernel
def ev_b2f : List Sim.Ev :=
  [.pu 61 [], .pu 20 [.v 5, .c 1024], .pu 22 [.v 6, .c 0], .pu 21 [.v 7], .jz (.v 8) false]
theorem wb2f : walk img 286 3000 4799 [.c 0, .v 2, .v 3, .v 4, .c 241, .c 32] 5 [false] = some (ev_b2f, 286, [.c 0, .c 0, .v 2, .v 3, .v 4, .c 241, .c 32]) := by decide +kernel
def ev_b3n (f : Nat) : List Sim.Ev :=
  [.pu 61 [], .pu 20 [.v 2, .c 32], .pu 22 [.v 3, .c 1], .pu 21 [.v 4], .jz (.v 5) true, .pu 81 [.c 0], .pu 21 [.v 6], .jz (.v 7) false, .pu 81 [.c 64],
  .pu 22 [.c f, .c f], .wr 82 [.v 8, .v 9]]
theorem wb3n : walk img 282 3000 4875 [.c 1, .c 241, .c 32] 2 [true, false] = some (ev_b3n FAILW, 282, [.v 8, .c 32]) := by decide +kernel
def ev_b3y (f : Nat) : List Sim.Ev :=
  [.pu 61 [], .pu 20 [.v 2, .c 32], .pu 22 [.v 3, .c 1], .pu 21 [.v 4], .jz (.v 5) true, .pu 81 [.c 0], .pu 21 [.v 6], .jz (.v 7) true, .pu 53 [.c 0],
  .pu 22 [.v 8, .c f], .pu 81 [.c 64], .pu 22 [.v 9, .c f], .wr 82 [.v 10, .v 11]]
theorem wb3y : walk img 282 3000 4875 [.c 1, .c 241, .c 32] 2 [true, true] = some (ev_b3y FAILW, 282, [.v 10, .c 32]) := by decide +kernel
theorem ef_ret : isEf img 282 0xf3 = true := by decide +kernel
theorem ef_rev : isEf img 286 0xfd = true := by decide +kernel
theorem cd_1 : natCode img.N img.n 4502 = 0xfa := by decide +kernel
theorem cd_2 : natCode img.N img.n 4578 = 0xfa := by decide +kernel
theorem cd_3 : natCode img.N img.n 4798 = 0xfa := by decide +kernel
theorem cd_4 : natCode img.N img.n 4874 = 0xfa := by decide +kernel

end Falcon512.V
