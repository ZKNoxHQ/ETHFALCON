/- SPDX-License-Identifier: MIT
   The paths of ZKNOX_falcon1024_verity: from the entry to the first call, the refusals, the code between the calls, the answer. -/
import Falcon1024v.V.Img
import Falcon4x.Front
set_option autoImplicit false

namespace Falcon1024v.V
open Falcon4x MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- The code hash of the hash-to-point kernel. -/
def HASH : Nat := 0xf53de3b186e1aa7ae4cae623420737fe5c1721b5c5179b55c704590326dba4da

/-- The checks of the ABI, and the comparison of the code hash. -/
def hd (H : Nat) : List Sim.Ev :=
  [.wr 82 [.c 64, .c 128], .pu 54 [], .pu 16 [.v 3, .c 4], .pu 21 [.v 4], .jz (.v 5) false, .pu 53 [.c 0], .pu 28 [.c 224, .v 6],
   .pu 20 [.c 498175869, .v 7], .jz (.v 8) true, .pu 20 [.c 1056877249, .v 7], .jz (.v 9) false, .pu 52 [], .jz (.v 10) true, .pu 54 [],
   .pu 1 [.v 11, .c M4], .pu 18 [.v 12, .c 128], .jz (.v 13) true, .pu 53 [.c 4], .pu 17 [.v 14, .c M64], .jz (.v 15) true, .pu 54 [],
   .pu 1 [.c 4, .v 14], .pu 1 [.v 17, .c 31], .pu 18 [.v 18, .v 16], .pu 21 [.v 19], .jz (.v 20) true, .pu 53 [.v 17], .pu 17 [.v 21, .c M64],
   .jz (.v 22) true, .pu 1 [.v 17, .c 32], .pu 1 [.v 17, .v 21], .pu 1 [.v 24, .c 32], .pu 17 [.v 25, .v 16], .jz (.v 26) true, .pu 53 [.c 36],
   .pu 17 [.v 27, .c M64], .jz (.v 28) true, .pu 54 [], .pu 1 [.c 4, .v 27], .pu 1 [.v 30, .c 31], .pu 18 [.v 31, .v 29], .pu 21 [.v 32],
   .jz (.v 33) true, .pu 53 [.v 30], .pu 17 [.v 34, .c M64], .jz (.v 35) true, .pu 1 [.v 30, .c 32], .pu 1 [.v 30, .v 34], .pu 1 [.v 37, .c 32],
   .pu 17 [.v 38, .v 29], .jz (.v 39) true, .pu 53 [.c 68], .pu 17 [.v 40, .c M64], .jz (.v 41) true, .pu 54 [], .pu 1 [.c 4, .v 40],
   .pu 1 [.v 43, .c 31], .pu 18 [.v 44, .v 42], .pu 21 [.v 45], .jz (.v 46) true, .pu 53 [.v 43], .pu 17 [.v 47, .c M64], .jz (.v 48) true,
   .pu 1 [.v 43, .c 32], .pu 27 [.c 5, .v 47], .pu 1 [.v 50, .v 43], .pu 1 [.v 51, .c 32], .pu 17 [.v 52, .v 42], .jz (.v 53) true, .pu 53 [.c 100],
   .pu 17 [.v 54, .c M64], .jz (.v 55) true, .pu 54 [], .pu 1 [.c 4, .v 54], .pu 1 [.v 57, .c 31], .pu 18 [.v 58, .v 56], .pu 21 [.v 59],
   .jz (.v 60) true, .pu 53 [.v 57], .pu 17 [.v 61, .c M64], .jz (.v 62) true, .pu 1 [.v 57, .c 32], .pu 27 [.c 5, .v 61], .pu 1 [.v 64, .v 57],
   .pu 1 [.v 65, .c 32], .pu 17 [.v 66, .v 56], .jz (.v 67) true, .pu 63 [.v 0], .pu 3 [.v 68, .c H]]
/-- The lengths are right: the input of the first call. -/
def tl : List Sim.Ev :=
  [.jz (.v 69) true, .pu 3 [.c 40, .v 34], .jz (.v 70) true, .pu 3 [.c 64, .v 47], .jz (.v 71) true, .pu 3 [.c 64, .v 61], .jz (.v 72) true,
   .pu 81 [.c 64], .pu 1 [.v 73, .c 8192], .wr 55 [.v 74, .v 36, .c 40], .pu 1 [.v 73, .c 8232], .wr 55 [.v 75, .v 23, .v 21], .pu 1 [.v 73, .c 6144],
   .pu 1 [.v 21, .c 40], .pu 90 []]
/-- Another code at the address of the hash-to-point kernel. -/
def eH (x0 : Nat) : List Sim.Ev :=
  [.jz (.v 69) false, .wr 82 [.c 0, .c x0]]
/-- A salt of another length. -/
def eSalt (x0 x1 : Nat) : List Sim.Ev :=
  [.jz (.v 69) true, .pu 3 [.c 40, .v 34], .jz (.v 70) false, .pu 81 [.c 64], .wr 82 [.v 71, .c x0], .pu 1 [.v 71, .c 4], .wr 82 [.v 72, .c 32],
   .pu 1 [.v 71, .c 36], .wr 82 [.v 73, .c 19], .pu 1 [.v 71, .c 68], .wr 82 [.v 74, .c x1]]
/-- An s2 of another length. -/
def eS2 (x0 x1 : Nat) : List Sim.Ev :=
  [.jz (.v 69) true, .pu 3 [.c 40, .v 34], .jz (.v 70) true, .pu 3 [.c 64, .v 47], .jz (.v 71) false, .pu 81 [.c 64], .wr 82 [.v 72, .c x0],
   .pu 1 [.v 72, .c 4], .wr 82 [.v 73, .c 32], .pu 1 [.v 72, .c 36], .wr 82 [.v 74, .c 17], .pu 1 [.v 72, .c 68], .wr 82 [.v 75, .c x1]]
/-- A key of another length. -/
def eKey (x0 x1 : Nat) : List Sim.Ev :=
  [.jz (.v 69) true, .pu 3 [.c 40, .v 34], .jz (.v 70) true, .pu 3 [.c 64, .v 47], .jz (.v 71) true, .pu 3 [.c 64, .v 61], .jz (.v 72) false,
   .pu 81 [.c 64], .wr 82 [.v 73, .c x0], .pu 1 [.v 73, .c 4], .wr 82 [.v 74, .c 32], .pu 1 [.v 73, .c 36], .wr 82 [.v 75, .c 19],
   .pu 1 [.v 73, .c 68], .wr 82 [.v 76, .c x1]]
/-- From the first call to the second. -/
def e1 : List Sim.Ev :=
  [.pu 61 [], .pu 20 [.v 7, .c 2048], .pu 22 [.v 8, .v 3], .wr 55 [.c 128, .v 4, .c 2048], .pu 90 []]
/-- From the second call to the third. -/
def e2 : List Sim.Ev :=
  [.pu 22 [.v 3, .v 4], .pu 61 [], .pu 20 [.v 8, .c 4160], .pu 22 [.v 9, .v 7], .pu 81 [.c 4224], .pu 81 [.c 4256], .wr 55 [.c 4224, .v 5, .c 2048],
   .pu 90 []]
/-- After the third call: the answer. -/
def e3 : List Sim.Ev :=
  [.pu 22 [.v 3, .v 4], .pu 61 [], .pu 20 [.v 9, .c 64], .pu 22 [.v 10, .v 8], .pu 21 [.v 11], .jz (.v 12) true, .pu 81 [.c 128],
   .pu 23 [.v 13, .v 5], .pu 81 [.c 160], .pu 1 [.v 15, .v 6], .pu 17 [.v 16, .c 70265242], .pu 21 [.v 17], .pu 21 [.v 14], .pu 22 [.v 19, .v 18],
   .pu 81 [.c 64], .pu 21 [.v 20], .pu 21 [.v 22], .wr 82 [.v 21, .v 23]]
/-- After the third call, when one of the three has failed. -/
def e3r : List Sim.Ev :=
  [.pu 22 [.v 3, .v 4], .pu 61 [], .pu 20 [.v 9, .c 64], .pu 22 [.v 10, .v 8], .pu 21 [.v 11], .jz (.v 12) false, .wr 82 [.c 0, .c 1748576504]]
def br0 : List Bool := [false, true, false] ++ List.replicate 18 true
theorem w_tl : walk img 713 3000 0 [] 3 (br0 ++ [true, true, true, true]) = some (hd HASH ++ tl, 713, [.v 78, .v 0, .v 74, .v 77, .v 76, .c 2048, .c 2048, .v 49, .v 73, .v 63, .v 7]) := by decide +kernel
theorem w_eH : walk img 1210 3000 0 [] 3 (br0 ++ [false]) = some (hd HASH ++ eH 33334610797268594966853907022814883093307685942626547686296534587999722143744, 1210, [.c 0, .c 4, .v 34, .v 47, .v 61, .v 21, .v 36, .v 0, .v 49, .v 23, .v 63, .v 7]) := by decide +kernel
theorem w_eSalt : walk img 1170 3000 0 [] 3 (br0 ++ [true, false]) = some (hd HASH ++ eSalt 3963877391197344453575983046348115674221700746820753546331534351508065746944 47688019310969423947926839309052935268753423306886012515559819253954935521280, 1170, [.v 71, .c 100, .v 47, .v 61, .v 21, .v 36, .v 0, .v 49, .v 23, .v 63, .v 7]) := by decide +kernel
theorem w_eS2 : walk img 1076 3000 0 [] 3 (br0 ++ [true, true, false]) = some (hd HASH ++ eS2 3963877391197344453575983046348115674221700746820753546331534351508065746944 47688019310969423947922309157127737852481828611626264661727167407705045336064, 1076, [.v 72, .c 100, .v 61, .v 21, .v 36, .v 0, .v 49, .v 23, .v 63, .v 7]) := by decide +kernel
theorem w_eKey : walk img 982 3000 0 [] 3 (br0 ++ [true, true, true, false]) = some (hd HASH ++ eKey 3963877391197344453575983046348115674221700746820753546331534351508065746944 47688019310969423947806062479855776008822397544511048183378095396366497873920, 982, [.v 73, .c 100, .v 21, .v 36, .v 0, .v 49, .v 23, .v 63, .v 7]) := by decide +kernel
theorem w_e1 : walk img 763 3000 714 [.v 3, .c 2048, .v 4, .c 128, .v 5, .v 6] 7 [] = some (e1, 763, [.v 10, .v 1, .c 128, .c 2048, .c 128, .c 4160, .v 9, .c 128, .v 5, .v 6]) := by decide +kernel
theorem w_e2 : walk img 833 3000 764 [.v 3, .v 4, .c 128, .v 5, .v 6] 7 [] = some (e2, 833, [.v 13, .v 2, .c 128, .c 8192, .c 128, .c 64, .v 10, .v 11, .c 128, .v 12, .v 6]) := by decide +kernel
theorem w_e3 : walk img 875 3000 834 [.v 3, .v 4, .v 5, .c 128, .v 6, .v 7] 8 [true] = some (e3, 875, [.v 21, .c 32, .v 7]) := by decide +kernel
theorem w_e3r : walk img 888 3000 834 [.v 3, .v 4, .v 5, .c 128, .v 6, .v 7] 8 [false] = some (e3r, 888, [.c 28, .c 4, .v 5, .c 128, .v 6, .v 7]) := by decide +kernel
theorem ef_ret : isEf img 875 0xf3 = true := by decide +kernel
theorem ef_eH : isEf img 1210 0xfd = true := by decide +kernel
theorem ef_eSalt : isEf img 1170 0xfd = true := by decide +kernel
theorem ef_eS2 : isEf img 1076 0xfd = true := by decide +kernel
theorem ef_eKey : isEf img 982 0xfd = true := by decide +kernel
theorem ef_e3r : isEf img 888 0xfd = true := by decide +kernel
theorem ca_713 : isEf img 713 0xfa = true := by decide +kernel
theorem ca_763 : isEf img 763 0xfa = true := by decide +kernel
theorem ca_833 : isEf img 833 0xfa = true := by decide +kernel

end Falcon1024v.V
