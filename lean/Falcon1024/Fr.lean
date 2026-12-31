/- SPDX-License-Identifier: MIT
   The entry of verify(bytes,bytes,uint256[],uint256[]): the checks of the ABI, the hash of the code of the helper, the lengths; and the
   answer to a call whose arguments do not have the right lengths, or with another code for the helper: REVERT. -/
import Falcon1024.NormS
import Falcon4x.World
set_option autoImplicit false

namespace Falcon1024
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

def fHd : List Evt :=
  [.wr 82 [.c 64, .c 128],
   .pu 54 [],
   .pu 16 [.v 1, .c 4],
   .pu 21 [.v 2],
   .jz (.v 3) false,
   .pu 53 [.c 0],
   .pu 28 [.c 224, .v 4],
   .pu 20 [.c 1056877249, .v 5],
   .jz (.v 6) false,
   .pu 52 [],
   .jz (.v 7) true,
   .pu 54 [],
   .pu 1 [.v 8, .c 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc],
   .pu 18 [.v 9, .c 128],
   .jz (.v 10) true,
   .pu 53 [.c 4],
   .pu 17 [.v 11, .c 18446744073709551615],
   .jz (.v 12) true,
   .pu 54 [],
   .pu 1 [.c 4, .v 11],
   .pu 1 [.v 14, .c 31],
   .pu 18 [.v 15, .v 13],
   .pu 21 [.v 16],
   .jz (.v 17) true,
   .pu 53 [.v 14],
   .pu 17 [.v 18, .c 18446744073709551615],
   .jz (.v 19) true,
   .pu 1 [.v 14, .c 32],
   .pu 1 [.v 14, .v 18],
   .pu 1 [.v 21, .c 32],
   .pu 17 [.v 22, .v 13],
   .jz (.v 23) true,
   .pu 53 [.c 36],
   .pu 17 [.v 24, .c 18446744073709551615],
   .jz (.v 25) true,
   .pu 54 [],
   .pu 1 [.c 4, .v 24],
   .pu 1 [.v 27, .c 31],
   .pu 18 [.v 28, .v 26],
   .pu 21 [.v 29],
   .jz (.v 30) true,
   .pu 53 [.v 27],
   .pu 17 [.v 31, .c 18446744073709551615],
   .jz (.v 32) true,
   .pu 1 [.v 27, .c 32],
   .pu 1 [.v 27, .v 31],
   .pu 1 [.v 34, .c 32],
   .pu 17 [.v 35, .v 26],
   .jz (.v 36) true,
   .pu 53 [.c 68],
   .pu 17 [.v 37, .c 18446744073709551615],
   .jz (.v 38) true,
   .pu 54 [],
   .pu 1 [.c 4, .v 37],
   .pu 1 [.v 40, .c 31],
   .pu 18 [.v 41, .v 39],
   .pu 21 [.v 42],
   .jz (.v 43) true,
   .pu 53 [.v 40],
   .pu 17 [.v 44, .c 18446744073709551615],
   .jz (.v 45) true,
   .pu 1 [.v 40, .c 32],
   .pu 27 [.c 5, .v 44],
   .pu 1 [.v 47, .v 40],
   .pu 1 [.v 48, .c 32],
   .pu 17 [.v 49, .v 39],
   .jz (.v 50) true,
   .pu 53 [.c 100],
   .pu 17 [.v 51, .c 18446744073709551615],
   .jz (.v 52) true,
   .pu 54 [],
   .pu 1 [.c 4, .v 51],
   .pu 1 [.v 54, .c 31],
   .pu 18 [.v 55, .v 53],
   .pu 21 [.v 56],
   .jz (.v 57) true,
   .pu 53 [.v 54],
   .pu 17 [.v 58, .c 18446744073709551615],
   .jz (.v 59) true,
   .pu 1 [.v 54, .c 32],
   .pu 27 [.c 5, .v 58],
   .pu 1 [.v 61, .v 54],
   .pu 1 [.v 62, .c 32],
   .pu 17 [.v 63, .v 53],
   .jz (.v 64) true,
   .pu 63 [.v 0],
   .pu 3 [.v 65, .c 0xf497d8e04ceac8ae4430fb0b09a92b890b5bd49526c3d11510987d9c7beeab]]
def fTl : List Evt :=
  [.jz (.v 66) true,
   .pu 3 [.v 31, .c 40],
   .jz (.v 67) true,
   .pu 3 [.c 64, .v 44],
   .jz (.v 68) true,
   .pu 3 [.c 64, .v 58],
   .jz (.v 69) true,
   .pu 81 [.c 64],
   .pu 22 [.c 2111, .c 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0],
   .pu 1 [.v 70, .v 71],
   .pu 16 [.v 72, .v 70],
   .pu 17 [.v 72, .c 18446744073709551615],
   .pu 23 [.v 74, .v 73],
   .jz (.v 75) true,
   .wr 82 [.c 64, .v 72],
   .wr 82 [.v 70, .c 64],
   .pu 1 [.v 70, .c 32],
   .pu 54 [],
   .wr 55 [.v 76, .v 77, .c 2048],
   .pu 81 [.c 64],
   .pu 22 [.c 2111, .c 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0],
   .pu 1 [.v 78, .v 79],
   .pu 16 [.v 80, .v 78],
   .pu 17 [.v 80, .c 18446744073709551615],
   .pu 23 [.v 82, .v 81],
   .jz (.v 83) true,
   .wr 82 [.c 64, .v 80],
   .wr 82 [.v 78, .c 64],
   .pu 1 [.v 78, .c 32],
   .pu 54 [],
   .wr 55 [.v 84, .v 85, .c 2048],
   .wr 55 [.v 76, .v 46, .c 2048],
   .wr 55 [.v 84, .v 60, .c 2048],
   .pu 54 [],
   .pu 17 [.v 31, .c 18446744073709551615],
   .jz (.v 87) true,
   .pu 1 [.c 31, .v 31],
   .pu 22 [.c 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0, .v 88],
   .pu 1 [.c 32, .v 89],
   .pu 81 [.c 64],
   .pu 1 [.v 90, .c 31],
   .pu 22 [.v 92, .c 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0],
   .pu 1 [.v 91, .v 93],
   .pu 16 [.v 94, .v 91],
   .pu 17 [.v 94, .c 18446744073709551615],
   .pu 23 [.v 96, .v 95],
   .jz (.v 97) true,
   .wr 82 [.c 64, .v 94],
   .wr 82 [.v 91, .v 31],
   .pu 1 [.v 33, .v 31],
   .pu 17 [.v 98, .v 86],
   .jz (.v 99) true,
   .pu 1 [.v 91, .c 32],
   .wr 55 [.v 100, .v 33, .v 31],
   .pu 1 [.v 91, .v 31],
   .pu 1 [.v 101, .c 32],
   .wr 82 [.v 102, .c 0],
   .pu 54 [],
   .pu 17 [.v 18, .c 18446744073709551615],
   .jz (.v 104) true,
   .pu 1 [.c 31, .v 18],
   .pu 22 [.c 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0, .v 105],
   .pu 1 [.c 32, .v 106],
   .pu 81 [.c 64],
   .pu 1 [.v 107, .c 31],
   .pu 22 [.v 109, .c 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0],
   .pu 1 [.v 108, .v 110],
   .pu 16 [.v 111, .v 108],
   .pu 17 [.v 111, .c 18446744073709551615],
   .pu 23 [.v 113, .v 112],
   .jz (.v 114) true,
   .wr 82 [.c 64, .v 111],
   .wr 82 [.v 108, .v 18],
   .pu 1 [.v 20, .v 18],
   .pu 17 [.v 115, .v 103],
   .jz (.v 116) true,
   .pu 1 [.v 108, .c 32],
   .wr 55 [.v 117, .v 20, .v 18],
   .pu 1 [.v 108, .v 18],
   .pu 1 [.v 118, .c 32],
   .wr 82 [.v 119, .c 0],
   .pu 81 [.v 70],
   .pu 20 [.v 120, .c 64],
   .pu 21 [.v 121],
   .jz (.v 121) false,
   .pu 81 [.v 78],
   .pu 20 [.v 123, .c 64],
   .pu 21 [.v 124],
   .jz (.v 125) true]
def fHash : List Evt :=
  [.jz (.v 66) false,
   .wr 82 [.c 0, .c 0x49b2b89a00000000000000000000000000000000000000000000000000000000]]
def fL1 : List Evt :=
  [.jz (.v 66) true,
   .pu 3 [.v 31, .c 40],
   .jz (.v 67) false,
   .wr 82 [.c 128, .c 0x8c379a000000000000000000000000000000000000000000000000000000000],
   .wr 82 [.c 132, .c 32],
   .wr 82 [.c 164, .c 19],
   .wr 82 [.c 196, .c 0x696e76616c69642073616c74206c656e67746800000000000000000000000000]]
def fL2 : List Evt :=
  [.jz (.v 66) true,
   .pu 3 [.v 31, .c 40],
   .jz (.v 67) true,
   .pu 3 [.c 64, .v 44],
   .jz (.v 68) false,
   .pu 81 [.c 64],
   .wr 82 [.v 69, .c 0x8c379a000000000000000000000000000000000000000000000000000000000],
   .pu 1 [.v 69, .c 4],
   .wr 82 [.v 70, .c 32],
   .pu 1 [.v 69, .c 36],
   .wr 82 [.v 71, .c 17],
   .pu 1 [.v 69, .c 68],
   .wr 82 [.v 72, .c 0x696e76616c6964207332206c656e677468000000000000000000000000000000]]
def fL3 : List Evt :=
  [.jz (.v 66) true,
   .pu 3 [.v 31, .c 40],
   .jz (.v 67) true,
   .pu 3 [.c 64, .v 44],
   .jz (.v 68) true,
   .pu 3 [.c 64, .v 58],
   .jz (.v 69) false,
   .pu 81 [.c 64],
   .wr 82 [.v 70, .c 0x8c379a000000000000000000000000000000000000000000000000000000000],
   .pu 1 [.v 70, .c 4],
   .wr 82 [.v 71, .c 32],
   .pu 1 [.v 70, .c 36],
   .wr 82 [.v 72, .c 19],
   .pu 1 [.v 70, .c 68],
   .wr 82 [.v 73, .c 0x696e76616c6964206e747468206c656e67746800000000000000000000000000]]
def fR : List Evt :=
  [.pu 17 [.v 1, .c 70265242],
   .pu 21 [.v 3],
   .pu 81 [.c 64],
   .pu 21 [.v 4],
   .pu 21 [.v 6],
   .wr 82 [.v 5, .v 7]]
def bF0 : List Bool := [false, false, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true]
theorem wF : walk img 1428 2000 0 [] 1 (bF0 ++ [true, true, true, true, true, true, true, true, true, true, true, true, false, true]) = some (fHd ++ fTl, 1428, [.v 91, .v 108, .v 0, .v 70, .v 78, .c 1344, .c 70265242, .c 664, .c 32, .v 5]) := by decide +kernel
theorem wHash : walk img 993 2000 0 [] 1 (bF0 ++ [false]) = some (fHd ++ fHash, 993, [.c 0, .c 4, .c 128, .v 44, .v 58, .v 31, .v 18, .v 0, .v 46, .v 33, .v 60, .v 20, .v 5]) := by decide +kernel
theorem wL1 : walk img 953 2000 0 [] 1 (bF0 ++ [true, false]) = some (fHd ++ fL1, 953, [.c 128, .c 100, .v 44, .v 58, .v 31, .v 18, .v 0, .v 46, .v 33, .v 60, .v 20, .v 5]) := by decide +kernel
theorem wL2 : walk img 861 2000 0 [] 1 (bF0 ++ [true, true, false]) = some (fHd ++ fL2, 861, [.v 69, .c 100, .v 58, .v 31, .v 18, .v 0, .v 46, .v 33, .v 60, .v 20, .v 5]) := by decide +kernel
theorem wL3 : walk img 767 2000 0 [] 1 (bF0 ++ [true, true, true, false]) = some (fHd ++ fL3, 767, [.v 70, .c 100, .v 31, .v 18, .v 0, .v 46, .v 33, .v 60, .v 20, .v 5]) := by decide +kernel
def stR : List Sl := [.v 1, .c 70265242, .c 664, .c 32, .v 2]
theorem wEnd : walk img 673 200 1344 stR 3 [] = some (fR, 673, [.v 5, .c 32, .v 2]) := by decide +kernel
theorem ef0 : isEf img 673 0xf3 = true := by decide +kernel
theorem ef1 : isEf img 993 0xfd = true := by decide +kernel
theorem ef2 : isEf img 953 0xfd = true := by decide +kernel
theorem ef3 : isEf img 861 0xfd = true := by decide +kernel
theorem ef4 : isEf img 767 0xfd = true := by decide +kernel

/-- The hash of the code of the helper, as the contract has it. -/
def HASH : Nat := 0xf497d8e04ceac8ae4430fb0b09a92b890b5bd49526c3d11510987d9c7beeab

/-- A `uint256[]` argument whose head is at a: its offset p, its length l; its words start at 4 + p + 32. -/
structure ArrE (E : Env3) (a p l : Nat) : Prop where
  hd : cdword E.toEnv.cd a = p
  len : cdword E.toEnv.cd (4 + p) = l
  fit : 4 + p + 32 * l + 32 ≤ E.cdsize

section
variable {E : Env3} {sel : Nat} (X : Frm E sel)
include X
theorem fr128 (h : 132 ≤ E.cdsize) : wslt (wadd E.cdsize M4) 128 = 0 := by
  have h2 := X.hi
  have : wadd E.cdsize M4 = E.cdsize - 4 := by
    show (E.cdsize + M4) % 2^256 = _
    unfold M4; omega
  rw [this, Host.wslt_small _ _ (by omega) (by decide), if_neg (by omega)]
variable {a p l : Nat} (A : ArrE E a p l)
include A
theorem ArrE.a1 : (if M64 < p then 1 else 0) = 0 := by rw [if_neg]; have := X.hi; have := A.fit; unfold M64; omega
theorem ArrE.a2 : wadd 4 p = 4 + p := by have := X.hi; have := A.fit; show (4 + p) % 2^256 = _; omega
theorem ArrE.a3 : wslt (wadd (4 + p) 31) E.cdsize = 1 := by
  have h1 := X.hi; have h2 := A.fit
  have : wadd (4 + p) 31 = 4 + p + 31 := by show (4 + p + 31) % 2^256 = _; omega
  rw [this, Host.wslt_small _ _ (by omega) (by omega), if_pos (by omega)]
theorem ArrE.a4 : (if M64 < l then 1 else 0) = 0 := by rw [if_neg]; have := X.hi; have := A.fit; unfold M64; omega
theorem ArrE.a5 : wadd (4 + p) 32 = 4 + p + 32 := by have := X.hi; have := A.fit; show (4 + p + 32) % 2^256 = _; omega
theorem ArrE.a6 : (if E.cdsize < wadd (wadd (wshl 5 l) (4 + p)) 32 then 1 else 0) = 0 := by
  have h1 := X.hi; have h2 := A.fit
  have e0 : wshl 5 l = 32 * l := by rw [shl_eq _ _ (by decide)]; omega
  have e1 : wadd (32 * l) (4 + p) = 4 + p + 32 * l := by rw [add_eq]; omega
  have e2 : wadd (4 + p + 32 * l) 32 = 4 + p + 32 * l + 32 := by rw [add_eq]; omega
  rw [e0, e1, e2, if_neg (by omega)]
end

theorem m64l : 18446744073709551615 = M64 := rfl
theorem m4l : 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc = M4 := rfl

end Falcon1024
