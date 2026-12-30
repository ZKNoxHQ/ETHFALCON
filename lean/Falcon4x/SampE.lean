/- SPDX-License-Identifier: MIT
   The code of the sampler, the same in the four verifiers but for the constants and for one slot of the stack: the list
   of what each piece does. `SWalk`: the walk of the bytecode gives these lists. The four files Sw*.lean check it. -/
import H4.Walk
import Falcon4x.SampD
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm3 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- Positions in the code: head of the loop, after the refill, loop of the rejections, exit, REVERT; the slot that follows
    s1 (none: the caller's norm; some k: the return address k); 544 L, n and the place of s1 - 32. -/
structure SP where
  p0 : Nat
  lp : Nat
  lq : Nat
  inn : Nat
  out : Nat
  rev : Nat
  k : Option Nat
  tot : Nat
  n : Nat
  off : Nat

def SP.X (P : SP) (i : Nat) : Sl := match P.k with | none => .v i | some k => .c k
/-- The stack at the exit, above what was there: the sum, and in the first form the caller's norm. -/
def SP.ex (P : SP) (x y : Sl) : List Sl := match P.k with | none => [x, y] | some _ => [y]

def evH (P : SP) (d : Bool) : List MLDSA.KS.H4.Sim.Ev :=
  [.pu 81 [.c 64],
   .pu 1 [.v 5, .c 832],
   .pu 1 [.v 5, .c (1824 + P.tot)],
   .wr 82 [.c 64, .v 7],
   .pu 90 [],
   .ca (.v 0) (.v 4) (.v 5) (.c (832 + P.tot)) (.c 160),
   .pu 61 [],
   .pu 20 [.v 9, .c (832 + P.tot)],
   .pu 22 [.v 10, .c 1],
   .pu 21 [.v 11],
   .jz (.v 12) true,
   .pu 81 [.v 5],
   .pu 21 [.v 13],
   .jz (.v 14) d]
def evH1 (P : SP) : List MLDSA.KS.H4.Sim.Ev := evH P false ++ [.pu 1 [.v 5, .c 31], .wr 83 [.v 15, .c 1], .pu 1 [.v 5, .c (800 + P.tot)]]
def evA : List MLDSA.KS.H4.Sim.Ev := [.pu 16 [.v 4, .v 3], .jz (.v 10) true]
def evB (P : SP) : List MLDSA.KS.H4.Sim.Ev :=
  [.pu 16 [.v 4, .v 3],
   .jz (.v 10) false,
   .pu 1 [.v 2, .c 135],
   .pu 17 [.v 3, .v 11],
   .pu 21 [.v 12],
   .jz (.v 13) true,
   .pu 1 [.v 2, .c (864 + P.tot)],
   .pu 90 [],
   .ca (.v 6) (.c 801) (.v 14) (.c 936) (.v 1),
   .pu 61 [],
   .pu 20 [.v 16, .c 936],
   .pu 22 [.v 17, .c 1],
   .pu 21 [.v 18],
   .jz (.v 19) true,
   .pu 1 [.v 2, .c (863 + P.tot)],
   .wr 83 [.v 20, .c 2],
   .pu 1 [.v 3, .c 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff78],
   .pu 1 [.v 2, .c (1664 + P.tot)],
   .wr 94 [.v 21, .v 22, .c 136]]
def evR : List MLDSA.KS.H4.Sim.Ev :=
  [.pu 16 [.v 4, .v 3],
   .jz (.v 10) false,
   .pu 1 [.v 2, .c 135],
   .pu 17 [.v 3, .v 11],
   .pu 21 [.v 12],
   .jz (.v 13) false]
def evQ : List MLDSA.KS.H4.Sim.Ev :=
  [.pu 81 [.v 5],
   .pu 1 [.v 5, .c 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0],
   .pu 22 [.v 11, .c 0x7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff],
   .pu 1 [.v 13, .c 0xffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb],
   .pu 22 [.v 14, .v 11],
   .pu 22 [.v 15, .c 0x8000800080008000800080008000800080008000800080008000800080008000]]
def evC : List MLDSA.KS.H4.Sim.Ev :=
  [.jz (.v 1) false,
   .pu 3 [.c 0, .v 2],
   .pu 22 [.v 2, .v 15],
   .pu 28 [.c 16, .v 3],
   .pu 28 [.c 15, .v 16],
   .pu 1 [.v 18, .c 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff],
   .pu 24 [.v 17, .v 3],
   .pu 22 [.v 20, .v 19],
   .pu 24 [.v 21, .v 17],
   .pu 24 [.v 2, .v 16],
   .pu 28 [.c 16, .v 23],
   .pu 1 [.v 4, .c 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff]]
def evD (P : SP) (c : Sl) (b z : Bool) : List MLDSA.KS.H4.Sim.Ev :=
  [.jz (.v 1) true,
   .pu 17 [.v 4, .v 10],
   .jz (.v 15) b,
   .pu 27 [.c 1, .v 10],
   .pu 1 [.v 12, .v 16],
   .pu 1 [.v 17, .c P.off],
   .pu 81 [.v 18],
   .pu 22 [.v 3, .c 0x7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff],
   .pu 1 [.v 20, .c 0x6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd],
   .pu 22 [.v 21, .v 3],
   .pu 28 [.c 15, .v 22],
   .pu 22 [.v 23, .c 0x1000100010001000100010001000100010001000100010001000100010001],
   .pu 2 [.v 24, .c 36867],
   .pu 3 [.v 3, .v 25],
   .pu 1 [.v 26, .v 19],
   .pu 28 [.c 12, .v 27],
   .pu 22 [.v 28, .c 0xf000f000f000f000f000f000f000f000f000f000f000f000f000f000f000f],
   .pu 1 [.v 29, .c 0x1000100010001000100010001000100010001000100010001000100010001],
   .pu 2 [.v 30, .c 11],
   .pu 28 [.c 5, .v 31],
   .pu 22 [.v 32, .c 0xf000f000f000f000f000f000f000f000f000f000f000f000f000f000f000f],
   .pu 2 [.v 33, .c 12289],
   .pu 3 [.v 27, .v 34],
   .pu 27 [.c 4, c],
   .pu 27 [.v 36, .c 1],
   .pu 1 [.v 37, .c 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff],
   .pu 1 [.v 35, .c 0x67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff],
   .pu 28 [.c 15, .v 39],
   .pu 22 [.v 40, .c 0x1000100010001000100010001000100010001000100010001000100010001],
   .pu 2 [.v 41, .c 12289],
   .pu 3 [.v 35, .v 42],
   .pu 1 [.v 43, .c 0x1800180018001800180018001800180018001800180018001800180018001800],
   .pu 22 [.v 44, .v 38],
   .pu 3 [.c 0x3000300030003000300030003000300030003000300030003000300030003000, .v 45],
   .pu 28 [.c 128, .v 46],
   .pu 27 [.c 128, .v 46],
   .pu 23 [.v 48, .v 47],
   .pu 28 [.c 64, .v 49],
   .pu 27 [.c 64, .v 49],
   .pu 22 [.v 50, .c 0xffffffffffffffff0000000000000000ffffffffffffffff],
   .pu 22 [.v 51, .c 0xffffffffffffffff0000000000000000ffffffffffffffff0000000000000000],
   .pu 23 [.v 53, .v 52],
   .pu 28 [.c 32, .v 54],
   .pu 22 [.v 51, .c 0xffffffff000000000000000000000000ffffffff0000000000000000],
   .pu 22 [.v 50, .c 0xffffffff000000000000000000000000ffffffff],
   .pu 23 [.v 57, .v 56],
   .pu 27 [.c 32, .v 58],
   .pu 22 [.v 55, .c 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff],
   .pu 23 [.v 59, .v 60],
   .pu 28 [.c 16, .v 61],
   .pu 22 [.v 62, .c 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff],
   .pu 28 [.c 16, .v 45],
   .pu 22 [.v 64, .c 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff],
   .pu 2 [.v 65, .v 63],
   .pu 22 [.v 59, .c 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff],
   .pu 22 [.v 55, .c 0xffff000000000000ffff000000000000ffff000000000000ffff],
   .pu 23 [.v 68, .v 67],
   .pu 22 [.v 45, .c 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff],
   .pu 2 [.v 70, .v 69],
   .pu 1 [.v 71, .v 66],
   .pu 28 [.c 224, .v 72],
   .pu 3 [.v 5, .v 73],
   .pu 3 [.v 10, c],
   .pu 20 [.v 14, c],
   .jz (.v 76) z]

def lpst (P : SP) : List Sl := [.v 1, .v 2, .v 3, .v 4, .v 5, .v 6, .v 7, P.X 8, .v 9]
def lqst (P : SP) : List Sl := [.v 1, .v 2, .v 3, .v 4, .v 5, .v 6, .v 7, .v 8, P.X 9, .v 10]
def inst (P : SP) : List Sl := [.v 1, .v 2, .v 3, .v 4, .v 5, .v 6, .v 7, .v 8, .v 9, .v 10, .v 11, .v 12, P.X 13, .v 14]

/-- The walk of the code of the image I from the head of the loop. -/
structure SWalk (I : Img) (P : SP) : Prop where
  a : walk I P.lq 400 P.lp (lpst P) 10 [true] = some (evA, P.lq, [.v 9, .v 1, .v 2, .v 3, .v 4, .v 5, .v 6, .v 7, P.X 8, .v 5])
  b : walk I P.lq 400 P.lp (lpst P) 10 [false, true, true] = some (evB P, P.lq, [.v 9, .v 20, .v 2, .v 21, .v 4, .v 5, .v 6, .v 7, P.X 8, .v 5])
  r : walk I P.rev 400 P.lp (lpst P) 10 [false, false] = some (evR, P.rev, [.v 1, .v 3, .v 2, .v 9, .v 4, .v 5, .v 6, .v 7, P.X 8, .v 5])
  q : walk I P.inn 400 P.lq (lqst P) 11 [] = some (evQ, P.inn, [.v 16, .v 16, .v 11, .c 16, .v 1, .v 2, .v 3, .v 4, .v 12, .v 6, .v 7, .v 8, P.X 9, .v 10])
  c : walk I P.inn 400 P.inn (inst P) 15 [false] = some (evC, P.inn, [.v 24, .v 24, .v 22, .v 25, .v 5, .v 6, .v 7, .v 8, .v 9, .v 10, .v 11, .v 12, P.X 13, .v 14])
  d : walk I P.out 400 P.inn (inst P) 15 [true, true, false] = some (evD P (.v 4) true false, P.out, P.ex (P.X 13) (.v 74))
  e : walk I P.out 400 P.inn (inst P) 15 [true, false, false] = some (evD P (.v 10) false false, P.out, P.ex (P.X 13) (.v 74))
  f : walk I P.lp 400 P.inn (inst P) 15 [true, true, true] = some (evD P (.v 4) true true, P.lp, [.v 6, .v 7, .v 8, .v 9, .v 75, .v 11, .v 12, P.X 13, .v 74])
  g : walk I P.lp 400 P.inn (inst P) 15 [true, false, true] = some (evD P (.v 10) false true, P.lp, [.v 6, .v 7, .v 8, .v 9, .v 75, .v 11, .v 12, P.X 13, .v 74])

/-- The walk of the call of the helper, for the stack st at P.p0: 1 = bad, 2 = s1, 3 = the caller's norm, 4 = the length. -/
structure HWalk (I : Img) (P : SP) (st : List Sl) (kp : List Sl) : Prop where
  h0 : walk I P.out 400 P.p0 st 5 [true, true, true] = some (.jz (.v 1) true :: evH P true, P.out, P.ex (.v 3) (.c (2^256 - 1)) ++ kp)
  h1 : walk I P.lp 400 P.p0 st 5 [true, true, false] = some (.jz (.v 1) true :: evH1 P, P.lp,
    [.v 15, .v 5, .v 6, .v 16, .c P.n, .v 0, .v 2, P.X 3, .c (P.n * 37748736)] ++ kp)

end Falcon4x
