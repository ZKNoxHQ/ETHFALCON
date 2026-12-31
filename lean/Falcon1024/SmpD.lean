/- SPDX-License-Identifier: MIT
   The sampler, a group of sixteen candidates: what each piece of the bytecode does, and the values that it computes. -/
import Falcon1024.SmpW
import Falcon1024.NormA
set_option autoImplicit false

namespace Falcon1024
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

def hdS : List Sl := [.v 1, .v 2, .v 3, .v 4, .v 5, .v 6, .v 7, .v 8, .v 9, .v 10, .c 1344, .v 11, .v 0]
def inS : List Sl := [.v 1, .v 2, .v 3, .v 4, .v 5, .v 6, .v 7, .v 8, .v 9, .v 10, .v 11, .v 12, .v 13, .v 14, .c 1344, .v 15, .v 0]
def evB : List Evt :=
  [.pu 16 [.v 1, .v 3],
   .jz (.v 12) false,
   .pu 1 [.v 1, .c 96],
   .pu 81 [.v 13],
   .pu 27 [.c 192, .v 14],
   .pu 1 [.v 1, .c 64],
   .pu 81 [.v 16],
   .pu 27 [.c 128, .v 17],
   .pu 23 [.v 18, .v 15],
   .pu 1 [.v 1, .c 32],
   .pu 81 [.v 20],
   .pu 27 [.c 64, .v 21],
   .pu 81 [.v 1],
   .pu 23 [.v 23, .v 22],
   .pu 23 [.v 24, .v 19],
   .pu 27 [.c 8, .v 25],
   .pu 28 [.c 8, .v 25],
   .pu 22 [.v 27, .c 0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff],
   .pu 22 [.v 26, .c 0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00],
   .pu 23 [.v 28, .v 29],
   .pu 22 [.v 26, .c 0x7f007f007f007f007f007f007f007f007f007f007f007f007f007f007f007f00],
   .pu 23 [.v 31, .v 28],
   .pu 1 [.v 32, .c 0xffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb],
   .pu 22 [.v 33, .v 30],
   .pu 22 [.v 34, .c 0x8000800080008000800080008000800080008000800080008000800080008000]]
def evR : List Evt :=
  [.jz (.v 1) false,
   .pu 1 [.c 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff, .v 5],
   .pu 28 [.c 16, .v 3],
   .pu 24 [.v 17, .v 3],
   .pu 3 [.c 0, .v 2],
   .pu 22 [.v 2, .v 19],
   .pu 28 [.c 15, .v 20],
   .pu 1 [.c 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff, .v 21],
   .pu 22 [.v 22, .v 18],
   .pu 24 [.v 17, .v 23],
   .pu 24 [.v 2, .v 20],
   .pu 28 [.c 16, .v 25]]
def evA0 : List Evt :=
  [.jz (.v 1) true,
   .pu 1 [.v 14, .v 5],
   .pu 17 [.v 16, .c 1024],
   .jz (.v 17) true,
   .pu 27 [.c 4, .v 14],
   .pu 22 [.v 18, .c 240],
   .pu 27 [.c 1, .v 14],
   .pu 22 [.v 20, .c 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0],
   .pu 1 [.v 10, .v 21],
   .pu 1 [.v 22, .c 64],
   .pu 81 [.v 23],
   .pu 3 [.c 256, .v 19],
   .pu 27 [.v 25, .v 24],
   .pu 1 [.v 22, .c 32],
   .pu 81 [.v 27],
   .pu 28 [.v 19, .v 28],
   .pu 23 [.v 29, .v 26],
   .pu 22 [.v 3, .c 0x7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff],
   .pu 1 [.v 31, .c 0x6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd],
   .pu 22 [.v 32, .v 3],
   .pu 28 [.c 15, .v 33],
   .pu 22 [.v 34, .c 0x1000100010001000100010001000100010001000100010001000100010001],
   .pu 2 [.v 35, .c 36867],
   .pu 3 [.v 3, .v 36],
   .pu 1 [.v 37, .v 30],
   .pu 28 [.c 12, .v 38],
   .pu 22 [.v 39, .c 0xf000f000f000f000f000f000f000f000f000f000f000f000f000f000f000f],
   .pu 1 [.v 40, .c 0x1000100010001000100010001000100010001000100010001000100010001],
   .pu 2 [.v 41, .c 11],
   .pu 28 [.c 5, .v 42],
   .pu 22 [.v 43, .c 0xf000f000f000f000f000f000f000f000f000f000f000f000f000f000f000f],
   .pu 2 [.v 44, .c 12289],
   .pu 3 [.v 38, .v 45],
   .pu 27 [.c 4, .v 5],
   .pu 27 [.v 47, .c 1],
   .pu 1 [.v 48, .c 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff],
   .pu 1 [.v 46, .c 0x67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff],
   .pu 28 [.c 15, .v 50],
   .pu 22 [.v 51, .c 0x1000100010001000100010001000100010001000100010001000100010001],
   .pu 2 [.v 52, .c 12289],
   .pu 3 [.v 46, .v 53],
   .pu 1 [.v 54, .c 0x1800180018001800180018001800180018001800180018001800180018001800],
   .pu 22 [.v 55, .v 49]]
def evT0 : List Evt :=
  [.pu 3 [.c 0x3000300030003000300030003000300030003000300030003000300030003000, .v 56],
   .pu 28 [.c 128, .v 57],
   .pu 27 [.c 128, .v 57],
   .pu 23 [.v 59, .v 58],
   .pu 28 [.c 64, .v 60],
   .pu 22 [.v 61, .c 0xffffffffffffffff0000000000000000ffffffffffffffff],
   .pu 27 [.c 64, .v 60],
   .pu 22 [.v 63, .c 0xffffffffffffffff0000000000000000ffffffffffffffff0000000000000000],
   .pu 23 [.v 64, .v 62],
   .pu 28 [.c 32, .v 65],
   .pu 27 [.c 32, .v 65],
   .pu 22 [.v 66, .c 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff],
   .pu 22 [.v 67, .c 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff00000000],
   .pu 23 [.v 69, .v 68],
   .pu 28 [.c 16, .v 70],
   .pu 22 [.v 71, .c 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff],
   .pu 28 [.c 16, .v 56],
   .pu 22 [.v 73, .c 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff],
   .pu 2 [.v 74, .v 72],
   .pu 22 [.v 66, .c 0xffff000000000000ffff000000000000ffff000000000000ffff],
   .pu 22 [.v 67, .c 0xffff000000000000ffff000000000000ffff000000000000ffff00000000],
   .pu 23 [.v 77, .v 76],
   .pu 22 [.v 56, .c 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff],
   .pu 2 [.v 79, .v 78],
   .pu 1 [.v 80, .v 75],
   .pu 28 [.c 224, .v 81],
   .pu 3 [.v 4, .v 82]]
def evU0 : List Evt :=
  [.pu 1 [.v 14, .v 5],
   .pu 20 [.v 84, .c 1024]]
def evA1 : List Evt :=
  [.jz (.v 1) true,
   .pu 1 [.v 14, .v 5],
   .pu 17 [.v 16, .c 1024],
   .jz (.v 17) false,
   .pu 3 [.c 1024, .v 14],
   .pu 27 [.c 4, .v 14],
   .pu 22 [.v 19, .c 240],
   .pu 27 [.c 1, .v 14],
   .pu 22 [.v 21, .c 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0],
   .pu 1 [.v 10, .v 22],
   .pu 1 [.v 23, .c 64],
   .pu 81 [.v 24],
   .pu 3 [.c 256, .v 20],
   .pu 27 [.v 26, .v 25],
   .pu 1 [.v 23, .c 32],
   .pu 81 [.v 28],
   .pu 28 [.v 20, .v 29],
   .pu 23 [.v 30, .v 27],
   .pu 22 [.v 3, .c 0x7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff],
   .pu 1 [.v 32, .c 0x6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd],
   .pu 22 [.v 33, .v 3],
   .pu 28 [.c 15, .v 34],
   .pu 22 [.v 35, .c 0x1000100010001000100010001000100010001000100010001000100010001],
   .pu 2 [.v 36, .c 36867],
   .pu 3 [.v 3, .v 37],
   .pu 1 [.v 38, .v 31],
   .pu 28 [.c 12, .v 39],
   .pu 22 [.v 40, .c 0xf000f000f000f000f000f000f000f000f000f000f000f000f000f000f000f],
   .pu 1 [.v 41, .c 0x1000100010001000100010001000100010001000100010001000100010001],
   .pu 2 [.v 42, .c 11],
   .pu 28 [.c 5, .v 43],
   .pu 22 [.v 44, .c 0xf000f000f000f000f000f000f000f000f000f000f000f000f000f000f000f],
   .pu 2 [.v 45, .c 12289],
   .pu 3 [.v 39, .v 46],
   .pu 27 [.c 4, .v 18],
   .pu 27 [.v 48, .c 1],
   .pu 1 [.v 49, .c 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff],
   .pu 1 [.v 47, .c 0x67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff],
   .pu 28 [.c 15, .v 51],
   .pu 22 [.v 52, .c 0x1000100010001000100010001000100010001000100010001000100010001],
   .pu 2 [.v 53, .c 12289],
   .pu 3 [.v 47, .v 54],
   .pu 1 [.v 55, .c 0x1800180018001800180018001800180018001800180018001800180018001800],
   .pu 22 [.v 56, .v 50]]
def evT1 : List Evt :=
  [.pu 3 [.c 0x3000300030003000300030003000300030003000300030003000300030003000, .v 57],
   .pu 28 [.c 128, .v 58],
   .pu 27 [.c 128, .v 58],
   .pu 23 [.v 60, .v 59],
   .pu 28 [.c 64, .v 61],
   .pu 22 [.v 62, .c 0xffffffffffffffff0000000000000000ffffffffffffffff],
   .pu 27 [.c 64, .v 61],
   .pu 22 [.v 64, .c 0xffffffffffffffff0000000000000000ffffffffffffffff0000000000000000],
   .pu 23 [.v 65, .v 63],
   .pu 28 [.c 32, .v 66],
   .pu 27 [.c 32, .v 66],
   .pu 22 [.v 67, .c 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff],
   .pu 22 [.v 68, .c 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff00000000],
   .pu 23 [.v 70, .v 69],
   .pu 28 [.c 16, .v 71],
   .pu 22 [.v 72, .c 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff],
   .pu 28 [.c 16, .v 57],
   .pu 22 [.v 74, .c 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff],
   .pu 2 [.v 75, .v 73],
   .pu 22 [.v 67, .c 0xffff000000000000ffff000000000000ffff000000000000ffff],
   .pu 22 [.v 68, .c 0xffff000000000000ffff000000000000ffff000000000000ffff00000000],
   .pu 23 [.v 78, .v 77],
   .pu 22 [.v 57, .c 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff],
   .pu 2 [.v 80, .v 79],
   .pu 1 [.v 81, .v 76],
   .pu 28 [.c 224, .v 82],
   .pu 3 [.v 4, .v 83]]
def evU1 : List Evt :=
  [.pu 1 [.v 14, .v 18],
   .pu 20 [.v 85, .c 1024]]
theorem wB : walk img 7802 400 7469 hdS 12 [false] = some (evB, 7802, [.v 35, .v 35, .v 30, .v 10, .c 16, .v 2, .v 3, .v 4, .v 5, .v 6, .v 7, .v 1, .v 9, .v 8, .c 1344, .v 11, .v 0]) := by decide +kernel
theorem wR : walk img 7802 400 7802 inS 16 [false] = some (evR, 7802, [.v 26, .v 26, .v 24, .v 4, .v 16, .v 6, .v 7, .v 8, .v 9, .v 10, .v 11, .v 12, .v 13, .v 14, .c 1344, .v 15, .v 0]) := by decide +kernel
theorem wD0 : walk img 7469 400 7802 inS 16 [true, true, true] = some (evA0 ++ (evT0 ++ (evU0 ++ [.jz (.v 85) true, .pu 1 [.c 128, .v 12]])), 7469, [.v 86, .v 6, .v 7, .v 8, .v 9, .v 10, .v 11, .v 84, .v 13, .v 83, .c 1344, .v 15, .v 0]) := by decide +kernel
theorem wD1 : walk img 7469 400 7802 inS 16 [true, false, true] = some (evA1 ++ (evT1 ++ (evU1 ++ [.jz (.v 86) true, .pu 1 [.c 128, .v 12]])), 7469, [.v 87, .v 6, .v 7, .v 8, .v 9, .v 10, .v 11, .v 85, .v 13, .v 84, .c 1344, .v 15, .v 0]) := by decide +kernel
theorem wX0 : walk img 7477 400 7802 inS 16 [true, true, false] = some (evA0 ++ (evT0 ++ (evU0 ++ [.jz (.v 85) false])), 7477, [.v 12, .v 6, .v 7, .v 8, .v 9, .v 10, .v 11, .v 84, .v 13, .v 83, .c 1344, .v 15, .v 0]) := by decide +kernel
theorem wX1 : walk img 7477 400 7802 inS 16 [true, false, false] = some (evA1 ++ (evT1 ++ (evU1 ++ [.jz (.v 86) false])), 7477, [.v 12, .v 6, .v 7, .v 8, .v 9, .v 10, .v 11, .v 85, .v 13, .v 84, .c 1344, .v 15, .v 0]) := by decide +kernel
theorem hdS_bd : ∀ a ∈ hdS, a.bd 12 := bdS_all (by decide +kernel)
theorem inS_bd : ∀ a ∈ inS, a.bd 16 := bdS_all (by decide +kernel)
theorem kT0 : (pick (tabE evT0 57) 79 56 (fun k => 2 * k) && pick (tabE evT0 57) 78 57 (fun k => 2 * (7 - k)) &&
    pick (tabE evT0 57) 74 56 (fun k => 2 * k + 1) && pick (tabE evT0 57) 72 57 (fun k => 2 * (7 - k) + 1)) = true := by decide +kernel
theorem kT1 : (pick (tabE evT1 58) 80 57 (fun k => 2 * k) && pick (tabE evT1 58) 79 58 (fun k => 2 * (7 - k)) &&
    pick (tabE evT1 58) 75 57 (fun k => 2 * k + 1) && pick (tabE evT1 58) 73 58 (fun k => 2 * (7 - k) + 1)) = true := by decide +kernel

theorem evs_r {E : Env3} {m : Nat → Nat} {r : Nat} {ρ : Nat → Nat} (es2 : List Evt) : ∀ (es : List Evt) (nv : Nat), evsOK E m r ρ (es ++ es2) nv → evsOK E m r ρ es2 (nv + npu es)
  | [], _, h => h
  | .pu o a :: es, nv, h => by
    have := evs_r es2 es (nv + 1) h.2
    rwa [show nv + 1 + npu es = nv + npu (.pu o a :: es) by show _ = nv + (npu es + 1); omega] at this
  | .jz c z :: es, nv, h => evs_r es2 es nv h
  | .wr _ _ :: es, nv, h => evs_r es2 es nv h
  | .ca _ _ _ _ _ :: es, nv, h => evs_r es2 es nv h
theorem evs_l {E : Env3} {m : Nat → Nat} {r : Nat} {ρ : Nat → Nat} (es2 : List Evt) : ∀ (es : List Evt) (nv : Nat), evsOK E m r ρ (es ++ es2) nv → evsOK E m r ρ es nv
  | [], _, _ => trivial
  | .pu _ _ :: es, nv, h => ⟨h.1, evs_l es2 es (nv + 1) h.2⟩
  | .jz _ _ :: es, nv, h => evs_l es2 es nv h
  | .wr _ _ :: es, nv, h => evs_l es2 es nv h
  | .ca _ _ _ _ _ :: es, nv, h => evs_l es2 es nv h

/-- Sixteen fields of the array at a, from number i on, as computed from the two words at p and p + 32. -/
theorem two_fields {m : Nat → Nat} (hm : ∀ a, m a < 256) {a i u p1 p2 g x y : Nat} (hu : u = 16 * (i % 16)) (h1 : p1 = a + 32 * (i / 16)) (h2 : p2 = a + 32 * (i / 16) + 32)
    (hx : x = wordAt m p1) (hy : y = wordAt m p2) (hg : g = wor (wshr u x) (wshl (256 - u) y)) : ∀ j, j < 16 → d16 g j = fA m a (i + j) := by
  subst hu
  have lx : x < 2^256 := by rw [hx]; exact wordN_lt 32 m _ (fun i _ => hm _)
  intro j hj
  rw [two_words lx (Nat.mod_lt _ (by decide)) hg j hj]
  unfold fA
  split
  · rw [hx, h1, show (i + j) / 16 = i / 16 by omega, show (i + j) % 16 = i % 16 + j by omega]
  · rw [hy, h2, show (i + j) / 16 = i / 16 + 1 by omega, show (i + j) % 16 = i % 16 + j - 16 by omega, show a + 32 * (i / 16) + 32 = a + 32 * (i / 16 + 1) by omega]

section
variable {E : Env3} {m : Nat → Nat} {r : Nat} {ρ : Nat → Nat}
/-- The word of the terms. -/
theorem aval0 (hm : ∀ a, m a < 256) (H : evsOK E m r ρ evA0 16) {w i s1 c : Nat} (a3 : ρ 3 = w) (a5 : ρ 5 = c) (a10 : ρ 10 = s1) (a14 : ρ 14 = i) (hw : w < 2^256)
    (hc : c ≤ 16) (hi : i < 1024) (hs : s1 < 2^64) (ht : ∀ j, j < c → d16 w j < Q5) (hg : ∀ j, j < c → fA m (s1 + 32) (i + j) ≤ 24578) :
    ∀ j, d16 (ρ 56) j = if j < c then (d16 w j + fA m (s1 + 32) (i + j) + 6144) % 12289 else 0 := by
  obtain ⟨h16, h17, h18, h19, h20, h21, h22, h23, h24, h25, h26, h27, h28, h29, h30, h31, h32, h33, h34, h35, h36, h37, h38, h39, h40, h41, h42, h43, h44, h45, h46, h47, h48, h49, h50, h51, h52, h53, h54, h55, h56, -⟩ := id H
  simp only [Sim.vals, List.map_cons, List.map_nil, Sl.val, Nat.reduceAdd] at h16 h17 h18 h19 h20 h21 h22 h23 h24 h25 h26 h27 h28 h29 h30 h31 h32 h33 h34 h35 h36 h37 h38 h39 h40 h41 h42 h43 h44 h45 h46 h47 h48 h49 h50 h51 h52 h53 h54 h55 h56
  simp only [pw_and, pw_add, pw_shr, pw_shl, pw_mul, pw_sub, pw_or, pw_mload, a3, a5, a10, a14] at h18 h19 h20 h21 h22 h23 h24 h25 h26 h27 h28 h29 h30 h31 h32 h33 h34 h35 h36 h37 h38 h39 h40 h41 h42 h43 h44 h45 h46 h47 h48 h49 h50 h51 h52 h53 h54 h55 h56
  have e18 : ρ 18 = 16 * i := by rw [h18, shl_eq _ _ (by decide)]; omega
  have e19 : ρ 19 = 16 * (i % 16) := by
    rw [h19, e18, and_eq]
    exact (by decide +kernel : ∀ i, i < 1024 → (16 * i) &&& 240 = 16 * (i % 16)) i hi
  have e20 : ρ 20 = 2 * i := by rw [h20, shl_eq _ _ (by decide)]; omega
  have e21 : ρ 21 = 32 * (i / 16) := by
    rw [h21, e20, and_eq]
    exact (by decide +kernel : ∀ i, i < 1024 → (2 * i) &&& 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0 = 32 * (i / 16)) i hi
  have e22 : ρ 22 = s1 + 32 * (i / 16) := by rw [h22, e21, add_eq]; omega
  have e23 : ρ 23 = s1 + 32 + 32 * (i / 16) + 32 := by rw [h23, e22, add_eq]; omega
  have e27 : ρ 27 = s1 + 32 + 32 * (i / 16) := by rw [h27, e22, add_eq]; omega
  have e25 : ρ 25 = 256 - ρ 19 := by rw [h25]; exact sub_eq (by omega) (by decide)
  rw [e25] at h26
  rw [h26, h29] at h30
  have G := two_fields hm (a := s1 + 32) e19 e27 e23 h28 h24 h30
  have q := word_a hw hc ht (fun j hj => by rw [G j (by omega)]; exact hg j hj) h31 h32 h33 h34 h35 h36 h37 h38 h39 h40 h41 h42 h43 h44 h45 h46 h47 h48 h49 h50 h51 h52 h53 h54 h55 h56
  intro j
  rw [q j]
  split
  · rw [G j (by omega)]
  · rfl

theorem tval0 (hv : ∀ i, ρ i < 2^256) (H : evsOK E m r ρ evT0 57) {c acc : Nat} (a4 : ρ 4 = acc) (hc : c ≤ 16) {t g : Nat → Nat}
    (A : ∀ j, d16 (ρ 56) j = if j < c then (t j + g j + 6144) % 12289 else 0) :
    ρ 83 = wsub acc (rsum (fun j => cen (t j) (g j)) c) := by
  have t' := tabE_ok (ρ := ⟨ρ, fun _ => 0⟩) hv evT0 57 (by decide +kernel) H
  obtain ⟨h57, h58, h59, h60, h61, h62, h63, h64, h65, h66, h67, h68, h69, h70, h71, h72, h73, h74, h75, h76, h77, h78, h79, h80, h81, h82, h83, -⟩ := id H
  simp only [Sim.vals, List.map_cons, List.map_nil, Sl.val, Nat.reduceAdd] at h57 h58 h59 h60 h61 h62 h63 h64 h65 h66 h67 h68 h69 h70 h71 h72 h73 h74 h75 h76 h77 h78 h79 h80 h81 h82 h83
  simp only [pw_and, pw_add, pw_shr, pw_shl, pw_mul, pw_sub, pw_or, pw_mload, a4] at h57 h58 h59 h60 h61 h62 h63 h64 h65 h66 h67 h68 h69 h70 h71 h72 h73 h74 h75 h76 h77 h78 h79 h80 h81 h82 h83
  have b56 : ∀ j, d16 (ρ 56) j ≤ 12288 := by intro j; rw [A]; split <;> omega
  have l57 : ∀ j, j < 16 → d16 (ρ 57) j = 12288 - d16 (ρ 56) j := by
    intro j hj
    have r : RI 16 (ρ 57) fun j => (12288 : Int) - d16 (ρ 56) j := by
      rw [h57, show 0x3000300030003000300030003000300030003000300030003000300030003000 = R16 0x3000 by decide +kernel]
      exact RI.sub (Nat.le_refl _) (RI.r16 (m := 0x3000) (by decide) (Nat.le_refl _)) (RI.lanes (ρ 56) 16)
    have := r.ext (fun j _ => by have := b56 j; omega) j hj
    have := b56 j; omega
  have k := kT0
  simp only [Bool.and_eq_true] at k
  obtain ⟨⟨⟨k1, k2⟩, k3⟩, k4⟩ := k
  have p1 : ∀ k, k < 8 → dg (ρ 79) k = d16 (ρ 56) (2 * k) := pick_ok (ρ := ⟨ρ, fun _ => 0⟩) hv t' k1
  have p2 : ∀ k, k < 8 → dg (ρ 78) k = d16 (ρ 57) (2 * (7 - k)) := pick_ok (ρ := ⟨ρ, fun _ => 0⟩) hv t' k2
  have p3 : ∀ k, k < 8 → dg (ρ 74) k = d16 (ρ 56) (2 * k + 1) := pick_ok (ρ := ⟨ρ, fun _ => 0⟩) hv t' k3
  have p4 : ∀ k, k < 8 → dg (ρ 72) k = d16 (ρ 57) (2 * (7 - k) + 1) := pick_ok (ρ := ⟨ρ, fun _ => 0⟩) hv t' k4
  have q := prodG (hv 79) (hv 78) (hv 74) (hv 72) p1 p2 p3 p4 (fun j _ => b56 j) (fun j hj => by rw [l57 j hj]; omega)
  have e : rsum (fun j => d16 (ρ 56) j * d16 (ρ 57) j) 16 = rsum (fun j => cen (t j) (g j)) c := by
    rw [rsum_zero c 16 hc (fun j a b => by rw [A, ite_eq_right (by omega), Nat.zero_mul])]
    refine rsum_congr c fun j hj => ?_
    rw [l57 j (by omega), A, ite_eq_left hj]
    rfl
  rw [← h75, ← h80, ← h81, ← h82, e] at q
  rw [h83, q]
end

section
variable {E : Env3} {m : Nat → Nat} {r : Nat} {ρ : Nat → Nat}
/-- The word of the terms. -/
theorem aval1 (hm : ∀ a, m a < 256) (H : evsOK E m r ρ evA1 16) {w i s1 c : Nat} (a3 : ρ 3 = w) (a5 : ρ 18 = c) (a10 : ρ 10 = s1) (a14 : ρ 14 = i) (hw : w < 2^256)
    (hc : c ≤ 16) (hi : i < 1024) (hs : s1 < 2^64) (ht : ∀ j, j < c → d16 w j < Q5) (hg : ∀ j, j < c → fA m (s1 + 32) (i + j) ≤ 24578) :
    ∀ j, d16 (ρ 57) j = if j < c then (d16 w j + fA m (s1 + 32) (i + j) + 6144) % 12289 else 0 := by
  obtain ⟨h16, h17, h18, h19, h20, h21, h22, h23, h24, h25, h26, h27, h28, h29, h30, h31, h32, h33, h34, h35, h36, h37, h38, h39, h40, h41, h42, h43, h44, h45, h46, h47, h48, h49, h50, h51, h52, h53, h54, h55, h56, h57, -⟩ := id H
  simp only [Sim.vals, List.map_cons, List.map_nil, Sl.val, Nat.reduceAdd] at h16 h17 h18 h19 h20 h21 h22 h23 h24 h25 h26 h27 h28 h29 h30 h31 h32 h33 h34 h35 h36 h37 h38 h39 h40 h41 h42 h43 h44 h45 h46 h47 h48 h49 h50 h51 h52 h53 h54 h55 h56 h57
  simp only [pw_and, pw_add, pw_shr, pw_shl, pw_mul, pw_sub, pw_or, pw_mload, a3, a5, a10, a14] at h19 h20 h21 h22 h23 h24 h25 h26 h27 h28 h29 h30 h31 h32 h33 h34 h35 h36 h37 h38 h39 h40 h41 h42 h43 h44 h45 h46 h47 h48 h49 h50 h51 h52 h53 h54 h55 h56 h57
  have e18 : ρ 19 = 16 * i := by rw [h19, shl_eq _ _ (by decide)]; omega
  have e19 : ρ 20 = 16 * (i % 16) := by
    rw [h20, e18, and_eq]
    exact (by decide +kernel : ∀ i, i < 1024 → (16 * i) &&& 240 = 16 * (i % 16)) i hi
  have e20 : ρ 21 = 2 * i := by rw [h21, shl_eq _ _ (by decide)]; omega
  have e21 : ρ 22 = 32 * (i / 16) := by
    rw [h22, e20, and_eq]
    exact (by decide +kernel : ∀ i, i < 1024 → (2 * i) &&& 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0 = 32 * (i / 16)) i hi
  have e22 : ρ 23 = s1 + 32 * (i / 16) := by rw [h23, e21, add_eq]; omega
  have e23 : ρ 24 = s1 + 32 + 32 * (i / 16) + 32 := by rw [h24, e22, add_eq]; omega
  have e27 : ρ 28 = s1 + 32 + 32 * (i / 16) := by rw [h28, e22, add_eq]; omega
  have e25 : ρ 26 = 256 - ρ 20 := by rw [h26]; exact sub_eq (by omega) (by decide)
  rw [e25] at h27
  rw [h27, h30] at h31
  have G := two_fields hm (a := s1 + 32) e19 e27 e23 h29 h25 h31
  have q := word_a hw hc ht (fun j hj => by rw [G j (by omega)]; exact hg j hj) h32 h33 h34 h35 h36 h37 h38 h39 h40 h41 h42 h43 h44 h45 h46 h47 h48 h49 h50 h51 h52 h53 h54 h55 h56 h57
  intro j
  rw [q j]
  split
  · rw [G j (by omega)]
  · rfl

theorem tval1 (hv : ∀ i, ρ i < 2^256) (H : evsOK E m r ρ evT1 58) {c acc : Nat} (a4 : ρ 4 = acc) (hc : c ≤ 16) {t g : Nat → Nat}
    (A : ∀ j, d16 (ρ 57) j = if j < c then (t j + g j + 6144) % 12289 else 0) :
    ρ 84 = wsub acc (rsum (fun j => cen (t j) (g j)) c) := by
  have t' := tabE_ok (ρ := ⟨ρ, fun _ => 0⟩) hv evT1 58 (by decide +kernel) H
  obtain ⟨h58, h59, h60, h61, h62, h63, h64, h65, h66, h67, h68, h69, h70, h71, h72, h73, h74, h75, h76, h77, h78, h79, h80, h81, h82, h83, h84, -⟩ := id H
  simp only [Sim.vals, List.map_cons, List.map_nil, Sl.val, Nat.reduceAdd] at h58 h59 h60 h61 h62 h63 h64 h65 h66 h67 h68 h69 h70 h71 h72 h73 h74 h75 h76 h77 h78 h79 h80 h81 h82 h83 h84
  simp only [pw_and, pw_add, pw_shr, pw_shl, pw_mul, pw_sub, pw_or, pw_mload, a4] at h58 h59 h60 h61 h62 h63 h64 h65 h66 h67 h68 h69 h70 h71 h72 h73 h74 h75 h76 h77 h78 h79 h80 h81 h82 h83 h84
  have b56 : ∀ j, d16 (ρ 57) j ≤ 12288 := by intro j; rw [A]; split <;> omega
  have l57 : ∀ j, j < 16 → d16 (ρ 58) j = 12288 - d16 (ρ 57) j := by
    intro j hj
    have r : RI 16 (ρ 58) fun j => (12288 : Int) - d16 (ρ 57) j := by
      rw [h58, show 0x3000300030003000300030003000300030003000300030003000300030003000 = R16 0x3000 by decide +kernel]
      exact RI.sub (Nat.le_refl _) (RI.r16 (m := 0x3000) (by decide) (Nat.le_refl _)) (RI.lanes (ρ 57) 16)
    have := r.ext (fun j _ => by have := b56 j; omega) j hj
    have := b56 j; omega
  have k := kT1
  simp only [Bool.and_eq_true] at k
  obtain ⟨⟨⟨k1, k2⟩, k3⟩, k4⟩ := k
  have p1 : ∀ k, k < 8 → dg (ρ 80) k = d16 (ρ 57) (2 * k) := pick_ok (ρ := ⟨ρ, fun _ => 0⟩) hv t' k1
  have p2 : ∀ k, k < 8 → dg (ρ 79) k = d16 (ρ 58) (2 * (7 - k)) := pick_ok (ρ := ⟨ρ, fun _ => 0⟩) hv t' k2
  have p3 : ∀ k, k < 8 → dg (ρ 75) k = d16 (ρ 57) (2 * k + 1) := pick_ok (ρ := ⟨ρ, fun _ => 0⟩) hv t' k3
  have p4 : ∀ k, k < 8 → dg (ρ 73) k = d16 (ρ 58) (2 * (7 - k) + 1) := pick_ok (ρ := ⟨ρ, fun _ => 0⟩) hv t' k4
  have q := prodG (hv 80) (hv 79) (hv 75) (hv 73) p1 p2 p3 p4 (fun j _ => b56 j) (fun j hj => by rw [l57 j hj]; omega)
  have e : rsum (fun j => d16 (ρ 57) j * d16 (ρ 58) j) 16 = rsum (fun j => cen (t j) (g j)) c := by
    rw [rsum_zero c 16 hc (fun j a b => by rw [A, ite_eq_right (by omega), Nat.zero_mul])]
    refine rsum_congr c fun j hj => ?_
    rw [l57 j (by omega), A, ite_eq_left hj]
    rfl
  rw [← h76, ← h81, ← h82, ← h83, e] at q
  rw [h84, q]
end

end Falcon1024
