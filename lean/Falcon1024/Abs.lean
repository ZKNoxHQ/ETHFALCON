/- SPDX-License-Identifier: MIT
   _absorbState: one block of 136 bytes XORed into the state, then the permutation; the loop over the blocks. -/
import Falcon1024.EvL
import Falcon1024.Img
import Falcon1024.Grev
import Falcon4x.SampH
import MLDSA.KS.Host.Ctx800
set_option autoImplicit false

namespace Falcon1024
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim MLDSA.KS.Host

def evG1 : List Evt :=
  [.pu 16 [.v 9, .c 4],
   .jz (.v 10) false,
   .pu 27 [.c 5, .v 9],
   .pu 1 [.v 1, .v 11],
   .pu 81 [.v 12],
   .pu 22 [.v 13, .c 0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00],
   .pu 24 [.v 13, .v 14],
   .pu 27 [.c 8, .v 15],
   .pu 28 [.c 8, .v 13],
   .pu 22 [.v 17, .c 0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff],
   .pu 23 [.v 18, .v 16],
   .pu 22 [.v 16, .c 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000],
   .pu 22 [.v 17, .c 0xff000000ff000000ff000000ff000000ff000000ff000000ff000000ff0000],
   .pu 23 [.v 21, .v 20],
   .pu 24 [.v 19, .v 22],
   .pu 27 [.c 16, .v 23],
   .pu 28 [.c 16, .v 19],
   .pu 22 [.v 25, .c 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff],
   .pu 23 [.v 26, .v 24],
   .pu 22 [.v 24, .c 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff00000000],
   .pu 22 [.v 25, .c 0xffff000000000000ffff000000000000ffff000000000000ffff00000000],
   .pu 23 [.v 29, .v 28],
   .pu 24 [.v 27, .v 30],
   .pu 27 [.c 32, .v 31],
   .pu 28 [.c 32, .v 27],
   .pu 22 [.v 33, .c 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff],
   .pu 23 [.v 34, .v 32],
   .pu 27 [.c 7, .v 9],
   .pu 1 [.v 7, .v 36],
   .pu 1 [.v 37, .c 96],
   .pu 28 [.c 192, .v 35],
   .pu 81 [.v 38],
   .pu 24 [.v 40, .v 39]]
def evG2 : List Evt :=
  [.wr 82 [.v 38, .v 41],
   .pu 1 [.v 37, .c 128],
   .pu 28 [.c 128, .v 35],
   .pu 22 [.v 43, .c 18446744073709551615],
   .pu 81 [.v 42],
   .pu 24 [.v 45, .v 44],
   .wr 82 [.v 42, .v 46],
   .pu 1 [.v 37, .c 160],
   .pu 28 [.c 64, .v 35],
   .pu 22 [.v 48, .c 18446744073709551615],
   .pu 81 [.v 47],
   .pu 24 [.v 50, .v 49],
   .wr 82 [.v 47, .v 51],
   .pu 1 [.v 37, .c 192],
   .pu 22 [.v 35, .c 18446744073709551615],
   .pu 81 [.v 52],
   .pu 24 [.v 54, .v 53],
   .wr 82 [.v 52, .v 55],
   .pu 1 [.v 9, .c 1]]
def evL1 : List Evt :=
  [.pu 16 [.v 9, .c 4],
   .jz (.v 10) true,
   .pu 1 [.v 1, .c 128],
   .pu 81 [.v 11],
   .pu 22 [.v 12, .c 0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00],
   .pu 24 [.v 12, .v 13],
   .pu 27 [.c 8, .v 14],
   .pu 28 [.c 8, .v 12],
   .pu 22 [.v 16, .c 0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff],
   .pu 23 [.v 17, .v 15],
   .pu 22 [.v 15, .c 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000],
   .pu 22 [.v 16, .c 0xff000000ff000000ff000000ff000000ff000000ff000000ff000000ff0000],
   .pu 23 [.v 20, .v 19],
   .pu 24 [.v 18, .v 21],
   .pu 27 [.c 16, .v 22],
   .pu 28 [.c 16, .v 18],
   .pu 22 [.v 24, .c 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff],
   .pu 23 [.v 25, .v 23],
   .pu 22 [.v 23, .c 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff00000000],
   .pu 22 [.v 24, .c 0xffff000000000000ffff000000000000ffff000000000000ffff00000000],
   .pu 23 [.v 28, .v 27],
   .pu 24 [.v 26, .v 29],
   .pu 27 [.c 32, .v 30],
   .pu 28 [.c 32, .v 26],
   .pu 22 [.v 32, .c 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff],
   .pu 23 [.v 33, .v 31],
   .pu 28 [.c 192, .v 34],
   .pu 81 [.v 2],
   .pu 24 [.v 36, .v 35]]
def evL2 : List Evt :=
  [.wr 82 [.v 2, .v 37],
   .pu 90 [],
   .ca (.v 0) (.c 800) (.v 8) (.c 800) (.v 8),
   .pu 61 [],
   .pu 20 [.v 39, .c 800],
   .pu 22 [.v 40, .c 1],
   .pu 21 [.v 41],
   .jz (.v 42) true,
   .pu 1 [.v 1, .c 136],
   .pu 1 [.v 4, .c 1]]
def stB : List Sl := [.v 1, .v 2, .v 3, .v 4, .v 5, .v 6, .v 7, .c 1344, .v 8, .v 0]
def evH (z : Bool) : List Evt := [.pu 16 [.v 4, .v 3], .jz (.v 9) z]

theorem wG : walk img 8657 900 8657 (.v 9 :: stB) 10 [false] = some (evG1 ++ evG2, 8657, [.v 56, .v 1, .v 2, .v 3, .v 4, .v 5, .v 6, .v 7, .c 1344, .v 8, .v 0]) := by decide +kernel
theorem wL : walk img 7416 900 8657 (.v 9 :: stB) 10 [true, true] = some (evL1 ++ evL2, 7416, [.v 43, .v 2, .v 3, .v 44, .v 5, .v 6, .v 7, .c 1344, .v 8, .v 0]) := by decide +kernel
theorem wH : walk img 8657 400 7416 stB 9 [false] = some (evH false, 8657, .c 0 :: stB) := by decide +kernel
theorem wT : walk img 7424 400 7416 stB 9 [true] = some (evH true, 7424, stB) := by decide +kernel
theorem bB : ∀ a ∈ stB, a.bd 9 := bdS_all (by decide +kernel)
theorem bG : ∀ a ∈ Sl.v 9 :: stB, a.bd 10 := bdS_all (by decide +kernel)
theorem pG : pureE evG1 10 = true := by decide +kernel
theorem pL : pureE evL1 10 = true := by decide +kernel
theorem nG : npu evG1 = 32 := by decide +kernel
theorem nL : npu evL1 = 28 := by decide +kernel

/-- The stack of the loop. -/
def blS (h ptr l nb i s1 n2 buf st : Nat) : List Nat := [ptr, l, nb, i, s1, n2, buf, 1344, st, h]

section
variable {F : Nat → Nat} {E : Env3} (hI : img.Ok F E) (hs : E.cdsize < 2^64) {T : List Nat} (hF : F 0 < 2^256)
  {ptr l nb i s1 n2 buf st : Nat} (h1 : ptr < 2^64) (h2 : l < 2^64) (h3 : nb < 2^64) (h4 : i < 2^64) (h5 : s1 < 2^64) (h6 : n2 < 2^64) (h7 : buf < 2^64) (h8 : st < 2^64)
include hI hs hF h1 h2 h3 h4 h5 h6 h7 h8

omit hI hs in
theorem vG {k : Nat} (hk : k < 2^64) : ∀ j, j < 10 → rl (F 0) [ptr, l, nb, i, s1, n2, buf, st, k] j < 2^256 := by
  intro j hj
  have W : (2:Nat)^64 < 2^256 := by decide
  rcases (by omega : j = 0 ∨ j = 1 ∨ j = 2 ∨ j = 3 ∨ j = 4 ∨ j = 5 ∨ j = 6 ∨ j = 7 ∨ j = 8 ∨ j = 9) with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact hF
  · exact Nat.lt_trans h1 W
  · exact Nat.lt_trans h2 W
  · exact Nat.lt_trans h3 W
  · exact Nat.lt_trans h4 W
  · exact Nat.lt_trans h5 W
  · exact Nat.lt_trans h6 W
  · exact Nat.lt_trans h7 W
  · exact Nat.lt_trans h8 W
  · exact Nat.lt_trans hk W

/-- One word of the block. -/
theorem word_step {m : Nat → Nat} {r : Nat} {b : List Nat} (hm : ∀ a, m a < 256) (hr : r < 2^256) {k : Nat} (hk : k < 4) :
    Run E ⟨8657, (k :: blS (F 0) ptr l nb i s1 n2 buf st) ++ T, m, r⟩ b
      ⟨8657, ((k + 1) :: blS (F 0) ptr l nb i s1 n2 buf st) ++ T, xor4 m (buf + 96 + 128 * k) (swar (wordAt m (ptr + 32 * k))), r⟩ b := by
  obtain ⟨ρ, e1, hv, H⟩ := evs_ex (E := E) (m := m) (r := r) hm hs hr evG1 10 (rl (F 0) [ptr, l, nb, i, s1, n2, buf, st, k]) pG
    (vG hF h1 h2 h3 h4 h5 h6 h7 h8 (by omega))
  have a1 : ρ 1 = ptr := e1 1 (by decide)
  have a7 : ρ 7 = buf := e1 7 (by decide)
  have a9 : ρ 9 = k := e1 9 (by decide)
  have W : MLDSA.KS.W = 2^256 := rfl
  obtain ⟨h10, h11, h12, h13, h14, h15, h16, h17, h18, h19, h20, h21, h22, h23, h24, h25, h26, h27, h28, h29, h30, h31, h32, h33, h34, h35, h36, h37, h38, h39, h40, h41, -⟩ := id H
  simp only [Sim.vals, List.map_cons, List.map_nil, Sl.val, Nat.reduceAdd] at h10 h11 h12 h13 h14 h15 h16 h17 h18 h19 h20 h21 h22 h23 h24 h25 h26 h27 h28 h29 h30 h31 h32 h33 h34 h35 h36 h37 h38 h39 h40 h41
  simp only [pw_and, pw_add, pw_shr, pw_shl, pw_mul, pw_sub, pw_or, pw_xor, pw_lt, pw_mload] at h10 h11 h12 h13 h14 h15 h16 h17 h18 h19 h20 h21 h22 h23 h24 h25 h26 h27 h28 h29 h30 h31 h32 h33 h34 h35 h36 h37 h38 h39 h40 h41
  have g11 : ρ 11 = 32 * k := by rw [h11, a9, shl_eq _ _ (by decide)]; omega
  have g12 : ρ 12 = ptr + 32 * k := by rw [h12, a1, g11, add_eq]; omega
  have g13 : ρ 13 = wordAt m (ptr + 32 * k) := by rw [h13, g12]
  have g35 : ρ 35 = swar (wordAt m (ptr + 32 * k)) := by
    rw [← g13]
    exact grev_eq (hv 13) ⟨h14, h15, h16, h17, h18, h19, h20, h21, h22, h23, h24, h25, h26, h27, h28, h29, h30, h31, h32, h33, h34, h35⟩
  have g36 : ρ 36 = 128 * k := by rw [h36, a9, shl_eq _ _ (by decide)]; omega
  have g37 : ρ 37 = buf + 128 * k := by rw [h37, a7, g36, add_eq]; omega
  have g38 : ρ 38 = buf + 96 + 128 * k := by rw [h38, g37, add_eq]; omega
  refine seg hI rfl wG (by decide) bG [ptr, l, nb, i, s1, n2, buf, st, k] rfl ?_
  refine play_app evG2 evG1 10 _ ρ pG e1 H ⟨?_, trivial⟩ ?_
  · show ρ 10 ≠ 0; rw [h10, a9, if_pos hk]; decide
  · intro ρ1 g
    rw [nG] at g ⊢
    have g : ∀ i, i < 42 → ρ1 i = ρ i := g
    have b35 : ρ1 35 = swar (wordAt m (ptr + 32 * k)) := (g 35 (by decide)).trans g35
    have b37 : ρ1 37 = buf + 128 * k := (g 37 (by decide)).trans g37
    have b38 : ρ1 38 = buf + 96 + 128 * k := (g 38 (by decide)).trans g38
    have b41 : ρ1 41 = wxor (wordAt m (buf + 96 + 128 * k)) (wshr 192 (swar (wordAt m (ptr + 32 * k)))) := by
      rw [g 41 (by decide), h41, h40, h39, g38, g35]
    refine ⟨trivial, ?_⟩
    intro m1 hm1 w42 h42 w43 h43 w44 h44 w45 h45 w46 h46
    refine ⟨trivial, ?_⟩
    intro m2 hm2 w47 h47 w48 h48 w49 h49 w50 h50 w51 h51
    refine ⟨trivial, ?_⟩
    intro m3 hm3 w52 h52 w53 h53 w54 h54 w55 h55
    refine ⟨trivial, ?_⟩
    intro m4 hm4 w56 h56
    have c42 : w42 = buf + 96 + 128 * k + 32 := by rw [show w42 = wadd (ρ1 37) 128 from h42.trans (pw_add E _ 128 _ r), b37, add_eq]; omega
    have c47 : w47 = buf + 96 + 128 * k + 64 := by rw [show w47 = wadd (ρ1 37) 160 from h47.trans (pw_add E _ 160 _ r), b37, add_eq]; omega
    have c52 : w52 = buf + 96 + 128 * k + 96 := by rw [show w52 = wadd (ρ1 37) 192 from h52.trans (pw_add E _ 192 _ r), b37, add_eq]; omega
    have c44 : w44 = wand (wshr 128 (swar (wordAt m (ptr + 32 * k)))) 0xffffffffffffffff := by
      have x := h43.trans (pw_shr E 128 (ρ1 35) _ r)
      rw [b35] at x
      exact x ▸ h44.trans (pw_and E w43 _ _ r)
    have c49 : w49 = wand (wshr 64 (swar (wordAt m (ptr + 32 * k)))) 0xffffffffffffffff := by
      have x := h48.trans (pw_shr E 64 (ρ1 35) _ r)
      rw [b35] at x
      exact x ▸ h49.trans (pw_and E w48 _ _ r)
    have c53 : w53 = wand (swar (wordAt m (ptr + 32 * k))) 0xffffffffffffffff := by
      have x := h53.trans (pw_and E (ρ1 35) _ _ r)
      rw [b35] at x
      exact x
    have c45 : w45 = wordAt m1 w42 := h45.trans (pw_mload E w42 _ r)
    have c50 : w50 = wordAt m2 w47 := h50.trans (pw_mload E w47 _ r)
    have c54 : w54 = wordAt m3 w52 := h54.trans (pw_mload E w52 _ r)
    have c46 : w46 = wxor w45 w44 := h46.trans (pw_xor E _ _ _ r)
    have c51 : w51 = wxor w50 w49 := h51.trans (pw_xor E _ _ _ r)
    have c55 : w55 = wxor w54 w53 := h55.trans (pw_xor E _ _ _ r)
    have m1' : m1 = mstore m (buf + 96 + 128 * k) (wxor (wordAt m (buf + 96 + 128 * k)) (wshr 192 (swar (wordAt m (ptr + 32 * k))))) := by
      have x : m1 = mstore m (ρ1 38) (ρ1 41) := hm1
      rw [b38, b41] at x; exact x
    have m2' : m2 = mstore m1 w42 w46 := hm2
    have m3' : m3 = mstore m2 w47 w51 := hm3
    have m4' : m4 = mstore m3 w52 w55 := hm4
    have c56 : w56 = k + 1 := by
      have x : w56 = wadd (ρ1 9) 1 := h56.trans (pw_add E _ 1 _ r)
      rw [x, g 9 (by decide), a9, add_eq]; omega
    refine ⟨?_, ?_, rfl, rfl⟩
    · show w56 :: [ρ1 1, ρ1 2, ρ1 3, ρ1 4, ρ1 5, ρ1 6, ρ1 7, 1344, ρ1 8, ρ1 0] = _
      rw [c56, g 1 (by decide), g 2 (by decide), g 3 (by decide), g 4 (by decide), g 5 (by decide), g 6 (by decide), g 7 (by decide), g 8 (by decide), g 0 (by decide),
        e1 0 (by decide), e1 1 (by decide), e1 2 (by decide), e1 3 (by decide), e1 4 (by decide), e1 5 (by decide), e1 6 (by decide), e1 7 (by decide), e1 8 (by decide)]
      rfl
    · unfold xor4
      rw [m4', c55, c54, c53, m3', c51, c50, c49, m2', c46, c45, c44, m1', c42, c47, c52]

omit hF h1 h2 h3 h4 h5 h6 h7 h8 hI hs in
theorem lane16 {M : Nat → Nat} (hM : ∀ x, M x < 256) (a : Nat) : wshr 192 (swar (wordAt M (a + 128))) = wand (swar (wordAt M (a + 104))) 0xffffffffffffffff := by
  rw [(swar_lanes M hM (a + 128)).1, (swar_lanes M hM (a + 104)).2.2.2]

/-- The last lane, then the permutation by the helper. -/
theorem last_step {m : Nat → Nat} {r : Nat} {b : List Nat} (hm : ∀ a, m a < 256) (hr : r < 2^256) (hl : l = st + 512) {out : List Nat}
    (hc : E.toEnv.call (F 0) (readMem (mstore m l (wxor (wordAt m l) (wshr 192 (swar (wordAt m (ptr + 128)))))) st 800) = some out) (ho : out.length = 800) :
    Run E ⟨8657, (4 :: blS (F 0) ptr l nb i s1 n2 buf st) ++ T, m, r⟩ b
      ⟨7416, blS (F 0) (ptr + 136) l nb (i + 1) s1 n2 buf st ++ T,
        writeMem (mstore m l (wxor (wordAt m l) (wshr 192 (swar (wordAt m (ptr + 128)))))) st out, 800⟩ out := by
  obtain ⟨ρ, e1, hv, H⟩ := evs_ex (E := E) (m := m) (r := r) hm hs hr evL1 10 (rl (F 0) [ptr, l, nb, i, s1, n2, buf, st, 4]) pL
    (vG hF h1 h2 h3 h4 h5 h6 h7 h8 (by decide))
  have a1 : ρ 1 = ptr := e1 1 (by decide)
  have a2 : ρ 2 = l := e1 2 (by decide)
  have a9 : ρ 9 = 4 := e1 9 (by decide)
  obtain ⟨h10, h11, h12, h13, h14, h15, h16, h17, h18, h19, h20, h21, h22, h23, h24, h25, h26, h27, h28, h29, h30, h31, h32, h33, h34, h35, h36, h37, -⟩ := id H
  simp only [Sim.vals, List.map_cons, List.map_nil, Sl.val, Nat.reduceAdd] at h10 h11 h12 h13 h14 h15 h16 h17 h18 h19 h20 h21 h22 h23 h24 h25 h26 h27 h28 h29 h30 h31 h32 h33 h34 h35 h36 h37
  simp only [pw_and, pw_add, pw_shr, pw_shl, pw_mul, pw_sub, pw_or, pw_xor, pw_lt, pw_mload] at h10 h11 h12 h13 h14 h15 h16 h17 h18 h19 h20 h21 h22 h23 h24 h25 h26 h27 h28 h29 h30 h31 h32 h33 h34 h35 h36 h37
  have g11 : ρ 11 = ptr + 128 := by rw [h11, a1, add_eq]; omega
  have g12 : ρ 12 = wordAt m (ptr + 128) := by rw [h12, g11]
  have g34 : ρ 34 = swar (wordAt m (ptr + 128)) := by
    rw [← g12]
    exact grev_eq (hv 12) ⟨h13, h14, h15, h16, h17, h18, h19, h20, h21, h22, h23, h24, h25, h26, h27, h28, h29, h30, h31, h32, h33, h34⟩
  refine seg hI rfl wL (by decide) bG [ptr, l, nb, i, s1, n2, buf, st, 4] rfl ?_
  refine play_app evL2 evL1 10 _ ρ pL e1 H ⟨?_, trivial⟩ ?_
  · show ρ 10 = 0; rw [h10, a9]; decide
  · intro ρ1 g
    rw [nL] at g ⊢
    have g : ∀ i, i < 38 → ρ1 i = ρ i := g
    have b2 : ρ1 2 = l := (g 2 (by decide)).trans a2
    have b0 : ρ1 0 = F 0 := (g 0 (by decide)).trans (e1 0 (by decide))
    have b8 : ρ1 8 = st := (g 8 (by decide)).trans (e1 8 (by decide))
    have b37 : ρ1 37 = wxor (wordAt m l) (wshr 192 (swar (wordAt m (ptr + 128)))) := by
      rw [g 37 (by decide), h37, h36, h35, g34, a2]
    refine ⟨trivial, ?_⟩
    intro m1 hm1 w38 h38
    have m1' : m1 = mstore m l (wxor (wordAt m l) (wshr 192 (swar (wordAt m (ptr + 128))))) := by
      have x : m1 = mstore m (ρ1 2) (ρ1 37) := hm1
      rw [b2, b37] at x; exact x
    refine ⟨out, ?_, ?_⟩
    · show E.toEnv.call (ρ1 0) (readMem m1 (ρ1 8) 800) = _
      rw [b0, b8, m1']; exact hc
    · intro m2 hm2 w39 h39 w40 h40 w41 h41 w42 h42
      have m2' : m2 = writeMem m1 st out := by
        have x : m2 = writeMem m1 (ρ1 8) (out.take 800) := hm2
        rw [b8, List.take_of_length_le (by omega)] at x; exact x
      have c39 : w39 = 800 := by have x : w39 = out.length := h39; rw [x, ho]
      have c40 : w40 = 1 := by rw [h40.trans (pw_eq E w39 800 _ _), if_pos c39]
      have c41 : w41 = 1 := by rw [h41.trans (pw_and E w40 1 _ _), c40]; decide
      have c42 : w42 = 0 := by rw [h42.trans (pw_iszero E w41 _ _), c41]; decide
      refine ⟨c42, ?_⟩
      intro w43 h43 w44 h44
      have c43 : w43 = ptr + 136 := by
        have x : w43 = wadd (ρ1 1) 136 := h43.trans (pw_add E _ 136 _ _)
        rw [x, g 1 (by decide), a1, add_eq]; omega
      have c44 : w44 = i + 1 := by
        have x : w44 = wadd (ρ1 4) 1 := h44.trans (pw_add E _ 1 _ _)
        rw [x, g 4 (by decide), e1 4 (by decide), add_eq]
        show (i + 1) % _ = _; omega
      refine ⟨?_, ?_, ho, rfl⟩
      · show [w43, ρ1 2, ρ1 3, w44, ρ1 5, ρ1 6, ρ1 7, 1344, ρ1 8, ρ1 0] = _
        rw [c43, c44, b2, b8, b0, g 3 (by decide), g 5 (by decide), g 6 (by decide), g 7 (by decide), e1 3 (by decide), e1 5 (by decide), e1 6 (by decide), e1 7 (by decide)]
        rfl
      · rw [m2', m1']
end

/-- The helper answers the 800 bytes of a state with the permuted state. -/
structure PermH (E : Env3) (a : Nat) : Prop where
  perm : ∀ S, (∀ i, S i < 2^64) → E.toEnv.call a (encState S) = some (encState (keccakF S))

section
variable {F : Nat → Nat} {E : Env3} (hI : img.Ok F E) (hs : E.cdsize < 2^64) {T : List Nat} (hF : F 0 < 2^256) (hP : PermH E (F 0))
include hI hs hF hP

/-- One block. -/
theorem block_step {ptr nb i s1 n2 buf : Nat} (h1 : ptr + 136 < 2^64) (h3 : nb < 2^64) (h4 : i < nb) (h5 : s1 < 2^64) (h6 : n2 < 2^64) (h7 : buf + 1000 < 2^64)
    {m : Nat → Nat} {r : Nat} {b : List Nat} (hm : ∀ a, m a < 256) (hr : r < 2^256) {S : Nat → Nat} (hS : ∀ i, S i < 2^64) (hst : StAt m (buf + 96) S)
    (hd : ptr + 136 ≤ buf + 96 ∨ buf + 896 ≤ ptr) :
    ∃ m' b', Run E ⟨7416, blS (F 0) ptr (buf + 608) nb i s1 n2 buf (buf + 96) ++ T, m, r⟩ b ⟨7416, blS (F 0) (ptr + 136) (buf + 608) nb (i + 1) s1 n2 buf (buf + 96) ++ T, m', 800⟩ b' ∧
      (∀ a, m' a < 256) ∧ StAt m' (buf + 96) (keccakF (xorBlock S (readMem m ptr 136))) ∧ (∀ x, x < buf + 96 ∨ buf + 896 ≤ x → m' x = m x) := by
  have r0 : Run E ⟨7416, blS (F 0) ptr (buf + 608) nb i s1 n2 buf (buf + 96) ++ T, m, r⟩ b
      ⟨8657, (0 :: blS (F 0) ptr (buf + 608) nb i s1 n2 buf (buf + 96)) ++ T, m, r⟩ b := by
    refine seg hI rfl wH (by decide) bB [ptr, buf + 608, nb, i, s1, n2, buf, buf + 96] rfl ?_
    intro w hw
    refine ⟨?_, rfl, rfl, rfl, rfl⟩
    show w ≠ 0
    rw [hw.trans (pw_lt E i nb m r), if_pos h4]; decide
  have B := xorblock_mem m hm (buf + 96) ptr S hst hS (by omega)
  have ws := fun (m : Nat → Nat) (hm : ∀ a, m a < 256) (k : Nat) (hk : k < 4) =>
    word_step hI hs (T := T) hF (ptr := ptr) (l := buf + 608) (nb := nb) (i := i) (s1 := s1) (n2 := n2) (buf := buf) (st := buf + 96)
      (by omega) (by omega) h3 (by omega) h5 h6 (by omega) (by omega) (b := b) hm hr hk
  have Q := run_trans r0 (run_trans (ws m hm 0 (by decide)) (run_trans (ws _ (xor4_lt _ _ _ hm) 1 (by decide))
    (run_trans (ws _ (xor4_lt _ _ _ (xor4_lt _ _ _ hm)) 2 (by decide)) (ws _ (xor4_lt _ _ _ (xor4_lt _ _ _ (xor4_lt _ _ _ hm))) 3 (by decide)))))
  have M4 : ∀ x, blockMem4 m (buf + 96) ptr x < 256 := xor4_lt _ _ _ (xor4_lt _ _ _ (xor4_lt _ _ _ (xor4_lt _ _ _ hm)))
  have Q : Run E ⟨7416, blS (F 0) ptr (buf + 608) nb i s1 n2 buf (buf + 96) ++ T, m, r⟩ b
      ⟨8657, (4 :: blS (F 0) ptr (buf + 608) nb i s1 n2 buf (buf + 96)) ++ T, blockMem4 m (buf + 96) ptr, r⟩ b := by
    simp only [Nat.mul_zero, Nat.add_zero, Nat.mul_one, Nat.reduceMul, Nat.zero_add, Nat.reduceAdd] at Q
    unfold blockMem4
    exact Q
  have e : mstore (blockMem4 m (buf + 96) ptr) (buf + 608) (wxor (wordAt (blockMem4 m (buf + 96) ptr) (buf + 608)) (wshr 192 (swar (wordAt (blockMem4 m (buf + 96) ptr) (ptr + 128))))) =
      blockMem m (buf + 96) ptr := by
    rw [lane16 M4]; rfl
  obtain ⟨B1, B2, B3⟩ := B
  have xl := xorBlock_lt S hS (readMem m ptr 136) (rm_getD_lt m hm ptr 136)
  have L := last_step hI hs (T := T) hF (ptr := ptr) (l := buf + 608) (nb := nb) (i := i) (s1 := s1) (n2 := n2) (buf := buf) (st := buf + 96)
      (by omega) (by omega) h3 (by omega) h5 h6 (by omega) (by omega) (b := b) M4 hr rfl (out := encState (keccakF (xorBlock S (readMem m ptr 136))))
      (by rw [e, stAt_read _ B2 _ _ B1]; exact hP.perm _ xl) (encState_length _)
  rw [e] at L
  refine ⟨_, _, run_trans Q L, Rec.wm_lt _ _ _ B2 (encState_lt _), stAt_write _ _ _ fun i => Nat.lt_trans (keccakF_lt _ i) (by decide), ?_⟩
  intro x hx
  rw [MLDSA.KS.Q.wm_out _ _ _ _ (by rw [encState_length]; omega), B3 x (by omega)]

/-- All the blocks. -/
theorem blocks_step {nb s1 n2 buf : Nat} (h3 : nb < 2^64) (h5 : s1 < 2^64) (h6 : n2 < 2^64) (h7 : buf + 1000 < 2^64) :
    ∀ (n : Nat) {ptr i : Nat} {m : Nat → Nat} {r : Nat} {b : List Nat} {S : Nat → Nat}, i + n = nb → ptr + 136 * n < 2^64 → (∀ a, m a < 256) → r < 2^256 →
      (∀ i, S i < 2^64) → StAt m (buf + 96) S → (ptr + 136 * n ≤ buf + 96 ∨ buf + 896 ≤ ptr) →
    ∃ m' r' b', r' < 2^256 ∧ Run E ⟨7416, blS (F 0) ptr (buf + 608) nb i s1 n2 buf (buf + 96) ++ T, m, r⟩ b
        ⟨7424, blS (F 0) (ptr + 136 * n) (buf + 608) nb nb s1 n2 buf (buf + 96) ++ T, m', r'⟩ b' ∧
      (∀ a, m' a < 256) ∧ StAt m' (buf + 96) (absorbM keccakF n S m ptr) ∧ (∀ x, x < buf + 96 ∨ buf + 896 ≤ x → m' x = m x)
  | 0, ptr, i, m, r, b, S, e, h1, hm, hr, hS, hst, hd => by
    have e : i = nb := e
    subst e
    refine ⟨m, r, b, hr, ?_, hm, hst, fun _ _ => rfl⟩
    refine seg hI rfl wT (by decide) bB [ptr, buf + 608, i, i, s1, n2, buf, buf + 96] rfl ?_
    intro w hw
    refine ⟨?_, rfl, rfl, rfl, rfl⟩
    show w = 0
    rw [hw.trans (pw_lt E i i m r), if_neg (Nat.lt_irrefl _)]
  | n + 1, ptr, i, m, r, b, S, e, h1, hm, hr, hS, hst, hd => by
    obtain ⟨m1, b1, r1, hm1, st1, f1⟩ := block_step (T := T) hI hs hF hP (ptr := ptr) (nb := nb) (i := i) (s1 := s1) (n2 := n2) (buf := buf)
      (by omega) h3 (by omega) h5 h6 h7 (b := b) hm hr hS hst (by omega)
    obtain ⟨m2, r', b2, hr', r2, hm2, st2, f2⟩ := blocks_step h3 h5 h6 h7 n (ptr := ptr + 136) (i := i + 1) (m := m1) (r := 800) (b := b1) (by omega) (by omega)
      hm1 (by decide) (keccakF_lt _) st1 (by omega)
    refine ⟨m2, r', b2, hr', ?_, hm2, ?_, fun x hx => (f2 x hx).trans (f1 x hx)⟩
    · have q := run_trans r1 r2
      rw [show ptr + 136 + 136 * n = ptr + 136 * (n + 1) by omega] at q
      exact q
    · rw [absorbM_congr keccakF n _ m m1 (ptr + 136) (fun x h1 h2 => f1 x (by omega))] at st2
      exact st2
end

end Falcon1024
