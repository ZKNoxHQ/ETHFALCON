/- SPDX-License-Identifier: MIT
   The sampler, between two blocks: the lanes that are left go in front of the state, the helper permutes it, and the loop starts again;
   or the squared norm is returned to _verify. -/
import Falcon1024.SmpI
import Falcon1024.Abs
set_option autoImplicit false

namespace Falcon1024
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

def stH : List Sl := [.v 1, .v 2, .v 3, .v 4, .v 5, .v 6, .c 1344, .v 7, .v 0]
def evK0 : List Evt :=
  [.pu 16 [.v 1, .v 3],
   .jz (.v 12) true]
def evK1 : List Evt :=
  [.pu 1 [.v 2, .c 96],
   .wr 94 [.v 12, .v 3, .v 4],
   .pu 22 [.v 5, .c 3],
   .pu 20 [.v 8, .c 1024],
   .jz (.v 14) true,
   .pu 90 [],
   .ca (.v 0) (.c 800) (.v 11) (.c 800) (.v 11),
   .pu 61 [],
   .pu 20 [.v 16, .c 800],
   .pu 22 [.v 17, .c 1],
   .jz (.v 18) false]
def evK2 : List Evt :=
  [.pu 1 [.v 2, .c 96],
   .wr 94 [.v 12, .v 3, .v 4],
   .pu 22 [.v 5, .c 3],
   .pu 20 [.v 8, .c 1024],
   .jz (.v 14) false,
   .pu 1 [.v 9, .v 10],
   .pu 17 [.v 9, .v 15],
   .jz (.v 16) true]
def evKH : List Evt :=
  [.pu 1 [.c 17, .v 1],
   .pu 27 [.c 5, .v 8],
   .pu 22 [.v 9, .c 96],
   .pu 3 [.v 3, .v 10],
   .pu 1 [.v 11, .c 640],
   .pu 27 [.c 5, .v 1],
   .pu 3 [.v 3, .v 13],
   .pu 1 [.v 14, .c 96]]
theorem wJ0 : walk img 7477 400 7469 hdS 12 [true] = some (evK0, 7477, [.v 1, .v 2, .v 3, .v 4, .v 5, .v 6, .v 7, .v 8, .v 9, .v 10, .c 1344, .v 11, .v 0]) := by decide +kernel
theorem wJ1 : walk img 7438 400 7477 hdS 12 [true, false] = some (evK1, 7438, [.v 13, .v 6, .v 7, .v 8, .v 9, .v 10, .c 1344, .v 11, .v 0]) := by decide +kernel
theorem wJ2 : walk img 1344 400 7477 hdS 12 [false, true] = some (evK2, 1344, [.v 15]) := by decide +kernel
theorem wJH : walk img 7469 400 7438 stH 8 [] = some (evKH, 7469, [.v 15, .v 11, .v 12, .v 10, .v 8, .v 2, .v 3, .v 4, .v 5, .v 6, .c 1344, .v 7, .v 0]) := by decide +kernel
theorem stH_bd : ∀ a ∈ stH, a.bd 8 := bdS_all (by decide +kernel)

/-- The memory once the q last lanes are copied in front of the state. -/
def carM (m : Nat → Nat) (X q : Nat) : Nat → Nat := writeMem m (X + 96 - 32 * q) (readMem m (X + 640 - 32 * q) (32 * q))

section
variable {F : Nat → Nat} {E : Env3} (hI : img.Ok F E) {m : Nat → Nat} {T : List Nat} {r : Nat} {b : List Nat} {s1 X i n2 acc : Nat} (hX : 96 ≤ X) (hX' : X < 2^41)
include hI hX hX'

omit hX hX' in
theorem seg_K0 {lp xm le m32 c17 st : Nat} (h : le ≤ lp) :
    Run E ⟨7469, hd (F 0) lp xm le m32 c17 s1 X i n2 acc st ++ T, m, r⟩ b ⟨7477, hd (F 0) lp xm le m32 c17 s1 X i n2 acc st ++ T, m, r⟩ b := by
  refine seg hI img_nf wJ0 (by decide) hdS_bd [lp, xm, le, m32, c17, s1, X, i, n2, acc, st] rfl ?_
  intro w hw
  refine ⟨?_, rfl, rfl, rfl, rfl⟩
  exact (hw.trans (pw_lt E lp le m r)).trans (if_neg (by omega))

theorem seg_KH {c : Nat} (hc : c < 4) : Run E ⟨7438, [c, s1, X, i, n2, acc, 1344, X + 96, F 0] ++ T, m, r⟩ b
    ⟨7469, hd (F 0) (X + 96 - 32 * c) (X - 32 * ((17 + c) % 4)) (X + 640 - 32 * ((17 + c) % 4)) (32 * ((17 + c) % 4)) (17 + c) s1 X i n2 acc (X + 96) ++ T, m, r⟩ b := by
  refine seg hI img_nf wJH (by decide) stH_bd [c, s1, X, i, n2, acc, X + 96] rfl ?_
  intro v8 h8
  have h8 : v8 = 17 + c := (h8.trans (pw_add E 17 c m r)).trans (by rw [add_eq]; omega)
  intro v9 h9
  have h9 : v9 = 32 * (17 + c) := (h9.trans (pw_shl E 5 v8 m r)).trans (by rw [h8, shl_eq _ _ (by decide)]; omega)
  intro v10 h10
  have h10 : v10 = 32 * ((17 + c) % 4) := (h10.trans (pw_and E v9 96 m r)).trans (by
    rw [h9, and_eq]; exact (by decide : ∀ c, c < 4 → (32 * (17 + c)) &&& 96 = 32 * ((17 + c) % 4)) c hc)
  intro v11 h11
  have h11 : v11 = X - 32 * ((17 + c) % 4) := (h11.trans (pw_sub E X v10 m r)).trans (by rw [h10]; exact sub_eq (by omega) (by omega))
  intro v12 h12
  have h12 : v12 = X + 640 - 32 * ((17 + c) % 4) := (h12.trans (pw_add E v11 640 m r)).trans (by rw [h11, add_eq]; omega)
  intro v13 h13
  have h13 : v13 = 32 * c := (h13.trans (pw_shl E 5 c m r)).trans (by rw [shl_eq _ _ (by decide)]; omega)
  intro v14 h14
  have h14 : v14 = X - 32 * c := (h14.trans (pw_sub E X v13 m r)).trans (by rw [h13]; exact sub_eq (by omega) (by omega))
  intro v15 h15
  have h15 : v15 = X + 96 - 32 * c := (h15.trans (pw_add E v14 96 m r)).trans (by rw [h14, add_eq]; omega)
  refine ⟨?_, rfl, rfl, rfl⟩
  rw [← h15, ← h12, ← h11, ← h10, ← h8]
  rfl

theorem seg_K1 {lp q c17 : Nat} (hq : q < 4) (hc : c17 < 24) (hq' : c17 % 4 = q) (hi : i < 1024) {out : List Nat}
    (hcall : E.toEnv.call (F 0) (readMem (carM m X q) (X + 96) 800) = some out) (ho : out.length = 800) :
    Run E ⟨7477, hd (F 0) lp (X - 32 * q) (X + 640 - 32 * q) (32 * q) c17 s1 X i n2 acc (X + 96) ++ T, m, r⟩ b
      ⟨7438, [q, s1, X, i, n2, acc, 1344, X + 96, F 0] ++ T, writeMem (carM m X q) (X + 96) out, 800⟩ out := by
  refine seg hI img_nf wJ1 (by decide) hdS_bd [lp, X - 32 * q, X + 640 - 32 * q, 32 * q, c17, s1, X, i, n2, acc, X + 96] rfl ?_
  intro v12 h12
  have h12 : v12 = X + 96 - 32 * q := (h12.trans (pw_add E (X - 32 * q) 96 m r)).trans (by rw [add_eq]; omega)
  refine ⟨fun h => absurd h (by decide), ?_⟩
  intro m1 hm1
  have hm1 : m1 = carM m X q := by
    have x : m1 = writeMem m v12 (readMem m (X + 640 - 32 * q) (32 * q)) := hm1
    rw [x, h12]; rfl
  intro v13 h13
  have h13 : v13 = q := (h13.trans (pw_and E c17 3 m1 r)).trans (by rw [and_eq, ← hq']; exact Nat.and_two_pow_sub_one_eq_mod c17 2)
  intro v14 h14
  have h14 : v14 = 0 := (h14.trans (pw_eq E i 1024 m1 r)).trans (if_neg (by omega))
  refine ⟨h14, ?_⟩
  intro v15 h15
  refine ⟨out, ?_, ?_⟩
  · rw [hm1]; exact hcall
  · intro m2 hm2
    have hm2 : m2 = writeMem (carM m X q) (X + 96) out := by
      have x : m2 = writeMem m1 (X + 96) (out.take 800) := hm2
      rw [List.take_of_length_le (by omega)] at x; rw [x, hm1]
    intro v16 h16
    have h16 : v16 = 800 := by have x : v16 = out.length := h16; rw [x, ho]
    intro v17 h17
    have h17 : v17 = 1 := (h17.trans (pw_eq E v16 800 _ _)).trans (if_pos h16)
    intro v18 h18
    have h18 : v18 = 1 := (h18.trans (pw_and E v17 1 _ _)).trans (by rw [h17]; decide)
    refine ⟨show v18 ≠ 0 by rw [h18]; decide, ?_, hm2, ho, rfl⟩
    rw [← h13]; rfl

theorem seg_K2 {lp q c17 : Nat} (hq : q < 4) (hn : n2 + acc < 2^256) :
    Run E ⟨7477, hd (F 0) lp (X - 32 * q) (X + 640 - 32 * q) (32 * q) c17 s1 X 1024 n2 acc (X + 96) ++ T, m, r⟩ b ⟨1344, [n2 + acc] ++ T, carM m X q, r⟩ b := by
  refine seg hI img_nf wJ2 (by decide) hdS_bd [lp, X - 32 * q, X + 640 - 32 * q, 32 * q, c17, s1, X, 1024, n2, acc, X + 96] rfl ?_
  intro v12 h12
  have h12 : v12 = X + 96 - 32 * q := (h12.trans (pw_add E (X - 32 * q) 96 m r)).trans (by rw [add_eq]; omega)
  refine ⟨fun h => absurd h (by decide), ?_⟩
  intro m1 hm1
  have hm1 : m1 = carM m X q := by
    have x : m1 = writeMem m v12 (readMem m (X + 640 - 32 * q) (32 * q)) := hm1
    rw [x, h12]; rfl
  intro v13 _ v14 h14
  have h14 : v14 = 1 := (h14.trans (pw_eq E 1024 1024 m1 r)).trans (if_pos rfl)
  refine ⟨show v14 ≠ 0 by rw [h14]; decide, ?_⟩
  intro v15 h15
  have h15 : v15 = n2 + acc := (h15.trans (pw_add E n2 acc m1 r)).trans (by rw [add_eq]; omega)
  intro v16 h16
  have h16 : v16 = 0 := (h16.trans (pw_gt E n2 v15 m1 r)).trans (if_neg (by omega))
  refine ⟨h16, ?_, hm1, rfl, rfl⟩
  rw [← h15]; rfl
end

end Falcon1024
