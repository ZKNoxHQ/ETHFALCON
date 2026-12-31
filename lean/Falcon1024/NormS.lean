/- SPDX-License-Identifier: MIT
   The loop of _s2NormWords: over the 64 words of s2, the squared norm and the range check of the fields. -/
import Falcon1024.Img
import Falcon1024.ChkC
import Falcon1024.EvL
import Falcon4x.SampH
set_option autoImplicit false

namespace Falcon1024
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

def evN : List Evt :=
  [.pu 16 [.v 1, .c 2208],
   .jz (.v 4) false,
   .pu 81 [.v 1],
   .pu 1 [.v 5, .c 0x4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff],
   .pu 23 [.v 5, .v 6],
   .pu 23 [.v 7, .v 2],
   .pu 1 [.v 5, .c 0x67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff],
   .pu 28 [.c 15, .v 9],
   .pu 22 [.v 10, .c 0x1000100010001000100010001000100010001000100010001000100010001],
   .pu 2 [.v 11, .c 12289],
   .pu 3 [.v 5, .v 12],
   .pu 1 [.v 13, .c 0x1800180018001800180018001800180018001800180018001800180018001800],
   .pu 3 [.c 0x3000300030003000300030003000300030003000300030003000300030003000, .v 13],
   .pu 1 [.v 15, .c 0xe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe800],
   .pu 28 [.c 128, .v 16],
   .pu 27 [.c 128, .v 16],
   .pu 23 [.v 18, .v 17],
   .pu 28 [.c 64, .v 19],
   .pu 22 [.v 20, .c 0xffffffffffffffff0000000000000000ffffffffffffffff],
   .pu 27 [.c 64, .v 19],
   .pu 22 [.v 22, .c 0xffffffffffffffff0000000000000000ffffffffffffffff0000000000000000],
   .pu 23 [.v 23, .v 21],
   .pu 28 [.c 32, .v 24],
   .pu 27 [.c 32, .v 24],
   .pu 22 [.v 25, .c 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff],
   .pu 22 [.v 26, .c 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff00000000],
   .pu 23 [.v 28, .v 27],
   .pu 28 [.c 16, .v 29],
   .pu 22 [.v 30, .c 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff],
   .pu 28 [.c 16, .v 14],
   .pu 22 [.v 32, .c 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff],
   .pu 2 [.v 33, .v 31],
   .pu 22 [.v 25, .c 0xffff000000000000ffff000000000000ffff000000000000ffff],
   .pu 22 [.v 26, .c 0xffff000000000000ffff000000000000ffff000000000000ffff00000000],
   .pu 23 [.v 36, .v 35],
   .pu 22 [.v 14, .c 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff],
   .pu 2 [.v 38, .v 37],
   .pu 1 [.v 39, .v 34],
   .pu 28 [.c 224, .v 40],
   .pu 3 [.v 3, .v 41],
   .pu 1 [.v 1, .c 32]]

def stN : List Sl := [.c 2208, .v 1, .v 2, .c 128, .c 2208, .c 160, .v 3]

theorem wN : walk img 1463 400 1463 stN 4 [false] = some (evN, 1463, [.c 2208, .v 43, .v 8, .c 128, .c 2208, .c 160, .v 42]) := by decide +kernel
theorem img_nf : img.nf = 1 := rfl
theorem bN : ∀ a ∈ stN, a.bd 4 := bdS_all (by decide +kernel)
theorem pN : pureE evN 4 = true := by decide +kernel
theorem kN : (pick (tabE evN 4) 38 14 (fun k => 2 * k) && pick (tabE evN 4) 37 16 (fun k => 2 * (7 - k)) &&
    pick (tabE evN 4) 33 14 (fun k => 2 * k + 1) && pick (tabE evN 4) 31 16 (fun k => 2 * (7 - k) + 1)) = true := by decide +kernel

theorem neg1800' : ((0xe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe800 : Nat) : Int) = SI 16 (fun _ => -0x1800) + 2^(16 * 16) * 1 := by decide +kernel

theorem neg1800 : RI 16 0xe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe800 fun _ => (-0x1800 : Int) := Exists.intro 1 neg1800'

theorem k4fff_lit : 0x4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff = k4fff := by decide
theorem wadd_eq (a b : Nat) : wadd a b = (a + b) % 2^256 := rfl
theorem wor_eq (a b : Nat) : wor a b = a ||| b := rfl

/-- The lanes of the two factors. -/
theorem word_norm {w v9 v10 v11 v12 v13 v14 v15 v16 : Nat} (hw : ∀ j, j < 16 → d16 w j ≤ 12288)
    (h9 : v9 = wadd w 0x67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff) (h10 : v10 = wshr 15 v9) (h11 : v11 = wand v10 0x1000100010001000100010001000100010001000100010001000100010001) (h12 : v12 = wmul v11 12289) (h13 : v13 = wsub w v12)
    (h14 : v14 = wadd v13 0x1800180018001800180018001800180018001800180018001800180018001800) (h15 : v15 = wsub 0x3000300030003000300030003000300030003000300030003000300030003000 v13)
    (h16 : v16 = wadd v15 0xe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe7ffe800) :
    ∀ j, j < 16 → d16 v14 j = (d16 w j + 6144) % 12289 ∧ d16 v16 j = 12288 - (d16 w j + 6144) % 12289 := by
  rw [show 0x67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff = R16 0x67ff by decide +kernel] at h9
  rw [show 0x1000100010001000100010001000100010001000100010001000100010001 = R16 1 by decide +kernel] at h11
  rw [show 0x1800180018001800180018001800180018001800180018001800180018001800 = R16 0x1800 by decide +kernel] at h14
  rw [show 0x3000300030003000300030003000300030003000300030003000300030003000 = R16 0x3000 by decide +kernel] at h15
  let f : Nat → Nat := fun j => if 12289 ≤ d16 w j + 6144 then 1 else 0
  have l11 : ∀ j, j < 16 → d16 v11 j = f j := by
    intro j hj
    have r9 : RI 16 v9 fun j => (d16 w j : Int) + 0x67ff := by
      rw [h9]; exact RI.add (Nat.le_refl _) (RI.lanes w 16) (RI.r16 (m := 0x67ff) (by decide) (Nat.le_refl _))
    have q := r9.ext (fun j hj => by have := hw j hj; omega) j hj
    have a := hw j hj
    rw [h11, h10, d16_shr _ _ _ _ (by decide) (by decide) hj, and1 _ (by have := d16_lt v9 j; omega)]
    show _ = if _ then 1 else 0
    split <;> omega
  have r13 : RI 16 v13 fun j => (d16 w j : Int) - 12289 * f j := by
    have r11 : RI 16 v11 fun j => (f j : Int) := (RI.lanes v11 16).congr fun j hj => by rw [l11 j hj]
    rw [h13, h12]
    exact (RI.sub (Nat.le_refl _) (RI.lanes w 16) (RI.mul 12289 (Nat.le_refl _) r11)).congr fun j _ => rfl
  have r14 : RI 16 v14 fun j => (d16 w j : Int) - 12289 * f j + 0x1800 := by
    rw [h14]; exact RI.add (Nat.le_refl _) r13 (RI.r16 (m := 0x1800) (by decide) (Nat.le_refl _))
  have r16 : RI 16 v16 fun j => (0x3000 : Int) - ((d16 w j : Int) - 12289 * f j) + (-0x1800) := by
    have n := neg1800
    have q := RI.sub (Nat.le_refl _) (RI.r16 (m := 0x3000) (by decide) (Nat.le_refl _)) r13
    rw [← h15] at q
    have q := RI.add (Nat.le_refl _) q n
    rw [← h16] at q
    exact q.congr fun j _ => rfl
  have b : ∀ j, j < 16 → (d16 w j : Int) - 12289 * f j + 0x1800 = ((d16 w j + 6144) % 12289 : Nat) := by
    intro j hj
    have := hw j hj
    have fj : f j = if 12289 ≤ d16 w j + 6144 then 1 else 0 := rfl
    rw [fj]
    split <;> omega
  intro j hj
  have e1 := r14.ext (fun j hj => by rw [b j hj]; omega) j hj
  have e2 := r16.ext (fun j hj => by have := b j hj; omega) j hj
  have := b j hj
  constructor <;> omega

/-- The terms of the squared norm of the word w, taken from H^2. -/
def wsum (w : Nat) : Nat := rsum (fun j => cen (d16 w j) 0) 16

section
variable {F : Nat → Nat} {E : Env3} (hI : img.Ok F E) (hs : E.cdsize < 2^64) {m : Nat → Nat} (hm : ∀ a, m a < 256) {T : List Nat} {r : Nat} (hr : r < 2^256) {b : List Nat}
include hI hs hm hr

theorem norm_step {p o acc w : Nat} (hp : p < 2208) (ho : o < 2^256) (ha : acc < 2^256) (hw : w = wordAt m p) (hF : F 0 < 2^256) :
    ∃ acc', acc' < 2^256 ∧ ((∀ j, j < 16 → d16 w j ≤ 12288) → acc' = wsub acc (wsum w)) ∧
      Run E ⟨1463, [2208, p, o, 128, 2208, 160, acc] ++ T, m, r⟩ b ⟨1463, [2208, p + 32, (w ||| (k4fff + w) % 2^256) ||| o, 128, 2208, 160, acc'] ++ T, m, r⟩ b := by
  obtain ⟨ρ, e1, hv, H⟩ := evs_ex (E := E) (m := m) (r := r) hm hs hr evN 4 (rl (F 0) [p, o, acc]) pN (by
    intro i hi
    rcases (by omega : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3) with rfl | rfl | rfl | rfl
    · exact hF
    · show p < _; omega
    · exact ho
    · exact ha)
  have t := tabE_ok (ρ := ⟨ρ, fun _ => 0⟩) hv evN 4 pN H
  have a1 : ρ 1 = p := e1 1 (by decide)
  have a2 : ρ 2 = o := e1 2 (by decide)
  have a3 : ρ 3 = acc := e1 3 (by decide)
  obtain ⟨h4, h5, h6, h7, h8, h9, h10, h11, h12, h13, h14, h15, h16, h17, h18, h19, h20, h21, h22, h23, h24, h25, h26, h27, h28, h29, h30, h31, h32, h33, h34, h35, h36, h37, h38, h39, h40, h41, h42, h43, -⟩ := id H
  simp only [Sim.vals, List.map_cons, List.map_nil, Sl.val, Nat.reduceAdd] at h4 h5 h6 h7 h8 h9 h10 h11 h12 h13 h14 h15 h16 h17 h18 h19 h20 h21 h22 h23 h24 h25 h26 h27 h28 h29 h30 h31 h32 h33 h34 h35 h36 h37 h38 h39 h40 h41 h42 h43
  simp only [pw_and, pw_add, pw_shr, pw_shl, pw_mul, pw_sub, pw_or, pw_mload, a1, a2, a3] at h4 h5 h6 h7 h8 h9 h10 h11 h12 h13 h14 h15 h16 h17 h18 h19 h20 h21 h22 h23 h24 h25 h26 h27 h28 h29 h30 h31 h32 h33 h34 h35 h36 h37 h38 h39 h40 h41 h42 h43
  have h4 : ρ 4 = if p < 2208 then 1 else 0 := h4
  have h5 : ρ 5 = w := h5.trans hw.symm
  rw [h5] at h6 h7 h9 h13
  refine ⟨ρ 42, hv 42, ?_, ?_⟩
  · intro hf
    have k := kN
    simp only [Bool.and_eq_true] at k
    obtain ⟨⟨⟨k1, k2⟩, k3⟩, k4⟩ := k
    have W := word_norm hf h9 h10 h11 h12 h13 h14 h15 h16
    have p1 : ∀ k, k < 8 → dg (ρ 38) k = d16 (ρ 14) (2 * k) := pick_ok (ρ := ⟨ρ, fun _ => 0⟩) hv t k1
    have p2 : ∀ k, k < 8 → dg (ρ 37) k = d16 (ρ 16) (2 * (7 - k)) := pick_ok (ρ := ⟨ρ, fun _ => 0⟩) hv t k2
    have p3 : ∀ k, k < 8 → dg (ρ 33) k = d16 (ρ 14) (2 * k + 1) := pick_ok (ρ := ⟨ρ, fun _ => 0⟩) hv t k3
    have p4 : ∀ k, k < 8 → dg (ρ 31) k = d16 (ρ 16) (2 * (7 - k) + 1) := pick_ok (ρ := ⟨ρ, fun _ => 0⟩) hv t k4
    have q := prodG (hv 38) (hv 37) (hv 33) (hv 31) p1 p2 p3 p4
      (fun j hj => by rw [(W j hj).1]; omega) (fun j hj => by rw [(W j hj).2]; omega)
    have e : rsum (fun j => d16 (ρ 14) j * d16 (ρ 16) j) 16 = wsum w := by
      unfold wsum
      refine rsum_congr 16 fun j hj => ?_
      rw [(W j hj).1, (W j hj).2]
      rfl
    rw [← h34, ← h39, ← h40, ← h41, e] at q
    rw [h42, q]
  · refine seg hI img_nf wN (Nat.le_of_ble_eq_true rfl) bN [p, o, acc] rfl ?_
    refine play_pure evN 4 _ ρ pN e1 H ⟨?_, trivial⟩ ?_
    · show ρ 4 ≠ 0; rw [h4, ite_eq_left hp]; decide
    · intro ρ1 g
      refine ⟨?_, rfl, rfl, rfl⟩
      have g8 : ρ1 8 = (w ||| (k4fff + w) % 2^256) ||| o := by
        rw [g 8 (by decide), h8, h7, h6, k4fff_lit, wadd_eq, Nat.add_comm w k4fff, wor_eq, wor_eq]
      have g43 : ρ1 43 = p + 32 := by rw [g 43 (by decide), h43]; show (p + 32) % 2^256 = _; omega
      simp only [Sim.vals, List.map_cons, List.map_nil, Sl.val, g8, g43, g 42 (by decide)]
end

end Falcon1024
