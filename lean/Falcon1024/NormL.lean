/- SPDX-License-Identifier: MIT
   _s2NormWords: the 64 turns, the entry and the two exits. -/
import Falcon1024.NormS
import Falcon4x.SampG
set_option autoImplicit false

namespace Falcon1024
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

def ev0 : List Evt := [.pu 81 [.c 128], .pu 3 [.v 1, .c 64], .jz (.v 2) true]
def st0 : List Sl := [.c 4288, .c 4384, .v 0, .c 128, .c 2208, .c 1344]
def evN1 : List Evt :=
  [.pu 16 [.v 1, .c 2208], .jz (.v 4) true, .pu 22 [.c 0x8000800080008000800080008000800080008000800080008000800080008000, .v 2], .jz (.v 5) true]
def evN2 : List Evt :=
  [.pu 16 [.v 1, .c 2208], .jz (.v 4) true, .pu 22 [.c 0x8000800080008000800080008000800080008000800080008000800080008000, .v 2], .jz (.v 5) false]
def stM : List Sl := [.c 2208, .v 1, .v 2, .c 128, .c 2208, .c 160, .v 3, .c 4288, .c 1344, .c 4384, .v 0]

theorem w0 : walk img 1463 400 1428 st0 1 [true] = some (ev0, 1463, [.c 2208, .c 160, .c 0, .c 128, .c 2208, .c 160, .c 38654705664, .c 4288, .c 1344, .c 4384, .v 0]) := by decide +kernel
theorem w1 : walk img 1511 400 1463 stM 4 [true, true] = some (evN1, 1511, [.c 128, .c 2208, .c 160, .v 3, .c 4288, .c 1344, .c 4384, .v 0]) := by decide +kernel
theorem w2 : walk img 1344 400 1463 stM 4 [true, false] = some (evN2, 1344, [.c 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff]) := by decide +kernel
theorem b0 : ∀ a ∈ st0, a.bd 1 := bdS_all (by decide +kernel)
theorem bM : ∀ a ∈ stM, a.bd 4 := bdS_all (by decide +kernel)

theorem k8_lit : 0x8000800080008000800080008000800080008000800080008000800080008000 = k8000 := by decide +kernel
theorem t5 {v o : Nat} (hv : v = wand 0x8000800080008000800080008000800080008000800080008000800080008000 o) : v = 0 ↔ k8000 &&& o = 0 := by
  rw [hv, k8_lit, and_eq]
theorem wsum_le (w : Nat) : wsum w ≤ 16 * 37748736 := rsum_le _ _ (fun j => cen_le _ _) 16

section
variable {F : Nat → Nat} {E : Env3} (hI : img.Ok F E) (hs : E.cdsize < 2^64) {m : Nat → Nat} (hm : ∀ a, m a < 256) {T : List Nat} {r : Nat} (hr : r < 2^256) {b : List Nat}
include hI hs hm hr

/-- k turns of the loop. -/
theorem norm_loop (hF : F 0 < 2^256) : ∀ k, k ≤ 64 → ∃ o acc, o < 2^256 ∧ acc < 2^256 ∧
    (k8000 &&& o = 0 ↔ ∀ i, i < k → ∀ j, j < 16 → d16 (wordAt m (160 + 32 * i)) j ≤ 12288) ∧
    ((∀ i, i < k → ∀ j, j < 16 → d16 (wordAt m (160 + 32 * i)) j ≤ 12288) → acc + rsum (fun i => wsum (wordAt m (160 + 32 * i))) k = 38654705664) ∧
    Run E ⟨1463, [2208, 160, 0, 128, 2208, 160, 38654705664] ++ T, m, r⟩ b ⟨1463, [2208, 160 + 32 * k, o, 128, 2208, 160, acc] ++ T, m, r⟩ b
  | 0, _ => ⟨0, 38654705664, by decide, by decide, by simp, fun _ => (by simp [rsum]), fun k => ⟨k, reach4_refl _ _⟩⟩
  | k + 1, hk => by
    obtain ⟨o, acc, h1, h2, h3, h4, h5⟩ := norm_loop hF k (by omega)
    have wl : wordAt m (160 + 32 * k) < 2^256 := wordN_lt 32 m _ (fun i _ => hm _)
    obtain ⟨acc', a1, a2, a3⟩ := norm_step hI hs hm hr (T := T) (b := b) (p := 160 + 32 * k) (by omega) h1 h2 rfl hF
    have q := word_bad _ wl
    refine ⟨_, acc', ?_, a1, ?_, ?_, run_trans h5 a3⟩
    · exact Nat.or_lt_two_pow (Nat.or_lt_two_pow wl (Nat.mod_lt _ (by decide))) h1
    · rw [Nat.and_or_distrib_left, or_zero, q, h3]
      constructor
      · rintro ⟨x, y⟩ i hi
        rcases Nat.lt_succ_iff_lt_or_eq.mp hi with h | rfl
        · exact y i h
        · exact x
      · intro x; exact ⟨x k (by omega), fun i hi => x i (by omega)⟩
    · intro x
      have e := h4 fun i hi => x i (by omega)
      have l := wsum_le (wordAt m (160 + 32 * k))
      have g := rsum_le (fun i => wsum (wordAt m (160 + 32 * i))) _ (fun i => wsum_le _) k
      have g2 : k * (16 * 37748736) ≤ 63 * (16 * 37748736) := Nat.mul_le_mul_right _ (by omega)
      rw [a2 (x k (by omega))]
      show wsub acc (wsum (wordAt m (160 + 32 * k))) + (rsum (fun i => wsum (wordAt m (160 + 32 * i))) k + wsum (wordAt m (160 + 32 * k))) = _
      rw [show wsub acc (wsum (wordAt m (160 + 32 * k))) = acc - wsum (wordAt m (160 + 32 * k)) by
        show (acc + (2^256 - _ % 2^256)) % 2^256 = _; omega]
      omega

/-- The squared norm of s2, with its fields in range. -/
theorem norm_run (hF : F 0 < 2^256) (hl : wordAt m 128 = 64) : 
    ((∀ i, i < 64 → ∀ j, j < 16 → d16 (wordAt m (160 + 32 * i)) j ≤ 12288) → ∃ N, N + rsum (fun i => wsum (wordAt m (160 + 32 * i))) 64 = 38654705664 ∧
      Run E ⟨1428, [4288, 4384, F 0, 128, 2208, 1344] ++ T, m, r⟩ b ⟨1511, [128, 2208, 160, N, 4288, 1344, 4384, F 0] ++ T, m, r⟩ b) ∧
    ((¬ ∀ i, i < 64 → ∀ j, j < 16 → d16 (wordAt m (160 + 32 * i)) j ≤ 12288) →
      Run E ⟨1428, [4288, 4384, F 0, 128, 2208, 1344] ++ T, m, r⟩ b ⟨1344, [2^256 - 1] ++ T, m, r⟩ b) := by
  have r0 : Run E ⟨1428, [4288, 4384, F 0, 128, 2208, 1344] ++ T, m, r⟩ b
      ⟨1463, [2208, 160, 0, 128, 2208, 160, 38654705664, 4288, 1344, 4384, F 0] ++ T, m, r⟩ b := by
    refine seg hI img_nf w0 (Nat.le_refl _) b0 [] rfl ?_
    intro w hw v hv
    refine ⟨?_, rfl, rfl, rfl, rfl⟩
    show v = 0
    have hw := hw.trans (pw_mload E 128 m r)
    have hv := hv.trans (pw_sub E w 64 m r)
    rw [hv, hw, hl]; decide
  obtain ⟨o, acc, h1, h2, h3, h4, h5⟩ := norm_loop hI hs hm hr (T := [4288, 1344, 4384, F 0] ++ T) (b := b) hF 64 (Nat.le_refl _)
  have r1 := run_trans r0 h5
  constructor
  · intro H
    refine ⟨acc, h4 H, run_trans r1 (seg hI img_nf w1 (by decide) bM [160 + 32 * 64, o, acc] rfl ?_)⟩
    intro w hw
    refine ⟨?_, ?_⟩
    · exact hw.trans (if_neg (by decide))
    · intro v hv
      refine ⟨?_, rfl, rfl, rfl, rfl⟩
      exact (t5 (hv.trans (pw_and E _ o m r))).mpr (h3.mpr H)
  · intro H
    refine run_trans r1 (seg hI img_nf w2 (by decide) bM [160 + 32 * 64, o, acc] rfl ?_)
    intro w hw
    refine ⟨?_, ?_⟩
    · exact hw.trans (if_neg (by decide))
    · intro v hv
      refine ⟨?_, rfl, rfl, rfl, rfl⟩
      exact fun x => H (h3.mp ((t5 (hv.trans (pw_and E _ o m r))).mp x))
end

end Falcon1024
