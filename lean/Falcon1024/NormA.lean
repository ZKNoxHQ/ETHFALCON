/- SPDX-License-Identifier: MIT
   The arithmetic of ZKNOX_falcon1024, from the end of _s2NormWords to the test of the key. -/
import Falcon1024.NormL
import Falcon1024.A
set_option autoImplicit false

namespace Falcon1024
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- Field i of the array of words at address a. -/
def fA (m : Nat → Nat) (a i : Nat) : Nat := d16 (wordAt m (a + 32 * (i / 16))) (i % 16)

/-- The arrays in memory at the start of the core: the lengths, the words at 160 (s2) and 2240 (the key), the free pointer. -/
structure Mem0 (m : Nat → Nat) (B : Nat) : Prop where
  l1 : wordAt m 128 = 64
  l2 : wordAt m 2208 = 64
  fp : wordAt m 64 = B
  byte : ∀ x, m x < 256
  lo : 4416 ≤ B
  hi : B < 2^40

/-- The variables of the arithmetic. -/
def va0 (m : Nat → Nat) (B h N : Nat) : Va := ⟨fun i => if i = 0 then h else if i = 1 then N else wordAt m (160 + 32 * (i - 2)), fun j => if j = 0 then B else 0⟩

def evK : Bool → List Evt := fun z => [.jz (.v 1) z]
def stK : List Sl := [.c 9508, .v 1, .v 2, .v 3, .c 4288, .c 1344, .c 4384, .v 0]
theorem wK0 : walk img 7222 400 7221 stK 4 [true] = some (evK true, 7222, [.v 2, .v 3, .c 4288, .c 1344, .c 4384, .v 0]) := by decide +kernel
theorem wK1 : walk img 1344 400 7221 stK 4 [false] = some (evK false, 1344, [.c 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff]) := by decide +kernel
theorem bK : ∀ a ∈ stK, a.bd 4 := bdS_all (by decide +kernel)

/-- The key in memory is the transform of h. -/
def KeyM (m : Nat → Nat) (a : Nat) (h : Nat → Int) : Prop :=
  ∀ w v, w < 128 → v < 8 → Mq (fA m a (kix w v)) (ss 128 fun l => (zeta1024.getD w 0 : Int) ^ l * h (8 * l + v))

/-- The length of s1. -/
theorem len1 : Falcon1024.s7.m.get 266 = some (.c 64) := by decide +kernel

section
variable {F : Nat → Nat} {E : Env3} (hI : ∀ G : Nat → Nat, G 0 = F 0 → img.Ok G E) (hs : E.cdsize < 2^64) (hz : ∀ x, E.cdsize ≤ x → (E.toEnv.cd x).toNat = 0)
  {m : Nat → Nat} {B : Nat} (M : Mem0 m B) {T : List Nat} {r : Nat} (hr : r < 2^256) {b : List Nat}
include hI hs hz M hr

theorem arith_run (hF : F 0 < 2^256) {N : Nat} (hN : N < 2^256) :
    ∃ m', (∀ x, m' x < 256) ∧ wordAt m' 64 = B + 10592 ∧ wordAt m' (B + 8512) = 64 ∧ (∀ x, 96 ≤ x → x < B → m' x = m x) ∧
      ((¬ ∀ i, i < 1024 → fA m 2240 i ≤ 12288) →
        Run E ⟨1511, [128, 2208, 160, N, 4288, 1344, 4384, F 0] ++ T, m, r⟩ b ⟨1344, [2^256 - 1] ++ T, m', r⟩ b) ∧
      ((∀ i, i < 1024 → fA m 2240 i ≤ 12288) →
        Run E ⟨1511, [128, 2208, 160, N, 4288, 1344, 4384, F 0] ++ T, m, r⟩ b ⟨7222, [B + 8512, N, 4288, 1344, 4384, F 0] ++ T, m', r⟩ b ∧
        ((∀ i, i < 1024 → fA m 160 i ≤ 12288) → ∀ h : Nat → Int, KeyM m 2240 h → ∀ i, i < 1024 →
          fA m' (B + 8544) i ≤ 24578 ∧ Mq (fA m' (B + 8544) i) (- negc 1024 (fun i => (fA m 160 i : Nat)) h i))) := by
  have lo := M.lo
  have hi := M.hi
  have wl : ∀ a, wordAt m a < 2^256 := fun a => wordN_lt 32 m a (fun i _ => M.byte _)
  let ρ0 := va0 m B (F 0) N
  have n0 : ρ0.n 0 = F 0 := rfl
  have n1 : ρ0.n 1 = N := rfl
  have nw : ∀ i, ρ0.n (i + 2) = wordAt m (160 + 32 * i) := by
    intro i
    show (if i + 2 = 0 then F 0 else if i + 2 = 1 then N else wordAt m (160 + 32 * (i + 2 - 2))) = _
    rw [if_neg (by omega), if_neg (by omega), Nat.add_sub_cancel]
  have b0 : ρ0.b 0 = B := rfl
  have hB : Bas E ρ0 := by
    refine ⟨fun j => ?_, by omega, fun i => ?_, hs, hz⟩
    · show (if j = 0 then B else 0) + B20 < 2^64
      have : B20 = 1048576 := rfl
      split <;> omega
    · match i with
      | 0 => exact hF
      | 1 => exact hN
      | i + 2 => rw [nw]; exact wl _
  have R : ∀ ρ : Va, ρ.b = ρ0.b → (∀ i, i < cf.n0 → ρ.n i = ρ0.n i) → Rel ρ m startC m ∧ Arr ρ m ∧ vals ρ startC.st = vals ρ0 startC.st := by
    intro ρ e1 e2
    have e2 : ∀ i, i < 131 → ρ.n i = ρ0.n i := e2
    refine ⟨⟨fun i v h => (by cases h), ⟨?_, ?_⟩, M.byte, fun _ _ _ => rfl, ?_⟩, ⟨by rw [e1, b0]; omega, ?_⟩, ?_⟩
    · show _ = ρ.b 0 + 0; rw [e1, b0, M.fp]; rfl
    · show ρ.b 0 + 0 < _; rw [e1, b0]; omega
    · intro v hv
      simp only [startC, List.mem_cons, List.not_mem_nil, or_false] at hv
      rcases hv with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
      · show 128 < _; decide
      · show 2208 < _; decide
      · show 160 < _; decide
      · show ρ.n 1 < _; rw [e2 1 (by decide)]; exact hN
      · show 4288 < _; decide
      · show 1344 < _; decide
      · show 4384 < _; decide
      · show ρ.n 0 < _; rw [e2 0 (by decide)]; exact hF
    · intro k v h
      unfold ldC at h
      cases c : (Nat.beq k 128 || Nat.beq k 2208)
      · rw [c, Bool.cond_false] at h
        cases d : (Nat.beq (k % 32) 0 && (Nat.ble 160 k && Nat.blt k 4288))
        · rw [d] at h; cases h
        · rw [d, Bool.cond_true, fN_eq] at h
          simp only [Bool.and_eq_true, Nat.ble_eq, Nat.blt_eq] at d
          have d1 := Nat.eq_of_beq_eq_true d.1
          cases h
          have : ρ.n ((k - 160) / 32 + 2) = wordAt m k := by
            rw [e2 _ (by omega), nw]; congr 1; omega
          show _ = ρ.n _ ∧ ρ.n _ < _
          rw [this]; exact ⟨rfl, wl _⟩
      · rw [c, Bool.cond_true] at h
        cases h
        rw [Bool.or_eq_true] at c
        refine ⟨?_, by show 64 < _; decide⟩
        show _ = 64
        rcases c with c | c
        · rw [Nat.eq_of_beq_eq_true c]; exact M.l1
        · rw [Nat.eq_of_beq_eq_true c]; exact M.l2
    · show [128, 2208, 160, ρ.n 1, 4288, 1344, 4384, ρ.n 0] = [128, 2208, 160, ρ0.n 1, 4288, 1344, 4384, ρ0.n 0]
      rw [e2 1 (by decide), e2 0 (by decide)]
  obtain ⟨ρ, e1, e2, -, m', c, q, q1, q1', q2, q3, q4, q5, q6⟩ := cert.run (T := T) (buf := b) hB (fun ρ h => hI ρ.n (h 0 (by decide))) hr R
  have e2 : ∀ i, i < 131 → ρ.n i = ρ0.n i := e2
  have fk : ∀ i, i < 1024 → fW ρ 67 i = fA m 2240 i := by
    intro i hi
    unfold fW fA
    rw [e2 _ (by omega), show 67 + i / 16 = (65 + i / 16) + 2 by omega, nw]; congr 2; omega
  have fs : ∀ i, i < 1024 → fW ρ 2 i = fA m 160 i := by
    intro i hi
    unfold fW fA
    rw [e2 _ (by omega), show 2 + i / 16 = (i / 16) + 2 by omega, nw]
  have q : Run E ⟨1511, [128, 2208, 160, N, 4288, 1344, 4384, F 0] ++ T, m, r⟩ b
      ⟨7221, [9508, ρ.n 17141, B + 8512, N, 4288, 1344, 4384, F 0] ++ T, m', r⟩ b := by
    have e : vals ρ [.c 9508, .v 17141, .p 0 8512, .v 1, .c 4288, .c 1344, .c 4384, .v 0] = [9508, ρ.n 17141, B + 8512, N, 4288, 1344, 4384, F 0] := by
      show [9508, ρ.n 17141, ρ.b 0 + 8512, ρ.n 1, 4288, 1344, 4384, ρ.n 0] = _
      rw [e1, b0, e2 1 (by decide), e2 0 (by decide), n0, n1]
    rw [e] at q; exact q
  have q5 : ρ.n 17141 = 0 ↔ ∀ i, i < 1024 → fA m 2240 i ≤ 12288 :=
    Iff.trans q5 ⟨fun h i hi => by rw [← fk i hi]; exact h i hi, fun h i hi => by rw [fk i hi]; exact h i hi⟩
  refine ⟨m', q3, ?_, ?_, ?_, ?_, ?_⟩
  · rw [q2]; show ρ.b 0 + 10592 = _; rw [e1, b0]
  · have x := (q1 266 _ (q1' 266 _ len1)).1
    rw [e1, b0] at x; exact x
  · intro x h1 h2; exact q4 x (by rw [e1, b0]; exact h2) (.inr h1)
  · intro h
    exact run_trans q (seg (hI F rfl) img_nf wK1 (by decide) bK [ρ.n 17141, B + 8512, N] rfl ⟨fun x => h (q5.mp x), rfl, rfl, rfl, rfl⟩)
  · intro h
    refine ⟨run_trans q (seg (hI F rfl) img_nf wK0 (by decide) bK [ρ.n 17141, B + 8512, N] rfl ⟨q5.mpr h, rfl, rfl, rfl, rfl⟩), ?_⟩
    intro hs2 g hg i hi
    obtain ⟨v, v1, v2, v3⟩ := q6 (fun i hi => by rw [fs i hi]; exact hs2 i hi) (fun i hi => by rw [fk i hi]; exact h i hi) g
      (fun w v hw hv => by rw [fk _ (by unfold kix; omega)]; exact hg w v hw hv) i hi
    have v1 : c (267 + i / 16) = some v := v1
    have e := (q1 _ v v1).1
    have e : fA m' (B + 8544) i = v / 2^(16 * (i % 16)) % 2^16 := by
      show wordAt m' (B + 8544 + 32 * (i / 16)) / _ % _ = _
      rw [← e, e1, b0]; congr 3; omega
    rw [e]
    refine ⟨v2, ?_⟩
    have cg : negc 1024 (fun i => (fW ρ 2 i : Nat)) g i = negc 1024 (fun i => (fA m 160 i : Nat)) g i := by
      unfold negc
      exact ss_eq fun p hp => by show ((fW ρ 2 p : Nat) : Int) * _ = ((fA m 160 p : Nat) : Int) * _; rw [fs p hp]
    rw [← cg]; exact v3
end

end Falcon1024
