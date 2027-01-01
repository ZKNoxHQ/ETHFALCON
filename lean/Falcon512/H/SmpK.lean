/- SPDX-License-Identifier: MIT
   The sampler of the hash-to-point kernel, a block of the squeeze: 68 candidates in five groups, then the end or the next permutation. -/
import Falcon512.H.SmpH
import Falcon512.H.Dmp
import Falcon1024.CoreV
set_option autoImplicit false

namespace Falcon512.H
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim
open Falcon1024 (Evt bdS_all pw_lt pw_mload lcand Lane pwA_lt)

/-- The candidates accepted among the first t. -/
def acq (cand : Nat → Nat) (t : Nat) : List Nat := ((List.range t).map cand).filter (· < Q5)

theorem acq_add (cand : Nat → Nat) (t n : Nat) : acq cand (t + n) = acq cand t ++ ((List.range n).map fun j => cand (t + j)).filter (· < Q5) := by
  unfold acq
  rw [List.range_add, List.map_append, List.filter_append, List.map_map]; rfl

theorem acq_grow (cand : Nat → Nat) (t n : Nat) : (acq cand t).length ≤ (acq cand (t + n)).length ∧ (acq cand (t + n)).length ≤ (acq cand t).length + n := by
  rw [acq_add, List.length_append]
  have := List.length_filter_le (fun x => decide (x < Q5)) ((List.range n).map fun j => cand (t + j))
  simp only [List.length_map, List.length_range] at this
  omega

theorem acq_mono (cand : Nat → Nat) {t t' : Nat} (h : t ≤ t') : (acq cand t).length ≤ (acq cand t').length := by
  obtain ⟨d, rfl⟩ := Nat.exists_eq_add_of_le h; exact (acq_grow cand t d).1

theorem wSp : walk img 12097 400 12093 [] 1 [] = some ([.pu 81 [.c 320]], 12097, [.v 1]) := by decide +kernel
theorem wEnd : walk img 13252 400 13237 [.v 1] 2 [true] = some ([.pu 16 [.c 480, .v 1], .jz (.v 2) true], 13252, [.c 512, .c 1024, .v 1]) := by decide +kernel
theorem wMore : walk img 13258 400 13237 [.v 1] 2 [false] = some ([.pu 16 [.c 480, .v 1], .jz (.v 2) false, .wr 82 [.c 320, .v 1]], 13258, []) := by decide +kernel
theorem ret_byte : helperByte 13252 = 0xf3 := by decide +kernel

theorem Str.frame {m m' : Nat → Nat} {L : List Nat} (S : Str m L) (hL : L.length ≤ 580) (h : ∀ x, 352 ≤ x → m' x = m x) : Str m' L := by
  intro j hj; rw [h _ (by omega), h _ (by omega)]; exact S j hj

section
variable {E : Env3} (hE : HCode E sJds) {T : List Nat} {m : Nat → Nat} {r : Nat} {b : List Nat}
include hE

theorem seg_sp : Run E ⟨12093, [] ++ T, m, r⟩ b ⟨12097, [wordAt m 320] ++ T, m, r⟩ b := by
  refine seg (img_ok hE) img_nf wSp (by decide) (fun a h => by cases h) [] rfl ?_
  intro v1 h1
  have h1 := h1.trans (pw_mload E 320 _ _)
  refine ⟨?_, rfl, rfl, rfl⟩
  rw [← h1]; rfl

theorem seg_end {sp : Nat} (h : sp ≤ 480) : RunEnd E ⟨13237, [sp] ++ T, m, r⟩ b (.ret (readMem m 512 1024)) := by
  have q : Run E ⟨13237, [sp] ++ T, m, r⟩ b ⟨13252, [512, 1024, sp] ++ T, m, r⟩ b := by
    refine seg (img_ok hE) img_nf wEnd (by decide) (bdS_all (by decide +kernel)) [sp] rfl ?_
    intro v2 h2
    have h2 := h2.trans (pw_lt E 480 sp _ _)
    exact ⟨h2.trans (if_neg (by omega)), rfl, rfl, rfl, rfl⟩
  refine run_end q ?_
  have hc : E.toEnv.code 13252 = 0xf3 := (hE.code _ (by decide)).trans ret_byte
  intro k
  obtain ⟨g', e⟩ := step_ret E 13252 hc 512 1024 ([sp] ++ T) m r k b
  exact ⟨g', b, reach4_step e⟩

theorem seg_more {sp : Nat} (h : 480 < sp) : Run E ⟨13237, [sp] ++ T, m, r⟩ b ⟨13258, [] ++ T, mstore m 320 sp, r⟩ b := by
  refine seg (img_ok hE) img_nf wMore (by decide) (bdS_all (by decide +kernel)) [sp] rfl ?_
  intro v2 h2
  have h2 := h2.trans (pw_lt E 480 sp _ _)
  refine ⟨?_, trivial, ?_⟩
  · show v2 ≠ 0; rw [h2, if_pos h]; decide
  · intro m' hm
    exact ⟨rfl, hm, rfl, rfl⟩
end

section
variable {E : Env3} (hE : HCode E sJds) {S cand : Nat → Nat} {t0 : Nat} (hc : ∀ i, i < 68 → lcand (S (i / 4)) (i % 4) = cand (t0 + i)) {r : Nat} {b : List Nat}
include hE hc

/-- The groups of a block. -/
theorem groups_run (h0 : (acq cand t0).length < 512) : ∀ (g : Nat), g ≤ 5 → ∀ {st : List Nat} {m : Nat → Nat}, Sq S st m → Str m (acq cand t0) →
    ∃ st' m', Run E ⟨12097, (1504 - 2 * (acq cand t0).length) :: st, m, r⟩ b ⟨12097 + 228 * g, (1504 - 2 * (acq cand (t0 + min 68 (16 * g))).length) :: st', m', r⟩ b ∧
      Sq S st' m' ∧ Str m' (acq cand (t0 + min 68 (16 * g)))
  | 0, _, st, m, Q, hV => ⟨st, m, run_refl _ _ _, Q, hV⟩
  | g + 1, hg, st, m, Q, hV => by
    obtain ⟨st1, m1, r1, Q1, V1⟩ := groups_run h0 g (by omega) Q hV
    have t : min 68 (16 * g) = 16 * g := by omega
    rw [t] at r1 V1
    have len := (acq_grow cand t0 (16 * g)).2
    obtain ⟨w, st2, m2, r2, Q2, k2, hw, hd⟩ := load_run E hE r b (show g < 5 by omega) (show 1504 - 2 * (acq cand (t0 + 16 * g)).length < 2^256 by omega) Q1
    have V2 := V1.frame (by omega) (fun x hx => k2 x (by omega))
    have F : 16 * g + fld g = min 68 (16 * (g + 1)) := by unfold fld; split <;> omega
    have F' : fld g = 4 ∧ g = 4 ∨ fld g = 16 ∧ g < 4 := by unfold fld; split <;> omega
    obtain ⟨m3, r3, V3, k3, b3⟩ := group_run hE (T := st2) (r := r) (b := b) (show g < 5 by omega) hw (L := (List.range (fld g)).map fun j => cand (t0 + 16 * g + j)) (by simp) (by
      intro k hk
      rw [hd k hk]
      by_cases h : k < fld g
      · rw [if_neg (by omega), if_pos h]
        have := hc (16 * g + k) (by omega)
        rw [show (16 * g + k) / 4 = 4 * g + k / 4 by omega, show (16 * g + k) % 4 = k % 4 by omega] at this
        rw [this]; simp [List.getD, h, Nat.add_assoc]
      · rw [if_pos (by omega), if_neg h]) V2 rfl (by omega)
    rw [← acq_add, Nat.add_assoc, F] at r3 V3
    rw [show 12325 + 228 * g = 12097 + 228 * (g + 1) by omega] at r3
    exact ⟨st2, m3, run_trans r1 (run_trans r2 r3), Q2.congr (fun a => b3 a (Q2.byte a)) (fun a ha => k3 a (by omega)), V3⟩

end

/-- The start of a block: the state S, the stream so far. -/
def BlkI (cand S : Nat → Nat) (k : Nat) (st : List Nat) (m : Nat → Nat) : Prop :=
  AtRE SQ S st m ∧ wordAt m 320 = 1504 - 2 * (acq cand (68 * k)).length ∧ Str m (acq cand (68 * k))

/-- The bytes returned. -/
def outOf (L : List Nat) (B : List Nat) : Prop := B.length = 1024 ∧ (∀ v ∈ B, v < 256) ∧ ∀ j, j < 512 → 256 * B.getD (1022 - 2 * j) 0 + B.getD (1023 - 2 * j) 0 = L.getD j 0

section
variable {E : Env3} (hE : HCode E sJds) {A cand : Nat → Nat} (hA : ∀ i, A i < 2^64) (hc : ∀ t, lcand (Lane A (t / 4)) (t % 4) = cand t) {r : Nat} {b : List Nat}
include hE hA hc

theorem block_run {k : Nat} {st : List Nat} {m : Nat → Nat} (hV : BlkI cand (pw k A) k st m) (h0 : (acq cand (68 * k)).length < 512) :
    (512 ≤ (acq cand (68 * (k + 1))).length ∧ ∃ B, outOf (acq cand (68 * (k + 1))) B ∧ RunEnd E ⟨11992, st, m, r⟩ b (.ret B)) ∨
    ((acq cand (68 * (k + 1))).length < 512 ∧ ∃ s1 m1 st2 m2, BlkI cand (pw (k + 1) A) (k + 1) st2 m2 ∧ Run E ⟨11992, st, m, r⟩ b ⟨12093, s1, m1, r⟩ b ∧
      Run E ⟨12093, s1, m1, r⟩ b ⟨11992, st2, m2, r⟩ b) := by
  obtain ⟨v1, v2, v3⟩ := hV
  obtain ⟨s1, m1, r1, Q1, k1⟩ := dump_run E hE r b v1
  have w1 : wordAt m1 320 = 1504 - 2 * (acq cand (68 * k)).length := by
    rw [← v2]; exact Falcon4x.wordAt_congr _ _ _ _ fun x hx => k1 _ (by omega)
  have q := seg_sp hE (T := s1) (m := m1) (r := r) (b := b)
  rw [w1] at q
  have hc' : ∀ i, i < 68 → lcand (pw k A (i / 4)) (i % 4) = cand (68 * k + i) := by
    intro i hi
    rw [← hc]
    unfold Lane
    rw [show (68 * k + i) / 4 / 17 = k by omega, show (68 * k + i) / 4 % 17 = i / 4 by omega, show (68 * k + i) % 4 = i % 4 by omega]
  obtain ⟨st2, m2, r2, Q2, V2⟩ := groups_run hE hc' (r := r) (b := b) h0 5 (Nat.le_refl _) Q1 (v3.frame (by omega) fun x hx => k1 x (by omega))
  rw [show 68 * k + min 68 (16 * 5) = 68 * (k + 1) by omega] at r2 V2
  have len := (acq_grow cand (68 * k) 68).2
  rw [show 68 * k + 68 = 68 * (k + 1) by omega] at len
  have R := run_trans q r2
  rcases Nat.lt_or_ge (acq cand (68 * (k + 1))).length 512 with h | h
  · refine Or.inr ⟨h, s1, m1, ?_⟩
    have q3 := seg_more hE (T := st2) (m := m2) (r := r) (b := b) (sp := 1504 - 2 * (acq cand (68 * (k + 1))).length) (by omega)
    have by2 : ∀ x, mstore m2 320 (1504 - 2 * (acq cand (68 * (k + 1))).length) x < 256 := by
      intro x; rw [mstore_at]; split
      · exact Nat.mod_lt _ (by decide)
      · exact Q2.byte x
    have Q3 := Q2.congr by2 (fun a ha => by rw [mstore_at, if_neg (by omega)])
    obtain ⟨st4, m4, r4, v4, k4⟩ := more_run E hE r b (pwA_lt hA k) Q3
    refine ⟨st4, m4, ⟨v4, ?_, ?_⟩, r1, run_trans R (run_trans q3 r4)⟩
    · rw [Falcon4x.wordAt_congr m4 _ 320 320 fun x hx => k4 _ (by omega)]
      exact Rec.wordAt_mstore _ _ _ (by omega)
    · exact V2.frame (by omega) fun x hx => by rw [k4 x (by omega), mstore_at, if_neg (by omega)]
  · refine Or.inl ⟨h, readMem m2 512 1024, ⟨?_, ?_, ?_⟩, run_end r1 (run_end R (seg_end hE (by omega)))⟩
    · exact Q.rm_length _ _ _
    · exact Rec.rm_lt _ _ _ Q2.byte
    · intro j hj
      rw [Q.rm_getD _ _ _ _ (by omega), Q.rm_getD _ _ _ _ (by omega), show 512 + (1022 - 2 * j) = 1534 - 2 * j by omega, show 512 + (1023 - 2 * j) = 1535 - 2 * j by omega]
      exact V2 j (by omega)

/-- Enough candidates are accepted among the first 68 n. -/
theorem sample_run {t : Nat} (ht : 512 ≤ (acq cand t).length) : ∀ (n k : Nat) {st : List Nat} {m : Nat → Nat}, t ≤ 68 * (k + n) → BlkI cand (pw k A) k st m →
    (acq cand (68 * k)).length < 512 → ∃ k' B, 512 ≤ (acq cand (68 * k')).length ∧ outOf (acq cand (68 * k')) B ∧ RunEnd E ⟨11992, st, m, r⟩ b (.ret B)
  | 0, k, st, m, h, hV, hl => absurd (Nat.le_trans ht (acq_mono cand h)) (Nat.not_le_of_lt hl)
  | n + 1, k, st, m, h, hV, hl => by
    rcases block_run hE hA hc (r := r) (b := b) hV hl with ⟨h1, B, h2, h3⟩ | ⟨h1, s1, m1, st2, m2, V2, r1, r2⟩
    · exact ⟨k + 1, B, h1, h2, h3⟩
    · obtain ⟨k', B, a1, a2, a3⟩ := sample_run ht n (k + 1) (by rw [show k + 1 + n = k + (n + 1) by omega]; exact h) V2 h1
      exact ⟨k', B, a1, a2, run_end (run_trans r1 r2) a3⟩

theorem sample_never (hN : ∀ t, (acq cand t).length < 512) {k : Nat} {st : List Nat} {m : Nat → Nat} (hV : BlkI cand (pw k A) k st m) :
    Falcon1024.NoEnd E ⟨11992, st, m, r⟩ b := by
  refine Falcon1024.noEnd_of E (fun a b => ∃ k st m, BlkI cand (pw k A) k st m ∧ a = ⟨11992, st, m, r⟩) ?_ _ _ ⟨k, st, m, hV, rfl⟩
  rintro a b ⟨k, st, m, hV, rfl⟩
  rcases block_run hE hA hc (r := r) (b := b) hV (hN _) with ⟨h1, -⟩ | ⟨h1, s1, m1, st2, m2, V2, r1, r2⟩
  · exact absurd (hN (68 * (k + 1))) (by omega)
  · exact ⟨_, _, _, _, (show (12093 : Nat) ≠ 11992 by decide), r1, r2, k + 1, st2, m2, V2, rfl⟩
end

end Falcon512.H
