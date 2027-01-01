/- SPDX-License-Identifier: MIT
   ZKNOX_falcon512 from the first call to the answer, once for both entries. -/
import Falcon512.V.Ent
import Falcon1024.Ent
set_option autoImplicit false

namespace Falcon512.V
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- A call that fails: 0, and no return data. -/
theorem run_call0 (E : Env3) (pc pc' : Nat) (hpc : pc + 1 = pc') (g a ao an ro rn : Nat) (st : List Nat)
    (mem : Nat → Nat) (rds : Nat) (buf : List Nat) (h : E.toEnv.code pc = 0xfa) (hc : E.toEnv.call a (readMem mem ao an) = none) :
    Run E ⟨pc, g :: a :: ao :: an :: ro :: rn :: st, mem, rds⟩ buf ⟨pc', 0 :: st, mem, 0⟩ [] := by
  subst hpc
  intro m
  refine ⟨grow (grow m ao an) ro rn, reach4_step ?_⟩
  have e2 : step2 E.toEnv (.run ⟨pc, g :: a :: ao :: an :: ro :: rn :: st, mem, rds⟩) = .run ⟨pc + 1, 0 :: st, mem, 0⟩ := by
    simp only [step2, h]
    rw [if_neg (by decide)]
    show ctl E.toEnv _ 0xfa = _
    unfold ctl
    simp only [show (0xfa : Nat) ≠ 0x5b by decide, show (0xfa : Nat) ≠ 0x56 by decide, show (0xfa : Nat) ≠ 0x57 by decide,
      show (0xfa : Nat) ≠ 0x5a by decide, show (0xfa : Nat) ≠ 0x15 by decide, show (0xfa : Nat) ≠ 0x3d by decide,
      show (0xfa : Nat) ≠ 0x5e by decide, if_false, if_true, hc]
  have e3 : step3 E (.run ⟨pc, g :: a :: ao :: an :: ro :: rn :: st, mem, rds⟩, m) = (.run ⟨pc + 1, 0 :: st, mem, 0⟩, grow (grow m ao an) ro rn) := by
    simp only [step3, ext, h]
    rw [e2]
    rfl
  have e : step4 E ((.run ⟨pc, g :: a :: ao :: an :: ro :: rn :: st, mem, rds⟩, m), buf) =
      (step3 E (.run ⟨pc, g :: a :: ao :: an :: ro :: rn :: st, mem, rds⟩, m), rdNext E.toEnv ⟨pc, g :: a :: ao :: an :: ro :: rn :: st, mem, rds⟩ buf) := by
    simp only [step4]
    rw [if_neg (by rw [h]; decide), if_neg (by rw [h]; decide)]
  rw [e, e3]
  simp only [rdNext, h, if_true, hc, Option.getD_none]

theorem wm_w32 (m : Nat → Nat) (a v : Nat) : writeMem m a (w32 v) = mstore m a v := by
  have hl : (w32 v).length = 32 := by rw [w32, List.length_map, List.length_range]
  funext x
  unfold mstore
  by_cases h : a ≤ x ∧ x < a + 32
  · obtain ⟨j, rfl⟩ : ∃ j, x = a + j := ⟨x - a, by omega⟩
    rw [if_pos h, MLDSA.KS.Evm2.writeMem_in _ _ _ _ (by omega), w32, Host.getD_range_map 32 _ j (by omega), show a + 31 - (a + j) = 31 - j by omega]
  · rw [if_neg h, MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega)]

/-- The input of the second call. -/
theorem inp_k (E : Env3) (m : Nat → Nat) (hm : ∀ x, m x < 256) (hw : wordAt m 64 = 128) (B : List Nat) (hB : B.length = 1024) (hb : ∀ v ∈ B, v < 256) (kd sd : Nat) :
    Inp (writeMem (writeMem (writeMem m 128 B) 1152 (cdL E kd 896)) 2048 (cdL E (sd + 40) 768)) (B ++ (cdL E kd 896 ++ cdL E (sd + 40) 768)) := by
  have l1 := cdL_len E kd 896
  have l2 := cdL_len E (sd + 40) 768
  refine ⟨wm_byte (wm_byte (wm_byte hm _ _ hb) _ _ (cdL_lt E _ _)) _ _ (cdL_lt E _ _), ?_, ?_⟩
  · rw [← hw]; exact Rec.wordAt_congr _ _ _ fun j hj => by
      rw [MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega), MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega), MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega)]
  · refine Host.rm_of_getD _ _ _ _ rfl fun i hi => ?_
    rw [List.length_append, List.length_append, l1, l2, hB] at hi
    by_cases h : i < 1024
    · rw [MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega), MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega), MLDSA.KS.Evm2.writeMem_in _ _ _ _ (by omega), gd_l _ _ _ (by omega)]
    · rw [gd_r _ _ _ (by omega), hB]
      by_cases h2 : i < 1920
      · rw [MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega), show 128 + i = 1152 + (i - 1024) by omega, MLDSA.KS.Evm2.writeMem_in _ _ _ _ (by omega), gd_l _ _ _ (by omega)]
      · rw [show 128 + i = 2048 + (i - 1920) by omega, MLDSA.KS.Evm2.writeMem_in _ _ _ _ (by omega), gd_r _ _ _ (by omega), l1, show i - 1024 - 896 = i - 1920 by omega]

/-- The selector kept from the first word. -/
theorem sel2 {E : Env3} (X : Frm E 0xde8f50a1) : wand (cdword E.toEnv.cd 0) FAILW = 0xde8f50a1 * 2^224 := by
  have h := X.sel
  have hw := Dec.cdword_lt E.toEnv.cd 0
  generalize cdword E.toEnv.cd 0 = w at *
  rw [wshr, if_pos (by decide)] at h
  have e : FAILW = (2^32 - 1) * 2^224 := by decide
  show w &&& FAILW = _
  have key : w &&& FAILW = w / 2^224 * 2^224 := by
    rw [e]
    apply Nat.eq_of_testBit_eq
    intro i
    rw [Nat.testBit_and, Nat.testBit_mul_two_pow, Nat.testBit_mul_two_pow, Nat.testBit_two_pow_sub_one, Nat.testBit_div_two_pow]
    by_cases h5 : 224 ≤ i
    · rw [show i - 224 + 224 = i by omega]
      by_cases h2 : i - 224 < 32
      · simp [h5, h2]
      · rw [Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hw (Nat.pow_le_pow_right (by decide) (by omega)))]; simp
    · simp [h5]
  rw [key, h]

theorem run_rev' {F : Nat → Nat} {E : Env3} (hI : img.Ok F E) {a : St} {ba bb : List Nat} {pc p n : Nat} {T : List Nat} {m : Nat → Nat} {r : Nat}
    (hc : isEf img pc 0xfd = true) (h : Run E a ba ⟨pc, p :: n :: T, m, r⟩ bb) : ∃ d, RunEnd E a ba (.rev d) := by
  have c := isEf_code hI hc
  refine ⟨readMem m p n, fun g => ?_⟩
  obtain ⟨g1, h⟩ := h g
  obtain ⟨g2, e⟩ := step_rev E pc c p n T m r g1 bb
  exact ⟨g2, bb, reach4_trans h (reach4_step e)⟩

theorem play_a3n {E : Env3} (f : Nat) (ρ m0 : Nat → Nat) (buf : List Nat) (e0 : wordAt m0 0 = 0) (e64 : wordAt m0 64 = 128) :
    Play E (fun ρ' m' _ _ => ρ' 9 = 128 ∧ ∃ m1, m' = mstore m1 128 f) (ev_a3n f) 3 ρ m0 32 buf := by
  play [ev_a3n, e0, e64, and_same]
  exact ⟨_, rfl⟩

theorem play_a3y {E : Env3} (x f : Nat) (hf : wand x f = x) (ρ m0 : Nat → Nat) (buf : List Nat) (e0 : wordAt m0 0 = 1) (e64 : wordAt m0 64 = 128) :
    Play E (fun ρ' m' _ _ => ρ' 9 = 128 ∧ ∃ m1, m' = mstore m1 128 x) (ev_a3y x f) 3 ρ m0 32 buf := by
  play [ev_a3y, e0, e64, and_same, hf]
  exact ⟨_, rfl⟩

theorem play_b3n {E : Env3} (f : Nat) (ρ m0 : Nat → Nat) (buf : List Nat) (e0 : wordAt m0 0 = 0) (e64 : wordAt m0 64 = 128) :
    Play E (fun ρ' m' _ _ => ρ' 8 = 128 ∧ ∃ m1, m' = mstore m1 128 f) (ev_b3n f) 2 ρ m0 32 buf := by
  play [ev_b3n, e0, e64, and_same]
  exact ⟨_, rfl⟩

theorem play_b3y {E : Env3} (x f : Nat) (hf : wand (cdword E.toEnv.cd 0) f = x) (hg : wand x f = x) (ρ m0 : Nat → Nat) (buf : List Nat) (e0 : wordAt m0 0 = 1) (e64 : wordAt m0 64 = 128) :
    Play E (fun ρ' m' _ _ => ρ' 10 = 128 ∧ ∃ m1, m' = mstore m1 128 x) (ev_b3y f) 2 ρ m0 32 buf := by
  play [ev_b3y, e0, e64, and_same, hf, hg]
  exact ⟨_, rfl⟩

section
variable {E : Env3} {F : Nat → Nat} (hI : img.Ok F E)
include hI

/-- The hash-to-point kernel fails: a revert. -/
theorem a_none {g sz kd sd sel : Nat} {m : Nat → Nat} {r : Nat} {b : List Nat} (hc : E.toEnv.call (F 0) (readMem m 128 sz) = none) :
    ∃ d, RunEnd E ⟨4502, [g, F 0, 128, sz, 128, 1024, kd, sd, 128, 241, 32, sel], m, r⟩ b (.rev d) := by
  have r1 := run_call0 E 4502 4503 rfl g (F 0) 128 sz 128 1024 [kd, sd, 128, 241, 32, sel] m r b (isEf_code hI (by decide +kernel)) hc
  obtain ⟨ρ, m', r', b', -, R⟩ := walk_run (T := []) (Q := fun _ _ _ _ => True) hI _ _ _ _ _ _ _ _ wa2f (by decide) (Falcon1024.bdS_all (by decide +kernel))
    (fun i => match i with | 0 => F 0 | 1 => F 1 | 2 => kd | 3 => sd | 4 => 128 | _ => sel) m 0 [] (fun i hi => by
      match i, hi with
      | 0, _ => rfl
      | 1, _ => rfl) (by play [ev_a2f]; decide)
  have R : Run E ⟨4503, 0 :: [kd, sd, 128, 241, 32, sel], m, 0⟩ [] ⟨286, 0 :: 0 :: [ρ 2, ρ 3, ρ 4, 241, 32, ρ 5], m', r'⟩ b' := R
  exact run_rev' hI ef_rev (run_trans r1 R)

/-- It returns the point: the second call. -/
theorem a_mid {g sz kd sd sel : Nat} {m : Nat → Nat} {r : Nat} {b : List Nat} {I B : List Nat} (hm : Inp m I) (hsz : I.length = sz) (hsd : sd < 2^64) (hc : E.toEnv.call (F 0) I = some B)
    (hB : B.length = 1024) (hb : ∀ v ∈ B, v < 256) :
    ∃ g' m', Run E ⟨4502, [g, F 0, 128, sz, 128, 1024, kd, sd, 128, 241, 32, sel], m, r⟩ b ⟨4578, [g', F 1, 128, 2688, 0, 32, 241, 32, sel], m', 1024⟩ B ∧
      Inp m' (B ++ (cdL E kd 896 ++ cdL E (sd + 40) 768)) := by
  have r1 := run_call E 4502 4503 rfl g (F 0) 128 sz 128 1024 [kd, sd, 128, 241, 32, sel] m r b (isEf_code hI (by decide +kernel)) B (by rw [← hsz, hm.io]; exact hc)
  rw [show B.take 1024 = B by rw [← hB]; exact List.take_length, hB] at r1
  have a1 : wadd 128 1024 = 1152 := by decide
  have a2 : wadd 128 1920 = 2048 := by decide
  have a3 : wadd sd 40 = sd + 40 := by show (sd + 40) % 2^256 = _; omega
  obtain ⟨ρ, m', r', b', ⟨a0, a4, a5, hM, hr, hB'⟩, R⟩ := walk_run (T := []) (Q := fun ρ' m' r' b' => ρ' 1 = F 1 ∧ ρ' 4 = 128 ∧ ρ' 5 = sel ∧
      m' = writeMem (writeMem (writeMem m 128 B) 1152 (cdL E kd 896)) 2048 (cdL E (sd + 40) 768) ∧ r' = 1024 ∧ b' = B) hI _ _ _ _ _ _ _ _ wa2 (by decide) (Falcon1024.bdS_all (by decide +kernel))
    (fun i => match i with | 0 => F 0 | 1 => F 1 | 2 => kd | 3 => sd | 4 => 128 | _ => sel) (writeMem m 128 B) 1024 B (fun i hi => by
      match i, hi with
      | 0, _ => rfl
      | 1, _ => rfl) (by
      play [ev_a2, a1, a2, a3]
      exact ⟨by decide, rfl⟩)
  have R : Run E ⟨4503, 1 :: [kd, sd, 128, 241, 32, sel], writeMem m 128 B, 1024⟩ B ⟨4578, [ρ 13, ρ 1, ρ 4, 2688, 0, 32, 241, 32, ρ 5], m', r'⟩ b' := R
  rw [a0, a4, a5, hr, hB'] at R
  refine ⟨_, m', run_trans r1 R, ?_⟩
  rw [hM]
  exact inp_k E m hm.lt hm.w64 B hB hb kd sd

/-- The arithmetic kernel answers x, 1 or 0. -/
theorem a_end {g sel x : Nat} {m : Nat → Nat} {r : Nat} {b : List Nat} {I : List Nat} (hm : Inp m I) (hsz : I.length = 2688) (hc : E.toEnv.call (F 1) I = some (w32 x)) (hx : x = 0 ∨ x = 1) :
    RunEnd E ⟨4578, [g, F 1, 128, 2688, 0, 32, 241, 32, sel], m, r⟩ b (.ret (w32 (if x = 1 then (0x24ad318 * 2^224) else FAILW))) := by
  have r1 := run_call E 4578 4579 rfl g (F 1) 128 2688 0 32 [241, 32, sel] m r b (isEf_code hI (by decide +kernel)) (w32 x) (by rw [← hsz, hm.io]; exact hc)
  have hl : (w32 x).length = 32 := by rw [w32, List.length_map, List.length_range]
  rw [show (w32 x).take 32 = w32 x by rw [← hl]; exact List.take_length, hl, wm_w32] at r1
  have e0 : wordAt (mstore m 0 x) 0 = x := w_same _ _ _ (by omega)
  have e64 : wordAt (mstore m 0 x) 64 = 128 := by rw [w_other _ _ _ _ (by decide)]; exact hm.w64
  rcases hx with rfl | rfl
  · obtain ⟨ρ, m', r', b', ⟨a0, m1, rfl⟩, R⟩ := walk_run (T := []) (Q := fun ρ' m' _ _ => ρ' 9 = 128 ∧ ∃ m1, m' = mstore m1 128 FAILW) hI _ _ _ _ _ _ _ _ wa3n (by decide) (Falcon1024.bdS_all (by decide +kernel))
      (fun i => match i with | 0 => F 0 | 1 => F 1 | _ => sel) (mstore m 0 0) 32 (w32 0) (fun i hi => by
        match i, hi with
        | 0, _ => rfl
        | 1, _ => rfl) (play_a3n FAILW _ _ _ e0 e64)
    have R : Run E ⟨4579, 1 :: [241, 32, sel], mstore m 0 0, 32⟩ (w32 0) ⟨282, ρ 9 :: 32 :: [ρ 2], mstore m1 128 FAILW, r'⟩ b' := R
    rw [a0] at R
    exact run_ret hI ef_ret (run_trans r1 R)
  · obtain ⟨ρ, m', r', b', ⟨a0, m1, rfl⟩, R⟩ := walk_run (T := []) (Q := fun ρ' m' _ _ => ρ' 9 = 128 ∧ ∃ m1, m' = mstore m1 128 (0x24ad318 * 2^224)) hI _ _ _ _ _ _ _ _ wa3y (by decide) (Falcon1024.bdS_all (by decide +kernel))
      (fun i => match i with | 0 => F 0 | 1 => F 1 | _ => sel) (mstore m 0 1) 32 (w32 1) (fun i hi => by
        match i, hi with
        | 0, _ => rfl
        | 1, _ => rfl) (play_a3y (0x24ad318 * 2^224) FAILW (by decide +kernel) _ _ _ e0 e64)
    have R : Run E ⟨4579, 1 :: [241, 32, sel], mstore m 0 1, 32⟩ (w32 1) ⟨282, ρ 9 :: 32 :: [ρ 2], mstore m1 128 (0x24ad318 * 2^224), r'⟩ b' := R
    rw [a0] at R
    exact run_ret hI ef_ret (run_trans r1 R)

/-- The hash-to-point kernel fails: a revert. -/
theorem b_none {g sz kd sd sel : Nat} {m : Nat → Nat} {r : Nat} {b : List Nat} (hc : E.toEnv.call (F 0) (readMem m 128 sz) = none) :
    ∃ d, RunEnd E ⟨4798, [g, F 0, 128, sz, 128, 1024, kd, sd, 128, 241, 32], m, r⟩ b (.rev d) := by
  have r1 := run_call0 E 4798 4799 rfl g (F 0) 128 sz 128 1024 [kd, sd, 128, 241, 32] m r b (isEf_code hI (by decide +kernel)) hc
  obtain ⟨ρ, m', r', b', -, R⟩ := walk_run (T := []) (Q := fun _ _ _ _ => True) hI _ _ _ _ _ _ _ _ wb2f (by decide) (Falcon1024.bdS_all (by decide +kernel))
    (fun i => match i with | 0 => F 0 | 1 => F 1 | 2 => kd | 3 => sd | 4 => 128 | _ => sel) m 0 [] (fun i hi => by
      match i, hi with
      | 0, _ => rfl
      | 1, _ => rfl) (by play [ev_b2f]; decide)
  have R : Run E ⟨4799, 0 :: [kd, sd, 128, 241, 32], m, 0⟩ [] ⟨286, 0 :: 0 :: [ρ 2, ρ 3, ρ 4, 241, 32], m', r'⟩ b' := R
  exact run_rev' hI ef_rev (run_trans r1 R)

/-- It returns the point: the second call. -/
theorem b_mid {g sz kd sd sel : Nat} {m : Nat → Nat} {r : Nat} {b : List Nat} {I B : List Nat} (hm : Inp m I) (hsz : I.length = sz) (hsd : sd < 2^64) (hc : E.toEnv.call (F 0) I = some B)
    (hB : B.length = 1024) (hb : ∀ v ∈ B, v < 256) :
    ∃ g' m', Run E ⟨4798, [g, F 0, 128, sz, 128, 1024, kd, sd, 128, 241, 32], m, r⟩ b ⟨4874, [g', F 1, 128, 2688, 0, 32, 241, 32], m', 1024⟩ B ∧
      Inp m' (B ++ (cdL E kd 896 ++ cdL E (sd + 40) 768)) := by
  have r1 := run_call E 4798 4799 rfl g (F 0) 128 sz 128 1024 [kd, sd, 128, 241, 32] m r b (isEf_code hI (by decide +kernel)) B (by rw [← hsz, hm.io]; exact hc)
  rw [show B.take 1024 = B by rw [← hB]; exact List.take_length, hB] at r1
  have a1 : wadd 128 1024 = 1152 := by decide
  have a2 : wadd 128 1920 = 2048 := by decide
  have a3 : wadd sd 40 = sd + 40 := by show (sd + 40) % 2^256 = _; omega
  obtain ⟨ρ, m', r', b', ⟨a0, a4, hM, hr, hB'⟩, R⟩ := walk_run (T := []) (Q := fun ρ' m' r' b' => ρ' 1 = F 1 ∧ ρ' 4 = 128 ∧
      m' = writeMem (writeMem (writeMem m 128 B) 1152 (cdL E kd 896)) 2048 (cdL E (sd + 40) 768) ∧ r' = 1024 ∧ b' = B) hI _ _ _ _ _ _ _ _ wb2 (by decide) (Falcon1024.bdS_all (by decide +kernel))
    (fun i => match i with | 0 => F 0 | 1 => F 1 | 2 => kd | 3 => sd | 4 => 128 | _ => sel) (writeMem m 128 B) 1024 B (fun i hi => by
      match i, hi with
      | 0, _ => rfl
      | 1, _ => rfl) (by
      play [ev_b2, a1, a2, a3]
      exact ⟨rfl, rfl⟩)
  have R : Run E ⟨4799, 1 :: [kd, sd, 128, 241, 32], writeMem m 128 B, 1024⟩ B ⟨4874, [ρ 12, ρ 1, ρ 4, 2688, 0, 32, 241, 32], m', r'⟩ b' := R
  rw [a0, a4, hr, hB'] at R
  refine ⟨_, m', run_trans r1 R, ?_⟩
  rw [hM]
  exact inp_k E m hm.lt hm.w64 B hB hb kd sd

/-- The arithmetic kernel answers x, 1 or 0. -/
theorem b_end {g sel x : Nat} {m : Nat → Nat} {r : Nat} {b : List Nat} {I : List Nat} (hm : Inp m I) (hsz : I.length = 2688) (hc : E.toEnv.call (F 1) I = some (w32 x)) (hx : x = 0 ∨ x = 1) (X : Frm E 0xde8f50a1) :
    RunEnd E ⟨4874, [g, F 1, 128, 2688, 0, 32, 241, 32], m, r⟩ b (.ret (w32 (if x = 1 then (0xde8f50a1 * 2^224) else FAILW))) := by
  have r1 := run_call E 4874 4875 rfl g (F 1) 128 2688 0 32 [241, 32] m r b (isEf_code hI (by decide +kernel)) (w32 x) (by rw [← hsz, hm.io]; exact hc)
  have hl : (w32 x).length = 32 := by rw [w32, List.length_map, List.length_range]
  rw [show (w32 x).take 32 = w32 x by rw [← hl]; exact List.take_length, hl, wm_w32] at r1
  have e0 : wordAt (mstore m 0 x) 0 = x := w_same _ _ _ (by omega)
  have e64 : wordAt (mstore m 0 x) 64 = 128 := by rw [w_other _ _ _ _ (by decide)]; exact hm.w64
  rcases hx with rfl | rfl
  · obtain ⟨ρ, m', r', b', ⟨a0, m1, rfl⟩, R⟩ := walk_run (T := []) (Q := fun ρ' m' _ _ => ρ' 8 = 128 ∧ ∃ m1, m' = mstore m1 128 FAILW) hI _ _ _ _ _ _ _ _ wb3n (by decide) (Falcon1024.bdS_all (by decide +kernel))
      (fun i => match i with | 0 => F 0 | 1 => F 1 | _ => sel) (mstore m 0 0) 32 (w32 0) (fun i hi => by
        match i, hi with
        | 0, _ => rfl
        | 1, _ => rfl) (play_b3n FAILW _ _ _ e0 e64)
    have R : Run E ⟨4875, 1 :: [241, 32], mstore m 0 0, 32⟩ (w32 0) ⟨282, ρ 8 :: 32 :: [], mstore m1 128 FAILW, r'⟩ b' := R
    rw [a0] at R
    exact run_ret hI ef_ret (run_trans r1 R)
  · obtain ⟨ρ, m', r', b', ⟨a0, m1, rfl⟩, R⟩ := walk_run (T := []) (Q := fun ρ' m' _ _ => ρ' 10 = 128 ∧ ∃ m1, m' = mstore m1 128 (0xde8f50a1 * 2^224)) hI _ _ _ _ _ _ _ _ wb3y (by decide) (Falcon1024.bdS_all (by decide +kernel))
      (fun i => match i with | 0 => F 0 | 1 => F 1 | _ => sel) (mstore m 0 1) 32 (w32 1) (fun i hi => by
        match i, hi with
        | 0, _ => rfl
        | 1, _ => rfl) (play_b3y (0xde8f50a1 * 2^224) FAILW (sel2 X) (by decide +kernel) _ _ _ e0 e64)
    have R : Run E ⟨4875, 1 :: [241, 32], mstore m 0 1, 32⟩ (w32 1) ⟨282, ρ 10 :: 32 :: [], mstore m1 128 (0xde8f50a1 * 2^224), r'⟩ b' := R
    rw [a0] at R
    exact run_ret hI ef_ret (run_trans r1 R)

end

end Falcon512.V
