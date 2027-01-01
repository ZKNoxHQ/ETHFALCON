/- SPDX-License-Identifier: MIT
   ZKNOX_falcon512 from the first instruction to the first call, for both entries, and the refusals of a wrong length. -/
import Falcon512.V.Walks
set_option autoImplicit false

namespace Falcon512.V
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- The memory before the first call: the free pointer is 128 and the input of the call is there. -/
structure Inp (m : Nat → Nat) (I : List Nat) : Prop where
  lt : ∀ x, m x < 256
  w64 : wordAt m 64 = 128
  io : readMem m 128 I.length = I

theorem inp_mem (E : Env3) (m : Nat → Nat) (hm : ∀ x, m x < 256) (sd : Nat) (T : List Nat) (hw : wordAt m 64 = 128) (hT : ∀ i, i < T.length → m (168 + i) = T.getD i 0) :
    Inp (writeMem m 128 (cdL E sd 40)) (cdL E sd 40 ++ T) := by
  have l2 := cdL_len E sd 40
  refine ⟨wm_byte hm _ _ (cdL_lt E _ _), ?_, ?_⟩
  · rw [← hw]; exact Rec.wordAt_congr _ _ _ fun j hj => MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega)
  · refine Host.rm_of_getD _ _ _ _ rfl fun i hi => ?_
    rw [List.length_append, l2] at hi
    by_cases h : i < 40
    · rw [MLDSA.KS.Evm2.writeMem_in _ _ _ _ (by omega), gd_l _ _ _ (by omega)]
    · rw [MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega), gd_r _ _ _ (by omega), l2, show 128 + i = 168 + (i - 40) by omega, hT _ (by omega)]

set_option maxRecDepth 4000 in
theorem play_hd1 {E : Env3} (X : Frm E 0x24ad318) {kp kl sp sl : Nat} (A : Arg E 4 kp kl) (B : Arg E 68 sp sl)
    (Q : (Nat → Nat) → (Nat → Nat) → Nat → List Nat → Prop) (ρ m : Nat → Nat) (rds : Nat) (buf : List Nat)
    (h : ∀ ρ', ρ' 0 = ρ 0 → ρ' 1 = ρ 1 → ρ' 6 = 0x24ad318 → ρ' 21 = 4 + kp + 32 → ρ' 32 = sl → ρ' 34 = 4 + sp + 32 → ρ' 38 = cdword E.toEnv.cd 36 →
      ρ' 39 = (if 896 = kl then 1 else 0) → ρ' 40 = (if ρ' 39 = 0 then 1 else 0) → Q ρ' (mstore m 64 128) rds buf) :
    Play E Q hd1 2 ρ m rds buf := by
  play [hd1, X.f1, X.cv, X.sel, X.f2, sel_eq, A.hd, A.len, A.a1 X, A.a2 X, A.a3 X, A.a4 X, A.a5 X, A.a6 X, B.hd, B.len, B.a1 X, B.a2 X, B.a3 X, B.a4 X, B.a5 X, B.a6 X]
  apply h <;> rfl

set_option maxRecDepth 4000 in
theorem play_hd2 {E : Env3} (X : Frm E 0xde8f50a1) {kp kl mp ml sp sl : Nat} (A : Arg E 4 kp kl) (C : Arg E 36 mp ml) (B : Arg E 68 sp sl)
    (Q : (Nat → Nat) → (Nat → Nat) → Nat → List Nat → Prop) (ρ m : Nat → Nat) (rds : Nat) (buf : List Nat)
    (h : ∀ ρ', ρ' 0 = ρ 0 → ρ' 1 = ρ 1 → ρ' 25 = 4 + kp + 32 → ρ' 36 = ml → ρ' 38 = 4 + mp + 32 → ρ' 49 = sl → ρ' 51 = 4 + sp + 32 →
      ρ' 55 = (if 896 = kl then 1 else 0) → ρ' 56 = (if ρ' 55 = 0 then 1 else 0) → Q ρ' (mstore m 64 128) rds buf) :
    Play E Q hd2 2 ρ m rds buf := by
  play [hd2, X.f1, X.cv, X.sel, X.f2, sel_eq, A.hd, A.len, A.a1 X, A.a2 X, A.a3 X, A.a4 X, A.a5 X, A.a6 X, B.hd, B.len, B.a1 X, B.a2 X, B.a3 X, B.a4 X, B.a5 X, B.a6 X,
    C.hd, C.len, C.a1 X, C.a2 X, C.a3 X, C.a4 X, C.a5 X, C.a6 X]
  apply h <;> rfl

theorem nv1 : 2 + npu hd1 = 41 := by decide
theorem nv2 : 2 + npu hd2 = 57 := by decide

theorem play_bs1 {E : Env3} (f : Nat) (ρ m0 : Nat → Nat) (rds : Nat) (buf : List Nat) (c1 : ρ 39 = 1) (c2 : ¬ ρ 32 = 808) :
    Play E (fun ρ' m' _ _ => ρ' 43 = 128 ∧ ∃ m1, m' = mstore m1 128 f) (bs1 f) 41 ρ (mstore m0 64 128) rds buf := by
  have e42 : wordAt (mstore m0 64 128) 64 = 128 := w_same _ _ _ (by decide)
  play [bs1, c1, c2, e42, and_same]
  exact ⟨_, rfl⟩

theorem play_bk1 {E : Env3} (f : Nat) (ρ m0 : Nat → Nat) (rds : Nat) (buf : List Nat) (c1 : ρ 39 = 0) (c2 : ρ 40 = 1) :
    Play E (fun ρ' m' _ _ => ρ' 41 = 128 ∧ ∃ m1, m' = mstore m1 128 f) (bk1 f) 41 ρ (mstore m0 64 128) rds buf := by
  have e42 : wordAt (mstore m0 64 128) 64 = 128 := w_same _ _ _ (by decide)
  play [bk1, c1, c2, e42, and_same]
  exact ⟨_, rfl⟩

theorem play_bs2 {E : Env3} (f : Nat) (ρ m0 : Nat → Nat) (rds : Nat) (buf : List Nat) (c1 : ρ 55 = 1) (c2 : ¬ ρ 49 = 808) :
    Play E (fun ρ' m' _ _ => ρ' 59 = 128 ∧ ∃ m1, m' = mstore m1 128 f) (bs2 f) 57 ρ (mstore m0 64 128) rds buf := by
  have e42 : wordAt (mstore m0 64 128) 64 = 128 := w_same _ _ _ (by decide)
  play [bs2, c1, c2, e42, and_same]
  exact ⟨_, rfl⟩

theorem play_bk2 {E : Env3} (f : Nat) (ρ m0 : Nat → Nat) (rds : Nat) (buf : List Nat) (c1 : ρ 55 = 0) (c2 : ρ 56 = 1) :
    Play E (fun ρ' m' _ _ => ρ' 57 = 128 ∧ ∃ m1, m' = mstore m1 128 f) (bk2 f) 57 ρ (mstore m0 64 128) rds buf := by
  have e42 : wordAt (mstore m0 64 128) 64 = 128 := w_same _ _ _ (by decide)
  play [bk2, c1, c2, e42, and_same]
  exact ⟨_, rfl⟩

section
variable {E : Env3} {F : Nat → Nat} (hI : img.Ok F E)
include hI

theorem ent1 (X : Frm E 0x24ad318) {kp sp : Nat} (A : Arg E 4 kp 896) (D : Arg E 68 sp 808) :
    ∃ g m, Run E ⟨0, [], fun _ => 0, 0⟩ [] ⟨4502, [g, F 0, 128, 72, 128, 1024, 4 + kp + 32, 4 + sp + 32, 128, 241, 32, 0x24ad318], m, 0⟩ [] ∧
      Inp m (cdL E (4 + sp + 32) 40 ++ cdL E 36 32) := by
  have hhi := X.hi
  have fd := D.fit
  obtain ⟨ρ, m, r', b', ⟨⟨a0, a6, a21, a34, a43⟩, io, rfl, rfl⟩, R1⟩ := walk_run (T := [])
    (Q := fun ρ' m' r b => (ρ' 0 = F 0 ∧ ρ' 6 = 0x24ad318 ∧ ρ' 21 = 4 + kp + 32 ∧ ρ' 34 = 4 + sp + 32 ∧ ρ' 43 = 128) ∧
      Inp m' (cdL E (4 + sp + 32) 40 ++ cdL E 36 32) ∧ r = 0 ∧ b = [])
    hI _ _ _ _ _ _ _ _ w1 (Nat.le_refl _) nofun F (fun _ => 0) 0 [] (fun _ _ => rfl) (by
      apply play_app
      apply play_hd1 X A D
      intro ρ1 c0 c1 c6 c21 c32 c34 c38 c39 c40
      rw [nv1]
      rw [if_pos rfl] at c39
      have e42 : wordAt (mstore (fun _ => 0) 64 128) 64 = 128 := w_same _ _ _ (by decide)
      have a1 : wadd 128 40 = 168 := by decide
      play [tl1, c0, c6, c21, c32, c34, c38, c39, c40, e42, a1, sel_eq]
      refine inp_mem E (mstore (mstore (fun _ => 0) 64 128) 168 (cdword E.toEnv.cd 36)) (mstore_byte (mstore_byte (fun _ => by decide) _ _) _ _) _ _ ?_ ?_
      · rw [w_other _ _ _ _ (by decide)]; exact e42
      · intro i hi
        rw [cdL_len] at hi
        rw [Rec.mstore_in _ _ _ _ hi, cdL_get E _ _ _ hi, Dec.cdword_bt _ _ _ hi])
  refine ⟨ρ 45, m, ?_, io⟩
  have e : Sim.vals ρ [.v 45, .v 0, .v 43, .c 72, .v 43, .c 1024, .v 21, .v 34, .v 43, .c 241, .c 32, .v 6] ++ [] =
      [ρ 45, F 0, 128, 72, 128, 1024, 4 + kp + 32, 4 + sp + 32, 128, 241, 32, 0x24ad318] := by
    show [ρ 45, ρ 0, ρ 43, 72, ρ 43, 1024, ρ 21, ρ 34, ρ 43, 241, 32, ρ 6] = _
    rw [a0, a6, a21, a34, a43]
  rw [← e]; exact R1

theorem ent2 (X : Frm E 0xde8f50a1) {kp mp ml sp : Nat} (A : Arg E 4 kp 896) (M : Arg E 36 mp ml) (D : Arg E 68 sp 808) :
    ∃ g m, Run E ⟨0, [], fun _ => 0, 0⟩ [] ⟨4798, [g, F 0, 128, 40 + ml, 128, 1024, 4 + kp + 32, 4 + sp + 32, 128, 241, 32], m, 0⟩ [] ∧
      Inp m (cdL E (4 + sp + 32) 40 ++ cdL E (4 + mp + 32) ml) := by
  have hhi := X.hi
  have fd := D.fit
  have fm := M.fit
  obtain ⟨ρ, m, r', b', ⟨⟨a0, a25, a51, a59, a61⟩, io, rfl, rfl⟩, R1⟩ := walk_run (T := [])
    (Q := fun ρ' m' r b => (ρ' 0 = F 0 ∧ ρ' 25 = 4 + kp + 32 ∧ ρ' 51 = 4 + sp + 32 ∧ ρ' 59 = 128 ∧ ρ' 61 = 40 + ml) ∧
      Inp m' (cdL E (4 + sp + 32) 40 ++ cdL E (4 + mp + 32) ml) ∧ r = 0 ∧ b = [])
    hI _ _ _ _ _ _ _ _ w2 (Nat.le_refl _) nofun F (fun _ => 0) 0 [] (fun _ _ => rfl) (by
      apply play_app
      apply play_hd2 X A M D
      intro ρ1 c0 c1 c25 c36 c38 c49 c51 c55 c56
      rw [nv2]
      rw [if_pos rfl] at c55
      have e42 : wordAt (mstore (fun _ => 0) 64 128) 64 = 128 := w_same _ _ _ (by decide)
      have a1 : wadd 128 40 = 168 := by decide
      have a2 : wadd ml 40 = 40 + ml := by show (ml + 40) % 2^256 = _; omega
      play [tl2, c0, c25, c36, c38, c49, c51, c55, c56, e42, a1, a2, sel_eq]
      have l := cdL_len E (4 + mp + 32) ml
      refine inp_mem E (writeMem (mstore (fun _ => 0) 64 128) 168 (cdL E (4 + mp + 32) ml)) (wm_byte (mstore_byte (fun _ => by decide) _ _) _ _ (cdL_lt E _ _)) _ _ ?_ ?_
      · rw [← e42]; exact Rec.wordAt_congr _ _ _ fun j hj => MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega)
      · intro i hi
        rw [MLDSA.KS.Evm2.writeMem_in _ _ _ _ hi])
  refine ⟨ρ 62, m, ?_, io⟩
  have e : Sim.vals ρ [.v 62, .v 0, .v 59, .v 61, .v 59, .c 1024, .v 25, .v 51, .v 59, .c 241, .c 32] ++ [] =
      [ρ 62, F 0, 128, 40 + ml, 128, 1024, 4 + kp + 32, 4 + sp + 32, 128, 241, 32] := by
    show [ρ 62, ρ 0, ρ 59, ρ 61, ρ 59, 1024, ρ 25, ρ 51, ρ 59, 241, 32] = _
    rw [a0, a25, a51, a59, a61]
  rw [← e]; exact R1

/-- Another length of the key or of the signature: FAIL. -/
theorem len1 (X : Frm E 0x24ad318) {kp kl sp sl : Nat} (A : Arg E 4 kp kl) (D : Arg E 68 sp sl) (h : ¬ (kl = 896 ∧ sl = 808)) :
    RunEnd E ⟨0, [], fun _ => 0, 0⟩ [] (.ret (w32 FAILW)) := by
  by_cases hk : 896 = kl
  · have hs : ¬ sl = 808 := fun q => h ⟨hk.symm, q⟩
    obtain ⟨ρ, m, r', b', ⟨a0, m1, rfl⟩, R⟩ := walk_run (T := []) (Q := fun ρ' m' _ _ => ρ' 43 = 128 ∧ ∃ m1, m' = mstore m1 128 FAILW)
      hI _ _ _ _ _ _ _ _ w1s (Nat.le_refl _) nofun F (fun _ => 0) 0 [] (fun _ _ => rfl) (by
        apply play_app
        apply play_hd1 X A D
        intro ρ1 c0 c1 c6 c21 c32 c34 c38 c39 c40
        rw [nv1]
        rw [if_pos hk] at c39
        refine play_bs1 _ _ _ _ _ c39 (by rw [c32]; exact hs))
    have R : Run E ⟨0, [], fun _ => 0, 0⟩ [] ⟨282, ρ 43 :: 32 :: [ρ 6], mstore m1 128 FAILW, r'⟩ b' := R
    rw [a0] at R
    exact run_ret hI ef_ret R
  · obtain ⟨ρ, m, r', b', ⟨a0, m1, rfl⟩, R⟩ := walk_run (T := []) (Q := fun ρ' m' _ _ => ρ' 41 = 128 ∧ ∃ m1, m' = mstore m1 128 FAILW)
      hI _ _ _ _ _ _ _ _ w1k (Nat.le_refl _) nofun F (fun _ => 0) 0 [] (fun _ _ => rfl) (by
        apply play_app
        apply play_hd1 X A D
        intro ρ1 c0 c1 c6 c21 c32 c34 c38 c39 c40
        rw [nv1]
        rw [if_neg hk] at c39
        refine play_bk1 _ _ _ _ _ c39 (by rw [c40, c39]; rfl))
    have R : Run E ⟨0, [], fun _ => 0, 0⟩ [] ⟨282, ρ 41 :: 32 :: [ρ 6], mstore m1 128 FAILW, r'⟩ b' := R
    rw [a0] at R
    exact run_ret hI ef_ret R

theorem len2 (X : Frm E 0xde8f50a1) {kp kl mp ml sp sl : Nat} (A : Arg E 4 kp kl) (M : Arg E 36 mp ml) (D : Arg E 68 sp sl) (h : ¬ (kl = 896 ∧ sl = 808)) :
    RunEnd E ⟨0, [], fun _ => 0, 0⟩ [] (.ret (w32 FAILW)) := by
  by_cases hk : 896 = kl
  · have hs : ¬ sl = 808 := fun q => h ⟨hk.symm, q⟩
    obtain ⟨ρ, m, r', b', ⟨a0, m1, rfl⟩, R⟩ := walk_run (T := []) (Q := fun ρ' m' _ _ => ρ' 59 = 128 ∧ ∃ m1, m' = mstore m1 128 FAILW)
      hI _ _ _ _ _ _ _ _ w2s (Nat.le_refl _) nofun F (fun _ => 0) 0 [] (fun _ _ => rfl) (by
        apply play_app
        apply play_hd2 X A M D
        intro ρ1 c0 c1 c25 c36 c38 c49 c51 c55 c56
        rw [nv2]
        rw [if_pos hk] at c55
        refine play_bs2 _ _ _ _ _ c55 (by rw [c49]; exact hs))
    have R : Run E ⟨0, [], fun _ => 0, 0⟩ [] ⟨282, ρ 59 :: 32 :: [], mstore m1 128 FAILW, r'⟩ b' := R
    rw [a0] at R
    exact run_ret hI ef_ret R
  · obtain ⟨ρ, m, r', b', ⟨a0, m1, rfl⟩, R⟩ := walk_run (T := []) (Q := fun ρ' m' _ _ => ρ' 57 = 128 ∧ ∃ m1, m' = mstore m1 128 FAILW)
      hI _ _ _ _ _ _ _ _ w2k (Nat.le_refl _) nofun F (fun _ => 0) 0 [] (fun _ _ => rfl) (by
        apply play_app
        apply play_hd2 X A M D
        intro ρ1 c0 c1 c25 c36 c38 c49 c51 c55 c56
        rw [nv2]
        rw [if_neg hk] at c55
        refine play_bk2 _ _ _ _ _ c55 (by rw [c56, c55]; rfl))
    have R : Run E ⟨0, [], fun _ => 0, 0⟩ [] ⟨282, ρ 57 :: 32 :: [], mstore m1 128 FAILW, r'⟩ b' := R
    rw [a0] at R
    exact run_ret hI ef_ret R
end

end Falcon512.V
