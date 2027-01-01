/- SPDX-License-Identifier: MIT
   ZKNOX_falcon1024_verity from the first instruction to the first call, and the refusals: another code at the address of the hash-to-point
   kernel, an argument of another length. -/
import Falcon1024v.V.Walks
import Falcon512.V.Mid
set_option autoImplicit false

namespace Falcon1024v.V
open Falcon1024 (ArrE fr128 wsub_ne)
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

section
variable {E : Env3} (X : Frm E 0x3efeaac1) (h132 : 132 ≤ E.cdsize) {hp hl tp tl zp zl kp kl : Nat} (A : Arg E 4 hp hl) (B : Arg E 36 tp tl) (C : ArrE E 68 zp zl) (D : ArrE E 100 kp kl)
include X h132 A B C D

set_option maxRecDepth 4000 in
/-- After the checks of the ABI. -/
theorem play_hd (H : Nat) (Q : (Nat → Nat) → (Nat → Nat) → Nat → List Nat → Prop) (ρ m : Nat → Nat) (rds : Nat) (buf : List Nat)
    (h : ∀ ρ', ρ' 0 = ρ 0 → ρ' 1 = ρ 1 → ρ' 2 = ρ 2 → ρ' 7 = 0x3efeaac1 → ρ' 21 = hl → ρ' 23 = 4 + hp + 32 → ρ' 34 = tl → ρ' 36 = 4 + tp + 32 → ρ' 47 = zl → ρ' 49 = 4 + zp + 32 →
      ρ' 61 = kl → ρ' 63 = 4 + kp + 32 → ρ' 69 = wsub (E.codehash (ρ 0)) H → Q ρ' (mstore m 64 128) rds buf) :
    Play E Q (hd H) 3 ρ m rds buf := by
  play [hd, X.f1, X.cv, X.sel, fr128 X h132, sel_eq, A.hd, A.len, A.a1 X, A.a2 X, A.a3 X, A.a4 X, A.a5 X, A.a6 X, B.hd, B.len, B.a1 X, B.a2 X, B.a3 X, B.a4 X, B.a5 X, B.a6 X,
    C.hd, C.len, C.a1 X, C.a2 X, C.a3 X, C.a4 X, C.a5 X, C.a6 X, D.hd, D.len, D.a1 X, D.a2 X, D.a3 X, D.a4 X, D.a5 X, D.a6 X]
  apply h <;> rfl
end

theorem nv (H : Nat) : 3 + npu (hd H) = 70 := rfl

theorem rev {F : Nat → Nat} {E : Env3} (hI : img.Ok F E) {a : St} {ba bb : List Nat} {pc p n : Nat} {T : List Nat} {m : Nat → Nat} {r : Nat}
    (hc : isEf img pc 0xfd = true) (h : Run E a ba ⟨pc, p :: n :: T, m, r⟩ bb) : ∃ d, RunEnd E a ba (.rev d) := by
  have c := isEf_code hI hc
  refine ⟨readMem m p n, fun g => ?_⟩
  obtain ⟨g1, h⟩ := h g
  obtain ⟨g2, e⟩ := step_rev E pc c p n T m r g1 bb
  exact ⟨g2, bb, reach4_trans h (reach4_step e)⟩

/-- The memory before the first call: the free pointer is 128 and the hashed string is at 8320. -/
structure Inp (m : Nat → Nat) (I : List Nat) : Prop where
  lt : ∀ x, m x < 256
  w64 : wordAt m 64 = 128
  io : readMem m 8320 I.length = I

theorem inp_mem {m : Nat → Nat} (hm : ∀ x, m x < 256) (hw : wordAt m 64 = 128) {S T : List Nat} (hS : S.length = 40) (bS : ∀ v ∈ S, v < 256) (bT : ∀ v ∈ T, v < 256) :
    Inp (writeMem (writeMem m 8320 S) 8360 T) (S ++ T) := by
  refine ⟨wm_byte (wm_byte hm _ _ bS) _ _ bT, ?_, ?_⟩
  · rw [← hw]; exact Rec.wordAt_congr _ _ _ fun j hj => by
      rw [MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega), MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega)]
  · refine Host.rm_of_getD _ _ _ _ rfl fun i hi => ?_
    rw [List.length_append, hS] at hi
    by_cases h : i < 40
    · rw [MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega), MLDSA.KS.Evm2.writeMem_in _ _ _ _ (by omega), gd_l _ _ _ (by omega)]
    · rw [show 8320 + i = 8360 + (i - 40) by omega, MLDSA.KS.Evm2.writeMem_in _ _ _ _ (by omega), gd_r _ _ _ (by omega), hS]

section
variable {E : Env3} {F : Nat → Nat} (hI : img.Ok F E) (X : Frm E 0x3efeaac1) (h132 : 132 ≤ E.cdsize) {hp hl tp tl zp zl kp kl : Nat}
  (A : Arg E 4 hp hl) (B : Arg E 36 tp tl) (C : ArrE E 68 zp zl) (D : ArrE E 100 kp kl)
include hI X h132 A B C D

theorem ent_run (hh : E.codehash (F 0) = HASH) (e1 : tl = 40) (e2 : zl = 64) (e3 : kl = 64) :
    ∃ g m, Run E ⟨0, [], fun _ => 0, 0⟩ [] ⟨713, [g, F 0, 8320, 40 + hl, 6272, 2048, 2048, 4 + zp + 32, 128, 4 + kp + 32, 0x3efeaac1], m, 0⟩ [] ∧
      Inp m (cdL E (4 + tp + 32) 40 ++ cdL E (4 + hp + 32) hl) := by
  have hhi := X.hi
  have fa := A.fit
  obtain ⟨ρ, m, r', b', ⟨⟨a0, a7, a49, a63, a73, a74, a76, a77⟩, io, rfl, rfl⟩, R1⟩ := walk_run (T := [])
    (Q := fun ρ' m' r b => (ρ' 0 = F 0 ∧ ρ' 7 = 0x3efeaac1 ∧ ρ' 49 = 4 + zp + 32 ∧ ρ' 63 = 4 + kp + 32 ∧ ρ' 73 = 128 ∧ ρ' 74 = 8320 ∧ ρ' 76 = 6272 ∧ ρ' 77 = 40 + hl) ∧
      Inp m' (cdL E (4 + tp + 32) 40 ++ cdL E (4 + hp + 32) hl) ∧ r = 0 ∧ b = [])
    hI _ _ _ _ _ _ _ _ w_tl (Nat.le_refl _) nofun F (fun _ => 0) 0 [] (fun _ _ => rfl) (by
      apply play_app
      apply play_hd X h132 A B C D
      intro ρ1 c0 c1 c2 c7 c21 c23 c34 c36 c47 c49 c61 c63 c69
      rw [nv]
      have c69 : ρ1 69 = 0 := by rw [c69, hh]; decide
      have e42 : wordAt (mstore (fun _ => 0) 64 128) 64 = 128 := w_same _ _ _ (by decide)
      have a1 : wadd 128 8192 = 8320 := by decide
      have a2 : wadd 128 8232 = 8360 := by decide
      have a3 : wadd 128 6144 = 6272 := by decide
      have a4 : wadd hl 40 = 40 + hl := by show (hl + 40) % 2^256 = _; omega
      have s1 : wsub 40 40 = 0 := by decide
      have s2 : wsub 64 64 = 0 := by decide
      play [V.tl, c0, c7, c21, c23, c34, c36, c47, c49, c61, c63, c69, e1, e2, e3, s1, s2, e42, a1, a2, a3, a4]
      exact inp_mem (mstore_byte (fun _ => by decide) _ _) e42 (cdL_len E _ _) (cdL_lt E _ _) (cdL_lt E _ _))
  refine ⟨ρ 78, m, ?_, io⟩
  have e : Sim.vals ρ [.v 78, .v 0, .v 74, .v 77, .v 76, .c 2048, .c 2048, .v 49, .v 73, .v 63, .v 7] ++ [] =
      [ρ 78, F 0, 8320, 40 + hl, 6272, 2048, 2048, 4 + zp + 32, 128, 4 + kp + 32, 0x3efeaac1] := by
    show [ρ 78, ρ 0, ρ 74, ρ 77, ρ 76, 2048, 2048, ρ 49, ρ 73, ρ 63, ρ 7] = _
    rw [a0, a7, a49, a63, a73, a74, a76, a77]
  rw [← e]; exact R1

/-- Another code at the address of the hash-to-point kernel: a revert. -/
theorem ent_hash (hh : E.codehash (F 0) < 2^256) (h : E.codehash (F 0) ≠ HASH) : ∃ d, RunEnd E ⟨0, [], fun _ => 0, 0⟩ [] (.rev d) := by
  obtain ⟨ρ, m, r', b', -, R⟩ := walk_run (T := []) (Q := fun _ _ _ _ => True) hI _ _ _ _ _ _ _ _ w_eH (Nat.le_refl _) nofun F (fun _ => 0) 0 [] (fun _ _ => rfl) (by
    apply play_app
    apply play_hd X h132 A B C D
    intro ρ1 c0 c1 c2 c7 c21 c23 c34 c36 c47 c49 c61 c63 c69
    have c69 : ¬ ρ1 69 = 0 := by rw [c69]; exact wsub_ne hh (by decide) h
    play [eH, c69])
  exact rev hI ef_eH R

omit hI X h132 A in
theorem play_len (x y a b : Nat) {ρ m : Nat → Nat} {r : Nat} {bf : List Nat} (c69 : ρ 69 = 0) (c34 : ρ 34 = tl) (c47 : ρ 47 = zl) (c61 : ρ 61 = kl) :
    (tl ≠ 40 → Play E (fun _ _ _ _ => True) (eSalt x a) 70 ρ m r bf) ∧ (tl = 40 → zl ≠ 64 → Play E (fun _ _ _ _ => True) (eS2 x b) 70 ρ m r bf) ∧
      (tl = 40 → zl = 64 → kl ≠ 64 → Play E (fun _ _ _ _ => True) (eKey x y) 70 ρ m r bf) := by
  have htl : tl < 2^256 := by rw [← B.len]; exact Dec.cdword_lt _ _
  have hzl : zl < 2^256 := by rw [← C.len]; exact Dec.cdword_lt _ _
  have hkl : kl < 2^256 := by rw [← D.len]; exact Dec.cdword_lt _ _
  have s1 : wsub 40 40 = 0 := by decide
  have s2 : wsub 64 64 = 0 := by decide
  refine ⟨fun h => ?_, fun h1 h => ?_, fun h1 h2 h => ?_⟩
  · have n := wsub_ne (a := 40) (by decide) htl (Ne.symm h)
    play [eSalt, c69, c34, n]
  · have n := wsub_ne (a := 64) (by decide) hzl (Ne.symm h)
    play [eS2, c69, c34, c47, h1, s1, n]
  · have n := wsub_ne (a := 64) (by decide) hkl (Ne.symm h)
    play [eKey, c69, c34, c47, c61, h1, h2, s1, s2, n]

/-- A salt, an s2 or a key of another length: a revert. -/
theorem ent_len (hh : E.codehash (F 0) = HASH) (h : ¬ (tl = 40 ∧ zl = 64 ∧ kl = 64)) : ∃ d, RunEnd E ⟨0, [], fun _ => 0, 0⟩ [] (.rev d) := by
  have z : wsub (E.codehash (F 0)) HASH = 0 := by rw [hh]; decide
  by_cases c1 : tl = 40
  · by_cases c2 : zl = 64
    · have c3 : kl ≠ 64 := fun c3 => h ⟨c1, c2, c3⟩
      obtain ⟨ρ, m, r', b', -, R⟩ := walk_run (T := []) (Q := fun _ _ _ _ => True) hI _ _ _ _ _ _ _ _ w_eKey (Nat.le_refl _) nofun F (fun _ => 0) 0 [] (fun _ _ => rfl) (by
        apply play_app
        apply play_hd X h132 A B C D
        intro ρ1 c0 c1' c2' c7 c21 c23 c34 c36 c47 c49 c61 c63 c69
        exact (play_len B C D _ _ 0 0 (c69.trans z) c34 c47 c61).2.2 c1 c2 c3)
      exact rev hI ef_eKey R
    · obtain ⟨ρ, m, r', b', -, R⟩ := walk_run (T := []) (Q := fun _ _ _ _ => True) hI _ _ _ _ _ _ _ _ w_eS2 (Nat.le_refl _) nofun F (fun _ => 0) 0 [] (fun _ _ => rfl) (by
        apply play_app
        apply play_hd X h132 A B C D
        intro ρ1 c0 c1' c2' c7 c21 c23 c34 c36 c47 c49 c61 c63 c69
        exact (play_len B C D _ 0 0 _ (c69.trans z) c34 c47 c61).2.1 c1 c2)
      exact rev hI ef_eS2 R
  · obtain ⟨ρ, m, r', b', -, R⟩ := walk_run (T := []) (Q := fun _ _ _ _ => True) hI _ _ _ _ _ _ _ _ w_eSalt (Nat.le_refl _) nofun F (fun _ => 0) 0 [] (fun _ _ => rfl) (by
      apply play_app
      apply play_hd X h132 A B C D
      intro ρ1 c0 c1' c2' c7 c21 c23 c34 c36 c47 c49 c61 c63 c69
      exact (play_len B C D _ 0 _ 0 (c69.trans z) c34 c47 c61).1 c1)
    exact rev hI ef_eSalt R
end

end Falcon1024v.V
