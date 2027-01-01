/- SPDX-License-Identifier: MIT
   ZKNOX_falcon1024_verity from the first call to the answer. -/
import Falcon1024v.V.Ent
set_option autoImplicit false

namespace Falcon1024v.V
open Falcon512.V (run_call0 wm_w32)
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- x = y, as the word 1 or 0. -/
def eqw (x y : Nat) : Nat := if x = y then 1 else 0

/-- The word answered for the two flags and the two norms. -/
def ans (f1 f2 n1 n2 : Nat) : Nat := if f1 = 0 ∧ f2 = 0 ∧ n1 + n2 ≤ 70265242 then 1 else 0

theorem wor_zero (a b : Nat) : wor a b = 0 ↔ a = 0 ∧ b = 0 := by
  show a ||| b = 0 ↔ _
  exact Nat.or_eq_zero_iff

theorem and0 (a : Nat) : wand a 0 = 0 := Nat.and_zero a
theorem zand (a : Nat) : wand 0 a = 0 := Nat.zero_and a

/-- The word that the last instructions compute. -/
theorem ans_eq {f1 f2 n1 n2 : Nat} (h : f1 = 0 → f2 = 0 → n1 + n2 < 2^256) :
    (if (if wand (if wor f2 f1 = 0 then 1 else 0) (if (if 70265242 < wadd n2 n1 then 1 else 0) = 0 then 1 else 0) = 0 then 1 else 0) = 0 then 1 else 0) = ans f1 f2 n1 n2 := by
  by_cases f : f1 = 0 ∧ f2 = 0
  · have e : wadd n2 n1 = n1 + n2 := by have := h f.1 f.2; show (n2 + n1) % 2^256 = _; omega
    rw [e, if_pos ((wor_zero _ _).mpr ⟨f.2, f.1⟩)]
    by_cases g : n1 + n2 ≤ 70265242
    · rw [show ans f1 f2 n1 n2 = 1 from if_pos ⟨f.1, f.2, g⟩, if_neg (by omega : ¬ 70265242 < n1 + n2)]; decide
    · rw [show ans f1 f2 n1 n2 = 0 from if_neg fun q => g q.2.2, if_pos (by omega : 70265242 < n1 + n2)]; decide
  · rw [show ans f1 f2 n1 n2 = 0 from if_neg fun q => f ⟨q.1, q.2.1⟩, if_neg (fun q => f ⟨((wor_zero _ _).mp q).2, ((wor_zero _ _).mp q).1⟩ : ¬ wor f2 f1 = 0), zand]; decide

section
variable {E : Env3} {F : Nat → Nat} (hI : img.Ok F E)
include hI

/-- A call, whatever it answers: x is 1 or 0. -/
theorem call_any {pc : Nat} (hc : isEf img pc 0xfa = true) (g a ao an ro rn : Nat) (st : List Nat) (m : Nat → Nat) (r : Nat) (b : List Nat) :
    ∃ x m' r' b', Run E ⟨pc, g :: a :: ao :: an :: ro :: rn :: st, m, r⟩ b ⟨pc + 1, x :: st, m', r'⟩ b' := by
  have c := isEf_code hI hc
  cases h : E.toEnv.call a (readMem m ao an) with
  | none => exact ⟨0, m, 0, [], run_call0 E pc (pc + 1) rfl g a ao an ro rn st m r b c h⟩
  | some out => exact ⟨1, _, _, _, run_call E pc (pc + 1) rfl g a ao an ro rn st m r b c out h⟩

/-- From the answer x of the first call to the second. -/
theorem s1 {x zd kd sel : Nat} {m : Nat → Nat} {r : Nat} {b : List Nat} :
    ∃ g, Run E ⟨714, [x, 2048, zd, 128, kd, sel], m, r⟩ b ⟨763, [g, F 1, 128, 2048, 128, 4160, wand (eqw r 2048) x, 128, kd, sel], writeMem m 128 (cdL E zd 2048), r⟩ b := by
  obtain ⟨ρ, m', r', b', ⟨a1, a5, a6, a9, rfl, rfl, rfl⟩, R⟩ := walk_run (T := []) (Q := fun ρ' m' r' b' => ρ' 1 = F 1 ∧ ρ' 5 = kd ∧ ρ' 6 = sel ∧ ρ' 9 = wand (eqw r 2048) x ∧
      m' = writeMem m 128 (cdL E zd 2048) ∧ r' = r ∧ b' = b) hI _ _ _ _ _ _ _ _ w_e1 (by decide) (Falcon1024.bdS_all (by decide +kernel))
    (fun i => match i with | 0 => F 0 | 1 => F 1 | 2 => F 2 | 3 => x | 4 => zd | 5 => kd | _ => sel) m r b (fun i hi => by
      match i, hi with
      | 0, _ => rfl
      | 1, _ => rfl
      | 2, _ => rfl) (by
      play [e1]
      exact ⟨rfl, rfl⟩)
  have R : Run E ⟨714, [x, 2048, zd, 128, kd, sel], m, r'⟩ b' ⟨763, [ρ 10, ρ 1, 128, 2048, 128, 4160, ρ 9, 128, ρ 5, ρ 6], _, r'⟩ b' := R
  rw [a1, a5, a6, a9] at R
  exact ⟨_, R⟩

/-- From the answer x of the second call to the third; y: the first call was right. -/
theorem s2 {x y kd sel : Nat} {m : Nat → Nat} {r : Nat} {b : List Nat} :
    ∃ g, Run E ⟨764, [x, y, 128, kd, sel], m, r⟩ b ⟨833, [g, F 2, 128, 8192, 128, 64, wand (eqw r 4160) (wand x y), wordAt m 4224, 128, wordAt m 4256, sel],
      writeMem m 4224 (cdL E kd 2048), r⟩ b := by
  obtain ⟨ρ, m', r', b', ⟨a2, a6, a10, a11, a12, rfl, rfl, rfl⟩, R⟩ := walk_run (T := []) (Q := fun ρ' m' r' b' => ρ' 2 = F 2 ∧ ρ' 6 = sel ∧ ρ' 10 = wand (eqw r 4160) (wand x y) ∧
      ρ' 11 = wordAt m 4224 ∧ ρ' 12 = wordAt m 4256 ∧ m' = writeMem m 4224 (cdL E kd 2048) ∧ r' = r ∧ b' = b) hI _ _ _ _ _ _ _ _ w_e2 (by decide) (Falcon1024.bdS_all (by decide +kernel))
    (fun i => match i with | 0 => F 0 | 1 => F 1 | 2 => F 2 | 3 => x | 4 => y | 5 => kd | _ => sel) m r b (fun i hi => by
      match i, hi with
      | 0, _ => rfl
      | 1, _ => rfl
      | 2, _ => rfl) (by
      play [e2]
      exact ⟨rfl, rfl⟩)
  have R : Run E ⟨764, [x, y, 128, kd, sel], m, r'⟩ b' ⟨833, [ρ 13, ρ 2, 128, 8192, 128, 64, ρ 10, ρ 11, 128, ρ 12, ρ 6], _, r'⟩ b' := R
  rw [a2, a6, a10, a11, a12] at R
  exact ⟨_, R⟩

/-- After three calls that are right: the answer. -/
theorem s3 {f1 n1 sel : Nat} {m : Nat → Nat} {b : List Nat} (h64 : wordAt m 64 = 128) (h : f1 = 0 → wordAt m 128 = 0 → n1 + wordAt m 160 < 2^256) :
    RunEnd E ⟨834, [1, 1, f1, 128, n1, sel], m, 64⟩ b (.ret (w32 (ans f1 (wordAt m 128) n1 (wordAt m 160)))) := by
  obtain ⟨ρ, m', r', b', ⟨a21, rfl⟩, R⟩ := walk_run (T := []) (Q := fun ρ' m' _ _ => ρ' 21 = 128 ∧ m' = mstore m 128 (ans f1 (wordAt m 128) n1 (wordAt m 160)))
    hI _ _ _ _ _ _ _ _ w_e3 (by decide) (Falcon1024.bdS_all (by decide +kernel))
    (fun i => match i with | 0 => F 0 | 1 => F 1 | 2 => F 2 | 3 => 1 | 4 => 1 | 5 => f1 | 6 => n1 | _ => sel) m 64 b (fun i hi => by
      match i, hi with
      | 0, _ => rfl
      | 1, _ => rfl
      | 2, _ => rfl) (by
      have a1 : wand 1 1 = 1 := by decide
      play [e3, a1, h64, ans_eq h])
  have R : Run E ⟨834, [1, 1, f1, 128, n1, sel], m, 64⟩ b ⟨875, ρ 21 :: 32 :: [ρ 7], _, r'⟩ b' := R
  rw [a21] at R
  exact run_ret hI ef_ret R

/-- After three calls of which one is not right: a revert. -/
theorem s3r {x f1 n1 sel : Nat} {m : Nat → Nat} {r : Nat} {b : List Nat} : ∃ d, RunEnd E ⟨834, [x, 0, f1, 128, n1, sel], m, r⟩ b (.rev d) := by
  obtain ⟨ρ, m', r', b', -, R⟩ := walk_run (T := []) (Q := fun _ _ _ _ => True)
    hI _ _ _ _ _ _ _ _ w_e3r (by decide) (Falcon1024.bdS_all (by decide +kernel))
    (fun i => match i with | 0 => F 0 | 1 => F 1 | 2 => F 2 | 3 => x | 4 => 0 | 5 => f1 | 6 => n1 | _ => sel) m r b (fun i hi => by
      match i, hi with
      | 0, _ => rfl
      | 1, _ => rfl
      | 2, _ => rfl) (by
      play [e3r, and0])
  exact rev hI ef_e3r R

/-- The hash-to-point kernel fails: a revert, whatever the two others answer. -/
theorem none_rev {g p sz zd kd sel : Nat} {m : Nat → Nat} {r : Nat} {b : List Nat} (hc : E.toEnv.call (F 0) (readMem m p sz) = none) :
    ∃ d, RunEnd E ⟨713, [g, F 0, p, sz, 6272, 2048, 2048, zd, 128, kd, sel], m, r⟩ b (.rev d) := by
  have r1 := run_call0 E 713 714 rfl g (F 0) p sz 6272 2048 [2048, zd, 128, kd, sel] m r b (isEf_code hI ca_713) hc
  obtain ⟨g1, r2⟩ := s1 hI (x := 0) (zd := zd) (kd := kd) (sel := sel) (m := m) (r := 0) (b := [])
  obtain ⟨x, m3, b3, c3, r3⟩ := call_any hI ca_763 g1 (F 1) 128 2048 128 4160 [wand (eqw 0 2048) 0, 128, kd, sel] (writeMem m 128 (cdL E zd 2048)) 0 []
  obtain ⟨g2, r4⟩ := s2 hI (x := x) (y := wand (eqw 0 2048) 0) (kd := kd) (sel := sel) (m := m3) (r := b3) (b := c3)
  rw [and0, and0, and0] at r4
  rw [and0] at r2 r3
  obtain ⟨y, m5, b5, c5, r5⟩ := call_any hI ca_833 g2 (F 2) 128 8192 128 64 [0, wordAt m3 4224, 128, wordAt m3 4256, sel] (writeMem m3 4224 (cdL E kd 2048)) b3 c3
  obtain ⟨d, r6⟩ := s3r hI (x := y) (f1 := wordAt m3 4224) (n1 := wordAt m3 4256) (sel := sel) (m := m5) (r := b5) (b := c5)
  exact ⟨d, run_end (run_trans r1 (run_trans r2 (run_trans r3 (run_trans r4 r5)))) r6⟩

/-- The three calls answer: P the point, O the 4160 bytes of the forward kernel, L the 64 bytes of the inverse one. -/
theorem some_ret {g p sz zd kd sel : Nat} {m : Nat → Nat} {r : Nat} {b : List Nat} (hm : ∀ x, m x < 256) (h64 : wordAt m 64 = 128) {P O L : List Nat}
    (lP : P.length = 2048) (lO : O.length = 4160) (lL : L.length = 64) (bP : ∀ v ∈ P, v < 256) (bO : ∀ v ∈ O, v < 256)
    (c1 : E.toEnv.call (F 0) (readMem m p sz) = some P) (c2 : E.toEnv.call (F 1) (cdL E zd 2048) = some O)
    (c3 : E.toEnv.call (F 2) (O.take 4096 ++ (cdL E kd 2048 ++ P)) = some L)
    (hb : wordAt (fun i => O.getD i 0) 4096 = 0 → wordAt (fun i => L.getD i 0) 0 = 0 → wordAt (fun i => O.getD i 0) 4128 + wordAt (fun i => L.getD i 0) 32 < 2^256) :
    RunEnd E ⟨713, [g, F 0, p, sz, 6272, 2048, 2048, zd, 128, kd, sel], m, r⟩ b (.ret (w32 (ans (wordAt (fun i => O.getD i 0) 4096) (wordAt (fun i => L.getD i 0) 0)
      (wordAt (fun i => O.getD i 0) 4128) (wordAt (fun i => L.getD i 0) 32)))) := by
  have lz := cdL_len E zd 2048
  have lk := cdL_len E kd 2048
  have w1 : wand (eqw 2048 2048) 1 = 1 := by decide
  have w2 : wand (eqw 4160 4160) (wand 1 1) = 1 := by decide
  have r1 := run_call E 713 714 rfl g (F 0) p sz 6272 2048 [2048, zd, 128, kd, sel] m r b (isEf_code hI ca_713) P c1
  rw [show P.take 2048 = P by rw [← lP]; exact List.take_length, lP] at r1
  obtain ⟨g1, r2⟩ := s1 hI (x := 1) (zd := zd) (kd := kd) (sel := sel) (m := writeMem m 6272 P) (r := 2048) (b := P)
  rw [w1] at r2
  have r3 := run_call E 763 764 rfl g1 (F 1) 128 2048 128 4160 [1, 128, kd, sel] (writeMem (writeMem m 6272 P) 128 (cdL E zd 2048)) 2048 P (isEf_code hI ca_763) O (by
    refine Eq.trans (congrArg (E.toEnv.call (F 1)) ?_) c2
    exact Host.rm_of_getD _ _ _ _ lz fun i hi => MLDSA.KS.Evm2.writeMem_in _ _ _ _ (by omega))
  rw [show O.take 4160 = O from List.take_of_length_le (Nat.le_of_eq lO), lO] at r3
  obtain ⟨g2, r4⟩ := s2 hI (x := 1) (y := 1) (kd := kd) (sel := sel) (m := writeMem (writeMem (writeMem m 6272 P) 128 (cdL E zd 2048)) 128 O) (r := 4160) (b := O)
  have wO : ∀ a, a + 32 ≤ 4160 → wordAt (writeMem (writeMem (writeMem m 6272 P) 128 (cdL E zd 2048)) 128 O) (128 + a) = wordAt (fun i => O.getD i 0) a := fun a ha =>
    Falcon4x.wordAt_congr _ _ _ _ fun j hj => by rw [show 128 + a + j = 128 + (a + j) by omega, MLDSA.KS.Evm2.writeMem_in _ _ _ _ (by omega)]
  rw [w2, show 4224 = 128 + 4096 by rfl, wO 4096 (by omega), show 4256 = 128 + 4128 by rfl, wO 4128 (by omega)] at r4
  have lt : (O.take 4096).length = 4096 := by rw [List.length_take, lO]; decide
  have tk : ∀ i, i < 4096 → (O.take 4096).getD i 0 = O.getD i 0 := fun i hi => by
    rw [List.getD_eq_getElem?_getD, List.getElem?_take_of_lt hi, ← List.getD_eq_getElem?_getD]
  have r5 := run_call E 833 834 rfl g2 (F 2) 128 8192 128 64 [1, wordAt (fun i => O.getD i 0) 4096, 128, wordAt (fun i => O.getD i 0) 4128, sel]
    (writeMem (writeMem (writeMem (writeMem m 6272 P) 128 (cdL E zd 2048)) 128 O) 4224 (cdL E kd 2048)) 4160 O (isEf_code hI ca_833) L (by
    refine Eq.trans (congrArg (E.toEnv.call (F 2)) ?_) c3
    refine Host.rm_of_getD _ _ _ _ (by simp only [List.length_append, lt, lk, lP]) fun i hi => ?_
    by_cases q : i < 4096
    · rw [MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega), MLDSA.KS.Evm2.writeMem_in _ _ _ _ (by omega), gd_l _ _ _ (by omega), tk i q]
    · rw [gd_r _ _ _ (by omega), lt]
      by_cases q2 : i < 6144
      · rw [show 128 + i = 4224 + (i - 4096) by omega, MLDSA.KS.Evm2.writeMem_in _ _ _ _ (by omega), gd_l _ _ _ (by omega)]
      · rw [MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega), MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega), MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega),
          show 128 + i = 6272 + (i - 6144) by omega, MLDSA.KS.Evm2.writeMem_in _ _ _ _ (by omega), gd_r _ _ _ (by omega), lk, show i - 4096 - 2048 = i - 6144 by omega])
  rw [show L.take 64 = L by rw [← lL]; exact List.take_length, lL] at r5
  have wL : ∀ (m : Nat → Nat) a, a + 32 ≤ 64 → wordAt (writeMem m 128 L) (128 + a) = wordAt (fun i => L.getD i 0) a := fun m a ha =>
    Falcon4x.wordAt_congr _ _ _ _ fun j hj => by rw [show 128 + a + j = 128 + (a + j) by omega, MLDSA.KS.Evm2.writeMem_in _ _ _ _ (by omega)]
  have v0 := wL (writeMem (writeMem (writeMem (writeMem m 6272 P) 128 (cdL E zd 2048)) 128 O) 4224 (cdL E kd 2048)) 0 (by omega)
  have v1 := wL (writeMem (writeMem (writeMem (writeMem m 6272 P) 128 (cdL E zd 2048)) 128 O) 4224 (cdL E kd 2048)) 32 (by omega)
  have r6 := s3 hI (f1 := wordAt (fun i => O.getD i 0) 4096) (n1 := wordAt (fun i => O.getD i 0) 4128) (sel := sel) (b := L)
    (m := writeMem (writeMem (writeMem (writeMem (writeMem m 6272 P) 128 (cdL E zd 2048)) 128 O) 4224 (cdL E kd 2048)) 128 L) (by
      rw [← h64]; exact Rec.wordAt_congr _ _ _ fun j hj => by
        rw [MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega), MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega), MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega),
          MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega), MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega)]) (by
      rw [show 128 = 128 + 0 by rfl, v0, show 160 = 128 + 32 by rfl, v1]; exact hb)
  rw [show wordAt _ 128 = _ from v0, show wordAt _ 160 = _ from v1] at r6
  exact run_end (run_trans r1 (run_trans r2 (run_trans r3 (run_trans r4 r5)))) r6
end

end Falcon1024v.V
