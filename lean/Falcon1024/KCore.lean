/- SPDX-License-Identifier: MIT
   The 24 rounds on the code of the helper.
   After L12f/Core170.lean of ETHDILITHIUM, which proves f1600_170.hex: the permutation of the two helpers is the same code. -/
import L12f.Core170
import Falcon1024.KRoundsA
import Falcon1024.KRoundsB
import Falcon1024.KRoundsC
import Falcon1024.KRoundsD
import Falcon1024.KPaths
set_option autoImplicit false

namespace Falcon1024.K
open L12f MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.Host MLDSA.KS.Q
open MLDSA.KS.Helper hiding HCode codeOK codeOK_at codeOK_byte pRun pRun_ok pStep pStep_ok roundPieces roundStart

/-! Runs by hand. -/

theorem run_seg170 (E : Env3) (hE : HCode E jds) (pc : Nat) (P : List Op)
    (hc : codeOK pc ((assemble P).map UInt8.toNat) = true ∧ seg3OK P = true)
    (st : List Nat) (mem : Nat → Nat) (rds : Nat) (buf : List Nat) (st' : List Nat) (mem' : Nat → Nat)
    (pc' : Nat) (hpc : pc + (assemble P).length = pc')
    (h : ∀ m, ∃ m', run1 E P (.running ⟨st, mem⟩, m) = (.running ⟨st', mem'⟩, m')) :
    Run E ⟨pc, st, mem, rds⟩ buf ⟨pc', st', mem', rds⟩ buf := by
  intro m
  obtain ⟨m', e⟩ := h m
  subst hpc
  exact ⟨m', P.length, seg4_run E P (seg3OK_sound _ hc.2) pc st mem rds m st' mem' m' buf
    (codeOK_at _ hE.code _ pc hc.1) e⟩

/-- The two CALLDATACOPYs of zeros of the entry. -/
def zc : List Op := [.push 1 192, .other 54, .push 1 88, .other 55, .push 2 288, .other 54, .push 2 504, .other 55]

theorem kzc : codeOK 125 ((assemble zc).map UInt8.toNat) = true ∧ seg3OK zc = true ∧ (assemble zc).length = 14 := by
  decide +kernel

section
attribute [local irreducible] wadd wsub wand wmod wordAt cdword writeMem mstore

set_option maxRecDepth 100000 in
theorem rzc (E : Env3) (st : List Nat) (mem : Nat → Nat) (m : Nat) : ∃ m',
    run1 E zc (.running ⟨st, mem⟩, m) =
      (.running ⟨st, writeMem (writeMem mem 88 (cdBytes E E.cdsize 192)) 504 (cdBytes E E.cdsize 288)⟩, m') :=
  ⟨_, rfl⟩
end

/-! The entry: BODY and round 0. -/

theorem entry_run170 (ρ : Nat → Bool) (E : Env3) (hE : HCode E jds) (hz : ∀ i, E.cdsize ≤ i → E.toEnv.cd i = 0)
    (mem : Nat → Nat) (rds : Nat) (buf : List Nat) (hs : StOK ρ [] mem ⟨[], memClean⟩) :
    ∃ st' mem', StOK ρ st' mem' ⟨stK chiF (RCs.getD 0 0) (rot170 1) ORD, memR⟩ ∧
      Run E ⟨18, [], mem, rds⟩ buf ⟨859, st', mem', rds⟩ buf := by
  have h := entry170_ok
  unfold entry170OK at h
  split at h
  · next q s hr =>
    simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at h
    obtain ⟨⟨hq, hl⟩, hB⟩ := h
    subst hq
    have hC : CtxOK ρ E C0 := C0_ok ρ E
    obtain ⟨st1, mem1, ⟨hw1, hm1⟩, r1⟩ := pRun_ok ρ E C0 jds hE hC _ 18 125 _ s [] mem rds buf hs hr
    have hl1 : 8 * 88 + 8 * 192 ≤ wlen s.mem := by omega
    have z1 := zeroS_ok ρ mem1 s.mem hm1 88 192 hl1
    have z2 := zeroS_ok ρ _ _ z1 504 288 (by rw [wlen_zeroS _ _ _ hl1]; exact hl)
    have r2 : Run E ⟨125, st1, mem1, rds⟩ buf
        ⟨139, st1, writeMem (writeMem mem1 88 (List.replicate 192 0)) 504 (List.replicate 288 0), rds⟩ buf := by
      have := run_seg170 E hE 125 zc ⟨kzc.1, kzc.2.1⟩ st1 mem1 rds buf st1 _ 139 (by rw [kzc.2.2]) (rzc E st1 mem1)
      rw [cdBytes_zero E hz, cdBytes_zero E hz] at this
      exact this
    obtain ⟨st3, mem3, h3, r3⟩ := stepCheck170_ok ρ E C0 hE hC _ _ _ _ _ _ hB st1 _ rds buf ⟨hw1, z2⟩
    exact ⟨st3, mem3, h3, run_trans r1 (run_trans r2 r3)⟩
  · cases h

/-! The rounds. -/

theorem roundOK170_all (k : Nat) (h1 : 1 ≤ k) (hk : k ≤ 23) : roundOK170 k = true := by
  match k, h1, hk with
  | 1, _, _ => exact round170_1_ok | 2, _, _ => exact round170_2_ok | 3, _, _ => exact round170_3_ok
  | 4, _, _ => exact round170_4_ok | 5, _, _ => exact round170_5_ok | 6, _, _ => exact round170_6_ok
  | 7, _, _ => exact round170_7_ok | 8, _, _ => exact round170_8_ok | 9, _, _ => exact round170_9_ok
  | 10, _, _ => exact round170_10_ok | 11, _, _ => exact round170_11_ok | 12, _, _ => exact round170_12_ok
  | 13, _, _ => exact round170_13_ok | 14, _, _ => exact round170_14_ok | 15, _, _ => exact round170_15_ok
  | 16, _, _ => exact round170_16_ok | 17, _, _ => exact round170_17_ok | 18, _, _ => exact round170_18_ok
  | 19, _, _ => exact round170_19_ok | 20, _, _ => exact round170_20_ok | 21, _, _ => exact round170_21_ok
  | 22, _, _ => exact round170_22_ok | 23, _, _ => exact round170_23_ok
  | _ + 24, _, h => exact absurd h (by omega)

theorem rot170_lt (k : Nat) : rot170 k < 64 := Nat.mod_lt _ (by decide)

theorem round_run170 (k : Nat) (h1 : 1 ≤ k) (hk : k ≤ 23) (ρ : Nat → Bool) (E : Env3) (hE : HCode E jds)
    (st : List Nat) (mem : Nat → Nat) (rds : Nat) (buf : List Nat)
    (hs : StOK ρ st mem ⟨stK atomF 0 (rot170 k) ORD, memR⟩) :
    ∃ st' mem', StOK ρ st' mem' ⟨stK chiF (RCs.getD k 0) (rot170 (k + 1)) ORD, memR⟩ ∧
      Run E ⟨roundStart k, st, mem, rds⟩ buf ⟨roundStart (k + 1), st', mem', rds⟩ buf :=
  stepCheck170_ok ρ E C0 hE (C0_ok ρ E) _ _ _ _ _ _ (roundOK170_all k h1 hk) st mem rds buf hs

/-- After the entry and rounds 1 to j. -/
theorem rounds_upto170 (a0 : Array UInt64) (G : Nat → Nat) (E : Env3) (hE : HCode E jds)
    (hz : ∀ i, E.cdsize ≤ i → E.toEnv.cd i = 0) (rds : Nat) (buf : List Nat) (mem : Nat → Nat)
    (hs : StOK (ρA (extL a0 G)) [] mem ⟨[], memClean⟩) :
    ∀ j, j ≤ 23 → ∃ st' mem', StOK (ρA (extL (aK a0 (j + 1)) G)) st' mem' ⟨stK atomF 0 (rot170 (j + 1)) ORD, memR⟩ ∧
      Run E ⟨18, [], mem, rds⟩ buf ⟨roundStart (j + 1), st', mem', rds⟩ buf := by
  intro j
  induction j with
  | zero =>
    intro _
    obtain ⟨st1, mem1, h1, r1⟩ := entry_run170 _ E hE hz mem rds buf hs
    have h2 := state_trans170 a0 G (kRC.toList.getD 0 0) (rot170 1) (rot170_lt 1) st1 mem1
      (by rw [rc_eq 0 (by decide)]; exact h1)
    refine ⟨st1, mem1, ?_, r1⟩
    rw [aK_succ a0 0 (by decide)]
    exact h2
  | succ j ih =>
    intro hj
    obtain ⟨st1, mem1, h1, r1⟩ := ih (by omega)
    obtain ⟨st2, mem2, h2, r2⟩ := round_run170 (j + 1) (by omega) hj _ E hE st1 mem1 rds buf h1
    have h3 := state_trans170 (aK a0 (j + 1)) G (kRC.toList.getD (j + 1) 0) (rot170 (j + 1 + 1)) (rot170_lt _)
      st2 mem2 (by rw [rc_eq (j + 1) (by omega)]; exact h2)
    refine ⟨st2, mem2, ?_, run_trans r1 r2⟩
    rw [aK_succ a0 (j + 1) (by omega)]
    exact h3

/-- **The core of the generic helper**: from BODY with the lanes `a0` as clean memory words to the exit dispatch
    with the lanes of `kRC.foldl kRound a0`; lanes 25 to 63 of the valuation (`G`) are kept. -/
theorem core170 (a0 : Array UInt64) (G : Nat → Nat) (E : Env3) (hE : HCode E jds)
    (hz : ∀ i, E.cdsize ≤ i → E.toEnv.cd i = 0) (rds : Nat) (buf : List Nat) (mem : Nat → Nat)
    (hm : MemOK (ρA (extL a0 G)) mem memClean) :
    ∃ mem', MemOK (ρA (extL (kRC.foldl kRound a0) G)) mem' memClean ∧
      Run E ⟨18, [], mem, rds⟩ buf ⟨22234, [], mem', rds⟩ buf := by
  obtain ⟨st1, mem1, h1, r1⟩ := rounds_upto170 a0 G E hE hz rds buf mem ⟨trivial, hm⟩ 23 (by decide)
  obtain ⟨st2, mem2, h2, r2⟩ := stepCheck170_ok _ E C0 hE (C0_ok _ E) _ _ _ _ _ _ finish170_ok st1 mem1 rds buf h1
  rw [aK_24] at h2
  obtain ⟨hw, hm2⟩ := h2
  match st2, hw with
  | [], _ => exact ⟨mem2, hm2, run_trans r1 r2⟩

end Falcon1024.K
