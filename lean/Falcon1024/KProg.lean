/- SPDX-License-Identifier: MIT
   Pieces of the code of the Keccak helper of ZKNOX_falcon1024.
   After L12f/Prog170.lean of ETHDILITHIUM, which proves f1600_170.hex: the permutation of the two helpers is the same code. -/
import Falcon1024.KImg
import MLDSA.KS.Helper.Prog
set_option autoImplicit false

namespace Falcon1024.K
open MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.Helper

/-- The bytes `bs` stand at `pc` in the code. -/
def codeOK (pc : Nat) : List Nat → Bool
  | [] => true
  | b :: bs => decide (pc < imgLen) && imgByte pc == b && codeOK (pc + 1) bs

/-- A frame whose code is the one of the helper, and the listed jump destinations. -/
structure HCode (E : Env3) (jds : List Nat) : Prop where
  code : ∀ p, p < imgLen → E.toEnv.code p = imgByte p
  jd : ∀ d ∈ jds, E.toEnv.jd d = true

theorem codeOK_at (code : Nat → Nat) (hc : ∀ p, p < imgLen → code p = imgByte p) :
    ∀ (bs : List Nat) (pc : Nat), codeOK pc bs = true → CodeAt code pc bs
  | [], _, _ => fun i hi => absurd hi (by simp)
  | b :: bs, pc, h => by
    simp only [codeOK, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
    obtain ⟨⟨h1, h2⟩, h3⟩ := h
    have ih := codeOK_at code hc bs (pc + 1) h3
    intro i hi
    cases i with
    | zero => simp [hc pc h1, h2]
    | succ i =>
      have := ih i (by simp at hi; omega)
      rw [show pc + (i + 1) = pc + 1 + i by omega, this]; rfl

theorem codeOK_byte (E : Env3) (jds : List Nat) (hE : HCode E jds) (pc b : Nat) (h : codeOK pc [b] = true) :
    E.toEnv.code pc = b := by
  have := codeOK_at _ hE.code [b] pc h 0 (by simp)
  simpa using this

/-! Pieces. -/

def pStep (C : SCtx) (jds : List Nat) (pc : Nat) (s : SState) : Piece → Option (Nat × SState)
  | .seg P =>
    if codeOK pc ((assemble P).map UInt8.toNat) && seg3OK P then
      (sRun C P s).map fun s' => (pc + (assemble P).length, s')
    else none
  | .jdest => if codeOK pc [0x5b] then some (pc + 1, s) else none
  | .jump =>
    match s.stack with
    | d :: st =>
      if codeOK pc [0x56] then
        match d.val? with
        | some x => if x ∈ jds then some (x, ⟨st, s.mem⟩) else none
        | none => none
      else none
    | [] => none
  | .jumpiNo =>
    match s.stack with
    | _ :: c :: st => if codeOK pc [0x57] && c.val? == some 0 then some (pc + 1, ⟨st, s.mem⟩) else none
    | _ => none
  | .mstore8 =>
    match s.stack with
    | a :: v :: st =>
      if codeOK pc [0x53] then
        match a.val?, v.val? with
        | some x, some y => if 8 * x + 8 ≤ wlen s.mem then some (pc + 1, ⟨st, storeB s.mem x (y % 256)⟩) else none
        | _, _ => none
      else none
    | _ => none

def pRun (C : SCtx) (jds : List Nat) : List Piece → Nat → SState → Option (Nat × SState)
  | [], pc, s => some (pc, s)
  | p :: ps, pc, s => (pStep C jds pc s p).bind fun (pc', s') => pRun C jds ps pc' s'

theorem pStep_ok (ρ : Nat → Bool) (E : Env3) (C : SCtx) (jds : List Nat) (hE : HCode E jds) (hC : CtxOK ρ E C)
    (p : Piece) (pc pc' : Nat) (s s' : SState) (st : List Nat) (mem : Nat → Nat) (rds : Nat) (buf : List Nat)
    (hs : StOK ρ st mem s) (h : pStep C jds pc s p = some (pc', s')) :
    ∃ st' mem', StOK ρ st' mem' s' ∧ Run E ⟨pc, st, mem, rds⟩ buf ⟨pc', st', mem', rds⟩ buf := by
  obtain ⟨hst, hmem⟩ := hs
  obtain ⟨S, M⟩ := s
  simp only at hst hmem
  cases p with
  | seg P =>
    simp only [pStep] at h
    split at h
    · next hc =>
      simp only [Bool.and_eq_true] at hc
      obtain ⟨s1, h1, h2⟩ := Option.map_eq_some_iff.1 h
      cases h2
      obtain ⟨st', mem', hs', hr⟩ := sRun_ok ρ E C hC P _ _ st mem ⟨hst, hmem⟩ h1
      refine ⟨st', mem', hs', fun m => ?_⟩
      obtain ⟨m', e⟩ := hr m
      exact ⟨m', P.length, seg4_run E P (seg3OK_sound _ hc.2) pc st mem rds m st' mem' m' buf
        (codeOK_at _ hE.code _ pc hc.1) e⟩
    · cases h
  | jdest =>
    simp only [pStep] at h
    split at h
    · next hc =>
      cases h
      exact ⟨st, mem, ⟨hst, hmem⟩, run_jumpdest E pc _ rfl st mem rds buf (codeOK_byte E jds hE pc _ hc)⟩
    · cases h
  | jump =>
    rcases S with _ | ⟨d, S0⟩
    · simp [pStep] at h
    simp only [pStep] at h
    cases hx : d.val? with
    | none => simp [hx] at h
    | some x =>
      simp only [hx] at h
      by_cases hc : codeOK pc [0x56] = true
      · by_cases hj : x ∈ jds
        · simp only [hc, hj, if_true, Option.some.injEq, Prod.mk.injEq] at h
          obtain ⟨rfl, rfl⟩ := h
          obtain ⟨y, ys, rfl, hyd, hys⟩ := wordsOK_cons ρ st d S0 hst
          rw [val_eq ρ y x d hyd hx]
          exact ⟨ys, mem, ⟨hys, hmem⟩, run_jump E pc x ys mem rds buf (codeOK_byte E jds hE pc _ hc) (hE.jd x hj)⟩
        · simp [hc, hj] at h
      · simp [hc] at h
  | jumpiNo =>
    rcases S with _ | ⟨d, _ | ⟨c, S0⟩⟩
    · simp [pStep] at h
    · simp [pStep] at h
    simp only [pStep] at h
    split at h
    · next hc =>
      cases h
      simp only [Bool.and_eq_true, beq_iff_eq] at hc
      obtain ⟨y, ys, rfl, _, hys⟩ := wordsOK_cons ρ st d _ hst
      obtain ⟨z, zs, rfl, hzc, hzs⟩ := wordsOK_cons ρ ys c S0 hys
      exact ⟨zs, mem, ⟨hzs, hmem⟩, run_jumpi_no E pc _ rfl y z zs mem rds buf (codeOK_byte E jds hE pc _ hc.1)
        (val_eq ρ z 0 c hzc hc.2)⟩
    · cases h
  | mstore8 =>
    rcases S with _ | ⟨a, _ | ⟨v, S0⟩⟩
    · simp [pStep] at h
    · simp [pStep] at h
    simp only [pStep] at h
    split at h
    · next hc =>
      split at h
      · next x y hx hy =>
        split at h
        · next hl =>
          cases h
          obtain ⟨u, us, rfl, hua, hus⟩ := wordsOK_cons ρ st a _ hst
          obtain ⟨w, ws, rfl, hwv, hws⟩ := wordsOK_cons ρ us v S0 hus
          rw [val_eq ρ u x a hua hx, val_eq ρ w y v hwv hy]
          exact ⟨ws, writeMem mem x [y % 256], ⟨hws, storeB_ok ρ mem M hmem x (y % 256) (Nat.mod_lt _ (by decide)) hl⟩,
            run_mstore8 E pc _ rfl x y ws mem rds buf (codeOK_byte E jds hE pc _ hc)⟩
        · cases h
      · cases h
    · cases h

theorem pRun_ok (ρ : Nat → Bool) (E : Env3) (C : SCtx) (jds : List Nat) (hE : HCode E jds) (hC : CtxOK ρ E C) :
    ∀ (ps : List Piece) (pc pc' : Nat) (s s' : SState) (st : List Nat) (mem : Nat → Nat) (rds : Nat) (buf : List Nat),
    StOK ρ st mem s → pRun C jds ps pc s = some (pc', s') →
    ∃ st' mem', StOK ρ st' mem' s' ∧ Run E ⟨pc, st, mem, rds⟩ buf ⟨pc', st', mem', rds⟩ buf
  | [], pc, pc', s, s', st, mem, rds, buf, hs, h => by
    cases h; exact ⟨st, mem, hs, fun m => ⟨m, reach4_refl E _⟩⟩
  | p :: ps, pc, pc', s, s', st, mem, rds, buf, hs, h => by
    obtain ⟨⟨pc1, s1⟩, h1, h2⟩ := Option.bind_eq_some_iff.1 h
    obtain ⟨st1, mem1, hs1, r1⟩ := pStep_ok ρ E C jds hE hC p pc pc1 s s1 st mem rds buf hs h1
    obtain ⟨st2, mem2, hs2, r2⟩ := pRun_ok ρ E C jds hE hC ps pc1 pc' s1 s' st1 mem1 rds buf hs1 h2
    exact ⟨st2, mem2, hs2, run_trans r1 r2⟩

end Falcon1024.K
