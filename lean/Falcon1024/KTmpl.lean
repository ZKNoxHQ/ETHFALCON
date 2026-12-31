/- SPDX-License-Identifier: MIT
   The checks of the rounds on the code of the helper; the templates and the lists of instructions are those of ETHDILITHIUM.
   After L12f/Tmpl170.lean of ETHDILITHIUM, which proves f1600_170.hex: the permutation of the two helpers is the same code. -/
import Falcon1024.KProg
import L12f.Tmpl170
set_option autoImplicit false

namespace Falcon1024.K
open L12f MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.Host MLDSA.KS.Q
open MLDSA.KS.Helper hiding HCode codeOK codeOK_at codeOK_byte pRun pRun_ok pStep pStep_ok roundPieces roundStart

/-- The jump destination used: BODY. -/
def jds : List Nat := [18]

/-! The checks. -/

/-- Run the pieces from `pc` on `s0` and compare with the expected state. -/
def stepCheck170 (C : SCtx) (ps : List Piece) (pc pc' : Nat) (s0 : SState) (es : List Word) (em : List Seg) : Bool :=
  match pRun C jds ps pc s0 with
  | some (q, s) => q == pc' && wordsLe s.stack es && leS 8192 s.mem em
  | none => false

theorem stepCheck170_ok (ρ : Nat → Bool) (E : Env3) (C : SCtx) (hE : HCode E jds) (hC : CtxOK ρ E C)
    (ps : List Piece) (pc pc' : Nat) (s0 : SState) (es : List Word) (em : List Seg)
    (h : stepCheck170 C ps pc pc' s0 es em = true)
    (st : List Nat) (mem : Nat → Nat) (rds : Nat) (buf : List Nat) (hs : StOK ρ st mem s0) :
    ∃ st' mem', StOK ρ st' mem' ⟨es, em⟩ ∧ Run E ⟨pc, st, mem, rds⟩ buf ⟨pc', st', mem', rds⟩ buf := by
  unfold stepCheck170 at h
  split at h
  · next q s hr =>
    simp only [Bool.and_eq_true, beq_iff_eq] at h
    obtain ⟨⟨hq, hw⟩, hm⟩ := h
    subst hq
    obtain ⟨st', mem', ⟨h1, h2⟩, hrun⟩ := pRun_ok ρ E C jds hE hC ps pc q s0 s st mem rds buf hs hr
    exact ⟨st', mem', ⟨wordsLe_ok ρ st' _ _ h1 hw, h2.1, leS_ok ρ _ 8192 _ _ 0 hm h2.2⟩, hrun⟩
  · cases h

def roundOK170 (k : Nat) : Bool :=
  stepCheck170 C0 (roundPieces k) (roundStart k) (roundStart (k + 1)) ⟨stK atomF 0 (rot170 k) ORD, memR⟩
    (stK chiF (RCs.getD k 0) (rot170 (k + 1)) ORD) memR

/-- BODY and round 0: [18, 125), the zero copies (applied as `zeroS`), then [139, 859). -/
def entry170OK : Bool :=
  match pRun C0 jds entryAPieces 18 ⟨[], memClean⟩ with
  | some (q, s) =>
    q == 125 && decide (8 * 504 + 8 * 288 ≤ wlen s.mem) &&
    stepCheck170 C0 entryBPieces 139 859 ⟨s.stack, zeroS (zeroS s.mem 88 192) 504 288⟩
      (stK chiF (RCs.getD 0 0) (rot170 1) ORD) memR
  | none => false

def finish170OK : Bool := stepCheck170 C0 finishPieces 21835 22234 ⟨stK atomF 0 (rot170 24) ORD, memR⟩ [] memClean

end Falcon1024.K
