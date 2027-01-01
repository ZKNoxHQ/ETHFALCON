/- SPDX-License-Identifier: MIT
   From the pieces checked by the kernel to one run of the forward kernel and the meaning of what it returns. -/
import Falcon1024v.ChkS
import Falcon1024v.Pcs
import Falcon4x.Arith
import Falcon4x.SpecA
set_option autoImplicit false

namespace Falcon1024v
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4
open MLDSA.KS.H4 (fN fN_eq)
open MLDSA.KS.H4.Sim (pv Img)
open Falcon512 (RelK stepIK)

/-- Cell i of the memory is the word a. -/
def cellC (m : Tr) (i a : Nat) : Bool := match m.get i with
  | some v => veq v (.v a)
  | none => false

theorem cellC_ok {ρ : Va} {s : S} {mem : Nat → Nat} (R : RelK ρ s mem) {i a : Nat} (h : cellC s.m i a = true) : wordAt mem (32 * i) = ρ.n a := by
  unfold cellC at h
  split at h
  · rename_i v hm
    have h := veq_sound h
    subst h
    exact (R.cell i _ hm).1
  · cases h

/-- What the kernel has checked. -/
structure CertF (C : Cf) (I : Img) (stop f : Nat) (s0 : S) (t0 : Tt) (r : List Pk) (st : List V) : Prop where
  ch : ChainK I stop f t0 s0 ⟨0, .l, C.ev, []⟩ r
  n0 : s0.n = 0
  rng : rng 0 (lastK s0 r).n t0 1 0 = true
  st : (leqV (lastK s0 r).st st && Nat.beq (lastK s0 r).pc stop) = true
  out : ((List.range 128).all (fun w => cellC (lastK s0 r).m w (C.os.getD w 0)) && cellC (lastK s0 r).m 128 C.bad && cellC (lastK s0 r).m 129 C.nrm) = true
  evs : C.ev.all (evF t0) = true
  bad : flC t0 0 C.bad = true
  nrm : nsC t0 64 (.v C.nrm) = true
  res : chkF C (lastQ ⟨0, .l, C.ev, []⟩ r).t = true

theorem CertF.run {C : Cf} {I : Img} {stop f : Nat} {s0 : S} {t0 : Tt} {r : List Pk} {st : List V}
    (K : CertF C I stop f s0 t0 r st) {E : Env3} {ρ0 : Va} (hB : Bas E ρ0) (hI : ∀ ρ : Va, I.Ok ρ.n E)
    {T : List Nat} {mem : Nat → Nat} {rds : Nat} {buf : List Nat} (hr : rds < 2^256) (R : ∀ ρ : Va, RelK ρ s0 mem ∧ vals ρ s0.st = []) :
    ∃ (ρ : Va) (mem' : Nat → Nat), Run E ⟨s0.pc, T, mem, rds⟩ buf ⟨stop, vals ρ st ++ T, mem', rds⟩ buf ∧ (∀ x, mem' x < 256) ∧
      (wordAt mem' 4096 = 0 ↔ ∀ i, i < 1024 → fl E.toEnv.cd 0 i ≤ 12288) ∧
      ((∀ i, i < 1024 → fl E.toEnv.cd 0 i ≤ 12288) → wordAt mem' 4128 + rsum (sW E.toEnv.cd) 64 = NHH ∧
        ∀ w, w < 128 → ∀ j, j < 8 → dg (wordAt mem' (32 * w)) j ≤ 12288 ∧
          Mq (dg (wordAt mem' (32 * w)) j) (ss 64 fun k => (C.zs.getD (w / 2) 0 : Int) ^ k * fl E.toEnv.cd 0 (16 * k + 8 * (w % 2) + j))) := by
  obtain ⟨ρ, b1, b2, b3, b4⟩ := chain_ex (E := E) r s0 _ ρ0 K.ch hB
  obtain ⟨R0, v0⟩ := R ρ
  obtain ⟨mem', r1, R1⟩ := chain_run (T := T) (buf := buf) b3 (hI ρ) hr r s0 _ mem K.ch b4 R0
  have hst := K.st
  rw [Bool.and_eq_true] at hst
  have H : OpT E ρ t0 := by
    intro i e he
    have q := rng_ok _ _ _ _ _ K.rng i e he
    exact (chain_tab r s0 _ K.ch b4).2 i e (by rw [K.n0]; omega) (by omega) he
  have hv := b3.v
  have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
  have ho := K.out
  simp only [Bool.and_eq_true] at ho
  obtain ⟨⟨o1, o2⟩, o3⟩ := ho
  have o1 := fun w hw => cellC_ok R1 (List.all_eq_true.mp o1 w (List.mem_range.mpr hw))
  have o2 := cellC_ok R1 o2
  have o3 := cellC_ok R1 o3
  simp only [Nat.reduceMul] at o2 o3
  refine ⟨ρ, mem', ?_, R1.byte, ?_, fun hf => ⟨?_, ?_⟩⟩
  · rw [v0, List.nil_append, ← Nat.eq_of_beq_eq_true hst.2, ← leqV_ok hst.1] at *; exact r1
  · rw [o2]; exact flC_ok H K.bad
  · rw [o3]; exact nsC_ok H hf 64 (.v C.nrm) (Nat.le_refl _) K.nrm
  · have e : ∀ e ∈ C.ev, EhOK (xs := fun k j => fl E.toEnv.cd 0 (16 * k + j)) (xp := fun k j => fl E.toEnv.cd 0 (16 * k + 8 + j)) (ρ := ρ) e := by
      intro e he
      have h := List.all_eq_true.mp K.evs e he
      obtain ⟨i, e⟩ := e
      cases e with
      | s k =>
        have h : (Nat.blt k 64 && swC t0 (2 * k) (.v i)) = true := h
        rw [Bool.and_eq_true, Nat.blt_eq] at h
        intro j hj
        have q := swC_ok H h.2 (fun i hi => Nat.lt_of_le_of_lt (hf i (by omega)) (by decide)) j hj
        rw [show 8 * (2 * k) + j = 16 * k + j by omega] at q
        exact ⟨q, hf _ (by omega)⟩
      | r k =>
        have h : (Nat.blt k 64 && swC t0 (2 * k + 1) (.v i)) = true := h
        rw [Bool.and_eq_true, Nat.blt_eq] at h
        intro j hj
        have q := swC_ok H h.2 (fun i hi => Nat.lt_of_le_of_lt (hf i (by omega)) (by decide)) j hj
        rw [show 8 * (2 * k + 1) + j = 16 * k + 8 + j by omega] at q
        exact ⟨q, hf _ (by omega)⟩
      | k => cases h
      | p k => cases h
      | h k => cases h
    have P := chain_pass tk hv r s0 _ K.ch b4 K.n0.symm ⟨(fun _ _ h => by cases h), e, (fun _ h => by cases h)⟩
    intro w hw j hj
    have h := List.all_eq_true.mp K.res w (List.mem_range.mpr hw)
    rw [o1 w hw]
    unfold oF at h
    split at h
    · rename_i L hL
      simp only [Bool.and_eq_true] at h
      obtain ⟨⟨⟨h1, h2⟩, h3⟩, h4⟩ := h
      have F := fctG_ok P.t (.v (C.os.getD w 0))
      rw [hL] at F
      obtain ⟨p1, p2⟩ := LpOK.can F h4 (hv _) j hj
      refine ⟨p1, p2.trans ?_⟩
      unfold cb
      rw [Nat.eq_of_beq_eq_true h2, leq_ok h3, Nat.add_zero, dot_ss]
      obtain ⟨l1, l2⟩ := pows_ok (C.zs.getD (w / 2) 0) 64 1
      rw [l1]
      refine ss_mq fun k hk => Mq.mul ((l2 k hk).trans (Mq.of_eq (by simp))) (Mq.of_eq ?_)
      rw [bif_beq] at h1
      split at h1
      · rename_i c
        have f : L.f = .s := by cases hf : L.f <;> rw [hf] at h1 <;> first | rfl | cases h1
        rw [f, c]; rfl
      · rename_i c
        have f : L.f = .p := by cases hf : L.f <;> rw [hf] at h1 <;> first | rfl | cases h1
        rw [f, show w % 2 = 1 by omega]; rfl
    · cases h

end Falcon1024v
