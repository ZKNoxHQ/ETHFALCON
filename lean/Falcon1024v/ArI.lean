/- SPDX-License-Identifier: MIT
   From the pieces checked by the kernel to one run of the inverse kernel and the meaning of what it returns. -/
import Falcon1024v.ArF
import Falcon1024v.PrdS
import Falcon1024v.Sums
set_option autoImplicit false

namespace Falcon1024v
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4
open MLDSA.KS.H4 (fN fN_eq)
open MLDSA.KS.H4.Sim (pv Img)
open Falcon512 (RelK stepIK)

/-- What the kernel has checked. -/
structure CertI (C : Ci) (I : Img) (stop f : Nat) (s0 : S) (t0 : Tt) (r : List Pk) (st : List V) : Prop where
  ch : ChainK I stop f t0 s0 ⟨0, .l, C.ev, []⟩ r
  n0 : s0.n = 0
  rng : rng 0 (lastK s0 r).n t0 1 0 = true
  st : (leqV (lastK s0 r).st st && Nat.beq (lastK s0 r).pc stop) = true
  out : (cellC (lastK s0 r).m 128 C.bad && cellC (lastK s0 r).m 129 C.nrm) = true
  evs : C.ev.all (evI t0 C.ks C.ps) = true
  bad : flC t0 4096 C.bad = true
  nrm : chkN C t0 = true
  prd : chkP C (lastQ ⟨0, .l, C.ev, []⟩ r).t t0 (lastQ ⟨0, .l, C.ev, []⟩ r).po = true
  pow : chkE C = true
  res : chkD C (lastQ ⟨0, .l, C.ev, []⟩ r).t = true
  zs : C.zs.length = 128

theorem CertI.run {C : Ci} {I : Img} {stop f : Nat} {s0 : S} {t0 : Tt} {r : List Pk} {st : List V}
    (K : CertI C I stop f s0 t0 r st) {E : Env3} {ρ0 : Va} (hB : Bas E ρ0) (hI : ∀ ρ : Va, I.Ok ρ.n E)
    {T : List Nat} {mem : Nat → Nat} {rds : Nat} {buf : List Nat} (hr : rds < 2^256) (R : ∀ ρ : Va, RelK ρ s0 mem ∧ vals ρ s0.st = []) :
    ∃ (ρ : Va) (mem' : Nat → Nat), Run E ⟨s0.pc, T, mem, rds⟩ buf ⟨stop, vals ρ st ++ T, mem', rds⟩ buf ∧ (∀ x, mem' x < 256) ∧
      (wordAt mem' 4096 = 0 ↔ ∀ i, i < 1024 → fl E.toEnv.cd 4096 i ≤ 12288) ∧
      ((∀ i, i < 1024 → fl E.toEnv.cd 4096 i ≤ 12288) → (∀ w, w < 128 → ∀ j, j < 8 → al E.toEnv.cd w j ≤ 12288) → ∀ s h : Nat → Int,
        (∀ w, w < 128 → ∀ j, j < 8 → Mq (al E.toEnv.cd (2 * (w / 2)) j + C.zs.getD w 0 * al E.toEnv.cd (2 * (w / 2) + 1) j)
          (ss 128 fun k => (C.zs.getD w 0 : Int) ^ k * s (8 * k + j))) →
        (∀ w, w < 128 → ∀ v, v < 8 → Mq (fl E.toEnv.cd 4096 (kix (sg w) v)) (ss 128 fun l => (C.zs.getD w 0 : Int) ^ l * h (8 * l + v))) →
        (wordAt mem' 4128 : Int) = ss 1024 fun i => Spec.s1 1024 (fun i => hp E.toEnv.cd i) h s i * Spec.s1 1024 (fun i => hp E.toEnv.cd i) h s i) := by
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
  obtain ⟨o2, o3⟩ := ho
  have o2 := cellC_ok R1 o2
  have o3 := cellC_ok R1 o3
  simp only [Nat.reduceMul] at o2 o3
  refine ⟨ρ, mem', ?_, R1.byte, ?_, fun hk ha s h hA hK => ?_⟩
  · rw [v0, List.nil_append, ← Nat.eq_of_beq_eq_true hst.2, ← leqV_ok hst.1] at *; exact r1
  · rw [o2]; exact flC_ok H K.bad
  · have e := evI_ok H C (key_lanes H C K.prd hk) ha K.evs
    have P := chain_pass tk hv r s0 _ K.ch b4 K.n0.symm ⟨(fun _ _ h => by cases h), e, (fun _ h => by cases h)⟩
    have o := res_ok H C hv P K.prd K.res K.pow K.zs hA hK
    have n := K.nrm
    unfold chkN at n
    split at n
    · rename_i v hm
      have e1 : ρ.n C.nrm = wsub NHH (v.val ρ) := byC_ok tk hm
      have e2 := nrC_ok H hv (fun w hw j hj => (o w hw j hj).1) 64 v (Nat.le_refl _) n
      have b := Falcon512.rsum_le (fun w => Falcon512.qs 12288 (ρ.n (C.os.getD w 0)) + Falcon512.qs 12288 (ρ.n (C.os.getD (w + 64) 0))) (16 * 37748736) 64 fun w hw => by
        have q : ∀ w, w < 128 → Falcon512.qs 12288 (ρ.n (C.os.getD w 0)) ≤ 8 * 37748736 := fun w hw => by
          unfold Falcon512.qs
          refine Falcon512.rsum_le _ 37748736 8 fun j hj => ?_
          have l := (o w hw j hj).1
          have t := tq_le (dg (ρ.n (C.os.getD w 0)) j + 6145)
          unfold tq at t
          rw [show (dg (ρ.n (C.os.getD w 0)) j + 6145 + 6144) % 12289 = dg (ρ.n (C.os.getD w 0)) j by omega] at t
          exact t
        have := q w (by omega); have := q (w + 64) (by omega); omega
      refine nrm1 (os := fun w => ρ.n (C.os.getD w 0)) (x := fun i => hp E.toEnv.cd i - negc 1024 s h i) ?_ o
      rw [o3, e1, e2]
      generalize rsum (fun w => Falcon512.qs 12288 (ρ.n (C.os.getD w 0)) + Falcon512.qs 12288 (ρ.n (C.os.getD (w + 64) 0))) 64 = S at *
      have nh : NHH = 1024 * 37748736 := by unfold NHH; rfl
      have w : wsub NHH S = (NHH + (2^256 - S % 2^256)) % 2^256 := rfl
      rw [w, nh]; omega
    · cases n

end Falcon1024v
