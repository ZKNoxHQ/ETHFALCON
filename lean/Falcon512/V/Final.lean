/- SPDX-License-Identifier: MIT
   The final theorems: what a call of ZKNOX_falcon512 answers, against Falcon-512. Nothing is assumed on Keccak: the two kernels run their bytecode. -/
import Falcon512.V.Link
set_option autoImplicit false

namespace Falcon512.V
open Falcon1024 (Ends ends_unique w32_inj)
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- The outcomes of a call, for the salt and the message msg, the signature at sd and the key at kd; ok is the word of a success. -/
structure Out (E : Env3) (ok sd kd : Nat) (msg : List Nat) : Prop where
  point : ∀ c, Spec.HashToPoint (Spec.xof (cdL E sd 40 ++ msg)) 512 c →
    (Fields E.toEnv.cd sd kd ∧ Spec.norm2 512 c (wireH 64 192 zeta512 E.toEnv.cd kd) (Falcon4x.s2 E.toEnv.cd sd) ≤ Spec.bound 512 → Ends E (.ret (w32 ok))) ∧
    (¬ (Fields E.toEnv.cd sd kd ∧ Spec.norm2 512 c (wireH 64 192 zeta512 E.toEnv.cd kd) (Falcon4x.s2 E.toEnv.cd sd) ≤ Spec.bound 512) → Ends E (.ret (w32 FAILW)))
  none : (¬ ∃ c, Spec.HashToPoint (Spec.xof (cdL E sd 40 ++ msg)) 512 c) → ∃ d, Ends E (.rev d)

section
variable {E : Env3} {ok sd kd : Nat} {msg : List Nat} (O : Out E ok sd kd msg) (hok : ok < 2^256) (hne : ok ≠ FAILW)
include O hok hne

theorem out_iff : Ends E (.ret (w32 ok)) ↔
    Fields E.toEnv.cd sd kd ∧ Spec.Verify 512 (Spec.xof (cdL E sd 40 ++ msg)) (wireH 64 192 zeta512 E.toEnv.cd kd) (Falcon4x.s2 E.toEnv.cd sd) := by
  constructor
  · intro e
    by_cases q : ∃ c, Spec.HashToPoint (Spec.xof (cdL E sd 40 ++ msg)) 512 c
    · obtain ⟨c, hc⟩ := q
      by_cases t : Fields E.toEnv.cd sd kd ∧ Spec.norm2 512 c (wireH 64 192 zeta512 E.toEnv.cd kd) (Falcon4x.s2 E.toEnv.cd sd) ≤ Spec.bound 512
      · exact ⟨t.1, c, hc, t.2⟩
      · exact absurd (w32_inj hok (by decide) (Res.ret.inj (ends_unique e ((O.point c hc).2 t) trivial trivial))) hne
    · obtain ⟨d, h⟩ := O.none q
      cases ends_unique e h trivial trivial
  · rintro ⟨f, c, hc, t⟩
    exact (O.point c hc).1 ⟨f, t⟩

theorem out_fail : Ends E (.ret (w32 FAILW)) ↔
    ∃ c, Spec.HashToPoint (Spec.xof (cdL E sd 40 ++ msg)) 512 c ∧
      (¬ Fields E.toEnv.cd sd kd ∨ Spec.bound 512 < Spec.norm2 512 c (wireH 64 192 zeta512 E.toEnv.cd kd) (Falcon4x.s2 E.toEnv.cd sd)) := by
  constructor
  · intro e
    by_cases q : ∃ c, Spec.HashToPoint (Spec.xof (cdL E sd 40 ++ msg)) 512 c
    · obtain ⟨c, hc⟩ := q
      refine ⟨c, hc, ?_⟩
      by_cases f : Fields E.toEnv.cd sd kd
      · refine .inr (Int.not_le.mp fun t => ?_)
        exact absurd (w32_inj hok (by decide) (Res.ret.inj (ends_unique ((O.point c hc).1 ⟨f, t⟩) e trivial trivial))) hne
      · exact .inl f
    · obtain ⟨d, h⟩ := O.none q
      cases ends_unique e h trivial trivial
  · rintro ⟨c, hc, t⟩
    exact (O.point c hc).2 fun ⟨f, n⟩ => t.elim (· f) (Int.not_le.mpr · n)

/-- It reverts exactly when SHAKE256 never gives 512 candidates below 5 q. -/
theorem out_rev : (∃ d, Ends E (.rev d)) ↔ ¬ ∃ c, Spec.HashToPoint (Spec.xof (cdL E sd 40 ++ msg)) 512 c := by
  constructor
  · rintro ⟨d, e⟩ ⟨c, hc⟩
    by_cases t : Fields E.toEnv.cd sd kd ∧ Spec.norm2 512 c (wireH 64 192 zeta512 E.toEnv.cd kd) (Falcon4x.s2 E.toEnv.cd sd) ≤ Spec.bound 512
    · cases ends_unique e ((O.point c hc).1 t) trivial trivial
    · cases ends_unique e ((O.point c hc).2 t) trivial trivial
  · exact O.none
end

theorem in_lt (E : Env3) (sd o l : Nat) : ∀ v ∈ cdL E sd 40 ++ cdL E o l, v < 256 := app_lt (cdL_lt E _ _) (cdL_lt E _ _)

section
variable {E : Env3} {a b kp sp : Nat} {hp kn : List Nat → Env3} (X : World E a b hp kn) (H : Frm E 0x24ad318) (A : Arg E 4 kp 896) (D : Arg E 68 sp 808)
include X H A D

theorem digest : Out E (0x24ad318 * 2^224) (4 + sp + 32) (4 + kp + 32) (cdL E 36 32) := by
  have hhi := H.hi
  have fd := D.fit
  have lI : (cdL E (4 + sp + 32) 40 ++ cdL E 36 32).length = 72 := by rw [List.length_append, cdL_len, cdL_len]
  obtain ⟨g, m, R, io⟩ := ent1 X.code H A D
  constructor
  · intro c hc
    obtain ⟨B, cB, pB⟩ := point_some X (in_lt E _ _ _) (by rw [lI]; decide) (by rw [lI]; decide) hc
    obtain ⟨g', m', R2, io2⟩ := a_mid X.code (g := g) (kd := 4 + kp + 32) (sd := 4 + sp + 32) (sel := 0x24ad318) (r := 0) (b := []) io lI (by omega) cB pB.1 pB.2.1
    obtain ⟨x, hx, cx, ex⟩ := kernel_ans X pB (4 + kp + 32) (4 + sp + 32)
    have R3 := a_end X.code (g := g') (sel := 0x24ad318) (r := 1024) (b := B) io2 (by simp only [List.length_append, cdL_len, pB.1]) cx hx
    have R4 := run_end R (run_end R2 R3)
    exact ⟨fun t => by rw [if_pos (ex.mpr t)] at R4; exact R4, fun t => by rw [if_neg fun q => t (ex.mp q)] at R4; exact R4⟩
  · intro hn
    have cn := point_none X (in_lt E _ _ _) (by rw [lI]; decide) (by rw [lI]; decide) hn
    obtain ⟨d, R2⟩ := a_none X.code (g := g) (sz := 72) (kd := 4 + kp + 32) (sd := 4 + sp + 32) (sel := 0x24ad318) (m := m) (r := 0) (b := []) (by rw [← lI, io.io]; exact cn)
    exact ⟨d, run_end R R2⟩

/-- **verify(bytes key, bytes32 digest, bytes signature) answers its success word if and only if the fields of the signature and of the key
    are in range and Falcon-512 accepts the signature of the 32 bytes under the key**, with no hypothesis on Keccak or on the number of draws. -/
theorem digest_iff : Ends E (.ret (w32 (0x24ad318 * 2^224))) ↔
    Fields E.toEnv.cd (4 + sp + 32) (4 + kp + 32) ∧
    Spec.Verify 512 (Spec.xof (cdL E (4 + sp + 32) 40 ++ cdL E 36 32)) (wireH 64 192 zeta512 E.toEnv.cd (4 + kp + 32)) (Falcon4x.s2 E.toEnv.cd (4 + sp + 32)) :=
  out_iff (digest X H A D) (by decide) (by decide)

/-- It answers FAIL if and only if the point exists, and a field is out of range or the norm is above the bound. -/
theorem digest_fail : Ends E (.ret (w32 FAILW)) ↔
    ∃ c, Spec.HashToPoint (Spec.xof (cdL E (4 + sp + 32) 40 ++ cdL E 36 32)) 512 c ∧ (¬ Fields E.toEnv.cd (4 + sp + 32) (4 + kp + 32) ∨
      Spec.bound 512 < Spec.norm2 512 c (wireH 64 192 zeta512 E.toEnv.cd (4 + kp + 32)) (Falcon4x.s2 E.toEnv.cd (4 + sp + 32))) :=
  out_fail (digest X H A D) (by decide) (by decide)

/-- It reverts if and only if no point exists: SHAKE256 never gives 512 candidates below 5 q. -/
theorem digest_rev : (∃ d, Ends E (.rev d)) ↔ ¬ ∃ c, Spec.HashToPoint (Spec.xof (cdL E (4 + sp + 32) 40 ++ cdL E 36 32)) 512 c :=
  out_rev (digest X H A D) (by decide) (by decide)
end

section
variable {E : Env3} {a b kp mp ml sp : Nat} {hp kn : List Nat → Env3} (X : World E a b hp kn) (H : Frm E 0xde8f50a1) (A : Arg E 4 kp 896) (M : Arg E 36 mp ml) (D : Arg E 68 sp 808)
  (hml : 40 + ml < 2^32)
include X H A M D hml

theorem bytes : Out E (0xde8f50a1 * 2^224) (4 + sp + 32) (4 + kp + 32) (cdL E (4 + mp + 32) ml) := by
  have hhi := H.hi
  have fd := D.fit
  have fm := M.fit
  have lI : (cdL E (4 + sp + 32) 40 ++ cdL E (4 + mp + 32) ml).length = 40 + ml := by rw [List.length_append, cdL_len, cdL_len]
  have l1 : 40 ≤ (cdL E (4 + sp + 32) 40 ++ cdL E (4 + mp + 32) ml).length := by rw [lI]; omega
  have l2 : (cdL E (4 + sp + 32) 40 ++ cdL E (4 + mp + 32) ml).length < 2^32 := by rw [lI]; omega
  obtain ⟨g, m, R, io⟩ := ent2 X.code H A M D
  constructor
  · intro c hc
    obtain ⟨B, cB, pB⟩ := point_some X (in_lt E _ _ _) l1 l2 hc
    obtain ⟨g', m', R2, io2⟩ := b_mid X.code (g := g) (kd := 4 + kp + 32) (sd := 4 + sp + 32) (r := 0) (b := []) (sel := 0) io lI (by omega) cB pB.1 pB.2.1
    obtain ⟨x, hx, cx, ex⟩ := kernel_ans X pB (4 + kp + 32) (4 + sp + 32)
    have R3 := b_end X.code (g := g') (r := 1024) (b := B) (sel := 0) io2 (by simp only [List.length_append, cdL_len, pB.1]) cx hx H
    have R4 := run_end R (run_end R2 R3)
    exact ⟨fun t => by rw [if_pos (ex.mpr t)] at R4; exact R4, fun t => by rw [if_neg fun q => t (ex.mp q)] at R4; exact R4⟩
  · intro hn
    have cn := point_none X (in_lt E _ _ _) l1 l2 hn
    obtain ⟨d, R2⟩ := b_none X.code (g := g) (sz := 40 + ml) (kd := 4 + kp + 32) (sd := 4 + sp + 32) (sel := 0) (m := m) (r := 0) (b := []) (by rw [← lI, io.io]; exact cn)
    exact ⟨d, run_end R R2⟩

/-- **The same for verify(bytes key, bytes message, bytes signature), for a message of any length** (the calldata is under 2^32 bytes); the success word is the selector. -/
theorem bytes_iff : Ends E (.ret (w32 (0xde8f50a1 * 2^224))) ↔
    Fields E.toEnv.cd (4 + sp + 32) (4 + kp + 32) ∧
    Spec.Verify 512 (Spec.xof (cdL E (4 + sp + 32) 40 ++ cdL E (4 + mp + 32) ml)) (wireH 64 192 zeta512 E.toEnv.cd (4 + kp + 32)) (Falcon4x.s2 E.toEnv.cd (4 + sp + 32)) :=
  out_iff (bytes X H A M D hml) (by decide) (by decide)

theorem bytes_fail : Ends E (.ret (w32 FAILW)) ↔
    ∃ c, Spec.HashToPoint (Spec.xof (cdL E (4 + sp + 32) 40 ++ cdL E (4 + mp + 32) ml)) 512 c ∧ (¬ Fields E.toEnv.cd (4 + sp + 32) (4 + kp + 32) ∨
      Spec.bound 512 < Spec.norm2 512 c (wireH 64 192 zeta512 E.toEnv.cd (4 + kp + 32)) (Falcon4x.s2 E.toEnv.cd (4 + sp + 32))) :=
  out_fail (bytes X H A M D hml) (by decide) (by decide)

theorem bytes_rev : (∃ d, Ends E (.rev d)) ↔ ¬ ∃ c, Spec.HashToPoint (Spec.xof (cdL E (4 + sp + 32) 40 ++ cdL E (4 + mp + 32) ml)) 512 c :=
  out_rev (bytes X H A M D hml) (by decide) (by decide)
end

/-- Another length of the key or of the signature: FAIL, in both entries. The kernels are not called. -/
theorem digest_len {E : Env3} {F : Nat → Nat} {kp sp kl sl : Nat} (I : img.Ok F E) (H : Frm E 0x24ad318) (A : Arg E 4 kp kl) (D : Arg E 68 sp sl)
    (h : ¬ (kl = 896 ∧ sl = 808)) : Ends E (.ret (w32 FAILW)) := len1 I H A D h

theorem bytes_len {E : Env3} {F : Nat → Nat} {kp mp sp kl ml sl : Nat} (I : img.Ok F E) (H : Frm E 0xde8f50a1) (A : Arg E 4 kp kl) (M : Arg E 36 mp ml) (D : Arg E 68 sp sl)
    (h : ¬ (kl = 896 ∧ sl = 808)) : Ends E (.ret (w32 FAILW)) := len2 I H A M D h

end Falcon512.V
