/- SPDX-License-Identifier: MIT
   The arithmetic kernel of ZKNOX_falcon512: from its first instruction to its RETURN. -/
import Falcon512.A
import Falcon4x.Key
set_option autoImplicit false

namespace Falcon512
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4
open MLDSA.KS.H4.Sim (Img)

/-- The polynomial h of the key: the one whose residues modulo the X^8 - z are the fields. -/
def hK (cd : Nat → UInt8) : Nat → Int := keyPoly 64 192 zeta512 fun w v => (kC cd (kix w v) : Nat)

theorem img_ok {E : Env3} {F : Nat → Nat} (h : img.Ok F E) (G : Nat → Nat) : img.Ok G E := ⟨h.code, h.jd, fun _ h => by cases h⟩

/-- For a calldata whose hashed point has coefficients up to 61444 = 5 q - 1: the word returned is 1 when the fields are in range and the
    squared norm is at most the bound, else 0. -/
theorem kernel_run {E : Env3} {F : Nat → Nat} (hI : img.Ok F E) (hs : E.cdsize < 2^64) (hz : ∀ x, E.cdsize ≤ x → (E.toEnv.cd x).toNat = 0)
    {mem : Nat → Nat} (hm : ∀ x, mem x < 256) {rds : Nat} (hr : rds < 2^256) (buf : List Nat) (hc : ∀ i, i < 512 → cF E.toEnv.cd i ≤ 61444) :
    ∃ (mem' : Nat → Nat) (T : List Nat), Run E ⟨0, [], mem, rds⟩ buf ⟨24255, 0 :: 32 :: T, mem', rds⟩ buf ∧ (∀ x, mem' x < 256) ∧
      ((Fld E.toEnv.cd ∧ Spec.norm2 512 (fun i => cF E.toEnv.cd i) (hK E.toEnv.cd) (sS E.toEnv.cd) ≤ 34034726) → wordAt mem' 0 = 1) ∧
      (¬ (Fld E.toEnv.cd ∧ Spec.norm2 512 (fun i => cF E.toEnv.cd i) (hK E.toEnv.cd) (sS E.toEnv.cd) ≤ 34034726) → wordAt mem' 0 = 0) := by
  obtain ⟨ρ, mem', r, b, h0, h1⟩ := cert.run (E := E) (ρ0 := ⟨fun _ => 0, fun _ => 96⟩) (T := []) (mem := mem) (buf := buf)
    ⟨fun _ => by show 96 + B20 < _; decide, Nat.le_refl _, fun _ => by show 0 < _; decide, hs, hz⟩ (fun ρ => img_ok hI ρ.n) hr
    (fun ρ => ⟨⟨(fun _ _ h => by cases h), hm, (fun _ h => by cases h)⟩, rfl⟩)
  refine ⟨mem', _, r, b, ?_, ?_⟩
  · rintro ⟨a, c⟩
    exact (h1 a hc _ fun w v hw hv => keyPoly_ok z512 (fun w v => (kC E.toEnv.cd (kix w v) : Nat)) w v hw hv).1 c
  · intro g
    by_cases a : Fld E.toEnv.cd
    · exact (h1 a hc _ fun w v hw hv => keyPoly_ok z512 (fun w v => (kC E.toEnv.cd (kix w v) : Nat)) w v hw hv).2 fun c => g ⟨a, c⟩
    · exact h0 a

end Falcon512
