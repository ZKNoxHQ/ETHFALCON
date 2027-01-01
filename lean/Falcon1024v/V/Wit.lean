/- SPDX-License-Identifier: MIT
   A model in which the hypotheses of the final theorems hold together, for every key, salt, message and s2, and the other half
   of the equivalence: every signature that Falcon-1024 accepts, encoded as the ABI does, is accepted.

   The verifier is the account 100, its kernels the accounts 101, 102 and 103; a call to a kernel answers what a run of its code returns,
   and fails when this run returns nothing. The calldata is that of Falcon1024/Wit.lean: the two contracts have the same interface. -/
import Falcon1024v.V.Final
import Falcon1024.Wit
set_option autoImplicit false

namespace Falcon1024v.V
open Falcon1024 (ArrE Ends ends_unique cF Fields s2W hW cdV callD lp wordsB tF kF)
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim MLDSA.KS.Q

theorem ans_none {E : Env3} (h : ∀ r, Evm4.Halted r → ¬ Ends E r) : Falcon1024.ans E = none := by
  unfold Falcon1024.ans
  rw [dif_neg]
  rintro ⟨B, e⟩
  exact h (.ret B) trivial e

/-- The frame of a call to a kernel: the code N of n bytes. -/
def kE (N n : Nat) (J : List Nat) (me : Nat) (C : List Nat) : Env3 where
  toEnv := { code := natCode N n, jd := fun d => decide (d ∈ J), cd := cdOfL C, gas := 0, call := fun _ _ => none }
  cdsize := C.length
  self := me

abbrev hpF : List Nat → Env3 := kE H.helperN H.helperLen H.sJds 101
abbrev fwF : List Nat → Env3 := kE F.N F.size F.J 102
abbrev ivF : List Nat → Env3 := kE I.N I.size I.J 103

/-- The frame of a call to the verifier. -/
noncomputable def vE (C : List Nat) : Env3 where
  toEnv := { code := mkCode img (fun i => if i = 0 then 101 else if i = 1 then 102 else 103), jd := img.jd, cd := cdOfL C, gas := 0, call := fun a K => if a = 101 then Falcon1024.ans (hpF K) else if a = 102 then Falcon1024.ans (fwF K) else if a = 103 then Falcon1024.ans (ivF K) else none }
  cdsize := C.length
  self := 100
  codehash := fun a => if a = 101 then HASH else 0

theorem call_hp (C K : List Nat) : (vE C).toEnv.call 101 K = Falcon1024.ans (hpF K) := by simp [vE]
theorem call_fw (C K : List Nat) : (vE C).toEnv.call 102 K = Falcon1024.ans (fwF K) := by simp [vE]
theorem call_iv (C K : List Nat) : (vE C).toEnv.call 103 K = Falcon1024.ans (ivF K) := by simp [vE]

theorem world (C : List Nat) : World (vE C) 101 102 103 hpF fwF ivF where
  code := mkCode_ok img _ (by decide +kernel) (fun e _ => by show (if e.2 = 0 then 101 else if e.2 = 1 then 102 else 103) < _; split <;> (try split) <;> decide) _ rfl fun _ h => h
  hash := by show (if 101 = 101 then HASH else 0) = _; rw [if_pos rfl]
  point :=
    { code := fun K => ⟨fun p _ => rfl, fun d hd => decide_eq_true hd⟩
      cd := fun K _ => ⟨by show K.length = _; rw [List.length_map], Falcon1024.cd_map K⟩
      ret := fun K B _ h => (call_hp C K).trans (Falcon1024.ans_eq h) }
  never K _ h := (call_hp C K).trans (ans_none h)
  forward :=
    { code := fun K => ⟨fun p _ => rfl, fun d hd => decide_eq_true hd⟩
      cd := fun K _ => ⟨by show K.length = _; rw [List.length_map], Falcon1024.cd_map K⟩
      ret := fun K B _ h => (call_fw C K).trans (Falcon1024.ans_eq h) }
  inverse :=
    { code := fun K => ⟨fun p _ => rfl, fun d hd => decide_eq_true hd⟩
      cd := fun K _ => ⟨by show K.length = _; rw [List.length_map], Falcon1024.cd_map K⟩
      ret := fun K B _ h => (call_iv C K).trans (Falcon1024.ans_eq h) }

/-! The calldata, read by this contract as it is by ZKNOX_falcon1024. -/

section
variable (g s z k : List Nat) (hg : g.length < 2^31) (hs : s.length = 40) (hz : z.length = 2048) (hk : k.length = 2048)
include hg hs hz hk
theorem frm : Frm (vE (cdV g s z k)) 0x3efeaac1 := have h := Falcon1024.frm g s z k hg hs hz hk; ⟨h.cv, h.lo, h.hi, h.z, h.sel⟩
theorem argM : Arg (vE (cdV g s z k)) 4 128 g.length := have h := Falcon1024.argM g s z k hg hs hz hk; ⟨h.hd, h.len, h.fit⟩
theorem argS : Arg (vE (cdV g s z k)) 36 (160 + lp g.length) 40 := have h := Falcon1024.argS g s z k hg hs hz hk; ⟨h.hd, h.len, h.fit⟩
theorem argZ : ArrE (vE (cdV g s z k)) 68 (256 + lp g.length) 64 := have h := Falcon1024.argZ g s z k hg hs hz hk; ⟨h.hd, h.len, h.fit⟩
theorem argK : ArrE (vE (cdV g s z k)) 100 (2336 + lp g.length) 64 := have h := Falcon1024.argK g s z k hg hs hz hk; ⟨h.hd, h.len, h.fit⟩
end

/-- **The two contracts give the same answer to the same call**: on any calldata of this form, ZKNOX_falcon1024_verity answers true if and
    only if ZKNOX_falcon1024 does. -/
theorem same (g s z k : List Nat) (hg : g.length < 2^31) (hs : s.length = 40) (hz : z.length = 2048) (hk : k.length = 2048) :
    Ends (vE (cdV g s z k)) (.ret (w32 1)) ↔ Ends (Falcon1024.vE (cdV g s z k)) (.ret (w32 1)) :=
  (verify_iff (world _) (frm _ _ _ _ hg hs hz hk) (argM _ _ _ _ hg hs hz hk) (argS _ _ _ _ hg hs hz hk) (argZ _ _ _ _ hg hs hz hk) (argK _ _ _ _ hg hs hz hk)).trans
    (Falcon1024.verify_iff (Falcon1024.world _) (Falcon1024.frm _ _ _ _ hg hs hz hk) (Falcon1024.argM _ _ _ _ hg hs hz hk) (Falcon1024.argS _ _ _ _ hg hs hz hk)
      (Falcon1024.argZ _ _ _ _ hg hs hz hk) (Falcon1024.argK _ _ _ _ hg hs hz hk)).symm

/-- **Every key, salt, message and s2 have a call, in a world as the final theorems ask; and the contract answers true to it if and
    only if Falcon-1024 accepts (salt, s2) for the message under the key h.** -/
theorem complete (h s2 : Nat → Int) (s g : List Nat) (hs : s.length = 40) (hg : g.length < 2^31) (bs : ∀ v ∈ s, v < 256) (bg : ∀ v ∈ g, v < 256)
    (hr : ∀ i, i < 1024 → -6144 ≤ s2 i ∧ s2 i ≤ 6144) :
    World (vE (callD g s s2 h)) 101 102 103 hpF fwF ivF ∧ (Ends (vE (callD g s s2 h)) (.ret (w32 1)) ↔ Spec.Verify 1024 (Spec.xof (s ++ g)) h s2) :=
  ⟨world _, (same g s _ _ hg hs (Falcon1024.wordsB_len _) (Falcon1024.wordsB_len _)).trans (Falcon1024.complete h s2 s g hs hg bs bg hr).2⟩

end Falcon1024v.V
