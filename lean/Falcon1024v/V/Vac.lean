/- SPDX-License-Identifier: MIT
   A call that ZKNOX_falcon1024_verity accepts and one that it refuses, with no hypothesis left: the calls of Falcon1024/Vac.lean. -/
import Falcon1024v.V.Wit
import Falcon1024.Vac
set_option autoImplicit false
set_option maxRecDepth 8000

namespace Falcon1024v.V
open Falcon1024 (Ends callD cdV sOne wordsB)
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- **ZKNOX_falcon1024_verity accepts a call**: a key, and the closed calldata of a message of 32 bytes. -/
theorem accepts : ∃ h : Nat → Int, World (vE (callD Zero.z32 Zero.z40 sOne h)) 101 102 103 hpF fwF ivF ∧ Ends (vE (callD Zero.z32 Zero.z40 sOne h)) (.ret (w32 1)) := by
  obtain ⟨h, V⟩ := Falcon1024.forge_of (by decide) Falcon1024.drawn1024
  have c := complete h sOne Zero.z40 Zero.z32 rfl (by decide) (by decide) (by decide) fun i _ => by have := Falcon1024.sOne_rng i; omega
  exact ⟨h, c.1, c.2.mpr V⟩

/-- **And it refuses one**: the same call with every field of the key and of s2 at 65535. -/
theorem refuses : ∃ z : List Nat, World (vE (cdV Zero.z32 Zero.z40 z z)) 101 102 103 hpF fwF ivF ∧ Ends (vE (cdV Zero.z32 Zero.z40 z z)) (.ret (w32 0)) := by
  have l := Falcon1024.wordsB_len fun _ => 65535
  have b := Falcon1024.wordsB_lt fun _ => 65535
  have a1 : cdL (vE (cdV Zero.z32 Zero.z40 (wordsB fun _ => 65535) (wordsB fun _ => 65535))) (4 + (160 + Falcon1024.lp Zero.z32.length) + 32) 40 = Zero.z40 :=
    Falcon1024.salt_at _ _ _ _ rfl (by decide)
  have a2 : cdL (vE (cdV Zero.z32 Zero.z40 (wordsB fun _ => 65535) (wordsB fun _ => 65535))) (4 + 128 + 32) Zero.z32.length = Zero.z32 := Falcon1024.msg_at _ _ _ _ (by decide)
  refine ⟨wordsB fun _ => 65535, world _, ?_⟩
  have W := verify_false (world _) (frm Zero.z32 Zero.z40 _ _ (by decide) rfl l l) (argM Zero.z32 Zero.z40 _ _ (by decide) rfl l l) (argS Zero.z32 Zero.z40 _ _ (by decide) rfl l l)
    (argZ Zero.z32 Zero.z40 _ _ (by decide) rfl l l) (argK Zero.z32 Zero.z40 _ _ (by decide) rfl l l)
  rw [a1, a2] at W
  refine W.mpr ?_
  refine ⟨_, ⟨_, Falcon1024.drawn1024, fun _ _ => rfl⟩, .inl fun f => ?_⟩
  have a := f.1 0 (by decide)
  have e := Falcon1024.cF_words (f := fun _ => 65535) (fun _ => by decide) (Falcon1024.s2_at Zero.z32 Zero.z40 _ (wordsB fun _ => 65535) rfl l b) 0 (by decide)
  exact absurd (Nat.le_trans (Nat.le_of_eq e.symm) a) (by decide)

end Falcon1024v.V
