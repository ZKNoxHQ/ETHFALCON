/- SPDX-License-Identifier: MIT
   The final theorems: what a call to `verify(bytes h, bytes salt, uint256[] s2, uint256[] ntth)` of the deployed bytecode of
   ZKNOX_falcon1024_verity answers, against Falcon-1024. Nothing is assumed on Keccak nor on the arithmetic: the three kernels run their bytecode. -/
import Falcon1024v.V.Link
set_option autoImplicit false

namespace Falcon1024v.V
open Falcon1024 (ArrE Ends ends_unique w32_inj cF Fields s2W hW)
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- The hashed string is shorter than 2^32 bytes, as is the calldata: the head of the message and its length cannot overlap by more than their zeros. -/
theorem msg_len {E : Env3} {sel : Nat} (H : Frm E sel) {hp hl : Nat} (A : Arg E 4 hp hl) : 40 + hl < 2^32 := by
  have hi := H.hi
  have fh := A.fit
  by_cases c : 4 ≤ hp
  · omega
  have bm : ∀ x, (fun a => (E.toEnv.cd a).toNat) x < 256 := fun _ => UInt8.toNat_lt _
  have by' : ∀ j, j < 32 → (E.toEnv.cd (4 + j)).toNat = hp / 256 ^ (31 - j) % 256 := fun j hj => by
    have h := MLDSA.KS.Q.wordN_byte (fun a => (E.toEnv.cd a).toNat) 4 bm 32 j hj
    have e : wordN 32 (fun a => (E.toEnv.cd a).toNat) 4 = hp := A.hd
    rw [e] at h
    exact h.symm
  have bz : ∀ j, j < 31 → (E.toEnv.cd (4 + j)).toNat = 0 := fun j hj => by
    rw [by' j (by omega), Nat.div_eq_of_lt]
    have : 256 ^ 1 ≤ 256 ^ (31 - j) := Nat.pow_le_pow_right (by decide) (by omega)
    omega
  have e : wordN (28 + (1 + 3)) (fun a => (E.toEnv.cd a).toNat) (4 + hp) = hl := A.len
  rw [wordN_add, wordN_add] at e
  have z : wordN 28 (fun a => (E.toEnv.cd a).toNat) (4 + hp) = 0 := by
    rw [wordN_shift 28 _ (fun _ => 0) _ 0 fun j hj => by show (E.toEnv.cd _).toNat = 0; rw [Nat.add_assoc]; exact bz _ (by omega)]
    decide
  have l := wordN_lt 3 (fun a => (E.toEnv.cd a).toNat) (4 + hp + 28 + 1) fun _ _ => UInt8.toNat_lt _
  have o : wordN 1 (fun a => (E.toEnv.cd a).toNat) (4 + hp + 28) ≤ 3 := by
    have : wordN 1 (fun a => (E.toEnv.cd a).toNat) (4 + hp + 28) = (E.toEnv.cd (4 + hp + 28)).toNat := by simp [wordN]
    rw [this, show 4 + hp + 28 = 4 + (hp + 28) by omega]
    by_cases q : hp + 28 < 31
    · rw [bz _ q]; decide
    · rw [by' _ (by omega), show 31 - (hp + 28) = 0 by omega]; omega
  rw [z] at e
  omega

section
variable {E : Env3} {a b c : Nat} {hp' fw iv : List Nat → Env3} {hp hl tp zp kp : Nat}
  (X : World E a b c hp' fw iv) (H : Frm E 0x3efeaac1) (A : Arg E 4 hp hl) (B : Arg E 36 tp 40) (C : ArrE E 68 zp 64) (D : ArrE E 100 kp 64)
include X H A B C D

/-- The two cases. -/
theorem cases2 :
    (∀ p, Spec.HashToPoint (Spec.xof (cdL E (4 + tp + 32) 40 ++ cdL E (4 + hp + 32) hl)) 1024 p →
      (Fields E.toEnv.cd (4 + zp + 32) (4 + kp + 32) ∧ Spec.norm2 1024 p (hW E.toEnv.cd (4 + kp + 32)) (s2W E.toEnv.cd (4 + zp + 32)) ≤ Spec.bound 1024 → Ends E (.ret (w32 1))) ∧
      (¬ (Fields E.toEnv.cd (4 + zp + 32) (4 + kp + 32) ∧ Spec.norm2 1024 p (hW E.toEnv.cd (4 + kp + 32)) (s2W E.toEnv.cd (4 + zp + 32)) ≤ Spec.bound 1024) → Ends E (.ret (w32 0)))) ∧
    ((¬ ∃ p, Spec.HashToPoint (Spec.xof (cdL E (4 + tp + 32) 40 ++ cdL E (4 + hp + 32) hl)) 1024 p) → ∃ d, Ends E (.rev d)) := by
  have h132 : 132 ≤ E.cdsize := by have := D.fit; omega
  have hi := H.hi
  have fh := A.fit
  have lI : (cdL E (4 + tp + 32) 40 ++ cdL E (4 + hp + 32) hl).length = 40 + hl := by rw [List.length_append, cdL_len, cdL_len]
  have bI : ∀ v ∈ cdL E (4 + tp + 32) 40 ++ cdL E (4 + hp + 32) hl, v < 256 := app_lt (cdL_lt E _ _) (cdL_lt E _ _)
  have l1 : 40 ≤ (cdL E (4 + tp + 32) 40 ++ cdL E (4 + hp + 32) hl).length := by rw [lI]; omega
  have l2 : (cdL E (4 + tp + 32) 40 ++ cdL E (4 + hp + 32) hl).length < 2^32 := by rw [lI]; exact msg_len H A
  obtain ⟨g, m, R, io⟩ := ent_run X.code H h132 A B C D X.hash rfl rfl rfl
  constructor
  · intro p hc
    obtain ⟨P, cP, pP⟩ := point_some X bI l1 l2 hc
    obtain ⟨O, cO, lO, bO, fO, nO⟩ := fwd_ans X (4 + zp + 32)
    obtain ⟨L, cL, lL, fL, nL⟩ := inv_ans X pP (4 + kp + 32) (4 + zp + 32) lO bO
    have nn : wordAt (fun i => O.getD i 0) 4096 = 0 → wordAt (fun i => L.getD i 0) 0 = 0 →
        ((wordAt (fun i => O.getD i 0) 4128 + wordAt (fun i => L.getD i 0) 32 : Nat) : Int) = Spec.norm2 1024 p (hW E.toEnv.cd (4 + kp + 32)) (s2W E.toEnv.cd (4 + zp + 32)) := by
      intro z1 z2
      obtain ⟨n1, n2⟩ := nO (fO.mp z1)
      rw [Int.natCast_add, n1, nL (fL.mp z2) n2, Int.add_comm]; rfl
    have sm : wordAt (fun i => O.getD i 0) 4096 = 0 → wordAt (fun i => L.getD i 0) 0 = 0 →
        wordAt (fun i => O.getD i 0) 4128 + wordAt (fun i => L.getD i 0) 32 < 2^256 := by
      intro z1 z2
      have e := nn z1 z2
      have s := norm2_small p (hW E.toEnv.cd (4 + kp + 32)) (s2W E.toEnv.cd (4 + zp + 32)) fun i => centred_abs _
      rw [← e] at s
      omega
    have R2 := some_ret X.code (g := g) (sel := 0x3efeaac1) (r := 0) (b := []) io.lt io.w64 pP.1 lO lL pP.2.1 bO
      (show E.toEnv.call a (readMem m 8320 (40 + hl)) = some P by rw [← lI, io.io]; exact cP) cO cL sm
    have R3 := run_end R R2
    have eb : Spec.bound 1024 = 70265242 := by decide
    have k : (wordAt (fun i => O.getD i 0) 4096 = 0 ∧ wordAt (fun i => L.getD i 0) 0 = 0 ∧ wordAt (fun i => O.getD i 0) 4128 + wordAt (fun i => L.getD i 0) 32 ≤ 70265242) ↔
        (Fields E.toEnv.cd (4 + zp + 32) (4 + kp + 32) ∧ Spec.norm2 1024 p (hW E.toEnv.cd (4 + kp + 32)) (s2W E.toEnv.cd (4 + zp + 32)) ≤ Spec.bound 1024) := by
      rw [eb]
      constructor
      · rintro ⟨z1, z2, z3⟩
        refine ⟨⟨fO.mp z1, fL.mp z2⟩, ?_⟩
        rw [← nn z1 z2]; exact Int.ofNat_le.mpr z3
      · rintro ⟨⟨z1, z2⟩, z3⟩
        have z1 := fO.mpr z1
        have z2 := fL.mpr z2
        rw [← nn z1 z2] at z3
        exact ⟨z1, z2, Int.ofNat_le.mp z3⟩
    refine ⟨fun t => ?_, fun t => ?_⟩
    · rw [show V.ans _ _ _ _ = 1 from if_pos (k.mpr t)] at R3; exact R3
    · rw [show V.ans _ _ _ _ = 0 from if_neg fun q => t (k.mp q)] at R3; exact R3
  · intro hn
    have cn := point_none X bI l1 l2 hn
    obtain ⟨d, R2⟩ := none_rev X.code (g := g) (p := 8320) (sz := 40 + hl) (zd := 4 + zp + 32) (kd := 4 + kp + 32) (sel := 0x3efeaac1) (m := m) (r := 0) (b := [])
      (show E.toEnv.call a (readMem m 8320 (40 + hl)) = none by rw [← lI, io.io]; exact cn)
    exact ⟨d, run_end R R2⟩

/-- **`verify` answers true if and only if the fields of s2 and of the key are below q and Falcon-1024 accepts the signature:
    for every length of the message, and without any hypothesis on Keccak or on the number of draws.** -/
theorem verify_iff : Ends E (.ret (w32 1)) ↔
    Fields E.toEnv.cd (4 + zp + 32) (4 + kp + 32) ∧
    Spec.Verify 1024 (Spec.xof (cdL E (4 + tp + 32) 40 ++ cdL E (4 + hp + 32) hl)) (hW E.toEnv.cd (4 + kp + 32)) (s2W E.toEnv.cd (4 + zp + 32)) := by
  obtain ⟨c1, c2⟩ := cases2 X H A B C D
  constructor
  · intro e
    by_cases q : ∃ p, Spec.HashToPoint (Spec.xof (cdL E (4 + tp + 32) 40 ++ cdL E (4 + hp + 32) hl)) 1024 p
    · obtain ⟨p, hc⟩ := q
      by_cases t : Fields E.toEnv.cd (4 + zp + 32) (4 + kp + 32) ∧ Spec.norm2 1024 p (hW E.toEnv.cd (4 + kp + 32)) (s2W E.toEnv.cd (4 + zp + 32)) ≤ Spec.bound 1024
      · exact ⟨t.1, p, hc, t.2⟩
      · exact absurd (w32_inj (by decide) (by decide) (Res.ret.inj (ends_unique e ((c1 p hc).2 t) trivial trivial))) (by decide)
    · obtain ⟨d, h⟩ := c2 q
      cases ends_unique e h trivial trivial
  · rintro ⟨f, p, hc, t⟩
    exact (c1 p hc).1 ⟨f, t⟩

/-- It answers false if and only if the point exists, and a field is not below q or the norm is above the bound. -/
theorem verify_false : Ends E (.ret (w32 0)) ↔
    ∃ p, Spec.HashToPoint (Spec.xof (cdL E (4 + tp + 32) 40 ++ cdL E (4 + hp + 32) hl)) 1024 p ∧ (¬ Fields E.toEnv.cd (4 + zp + 32) (4 + kp + 32) ∨
      Spec.bound 1024 < Spec.norm2 1024 p (hW E.toEnv.cd (4 + kp + 32)) (s2W E.toEnv.cd (4 + zp + 32))) := by
  obtain ⟨c1, c2⟩ := cases2 X H A B C D
  constructor
  · intro e
    by_cases q : ∃ p, Spec.HashToPoint (Spec.xof (cdL E (4 + tp + 32) 40 ++ cdL E (4 + hp + 32) hl)) 1024 p
    · obtain ⟨p, hc⟩ := q
      refine ⟨p, hc, ?_⟩
      by_cases f : Fields E.toEnv.cd (4 + zp + 32) (4 + kp + 32)
      · refine .inr (Int.not_le.mp fun t => ?_)
        exact absurd (w32_inj (by decide) (by decide) (Res.ret.inj (ends_unique ((c1 p hc).1 ⟨f, t⟩) e trivial trivial))) (by decide)
      · exact .inl f
    · obtain ⟨d, h⟩ := c2 q
      cases ends_unique e h trivial trivial
  · rintro ⟨p, hc, t⟩
    exact (c1 p hc).2 fun ⟨f, n⟩ => t.elim (· f) (Int.not_le.mpr · n)

/-- With these lengths, it reverts if and only if no point exists: SHAKE256 never gives 1024 candidates below 5 q. -/
theorem verify_rev : (∃ d, Ends E (.rev d)) ↔ ¬ ∃ p, Spec.HashToPoint (Spec.xof (cdL E (4 + tp + 32) 40 ++ cdL E (4 + hp + 32) hl)) 1024 p := by
  obtain ⟨c1, c2⟩ := cases2 X H A B C D
  refine ⟨?_, c2⟩
  rintro ⟨d, e⟩ ⟨p, hc⟩
  by_cases t : Fields E.toEnv.cd (4 + zp + 32) (4 + kp + 32) ∧ Spec.norm2 1024 p (hW E.toEnv.cd (4 + kp + 32)) (s2W E.toEnv.cd (4 + zp + 32)) ≤ Spec.bound 1024
  · cases ends_unique e ((c1 p hc).1 t) trivial trivial
  · cases ends_unique e ((c1 p hc).2 t) trivial trivial
end

section
variable {E : Env3} {G : Nat → Nat} (I : img.Ok G E) (H : Frm E 0x3efeaac1) (h132 : 132 ≤ E.cdsize) {hp hl tp tl zp zl kp kl : Nat}
  (A : Arg E 4 hp hl) (B : Arg E 36 tp tl) (C : ArrE E 68 zp zl) (D : ArrE E 100 kp kl)
include I H h132 A B C D

/-- A salt that is not of 40 bytes, an s2 or a key that is not of 64 words: a revert. -/
theorem verify_len (hh : E.codehash (G 0) = HASH) (h : ¬ (tl = 40 ∧ zl = 64 ∧ kl = 64)) : ∃ d, Ends E (.rev d) := ent_len I H h132 A B C D hh h

/-- Another code at the address of the hash-to-point kernel: a revert. -/
theorem verify_hash (hh : E.codehash (G 0) < 2^256) (h : E.codehash (G 0) ≠ HASH) : ∃ d, Ends E (.rev d) := ent_hash I H h132 A B C D hh h
end

end Falcon1024v.V
