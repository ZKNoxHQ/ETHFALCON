/- SPDX-License-Identifier: MIT
   The final theorems: what a call to `verify(bytes h, bytes salt, uint256[] s2, uint256[] ntth)` of the deployed bytecode of
   ZKNOX_falcon1024 answers, against Falcon-1024. Nothing is assumed on Keccak: the account of the helper runs its bytecode. -/
import Falcon1024.Ent
import Falcon1024.KRaw
import L12.Reject65
set_option autoImplicit false

namespace Falcon1024
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim MLDSA.KS.Host

/-- What the contract finds around it: E runs its bytecode, its immutable is the address a, and the account a runs the code of the
    Keccak-f[1600] helper; `hf K` is the frame of a call to it with the calldata K. -/
structure World (E : Env3) (a : Nat) (hf : List Nat → Env3) : Prop where
  code : img.Ok (fun _ => a) E
  lt : a < 2^256
  hash : E.codehash a = HASH
  helper : HelperAt E a K.imgN K.imgLen K.jds hf

theorem ok_all {E : Env3} {a : Nat} (X : img.Ok (fun _ => a) E) : ∀ G : Nat → Nat, G 0 = a → img.Ok G E := by
  intro G hG
  refine ⟨X.code, X.jd, fun e he => ?_⟩
  have h : e.2 = 0 := by
    have : ∀ e ∈ img.im, e.2 = 0 := by decide
    exact this e he
  have := X.imm e he
  rw [h, hG]; exact this

/-- The helper answers the permutation: a run of its code. -/
theorem World.perm {E : Env3} {a : Nat} {hf : List Nat → Env3} (X : World E a hf) : PermH E a where
  perm S hS := by
    have hl : (encState S).length < 2^32 := by rw [encState_length]; decide
    have c := X.helper.cdb (encState S) (encState_lt S) hl
    refine X.helper.ret _ _ hl (K.helper170_raw (hf (encState S)) ⟨fun p hp => (X.helper.code _).code p hp, (X.helper.code _).jd⟩ S (fun i _ => hS i) ?_ ?_ 0 [])
    · funext x
      apply UInt8.toNat_inj.mp
      rw [c.byte, L12.cdOfL_toNat]
      by_cases h : x < (encState S).length
      · rw [Nat.mod_eq_of_lt]
        rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem h]; exact encState_lt S _ (List.getElem_mem h)
      · rw [List.getD_eq_getElem?_getD, List.getElem?_eq_none (by omega)]; rfl
    · rw [c.size, encState_length]

/-! What the arrays mean. -/

/-- Field i of an array whose words start at o: 16 fields of 16 bits a word, the first in the low bits. -/
def cF (cd : Nat → UInt8) (o i : Nat) : Nat := d16 (cdword cd (o + 32 * (i / 16))) (i % 16)

/-- Every field of s2 and of the key is below q. -/
def Fields (cd : Nat → UInt8) (sd kd : Nat) : Prop := (∀ i, i < 1024 → cF cd sd i ≤ 12288) ∧ (∀ i, i < 1024 → cF cd kd i ≤ 12288)

/-- The polynomial s2: its fields, between -6144 and 6144. -/
def s2W (cd : Nat → UInt8) (sd i : Nat) : Int := Spec.centred (cF cd sd i : Nat)

/-- The polynomial h of the key: the one whose residues modulo the X^8 - z are the fields. -/
def hW (cd : Nat → UInt8) (kd : Nat) : Nat → Int := keyPoly 128 96 zeta1024 fun w v => (cF cd kd (kix w v) : Nat)

theorem cdL_word {E : Env3} {m : Nat → Nat} {o a : Nat} (h : ∀ i, i < 2048 → m (a + i) = (cdL E o 2048).getD i 0) (w : Nat) (hw : w < 64) :
    wordAt m (a + 32 * w) = cdword E.toEnv.cd (o + 32 * w) := by
  unfold cdword
  refine Falcon4x.wordAt_congr m _ _ _ fun j hj => ?_
  rw [Nat.add_assoc, h _ (by omega), cdL_get E o 2048 _ (by omega)]
  show _ = (E.toEnv.cd _).toNat
  rw [Nat.add_assoc]

theorem norm2_s2 (n : Nat) (c h s s' : Nat → Int) (e : ∀ i, i < n → s i = s' i) : Spec.norm2 n c h s = Spec.norm2 n c h s' := by
  have k : ∀ i, negc n s h i = negc n s' h i := fun i => by unfold negc; exact ss_eq fun p hp => by rw [e p hp]
  unfold Spec.norm2 Spec.s1
  congr 1
  · exact ss_eq fun i _ => by rw [k]
  · exact ss_eq fun i hi => by rw [e i hi]

section
variable {E : Env3} {a : Nat} {hf : List Nat → Env3} {hp hl tp zp kp : Nat}
  (X : World E a hf) (H : Frm E 0x3efeaac1) (A : Arg E 4 hp hl) (B : Arg E 36 tp 40) (C : ArrE E 68 zp 64) (D : ArrE E 100 kp 64)
include X H A B C D

/-- The three cases. -/
theorem cases3 :
    (¬ Fields E.toEnv.cd (4 + zp + 32) (4 + kp + 32) → Ends E (.ret (w32 0))) ∧
    (Fields E.toEnv.cd (4 + zp + 32) (4 + kp + 32) →
      (∀ c, Spec.HashToPoint (Spec.xof (cdL E (4 + tp + 32) 40 ++ cdL E (4 + hp + 32) hl)) 1024 c →
        Ends E (.ret (w32 (if Spec.norm2 1024 c (hW E.toEnv.cd (4 + kp + 32)) (s2W E.toEnv.cd (4 + zp + 32)) ≤ Spec.bound 1024 then 1 else 0)))) ∧
      ((¬ ∃ c, Spec.HashToPoint (Spec.xof (cdL E (4 + tp + 32) 40 ++ cdL E (4 + hp + 32) hl)) 1024 c) → ∀ r, Evm4.Halted r → ¬ Ends E r)) := by
  have h132 : 132 ≤ E.cdsize := by have := D.fit; omega
  have hi := H.hi
  have fh := A.fit
  have I0 := X.code
  obtain ⟨s, b, R⟩ := ent_run I0 H h132 A B C D X.hash rfl rfl rfl
  obtain ⟨M, G, bz, bk⟩ := memF_ok (m := fun _ => 0) (fun _ => by decide) (O := cdL E E.cdsize 2048) (Z := cdL E (4 + zp + 32) 2048) (K := cdL E (4 + kp + 32) 2048)
    (S := cdL E (4 + tp + 32) 40) (H := cdL E (4 + hp + 32) hl) (B := fpB hl) (cdL_len E _ _) (cdL_len E _ _) (cdL_len E _ _) (cdL_len E _ _)
    (cdL_lt E _ _) (cdL_lt E _ _) (cdL_lt E _ _) (cdL_lt E _ _) (cdL_lt E _ _) (by unfold fpB; omega) (by rw [cdL_len]; unfold fpB; omega)
  have wz : ∀ i, i < 1024 → fA (mem1 E hp hl tp zp kp) 160 i = cF E.toEnv.cd (4 + zp + 32) i := fun i h => congrArg (d16 · _) (cdL_word bz (i / 16) (by omega))
  have wk : ∀ i, i < 1024 → fA (mem1 E hp hl tp zp kp) 2240 i = cF E.toEnv.cd (4 + kp + 32) i := fun i h => congrArg (d16 · _) (cdL_word bk (i / 16) (by omega))
  have fe : FieldsM (mem1 E hp hl tp zp kp) ↔ Fields E.toEnv.cd (4 + zp + 32) (4 + kp + 32) := by
    unfold FieldsM Fields
    constructor
    · exact fun h => ⟨fun i q => by rw [← wz i q]; exact h.1 i q, fun i q => by rw [← wk i q]; exact h.2 i q⟩
    · exact fun h => ⟨fun i q => by rw [wz i q]; exact h.1 i q, fun i q => by rw [wk i q]; exact h.2 i q⟩
  have hK : KeyM (mem1 E hp hl tp zp kp) 2240 (hW E.toEnv.cd (4 + kp + 32)) := by
    intro w v hw hv
    rw [wk _ (kix_lt (M := 128) rfl hw hv)]
    exact keyPoly_ok z1024 (fun w v => (cF E.toEnv.cd (4 + kp + 32) (kix w v) : Nat)) w v hw hv
  have hz := H.z
  constructor
  · intro nf
    obtain ⟨m', r', b', R1⟩ := core_bad (ok_all I0) (Nat.lt_trans hi (by decide)) hz X.lt M (T := [70265242, 664, 32, s] ++ []) (r := 0) (by decide) (b := b) fun k => nf (fe.mp k)
    exact run_end (run_trans R R1) (end_run I0 (x := 2^256 - 1) (by decide))
  · intro f
    obtain ⟨k1, k2⟩ := core_ok (ok_all I0) (Nat.lt_trans hi (by decide)) hz X.lt X.perm M (T := [70265242, 664, 32, s] ++ []) (r := 0) (by decide) (b := b)
      (salt := cdL E (4 + tp + 32) 40) (msg := cdL E (4 + hp + 32) hl) (by rw [cdL_len]; omega) G (by rw [cdL_len]; unfold fpB; omega) (fe.mpr f) hK
    constructor
    · intro c hc
      obtain ⟨x, m', r', b', ex, lx, R1⟩ := k1 c hc
      have R2 := run_end (run_trans R R1) (end_run I0 (x := x) (by unfold K0 at lx; omega))
      have en : (x : Int) = Spec.norm2 1024 c (hW E.toEnv.cd (4 + kp + 32)) (s2W E.toEnv.cd (4 + zp + 32)) := by
        rw [ex]
        refine norm2_s2 1024 c _ _ _ fun i hi => ?_
        exact congrArg (fun z : Nat => Spec.centred (z : Int)) (wz i hi)
      rw [← en]
      have eb : Spec.bound 1024 = 70265242 := by decide
      rw [eb]
      unfold okW at R2
      by_cases q : x ≤ 70265242
      · rw [if_pos q] at R2; rw [if_pos (by omega)]; exact R2
      · rw [if_neg q] at R2; rw [if_neg (by omega)]; exact R2
    · intro hn r hr
      exact (NoEnd.back R (k2 hn)).not_end r hr

/-- **`verify` answers true if and only if the fields of s2 and of the key are below q and Falcon-1024 accepts the signature:
    for every length of the message, and without any hypothesis on Keccak or on the number of draws.** -/
theorem verify_iff : Ends E (.ret (w32 1)) ↔
    Fields E.toEnv.cd (4 + zp + 32) (4 + kp + 32) ∧
    Spec.Verify 1024 (Spec.xof (cdL E (4 + tp + 32) 40 ++ cdL E (4 + hp + 32) hl)) (hW E.toEnv.cd (4 + kp + 32)) (s2W E.toEnv.cd (4 + zp + 32)) := by
  obtain ⟨c1, c2⟩ := cases3 X H A B C D
  have ne : ¬ (.ret (w32 0) : Res) = .ret (w32 1) := fun h => absurd (w32_inj (by decide) (by decide) (Res.ret.inj h)) (by decide)
  constructor
  · intro e
    by_cases f : Fields E.toEnv.cd (4 + zp + 32) (4 + kp + 32)
    · refine ⟨f, ?_⟩
      obtain ⟨c3, c4⟩ := c2 f
      by_cases q : ∃ c, Spec.HashToPoint (Spec.xof (cdL E (4 + tp + 32) 40 ++ cdL E (4 + hp + 32) hl)) 1024 c
      · obtain ⟨c, hc⟩ := q
        have r := c3 c hc
        by_cases b : Spec.norm2 1024 c (hW E.toEnv.cd (4 + kp + 32)) (s2W E.toEnv.cd (4 + zp + 32)) ≤ Spec.bound 1024
        · exact ⟨c, hc, b⟩
        · rw [if_neg b] at r
          exact absurd (ends_unique r e trivial trivial) ne
      · exact absurd e (c4 q _ trivial)
    · exact absurd (ends_unique (c1 f) e trivial trivial) ne
  · rintro ⟨f, c, hc, b⟩
    have r := (c2 f).1 c hc
    rwa [if_pos b] at r

/-- It answers false if and only if a field is not below q, or the point exists and the norm is above the bound. -/
theorem verify_false : Ends E (.ret (w32 0)) ↔
    ¬ Fields E.toEnv.cd (4 + zp + 32) (4 + kp + 32) ∨
    ∃ c, Spec.HashToPoint (Spec.xof (cdL E (4 + tp + 32) 40 ++ cdL E (4 + hp + 32) hl)) 1024 c ∧
      Spec.bound 1024 < Spec.norm2 1024 c (hW E.toEnv.cd (4 + kp + 32)) (s2W E.toEnv.cd (4 + zp + 32)) := by
  obtain ⟨c1, c2⟩ := cases3 X H A B C D
  have ne : ¬ (.ret (w32 1) : Res) = .ret (w32 0) := fun h => absurd (w32_inj (by decide) (by decide) (Res.ret.inj h)) (by decide)
  constructor
  · intro e
    by_cases f : Fields E.toEnv.cd (4 + zp + 32) (4 + kp + 32)
    · obtain ⟨c3, c4⟩ := c2 f
      by_cases q : ∃ c, Spec.HashToPoint (Spec.xof (cdL E (4 + tp + 32) 40 ++ cdL E (4 + hp + 32) hl)) 1024 c
      · obtain ⟨c, hc⟩ := q
        have r := c3 c hc
        by_cases b : Spec.norm2 1024 c (hW E.toEnv.cd (4 + kp + 32)) (s2W E.toEnv.cd (4 + zp + 32)) ≤ Spec.bound 1024
        · rw [if_pos b] at r
          exact absurd (ends_unique r e trivial trivial) ne
        · exact .inr ⟨c, hc, Int.not_le.mp b⟩
      · exact absurd e (c4 q _ trivial)
    · exact .inl f
  · rintro (f | ⟨c, hc, b⟩)
    · exact c1 f
    · by_cases f : Fields E.toEnv.cd (4 + zp + 32) (4 + kp + 32)
      · have r := (c2 f).1 c hc
        rwa [if_neg (Int.not_le.mpr b)] at r
      · exact c1 f

/-- The third case, in which no point exists: SHAKE256 never gives 1024 candidates below 5 q. The contract then runs out of gas. -/
theorem verify_never (f : Fields E.toEnv.cd (4 + zp + 32) (4 + kp + 32))
    (h : ¬ ∃ c, Spec.HashToPoint (Spec.xof (cdL E (4 + tp + 32) 40 ++ cdL E (4 + hp + 32) hl)) 1024 c) (r : Res) (hr : Evm4.Halted r) : ¬ Ends E r :=
  ((cases3 X H A B C D).2 f).2 h r hr
end

section
variable {E : Env3} {a : Nat} (I : img.Ok (fun _ => a) E) (H : Frm E 0x3efeaac1) (h132 : 132 ≤ E.cdsize) {hp hl tp tl zp zl kp kl : Nat}
  (A : Arg E 4 hp hl) (B : Arg E 36 tp tl) (C : ArrE E 68 zp zl) (D : ArrE E 100 kp kl)
include I H h132 A B C D

/-- A salt that is not of 40 bytes, an s2 or a key that is not of 64 words: a revert. -/
theorem verify_len (hh : E.codehash a = HASH) (h : ¬ (tl = 40 ∧ zl = 64 ∧ kl = 64)) : ∃ d, Ends E (.rev d) := ent_len I H h132 A B C D hh h

/-- Another code at the address of the helper: a revert. -/
theorem verify_hash (hh : E.codehash a < 2^256) (h : E.codehash a ≠ HASH) : ∃ d, Ends E (.rev d) := ent_hash I H h132 A B C D hh h
end

end Falcon1024
