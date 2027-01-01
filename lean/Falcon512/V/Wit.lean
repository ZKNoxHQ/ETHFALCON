/- SPDX-License-Identifier: MIT
   A model in which the hypotheses of the final theorems hold together, for every key, message and signature, and the other half of the
   equivalence: every signature that Falcon-512 accepts, encoded as the contract reads it, is accepted.

   The verifier is the account 100, its kernels the accounts 101 and 102; a call to a kernel answers what a run of its code returns, and
   fails when this run returns nothing. -/
import Falcon512.V.Final
import H4.Glue
set_option autoImplicit false
set_option maxRecDepth 8000

namespace Falcon512.V
open Falcon1024 (Ends ends_unique w32_inj)
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim MLDSA.KS.Q

theorem wb_len (x : Nat) : (wordBytes x).length = 32 := by simp [wordBytes]

open Classical in
/-- What the frame E returns, if it does. -/
noncomputable def ans (E : Env3) : Option (List Nat) :=
  if h : ∃ B, Ends E (.ret B) then some h.choose else none

theorem ans_eq {E : Env3} {B : List Nat} (h : Ends E (.ret B)) : ans E = some B := by
  have h' : ∃ B, Ends E (.ret B) := ⟨B, h⟩
  unfold ans
  rw [dif_pos h']
  exact congrArg some (Res.ret.inj (ends_unique h'.choose_spec h trivial trivial))

theorem ans_none {E : Env3} (h : ∀ r, Evm4.Halted r → ¬ Ends E r) : ans E = none := by
  unfold ans
  rw [dif_neg]
  rintro ⟨B, e⟩
  exact h (.ret B) trivial e

/-- The frame of a call to a kernel: the code N of n bytes. -/
def kF1 (N n : Nat) (J : List Nat) (me : Nat) (C : List Nat) : Env3 where
  toEnv := { code := natCode N n, jd := fun d => decide (d ∈ J), cd := cdOfL C, gas := 0, call := fun _ _ => none }
  cdsize := C.length
  self := me

abbrev hpF : List Nat → Env3 := kF1 H.helperN H.helperLen H.sJds 101
abbrev knF : List Nat → Env3 := kF1 Falcon512.N Falcon512.size Falcon512.J 102

/-- The frame of a call to the verifier. -/
noncomputable def vE (C : List Nat) : Env3 where
  toEnv := { code := mkCode img (fun i => if i = 0 then 101 else 102), jd := img.jd, cd := cdOfL C, gas := 0, call := fun a K => if a = 101 then ans (hpF K) else if a = 102 then ans (knF K) else none }
  cdsize := C.length
  self := 100

theorem cd_map (K : List Nat) (x : Nat) : (cdOfL K x).toNat = (K.map (· % 256)).getD x 0 := by
  rw [L12.cdOfL_toNat]
  simp only [List.getD_eq_getElem?_getD, List.getElem?_map]
  cases K[x]? <;> rfl

theorem call_hp (C K : List Nat) : (vE C).toEnv.call 101 K = ans (hpF K) := by simp [vE]
theorem call_kn (C K : List Nat) : (vE C).toEnv.call 102 K = ans (knF K) := by simp [vE]

theorem world (C : List Nat) : World (vE C) 101 102 hpF knF where
  code := mkCode_ok img _ (by decide +kernel) (fun e _ => by show (if e.2 = 0 then 101 else 102) < _; split <;> decide) _ rfl fun _ h => h
  point :=
    { code := fun K => ⟨fun p _ => rfl, fun d hd => decide_eq_true hd⟩
      cd := fun K _ => ⟨by show K.length = _; rw [List.length_map], cd_map K⟩
      ret := fun K B _ h => (call_hp C K).trans (ans_eq h) }
  never K _ h := (call_hp C K).trans (ans_none h)
  kernel :=
    { code := fun K => ⟨fun p _ => rfl, fun d hd => decide_eq_true hd⟩
      cd := fun K _ => ⟨by show K.length = _; rw [List.length_map], cd_map K⟩
      ret := fun K B _ h => (call_kn C K).trans (ans_eq h) }

/-! The calldata of the two entries: the key k, the digest or the message m, the signature s. -/

/-- verify(bytes,bytes32,bytes). -/
def A0 : List Nat := [0x02, 0x4a, 0xd3, 0x18] ++ wordBytes 96
def cdV (k m s : List Nat) : List Nat :=
  A0 ++ (m ++ (wordBytes (128 + k.length) ++ (wordBytes k.length ++ (k ++ (wordBytes s.length ++ s)))))

theorem A0_len : A0.length = 36 := by rfl

/-- What a call shows: a part of its calldata, P before it and R after it. -/
theorem part {C : List Nat} (P l R : List Nat) (o : Nat) (h : C = P ++ (l ++ R)) (ho : P.length = o) (hl : ∀ v ∈ l, v < 256) :
    cdL (vE C) o l.length = l := by
  subst ho
  show ((List.range l.length).map fun i => (cdOfL C (P.length + i)).toNat) = l
  apply List.ext_getElem?
  intro i
  by_cases c : i < l.length
  · rw [List.getElem?_map, List.getElem?_range c, Option.map_some, L12.cdOfL_toNat, h, L12.getD_app_r, L12.getD_app_l _ _ _ c, List.getD_eq_getElem?_getD,
      List.getElem?_eq_getElem c, Option.getD_some, Nat.mod_eq_of_lt (hl _ (List.getElem_mem c))]
  · rw [List.getElem?_eq_none (by simpa using c), List.getElem?_eq_none (by omega)]

theorem wpart {C : List Nat} (P R : List Nat) (w o : Nat) (h : C = P ++ (wordBytes w ++ R)) (ho : P.length = o) (hw : w < 2^256) :
    cdword (vE C).toEnv.cd o = w := by
  subst ho
  show cdword (cdOfL C) _ = _
  rw [h]; exact L12.cdword_mid P R w hw

theorem frm_of {C : List Nat} {w sel : Nat} {R : List Nat} (h : C = [] ++ (wordBytes w ++ R)) (hw : w < 2^256) (hs : wshr 224 w = sel) (lo : 100 ≤ C.length) (hi : C.length < 2^32) :
    Frm (vE C) sel where
  cv := rfl
  lo := lo
  hi := hi
  z x hx := by
    show (cdOfL C x).toNat = 0
    rw [L12.cdOfL_toNat, List.getD_eq_getElem?_getD, List.getElem?_eq_none hx]; rfl
  sel := by rw [wpart [] R w 0 h rfl hw]; exact hs

section
variable (k m s : List Nat) (hm : m.length = 32) (hk : k.length < 2^16) (hs : s.length < 2^16)
include hm

theorem cdV_len : (cdV k m s).length = 164 + k.length + s.length := by
  simp only [cdV, List.length_append, wb_len, A0_len, hm]; omega

include hk hs
/-- The call of the first entry, read by the contract. -/
theorem call1 (bk : ∀ v ∈ k, v < 256) (bm : ∀ v ∈ m, v < 256) (bs : ∀ v ∈ s, v < 256) :
    Frm (vE (cdV k m s)) 0x24ad318 ∧ Arg (vE (cdV k m s)) 4 96 k.length ∧ Arg (vE (cdV k m s)) 68 (128 + k.length) s.length ∧
      cdL (vE (cdV k m s)) (4 + 96 + 32) k.length = k ∧ cdL (vE (cdV k m s)) 36 32 = m ∧ cdL (vE (cdV k m s)) (4 + (128 + k.length) + 32) s.length = s := by
  have L := cdV_len k m s hm
  refine ⟨frm_of (w := 0x24ad318 * 2^224) (R := [0, 0, 0, 96] ++ (m ++ (wordBytes (128 + k.length) ++ (wordBytes k.length ++ (k ++ (wordBytes s.length ++ s)))))) ?_ (by decide) (by decide) (by omega) (by omega),
    ⟨?_, ?_, ?_⟩, ⟨?_, ?_, ?_⟩, ?_, ?_, ?_⟩
  · unfold cdV
    rw [show A0 = wordBytes (0x24ad318 * 2^224) ++ [0, 0, 0, 96] from by decide +kernel, List.append_assoc]; rfl
  · exact wpart [0x02, 0x4a, 0xd3, 0x18] _ 96 4 (by simp only [cdV, A0, List.append_assoc]; rfl) rfl (by decide)
  · exact wpart (A0 ++ m ++ wordBytes (128 + k.length)) (k ++ (wordBytes s.length ++ s)) _ _ (by simp only [cdV, List.append_assoc]) (by simp only [List.length_append, wb_len, A0_len, hm]) (by omega)
  · show _ ≤ (cdV k m s).length; omega
  · exact wpart (A0 ++ m) _ _ _ (by simp only [cdV, List.append_assoc]; rfl) (by simp only [List.length_append, A0_len, hm]) (by omega)
  · exact wpart (A0 ++ m ++ wordBytes (128 + k.length) ++ wordBytes k.length ++ k) s _ _ (by simp only [cdV, List.append_assoc]) (by simp only [List.length_append, wb_len, A0_len, hm]; omega) (by omega)
  · show _ ≤ (cdV k m s).length; omega
  · exact part (A0 ++ m ++ wordBytes (128 + k.length) ++ wordBytes k.length) k (wordBytes s.length ++ s) _ (by simp only [cdV, List.append_assoc]) (by simp only [List.length_append, wb_len, A0_len, hm]) bk
  · have h := part (C := cdV k m s) A0 m _ 36 rfl A0_len bm
    rwa [hm] at h
  · exact part (A0 ++ m ++ wordBytes (128 + k.length) ++ wordBytes k.length ++ k ++ wordBytes s.length) s [] _ (by simp only [cdV, List.append_assoc, List.append_nil])
      (by simp only [List.length_append, wb_len, A0_len, hm]; omega) bs
end

/-- The bytes that complete a word. -/
def pad (n : Nat) : List Nat := List.replicate ((32 - n % 32) % 32) 0
theorem pad_len (n : Nat) : (pad n).length = (32 - n % 32) % 32 := by simp [pad]
/-- A length in whole words. -/
def lp (n : Nat) : Nat := n + (32 - n % 32) % 32

/-- verify(bytes,bytes,bytes). -/
def cdW (k m s : List Nat) : List Nat :=
  [0xde, 0x8f, 0x50, 0xa1] ++ (wordBytes 96 ++ (wordBytes (128 + k.length) ++ (wordBytes (160 + k.length + lp m.length) ++
    (wordBytes k.length ++ (k ++ (wordBytes m.length ++ (m ++ (pad m.length ++ (wordBytes s.length ++ s)))))))))

section
variable (k m s : List Nat) (hm : m.length < 2^31) (hk : k.length < 2^16) (hs : s.length < 2^16)

theorem cdW_len : (cdW k m s).length = 196 + k.length + lp m.length + s.length := by
  simp only [cdW, List.length_append, wb_len, pad_len, List.length_cons, List.length_nil, lp]; omega

include hm hk hs
theorem call2 (bk : ∀ v ∈ k, v < 256) (bm : ∀ v ∈ m, v < 256) (bs : ∀ v ∈ s, v < 256) :
    Frm (vE (cdW k m s)) 0xde8f50a1 ∧ Arg (vE (cdW k m s)) 4 96 k.length ∧ Arg (vE (cdW k m s)) 36 (128 + k.length) m.length ∧
      Arg (vE (cdW k m s)) 68 (160 + k.length + lp m.length) s.length ∧
      cdL (vE (cdW k m s)) (4 + 96 + 32) k.length = k ∧ cdL (vE (cdW k m s)) (4 + (128 + k.length) + 32) m.length = m ∧
      cdL (vE (cdW k m s)) (4 + (160 + k.length + lp m.length) + 32) s.length = s := by
  have L := cdW_len k m s
  have e0 : ([0xde, 0x8f, 0x50, 0xa1] : List Nat).length = 4 := rfl
  have l1 : lp m.length < 2^31 + 32 := by unfold lp; omega
  have l2 : m.length ≤ lp m.length := by unfold lp; omega
  refine ⟨frm_of (w := 0xde8f50a1 * 2^224) (R := [0, 0, 0, 96] ++ (wordBytes (128 + k.length) ++ (wordBytes (160 + k.length + lp m.length) ++
    (wordBytes k.length ++ (k ++ (wordBytes m.length ++ (m ++ (pad m.length ++ (wordBytes s.length ++ s))))))))) ?_ (by decide) (by decide) (by omega) (by omega),
    ⟨?_, ?_, ?_⟩, ⟨?_, ?_, ?_⟩, ⟨?_, ?_, ?_⟩, ?_, ?_, ?_⟩
  · unfold cdW
    rw [← List.append_assoc, show [0xde, 0x8f, 0x50, 0xa1] ++ wordBytes 96 = wordBytes (0xde8f50a1 * 2^224) ++ [0, 0, 0, 96] from by decide +kernel, List.append_assoc]; rfl
  · exact wpart [0xde, 0x8f, 0x50, 0xa1] _ 96 4 rfl rfl (by decide)
  · exact wpart ([0xde, 0x8f, 0x50, 0xa1] ++ wordBytes 96 ++ wordBytes (128 + k.length) ++ wordBytes (160 + k.length + lp m.length)) _ _ _ (by simp only [cdW, List.append_assoc]; rfl)
      (by simp only [List.length_append, wb_len, e0]) (by omega)
  · show _ ≤ (cdW k m s).length; omega
  · exact wpart ([0xde, 0x8f, 0x50, 0xa1] ++ wordBytes 96) _ _ _ (by simp only [cdW, List.append_assoc]; rfl) (by simp only [List.length_append, wb_len, e0]) (by omega)
  · exact wpart ([0xde, 0x8f, 0x50, 0xa1] ++ wordBytes 96 ++ wordBytes (128 + k.length) ++ wordBytes (160 + k.length + lp m.length) ++ wordBytes k.length ++ k) _ _ _
      (by simp only [cdW, List.append_assoc]; rfl) (by simp only [List.length_append, wb_len, e0]; omega) (by omega)
  · show _ ≤ (cdW k m s).length; omega
  · exact wpart ([0xde, 0x8f, 0x50, 0xa1] ++ wordBytes 96 ++ wordBytes (128 + k.length)) _ _ _ (by simp only [cdW, List.append_assoc]; rfl) (by simp only [List.length_append, wb_len, e0]) (by omega)
  · exact wpart ([0xde, 0x8f, 0x50, 0xa1] ++ wordBytes 96 ++ wordBytes (128 + k.length) ++ wordBytes (160 + k.length + lp m.length) ++ wordBytes k.length ++ k ++ wordBytes m.length ++ m ++ pad m.length) _ _ _
      (by simp only [cdW, List.append_assoc]; rfl) (by simp only [List.length_append, wb_len, pad_len, e0]; unfold lp; omega) (by omega)
  · show _ ≤ (cdW k m s).length; omega
  · exact part ([0xde, 0x8f, 0x50, 0xa1] ++ wordBytes 96 ++ wordBytes (128 + k.length) ++ wordBytes (160 + k.length + lp m.length) ++ wordBytes k.length) k _ _
      (by simp only [cdW, List.append_assoc]; rfl) (by simp only [List.length_append, wb_len, e0]) bk
  · exact part ([0xde, 0x8f, 0x50, 0xa1] ++ wordBytes 96 ++ wordBytes (128 + k.length) ++ wordBytes (160 + k.length + lp m.length) ++ wordBytes k.length ++ k ++ wordBytes m.length) m _ _
      (by simp only [cdW, List.append_assoc]; rfl) (by simp only [List.length_append, wb_len, e0]; omega) bm
  · exact part ([0xde, 0x8f, 0x50, 0xa1] ++ wordBytes 96 ++ wordBytes (128 + k.length) ++ wordBytes (160 + k.length + lp m.length) ++ wordBytes k.length ++ k ++ wordBytes m.length ++ m ++ pad m.length ++ wordBytes s.length) s [] _
      (by simp only [cdW, List.append_assoc, List.append_nil]) (by simp only [List.length_append, wb_len, pad_len, e0]; unfold lp; omega) bs
end

/-! The encoding of a key and of a signature. -/

/-- The residues of h as numbers, in the order of the key. -/
def kNat (h : Nat → Int) (i : Nat) : Nat := (resid 64 zeta512 h (2 * (i / 16) + i % 2) (i % 16 / 2) % 12289).toNat

theorem kNat_lt (h : Nat → Int) (i : Nat) : kNat h i < 12289 := by unfold kNat; omega

theorem kNat_kix (h : Nat → Int) (w v : Nat) (hv : v < 8) : Mq (kNat h (kix w v)) (resid 64 zeta512 h w v) := by
  unfold kNat
  rw [show 2 * (kix w v / 16) + kix w v % 2 = w by unfold kix; omega, show kix w v % 16 / 2 = v by unfold kix; omega]
  generalize resid 64 zeta512 h w v = r
  exact ⟨-(r / 12289), by omega⟩

/-- The fields of s2. -/
def tNat (s2 : Nat → Int) (i : Nat) : Nat := (s2 i + 2048).toNat

/-- The 808 bytes of the signature: the salt, then s2 + 2048 on 12 bits a coefficient. -/
def sigB (salt : List Nat) (s2 : Nat → Int) : List Nat := salt ++ (List.range 768).map (fByte (tNat s2))
/-- The 896 bytes of the key: the residues of h, 14 bits each. -/
def keyB (h : Nat → Int) : List Nat := (List.range 896).map (dByte (wD (kNat h)))

theorem sigB_len {salt : List Nat} (hl : salt.length = 40) (s2 : Nat → Int) : (sigB salt s2).length = 808 := by
  simp only [sigB, List.length_append, List.length_map, List.length_range, hl]
theorem keyB_len (h : Nat → Int) : (keyB h).length = 896 := by simp [keyB]
theorem sigB_lt {salt : List Nat} (h : ∀ v ∈ salt, v < 256) (s2 : Nat → Int) : ∀ v ∈ sigB salt s2, v < 256 :=
  app_lt h fun v hv => by obtain ⟨i, _, rfl⟩ := List.mem_map.mp hv; exact fByte_lt _ _
theorem keyB_lt (h : Nat → Int) : ∀ v ∈ keyB h, v < 256 := by
  intro v hv; obtain ⟨i, _, rfl⟩ := List.mem_map.mp hv; exact dByte_lt (wD_lt _) _

/-- What a call with the signature sigB shows to the verifier. -/
theorem sig_read {E : Env3} {sd : Nat} {salt : List Nat} {s2 : Nat → Int} (hl : salt.length = 40) (hr : ∀ i, i < 512 → -2047 ≤ s2 i ∧ s2 i ≤ 2047)
    (h : cdL E sd 808 = sigB salt s2) :
    cdL E sd 40 = salt ∧ (∀ i, i < 512 → sF E.toEnv.cd sd i ≠ 0) ∧ ∀ i, i < 512 → Falcon4x.s2 E.toEnv.cd sd i = s2 i := by
  have g : ∀ x, x < 808 → (E.toEnv.cd (sd + x)).toNat = (sigB salt s2).getD x 0 := fun x hx => by rw [← cdL_get E sd 808 x hx, h]
  have f : ∀ i, i < 512 → sF E.toEnv.cd sd i = tNat s2 i % 4096 := by
    refine sF_enc _ _ 512 (by decide) _ fun x hx => ?_
    rw [g _ (by omega), sigB, ← hl, L12.getD_app_r, Host.getD_range_map 768 _ x (by omega)]
  have f2 : ∀ i, i < 512 → sF E.toEnv.cd sd i = (s2 i + 2048).toNat := by
    intro i hi
    have := hr i hi
    rw [f i hi, tNat]; omega
  refine ⟨?_, ?_, ?_⟩
  · apply List.ext_getElem?
    intro i
    by_cases c : i < 40
    · have a := cdL_get E sd 40 i c
      rw [g i (by omega), sigB, L12.getD_app_l _ _ _ (by omega), List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD,
        List.getElem?_eq_getElem (by rw [cdL_len]; exact c), List.getElem?_eq_getElem (by omega)] at a
      rw [List.getElem?_eq_getElem (by rw [cdL_len]; exact c), List.getElem?_eq_getElem (by omega)]
      exact congrArg some a
    · rw [List.getElem?_eq_none (by rw [cdL_len]; omega), List.getElem?_eq_none (by omega)]
  · intro i hi
    have := hr i hi
    rw [f2 i hi]; omega
  · intro i hi
    have := hr i hi
    show ((sF E.toEnv.cd sd i : Nat) : Int) - 2048 = _
    rw [f2 i hi]; omega

/-- What a call with the key keyB shows to the verifier. -/
theorem key_read {E : Env3} {kd : Nat} {h : Nat → Int} (hk : cdL E kd 896 = keyB h) :
    (∀ i, i < 512 → kF E.toEnv.cd kd i ≤ 12288) ∧ ∀ i, i < 512 → Mq (wireH 64 192 zeta512 E.toEnv.cd kd i) (h i) := by
  have f : ∀ i, i < 512 → kF E.toEnv.cd kd i = kNat h i := by
    intro i hi
    refine kF_enc _ _ (kNat h) (fun i => Nat.lt_trans (kNat_lt _ i) (by decide)) 4 (fun x hx => ?_) i (by omega)
    rw [← cdL_get E kd 896 x (by omega), hk, keyB, Host.getD_range_map 896 _ x (by omega)]
  refine ⟨fun i hi => by rw [f i hi]; have := kNat_lt h i; omega, fun i hi => ?_⟩
  refine (keyPoly_mq 64 192 zeta512 (fun w v hw hv => ?_) i).trans (keyPoly_resid (M := 64) (by rfl) e512 (by decide) h i hi)
  rw [f _ (kix_lt (M := 64) rfl hw hv)]
  exact kNat_kix h w v hv

/-- The spec does not see the encoding. -/
theorem enc_iff {E : Env3} {sd kd : Nat} {salt msg : List Nat} {h s2 : Nat → Int} (hl : salt.length = 40) (hr : ∀ i, i < 512 → -2047 ≤ s2 i ∧ s2 i ≤ 2047)
    (hs : cdL E sd 808 = sigB salt s2) (hk : cdL E kd 896 = keyB h) :
    (Fields E.toEnv.cd sd kd ∧ Spec.Verify 512 (Spec.xof (cdL E sd 40 ++ msg)) (wireH 64 192 zeta512 E.toEnv.cd kd) (Falcon4x.s2 E.toEnv.cd sd)) ↔
      Spec.Verify 512 (Spec.xof (salt ++ msg)) h s2 := by
  obtain ⟨a, b, c⟩ := sig_read hl hr hs
  obtain ⟨k1, k2⟩ := key_read hk
  rw [a]
  refine (and_iff_right ⟨b, k1⟩).trans ?_
  unfold Spec.Verify
  simp only [fun c' => norm2_mq 512 c' c' (wireH 64 192 zeta512 E.toEnv.cd kd) h (Falcon4x.s2 E.toEnv.cd sd) s2 (fun _ _ => Mq.rfl' _) k2 c]

/-- **Every key h, every salt, digest and s2 in range have a call of verify(bytes,bytes32,bytes), in a world as the final theorems ask, and the
    contract answers its success word if and only if Falcon-512 accepts.** -/
theorem complete (h s2 : Nat → Int) (salt msg : List Nat) (hl : salt.length = 40) (hm : msg.length = 32) (bs : ∀ v ∈ salt, v < 256) (bm : ∀ v ∈ msg, v < 256)
    (hr : ∀ i, i < 512 → -2047 ≤ s2 i ∧ s2 i ≤ 2047) :
    World (vE (cdV (keyB h) msg (sigB salt s2))) 101 102 hpF knF ∧
      (Ends (vE (cdV (keyB h) msg (sigB salt s2))) (.ret (w32 (0x24ad318 * 2^224))) ↔ Spec.Verify 512 (Spec.xof (salt ++ msg)) h s2) := by
  have ls := sigB_len hl s2
  have lk := keyB_len h
  obtain ⟨H, A, D, c1, c2, c3⟩ := call1 (keyB h) msg (sigB salt s2) hm (by rw [lk]; decide) (by rw [ls]; decide) (keyB_lt h) bm (sigB_lt bs s2)
  rw [lk] at A c1 c3 D
  rw [ls] at D c3
  refine ⟨world _, (digest_iff (world _) H A D).trans ?_⟩
  rw [c2]
  exact enc_iff hl hr c3 c1

/-- **The same for verify(bytes,bytes,bytes)** and every message under 2^31 bytes. -/
theorem complete2 (h s2 : Nat → Int) (salt msg : List Nat) (hl : salt.length = 40) (hm : msg.length < 2^31) (bs : ∀ v ∈ salt, v < 256) (bm : ∀ v ∈ msg, v < 256)
    (hr : ∀ i, i < 512 → -2047 ≤ s2 i ∧ s2 i ≤ 2047) :
    World (vE (cdW (keyB h) msg (sigB salt s2))) 101 102 hpF knF ∧
      (Ends (vE (cdW (keyB h) msg (sigB salt s2))) (.ret (w32 (0xde8f50a1 * 2^224))) ↔ Spec.Verify 512 (Spec.xof (salt ++ msg)) h s2) := by
  have ls := sigB_len hl s2
  have lk := keyB_len h
  obtain ⟨H, A, M, D, c1, c2, c3⟩ := call2 (keyB h) msg (sigB salt s2) hm (by rw [lk]; decide) (by rw [ls]; decide) (keyB_lt h) bm (sigB_lt bs s2)
  rw [lk] at A M D c1 c2 c3
  rw [ls] at D c3
  refine ⟨world _, (bytes_iff (world _) H A M D (by omega)).trans ?_⟩
  rw [c2]
  exact enc_iff hl hr c3 c1

end Falcon512.V
