/- SPDX-License-Identifier: MIT
   A model in which the hypotheses of the final theorems hold together, for every key, message and signature.

   The verifier is the account 100, its helper the account 101; a call to the helper answers what a run of the code of the
   helper returns, and this code calls itself the same way. -/
import Falcon4x.Final
import H4.Glue
import L12.Reject65
set_option autoImplicit false

namespace Falcon4x.Wit
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim MLDSA.KS.Q

abbrev st0 : (Res × Nat) × List Nat := ((.run ⟨0, [], fun _ => 0, 0⟩, 0), [])

theorem wb_len (x : Nat) : (wordBytes x).length = 32 := by simp [wordBytes]

open Classical in
/-- What the frame E returns, if it does. -/
noncomputable def ans (E : Env3) : Option (List Nat) :=
  if h : ∃ B m' b', Reach4 E st0 ((.ret B, m'), b') then some h.choose else none

theorem ans_eq {E : Env3} {B : List Nat} {m' : Nat} {b' : List Nat} (h : Reach4 E st0 ((.ret B, m'), b')) : ans E = some B := by
  have h' : ∃ B m' b', Reach4 E st0 ((.ret B, m'), b') := ⟨B, m', b', h⟩
  unfold ans
  rw [dif_pos h']
  obtain ⟨m1, b1, h1⟩ := h'.choose_spec
  exact congrArg some (Res.ret.inj (reach4_end_unique E _ _ _ _ _ _ _ h1 h trivial trivial))

/-- A frame that calls no one. -/
def hF (N n : Nat) (J : List Nat) (K : List Nat) : Env3 where
  toEnv := { code := natCode N n, jd := fun d => decide (d ∈ J), cd := cdOfL K, gas := 0, call := fun _ _ => none }
  cdsize := K.length
  self := 101

/-- The frame of a call to the helper: it can call itself. -/
noncomputable def hT (N n : Nat) (J : List Nat) (K : List Nat) : Env3 where
  toEnv := { code := natCode N n, jd := fun d => decide (d ∈ J), cd := cdOfL K, gas := 0, call := fun a K' => if a = 101 then ans (hF N n J K') else none }
  cdsize := K.length
  self := 101

/-- The frame of a call to the verifier. ext: the code of the accounts, for the stored key. -/
noncomputable def vE (I : Img) (N n : Nat) (J : List Nat) (ext : Nat → Nat) (C : List Nat) : Env3 where
  toEnv := { code := mkCode I (fun _ => 101), jd := I.jd, cd := cdOfL C, gas := 0, call := fun a K => if a = 101 then ans (hT N n J K) else none }
  cdsize := C.length
  self := 100
  extcode := fun _ i => ext i

theorem cd_map (K : List Nat) (x : Nat) : (cdOfL K x).toNat = (K.map (· % 256)).getD x 0 := by
  rw [L12.cdOfL_toNat]
  simp only [List.getD_eq_getElem?_getD, List.getElem?_map]
  cases K[x]? <;> rfl

theorem hworld (I : Img) (N n : Nat) (J : List Nat) (ext : Nat → Nat) (C : List Nat) : HWorld (vE I N n J ext C) 101 N n J (hT N n J) (fun _ => hF N n J) where
  top :=
    { code := fun K => ⟨fun p _ => rfl, fun d hd => decide_eq_true hd⟩
      cd := fun K _ => ⟨by show K.length = _; rw [List.length_map], cd_map K⟩
      ret := fun K B _ h => by
        obtain ⟨m', b', h⟩ := h 0
        show (if 101 = 101 then ans (hT N n J K) else none) = _
        rw [if_pos rfl]; exact ans_eq h }
  self K :=
    { code := fun K => ⟨fun p _ => rfl, fun d hd => decide_eq_true hd⟩
      cd := fun K _ => ⟨by show K.length = _; rw [List.length_map], cd_map K⟩
      ret := fun K B _ h => by
        obtain ⟨m', b', h⟩ := h 0
        show (if 101 = 101 then ans (hF N n J K) else none) = _
        rw [if_pos rfl]; exact ans_eq h }

theorem worldx (I : Img) (hI : immOK I = true) (ext : Nat → Nat) (he : ∀ i, ext i < 256) (C : List Nat) : World I (vE I HX.N HX.size HX.dests ext C) 101 where
  code := mkCode_ok I _ hI (fun _ _ => by decide) _ rfl fun _ h => h
  lt := by decide
  helper := .inl ⟨_, _, hworld I _ _ _ ext C⟩
  ext _ i := he i

theorem worldg (I : Img) (hI : immOK I = true) (ext : Nat → Nat) (he : ∀ i, ext i < 256) (C : List Nat) : World I (vE I HG.N HG.size HG.dests ext C) 101 where
  code := mkCode_ok I _ hI (fun _ _ => by decide) _ rfl fun _ h => h
  lt := by decide
  helper := .inr ⟨_, _, hworld I _ _ _ ext C⟩
  ext _ i := he i

/-! The calldata of `verify(bytes,bytes32,bytes)` for the key k, the message m and the signature s. -/

def A0 : List Nat := [2, 74, 211, 24] ++ wordBytes 96
def cdV (k m s : List Nat) : List Nat :=
  A0 ++ (m ++ (wordBytes (128 + k.length) ++ (wordBytes k.length ++ (k ++ (wordBytes s.length ++ s)))))

theorem A0_len : A0.length = 36 := by rfl

section
variable (I : Img) (N n : Nat) (J : List Nat) (ext : Nat → Nat) (k m s : List Nat) (hm : m.length = 32) (hk : k.length < 2^16) (hs : s.length < 2^16)
include hm

theorem cdV_len : (cdV k m s).length = 164 + k.length + s.length := by
  simp only [cdV, List.length_append, wb_len, A0_len, hm]; omega

/-- A part of the calldata: P before it, R after it. -/
theorem part (P l R : List Nat) (o : Nat) (h : cdV k m s = P ++ (l ++ R)) (ho : P.length = o) (hl : ∀ v ∈ l, v < 256) :
    cdL (vE I N n J ext (cdV k m s)) o l.length = l := by
  subst ho
  show ((List.range l.length).map fun i => (cdOfL (cdV k m s) (P.length + i)).toNat) = l
  apply List.ext_getElem?
  intro i
  by_cases c : i < l.length
  · rw [List.getElem?_map, List.getElem?_range c, Option.map_some, L12.cdOfL_toNat, h, L12.getD_app_r, L12.getD_app_l _ _ _ c, List.getD_eq_getElem?_getD,
      List.getElem?_eq_getElem c, Option.getD_some, Nat.mod_eq_of_lt (hl _ (List.getElem_mem c))]
  · rw [List.getElem?_eq_none (by simpa using c), List.getElem?_eq_none (by omega)]

theorem key_at (hb : ∀ v ∈ k, v < 256) : cdL (vE I N n J ext (cdV k m s)) (4 + 96 + 32) k.length = k :=
  part I N n J ext k m s hm (A0 ++ m ++ wordBytes (128 + k.length) ++ wordBytes k.length) k (wordBytes s.length ++ s) _
    (by simp only [cdV, List.append_assoc]) (by simp only [List.length_append, wb_len, A0_len, hm]) hb

theorem msg_at (hb : ∀ v ∈ m, v < 256) : cdL (vE I N n J ext (cdV k m s)) 36 32 = m := by
  have h := part I N n J ext k m s hm A0 m (wordBytes (128 + k.length) ++ (wordBytes k.length ++ (k ++ (wordBytes s.length ++ s)))) 36 rfl A0_len hb
  rwa [hm] at h

theorem sig_at (hb : ∀ v ∈ s, v < 256) : cdL (vE I N n J ext (cdV k m s)) (4 + (128 + k.length) + 32) s.length = s :=
  part I N n J ext k m s hm (A0 ++ m ++ wordBytes (128 + k.length) ++ wordBytes k.length ++ k ++ wordBytes s.length) s [] _
    (by simp only [cdV, List.append_assoc, List.append_nil]) (by simp only [List.length_append, wb_len, A0_len, hm]; omega) hb

include hk hs
theorem frm : Frm (vE I N n J ext (cdV k m s)) 0x24ad318 where
  cv := rfl
  lo := by show _ ≤ (cdV k m s).length; rw [cdV_len k m s hm]; omega
  hi := by show (cdV k m s).length < _; rw [cdV_len k m s hm]; omega
  z x hx := by
    show (cdOfL (cdV k m s) x).toNat = 0
    rw [L12.cdOfL_toNat, List.getD_eq_getElem?_getD, List.getElem?_eq_none hx]; rfl
  sel := by
    have e : cdV k m s = [] ++ (Wire.wbytes (0x24ad318 * 2^224) ++ ([0, 0, 0, 96] ++ (m ++ (wordBytes (128 + k.length) ++ (wordBytes k.length ++ (k ++ (wordBytes s.length ++ s))))))) := by
      unfold cdV
      rw [show A0 = Wire.wbytes (0x24ad318 * 2^224) ++ [0, 0, 0, 96] from by decide +kernel, List.append_assoc]; rfl
    show wshr 224 (cdword (cdOfL (cdV k m s)) 0) = _
    rw [e]
    exact (congrArg (wshr 224) (L12.cdword_mid [] _ (0x24ad318 * 2^224) (by decide))).trans (by decide)

theorem argK : Arg (vE I N n J ext (cdV k m s)) 4 96 k.length where
  hd := L12.cdword_mid [2, 74, 211, 24] _ 96 (by decide)
  len := by
    have h := L12.cdword_mid (A0 ++ m ++ wordBytes (128 + k.length)) (k ++ (wordBytes s.length ++ s)) k.length (by omega)
    simp only [List.length_append, hm, A0_len, wb_len, List.append_assoc] at h
    exact h
  fit := by show _ ≤ (cdV k m s).length; rw [cdV_len k m s hm]; omega

theorem argS : Arg (vE I N n J ext (cdV k m s)) 68 (128 + k.length) s.length where
  hd := by
    have h := L12.cdword_mid (A0 ++ m) (wordBytes k.length ++ (k ++ (wordBytes s.length ++ s))) (128 + k.length) (by omega)
    simp only [List.length_append, hm, A0_len, List.append_assoc] at h
    exact h
  len := by
    have h := L12.cdword_mid (A0 ++ m ++ wordBytes (128 + k.length) ++ wordBytes k.length ++ k) s s.length (by omega)
    simp only [List.length_append, hm, A0_len, wb_len, List.append_assoc] at h
    rw [show 4 + (128 + k.length) = 36 + (32 + (32 + (32 + k.length))) by omega]
    exact h
  fit := by show _ ≤ (cdV k m s).length; rw [cdV_len k m s hm]; omega
end
end Falcon4x.Wit
