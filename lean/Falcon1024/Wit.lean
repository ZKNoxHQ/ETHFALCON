/- SPDX-License-Identifier: MIT
   A model in which the hypotheses of the final theorems hold together, for every key, salt, message and s2, and the other half
   of the equivalence: every signature that Falcon-1024 accepts, encoded as the ABI does, is accepted.

   The verifier is the account 100, its helper the account 101; a call to the helper answers what a run of its code returns. -/
import Falcon1024.Final
import Falcon4x.Enc
import H4.Glue
set_option autoImplicit false

namespace Falcon1024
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

/-- The frame of a call to the helper. -/
def hF (C : List Nat) : Env3 where
  toEnv := { code := natCode K.imgN K.imgLen, jd := fun d => decide (d ∈ K.jds), cd := cdOfL C, gas := 0, call := fun _ _ => none }
  cdsize := C.length
  self := 101

/-- The frame of a call to the verifier. -/
noncomputable def vE (C : List Nat) : Env3 where
  toEnv := { code := mkCode img (fun _ => 101), jd := img.jd, cd := cdOfL C, gas := 0, call := fun a K => if a = 101 then ans (hF K) else none }
  cdsize := C.length
  self := 100
  codehash := fun a => if a = 101 then HASH else 0

theorem cd_map (K : List Nat) (x : Nat) : (cdOfL K x).toNat = (K.map (· % 256)).getD x 0 := by
  rw [L12.cdOfL_toNat]
  simp only [List.getD_eq_getElem?_getD, List.getElem?_map]
  cases K[x]? <;> rfl

theorem world (C : List Nat) : World (vE C) 101 hF where
  code := mkCode_ok img _ (by decide +kernel) (fun _ _ => by decide) _ rfl fun _ h => h
  lt := by decide
  hash := by show (if 101 = 101 then HASH else 0) = _; rw [if_pos rfl]
  helper :=
    { code := fun K => ⟨fun p _ => rfl, fun d hd => decide_eq_true hd⟩
      cd := fun K _ => ⟨by show K.length = _; rw [List.length_map], cd_map K⟩
      ret := fun K B _ h => by
        show (if 101 = 101 then ans (hF K) else none) = _
        rw [if_pos rfl]; exact ans_eq h }

/-! The calldata of `verify(bytes,bytes,uint256[],uint256[])`. -/

def sel4 : List Nat := [0x3e, 0xfe, 0xaa, 0xc1]
/-- The bytes that complete a word. -/
def pad (n : Nat) : List Nat := List.replicate ((32 - n % 32) % 32) 0
def lp (n : Nat) : Nat := n + (32 - n % 32) % 32

/-- g the message, s the salt, z the words of s2, k those of the key (as bytes). -/
def cdV (g s z k : List Nat) : List Nat :=
  sel4 ++ (wordBytes 128 ++ (wordBytes (160 + lp g.length) ++ (wordBytes (256 + lp g.length) ++ (wordBytes (2336 + lp g.length) ++
    (wordBytes g.length ++ (g ++ (pad g.length ++ (wordBytes 40 ++ (s ++ (pad 40 ++ (wordBytes 64 ++ (z ++ (wordBytes 64 ++ k)))))))))))))

section
variable (g s z k : List Nat) (hg : g.length < 2^31) (hs : s.length = 40) (hz : z.length = 2048) (hk : k.length = 2048)

theorem pad_len (n : Nat) : (pad n).length = (32 - n % 32) % 32 := by simp [pad]

include hs hz hk in
theorem cdV_len : (cdV g s z k).length = 4420 + lp g.length := by
  simp only [cdV, List.length_append, wb_len, pad_len, sel4, List.length_cons, List.length_nil, hs, hz, hk, lp]; omega

/-- A word of the calldata, P before it. -/
theorem wpart (P R : List Nat) (w o : Nat) (h : cdV g s z k = P ++ (wordBytes w ++ R)) (ho : P.length = o) (hw : w < 2^256) :
    cdword (vE (cdV g s z k)).toEnv.cd o = w := by
  subst ho
  show cdword (cdOfL (cdV g s z k)) _ = _
  rw [h]; exact L12.cdword_mid P R w hw

/-- Bytes of the calldata: P before them. -/
theorem part (P l R : List Nat) (o : Nat) (h : cdV g s z k = P ++ (l ++ R)) (ho : P.length = o) (hl : ∀ v ∈ l, v < 256) :
    cdL (vE (cdV g s z k)) o l.length = l := by
  subst ho
  show ((List.range l.length).map fun i => (cdOfL (cdV g s z k) (P.length + i)).toNat) = l
  apply List.ext_getElem?
  intro i
  by_cases c : i < l.length
  · rw [List.getElem?_map, List.getElem?_range c, Option.map_some, L12.cdOfL_toNat, h, L12.getD_app_r, L12.getD_app_l _ _ _ c, List.getD_eq_getElem?_getD,
      List.getElem?_eq_getElem c, Option.getD_some, Nat.mod_eq_of_lt (hl _ (List.getElem_mem c))]
  · rw [List.getElem?_eq_none (by simpa using c), List.getElem?_eq_none (by omega)]

include hg hs hz hk in
theorem frm : Frm (vE (cdV g s z k)) 0x3efeaac1 where
  cv := rfl
  lo := by show _ ≤ (cdV g s z k).length; rw [cdV_len g s z k hs hz hk]; omega
  hi := by show (cdV g s z k).length < _; rw [cdV_len g s z k hs hz hk]; unfold lp; omega
  z x hx := by
    show (cdOfL (cdV g s z k) x).toNat = 0
    rw [L12.cdOfL_toNat, List.getD_eq_getElem?_getD, List.getElem?_eq_none hx]; rfl
  sel := by
    have e : ∀ R, sel4 ++ (wordBytes 128 ++ R) = [] ++ (wordBytes (0x3efeaac1 * 2^224) ++ ([0, 0, 0, 128] ++ R)) := by
      intro R
      rw [← List.append_assoc, List.nil_append, ← List.append_assoc]
      exact congrArg (· ++ R) (by decide +kernel)
    show wshr 224 (cdword (cdOfL (cdV g s z k)) 0) = _
    unfold cdV
    rw [e]
    exact (congrArg (wshr 224) (L12.cdword_mid [] _ (0x3efeaac1 * 2^224) (by decide))).trans (by decide)

include hg hs hz hk in
theorem argM : Arg (vE (cdV g s z k)) 4 128 g.length where
  hd := wpart g s z k sel4 _ 128 4 rfl rfl (by decide)
  len := wpart g s z k (sel4 ++ wordBytes 128 ++ wordBytes (160 + lp g.length) ++ wordBytes (256 + lp g.length) ++ wordBytes (2336 + lp g.length)) _ _ _
    (by simp only [cdV, List.append_assoc]; rfl) (by simp only [List.length_append, wb_len]; rfl) (by omega)
  fit := by show _ ≤ (cdV g s z k).length; rw [cdV_len g s z k hs hz hk]; unfold lp; omega

theorem msg_at (hb : ∀ v ∈ g, v < 256) : cdL (vE (cdV g s z k)) (4 + 128 + 32) g.length = g :=
  part g s z k (sel4 ++ wordBytes 128 ++ wordBytes (160 + lp g.length) ++ wordBytes (256 + lp g.length) ++ wordBytes (2336 + lp g.length) ++ wordBytes g.length) g _ _
    (by simp only [cdV, List.append_assoc]; rfl) (by simp only [List.length_append, wb_len]; rfl) hb

/-- What is before the salt. -/
def P1 : List Nat := sel4 ++ wordBytes 128 ++ wordBytes (160 + lp g.length) ++ wordBytes (256 + lp g.length) ++ wordBytes (2336 + lp g.length) ++ wordBytes g.length ++ g ++ pad g.length
theorem P1_len : (P1 g).length = 164 + lp g.length := by
  simp only [P1, List.length_append, wb_len, pad_len, sel4, List.length_cons, List.length_nil, lp]; omega

include hg hs hz hk in
theorem argS : Arg (vE (cdV g s z k)) 36 (160 + lp g.length) 40 where
  hd := wpart g s z k (sel4 ++ wordBytes 128) _ _ _ (by simp only [cdV, List.append_assoc]; rfl) (by simp only [List.length_append, wb_len]; rfl) (by unfold lp; omega)
  len := wpart g s z k (P1 g) _ _ _ (by simp only [cdV, P1, List.append_assoc]; rfl) (by rw [P1_len]; omega) (by decide)
  fit := by show _ ≤ (cdV g s z k).length; rw [cdV_len g s z k hs hz hk]; omega

include hs in
theorem salt_at (hb : ∀ v ∈ s, v < 256) : cdL (vE (cdV g s z k)) (4 + (160 + lp g.length) + 32) 40 = s := by
  have h := part g s z k (P1 g ++ wordBytes 40) s _ (4 + (160 + lp g.length) + 32) (by simp only [cdV, P1, List.append_assoc]; rfl) (by rw [List.length_append, P1_len, wb_len]; omega) hb
  rwa [hs] at h

def P2 : List Nat := P1 g ++ wordBytes 40 ++ s ++ pad 40
include hs in
theorem P2_len : (P2 g s).length = 260 + lp g.length := by
  simp only [P2, List.length_append, P1_len, wb_len, pad_len, hs]; omega

include hg hs hz hk in
theorem argZ : ArrE (vE (cdV g s z k)) 68 (256 + lp g.length) 64 where
  hd := wpart g s z k (sel4 ++ wordBytes 128 ++ wordBytes (160 + lp g.length)) _ _ _ (by simp only [cdV, List.append_assoc]; rfl) (by simp only [List.length_append, wb_len]; rfl) (by unfold lp; omega)
  len := wpart g s z k (P2 g s) _ _ _ (by simp only [cdV, P1, P2, List.append_assoc]; rfl) (by rw [P2_len g s hs]; omega) (by decide)
  fit := by show _ ≤ (cdV g s z k).length; rw [cdV_len g s z k hs hz hk]; omega

include hs hz in
theorem s2_at (hb : ∀ v ∈ z, v < 256) : cdL (vE (cdV g s z k)) (4 + (256 + lp g.length) + 32) 2048 = z := by
  have h := part g s z k (P2 g s ++ wordBytes 64) z _ (4 + (256 + lp g.length) + 32) (by simp only [cdV, P1, P2, List.append_assoc]; rfl) (by rw [List.length_append, P2_len g s hs, wb_len]; omega) hb
  rwa [hz] at h

include hg hs hz hk in
theorem argK : ArrE (vE (cdV g s z k)) 100 (2336 + lp g.length) 64 where
  hd := wpart g s z k (sel4 ++ wordBytes 128 ++ wordBytes (160 + lp g.length) ++ wordBytes (256 + lp g.length)) _ _ _ (by simp only [cdV, List.append_assoc]; rfl) (by simp only [List.length_append, wb_len]; rfl) (by unfold lp; omega)
  len := wpart g s z k (P2 g s ++ wordBytes 64 ++ z) _ _ _ (by simp only [cdV, P1, P2, List.append_assoc]; rfl) (by simp only [List.length_append, P2_len g s hs, wb_len, hz]; omega) (by decide)
  fit := by show _ ≤ (cdV g s z k).length; rw [cdV_len g s z k hs hz hk]; omega

include hs hz hk in
theorem key_at (hb : ∀ v ∈ k, v < 256) : cdL (vE (cdV g s z k)) (4 + (2336 + lp g.length) + 32) 2048 = k := by
  have h := part g s z k (P2 g s ++ wordBytes 64 ++ z ++ wordBytes 64) k [] (4 + (2336 + lp g.length) + 32) (by simp only [cdV, P1, P2, List.append_assoc, List.append_nil])
    (by simp only [List.length_append, P2_len g s hs, wb_len, hz]; omega) hb
  rwa [hk] at h
end

/-! The words of a polynomial. -/

/-- The bytes of the 64 words with the fields f. -/
def wordsB (f : Nat → Nat) : List Nat := (List.range 2048).map (dByte fun w e => f (16 * w + e) % 65536)
theorem wordsB_len (f : Nat → Nat) : (wordsB f).length = 2048 := by simp [wordsB]
theorem wordsB_lt (f : Nat → Nat) : ∀ v ∈ wordsB f, v < 256 := by
  intro v hv; obtain ⟨i, _, rfl⟩ := List.mem_map.mp hv; exact dByte_lt (fun _ _ => Nat.mod_lt _ (by decide)) _

theorem cF_words {E : Env3} {o : Nat} {f : Nat → Nat} (hf : ∀ i, f i < 65536) (h : cdL E o 2048 = wordsB f) (i : Nat) (hi : i < 1024) : cF E.toEnv.cd o i = f i := by
  have := digit_of (fun a => (E.toEnv.cd a).toNat) (fun _ => UInt8.toNat_lt _) (fun w e => f (16 * w + e) % 65536) (fun _ _ => Nat.mod_lt _ (by decide)) o (i / 16) (i % 16) (by omega)
    fun j hj => by rw [← cdL_get E o 2048 _ (by omega), h, wordsB, Host.getD_range_map 2048 _ _ (by omega)]
  refine Eq.trans this ?_
  show f (16 * (i / 16) + i % 16) % 65536 = _
  rw [show 16 * (i / 16) + i % 16 = i by omega, Nat.mod_eq_of_lt (hf i)]

/-- The fields of s2. -/
def tF (s2 : Nat → Int) (i : Nat) : Nat := (s2 i % 12289).toNat
/-- The fields of the key: the residues of h, in the order of the contract. -/
def kF (h : Nat → Int) (i : Nat) : Nat := (resid 128 zeta1024 h (2 * (i / 16) + i % 2) (i % 16 / 2) % 12289).toNat

theorem kF_kix (h : Nat → Int) (w v : Nat) (hv : v < 8) : Mq (kF h (kix w v)) (resid 128 zeta1024 h w v) := by
  unfold kF
  rw [show 2 * (kix w v / 16) + kix w v % 2 = w by unfold kix; omega, show kix w v % 16 / 2 = v by unfold kix; omega]
  generalize resid 128 zeta1024 h w v = r
  exact ⟨-(r / 12289), by omega⟩

/-- The calldata of a call: the message g, the salt s, the polynomials s2 and h. -/
def callD (g s : List Nat) (s2 h : Nat → Int) : List Nat := cdV g s (wordsB (tF s2)) (wordsB (kF h))

/-- **Every key, salt, message and s2 have a call, in a world as the final theorems ask; and the contract answers true to it if and
    only if Falcon-1024 accepts (salt, s2) for the message under the key h.** -/
theorem complete (h s2 : Nat → Int) (s g : List Nat) (hs : s.length = 40) (hg : g.length < 2^31) (bs : ∀ v ∈ s, v < 256) (bg : ∀ v ∈ g, v < 256)
    (hr : ∀ i, i < 1024 → -6144 ≤ s2 i ∧ s2 i ≤ 6144) :
    World (vE (callD g s s2 h)) 101 hF ∧ (Ends (vE (callD g s s2 h)) (.ret (w32 1)) ↔ Spec.Verify 1024 (Spec.xof (s ++ g)) h s2) := by
  refine ⟨world _, ?_⟩
  have lz := wordsB_len (tF s2)
  have lk := wordsB_len (kF h)
  have W := verify_iff (world (callD g s s2 h)) (frm _ _ _ _ hg hs lz lk) (argM _ _ _ _ hg hs lz lk) (argS _ _ _ _ hg hs lz lk) (argZ _ _ _ _ hg hs lz lk) (argK _ _ _ _ hg hs lz lk)
  have a1 : cdL (vE (callD g s s2 h)) (4 + (160 + lp g.length) + 32) 40 = s := salt_at _ _ _ _ hs bs
  have a2 : cdL (vE (callD g s s2 h)) (4 + 128 + 32) g.length = g := msg_at _ _ _ _ bg
  have a3 := cF_words (fun i => by unfold tF; omega) (s2_at g s _ (wordsB (kF h)) hs lz (wordsB_lt (tF s2)))
  have a4 := cF_words (fun i => by unfold kF; omega) (key_at g s (wordsB (tF s2)) _ hs lz lk (wordsB_lt (kF h)))
  rw [a1, a2] at W
  have k : Spec.Verify 1024 (Spec.xof (s ++ g)) (hW (vE (callD g s s2 h)).toEnv.cd (4 + (2336 + lp g.length) + 32)) (s2W (vE (callD g s s2 h)).toEnv.cd (4 + (256 + lp g.length) + 32)) ↔
      Spec.Verify 1024 (Spec.xof (s ++ g)) h s2 := by
    rw [verify_mq 1024 _ _ h _ fun i hi => ?_]
    · unfold Spec.Verify
      have e : ∀ c, Spec.norm2 1024 c h (s2W (vE (callD g s s2 h)).toEnv.cd (4 + (256 + lp g.length) + 32)) = Spec.norm2 1024 c h s2 := fun c =>
        norm2_s2 1024 c h _ _ fun i hi => by
          have r := hr i hi
          have q := a3 i hi
          unfold s2W
          rw [show cF (vE (callD g s s2 h)).toEnv.cd (4 + (256 + lp g.length) + 32) i = tF s2 i from q]
          unfold tF Spec.centred; omega
      simp only [e]
    · refine (keyPoly_mq 128 96 zeta1024 (fun w v hw hv => ?_) i).trans (keyPoly_resid (M := 128) (by rfl) e1024 (by decide) h i hi)
      have q := a4 (kix w v) (kix_lt (M := 128) rfl hw hv)
      rw [show cF (vE (callD g s s2 h)).toEnv.cd (4 + (2336 + lp g.length) + 32) (kix w v) = kF h (kix w v) from q]
      exact kF_kix h w v hv
  refine W.trans ((and_iff_right ⟨fun i hi => ?_, fun i hi => ?_⟩).trans k)
  · exact Nat.le_trans (Nat.le_of_eq (a3 i hi)) (by unfold tF; omega)
  · exact Nat.le_trans (Nat.le_of_eq (a4 i hi)) (by unfold kF; omega)

end Falcon1024
