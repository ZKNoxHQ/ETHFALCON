/- SPDX-License-Identifier: MIT
   The two kernels as the host sees them: what the call of each one answers, from a run of its own code. -/
import Falcon512.V.Mid
import Falcon512.H.Kern
import Falcon512.Kern
import Falcon4x.Enc
import Falcon1024.Ends
import L12.Reject65
import H4.Link
set_option autoImplicit false

namespace Falcon512.V
open Falcon1024 (Ends ends_unique w32_inj)
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- What the contract finds around it: E runs its bytecode, its two immutables are the addresses a and b; the account a runs the code of the
    hash-to-point kernel, the account b that of the arithmetic one. `hp K` and `kn K` are the frames of a call with the calldata K.
    A frame that returns makes the call succeed with its bytes; a frame that never ends makes it fail (it spends all its gas). -/
structure World (E : Env3) (a b : Nat) (hp kn : List Nat → Env3) : Prop where
  code : img.Ok (fun i => if i = 0 then a else b) E
  point : HelperAt E a H.helperN H.helperLen H.sJds hp
  never : ∀ K, K.length < 2^32 → (∀ r, Evm4.Halted r → ¬ Ends (hp K) r) → E.toEnv.call a K = none
  kernel : HelperAt E b Falcon512.N Falcon512.size Falcon512.J kn

/-- The fields of a signature and of a key are in range: no coefficient of s2 is -2048, every one of the key is below q. -/
def Fields (cd : Nat → UInt8) (sd kd : Nat) : Prop := (∀ i, i < 512 → sF cd sd i ≠ 0) ∧ ∀ i, i < 512 → kF cd kd i ≤ 12288

theorem cd_eq {E : Env3} {K : List Nat} (c : Cd E K) : E.toEnv.cd = MLDSA.KS.Q.cdOfL K := by
  funext x
  apply UInt8.toNat_inj.mp
  rw [c.byte, L12.cdOfL_toNat]
  refine (Nat.mod_eq_of_lt ?_).symm
  rw [← c.byte]; exact UInt8.toNat_lt _

section
variable {E : Env3} {a b : Nat} {hp kn : List Nat → Env3} (X : World E a b hp kn)
include X

theorem point_some {I : List Nat} (hI : ∀ v ∈ I, v < 256) (h40 : 40 ≤ I.length) (hl : I.length < 2^32) {c : Nat → Int} (hc : Spec.HashToPoint (Spec.xof I) 512 c) :
    ∃ B, E.toEnv.call a I = some B ∧ H.PtB c B := by
  have k := X.point.cdb I hI hl
  have hE : H.HCode (hp I) H.sJds := ⟨(X.point.code I).code, (X.point.code I).jd⟩
  obtain ⟨B, r, p⟩ := H.h2p_point hE hI (cd_eq k) k.size h40 (Nat.lt_trans (Nat.add_lt_add_right hl 136) (by decide)) 0 [] hc
  exact ⟨B, X.point.ret I B hl r, p⟩

theorem point_none {I : List Nat} (hI : ∀ v ∈ I, v < 256) (h40 : 40 ≤ I.length) (hl : I.length < 2^32) (hc : ¬ ∃ c, Spec.HashToPoint (Spec.xof I) 512 c) :
    E.toEnv.call a I = none := by
  have k := X.point.cdb I hI hl
  have hE : H.HCode (hp I) H.sJds := ⟨(X.point.code I).code, (X.point.code I).jd⟩
  exact X.never I hl fun r hr => (H.h2p_never hE hI (cd_eq k) k.size h40 (Nat.lt_trans (Nat.add_lt_add_right hl 136) (by decide)) 0 [] hc).not_end r hr
end

/-! The calldata of the arithmetic kernel. -/

/-- Coefficient i of the point: the big-endian pair at 1022 - 2 i. -/
theorem cF_pair {cd : Nat → UInt8} {B : List Nat} (hb : ∀ v ∈ B, v < 256) (hB : B.length = 1024) (h : ∀ x, x < 1024 → (cd x).toNat = B.getD x 0) {i : Nat} (hi : i < 512) :
    cF cd i = 256 * B.getD (1022 - 2 * i) 0 + B.getD (1023 - 2 * i) 0 := by
  have lt : ∀ x, B.getD x 0 < 256 := fun x => by
    by_cases q : x < B.length
    · rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem q]; exact hb _ (List.getElem_mem q)
    · rw [List.getD_eq_getElem?_getD, List.getElem?_eq_none (by omega)]; decide
  have g := digit_of (fun x => (cd x).toNat) (fun _ => UInt8.toNat_lt _) (fun _ e => 256 * B.getD (1022 - 2 * (16 * (i / 16) + e)) 0 + B.getD (1023 - 2 * (16 * (i / 16) + e)) 0)
    (fun _ e => by have := lt (1022 - 2 * (16 * (i / 16) + e)); have := lt (1023 - 2 * (16 * (i / 16) + e)); omega) (992 - 32 * (i / 16)) 0 (i % 16) (by omega) fun j hj => by
      show (cd (992 - 32 * (i / 16) + (32 * 0 + j))).toNat = _
      rw [h _ (by omega)]
      unfold dByte
      have := lt (1022 - 2 * (16 * (i / 16) + (15 - (32 * 0 + j) % 32 / 2)))
      have := lt (1023 - 2 * (16 * (i / 16) + (15 - (32 * 0 + j) % 32 / 2)))
      dsimp only
      split
      · rw [show 992 - 32 * (i / 16) + (32 * 0 + j) = 1022 - 2 * (16 * (i / 16) + (15 - (32 * 0 + j) % 32 / 2)) by omega]; omega
      · rw [show 992 - 32 * (i / 16) + (32 * 0 + j) = 1023 - 2 * (16 * (i / 16) + (15 - (32 * 0 + j) % 32 / 2)) by omega]; omega
  rw [show 16 * (i / 16) + i % 16 = i by omega] at g
  exact g

/-- A field of s2 is read from the 12 first bytes of a word. -/
theorem sF_shift {f g : Nat → UInt8} {p q : Nat} (h : ∀ x, x < 768 → f (p + 40 + x) = g (q + 40 + x)) {i : Nat} (hi : i < 512) : sF f p i = sF g q i := by
  have key : ∀ (f : Nat → UInt8) (p : Nat), sF f p i = wordN 12 (fun a => (f a).toNat) (p + (40 + 12 * (i / 8))) / 2 ^ (12 * (i % 8)) % 2 ^ 12 := by
    intro f p
    unfold sF cdword
    rw [wordAt_eq, show (32 : Nat) = 12 + 20 from rfl, wordN_add, Nat.pow_add 2 160, ← Nat.div_div_eq_div_mul]
    have l := wordN_lt 20 (fun a => (f a).toNat) (p + (40 + 12 * (i / 8)) + 12) fun _ _ => UInt8.toNat_lt _
    rw [show (256 : Nat) ^ 20 = 2 ^ 160 by decide] at l ⊢
    rw [Nat.add_comm (_ * _), Nat.add_mul_div_right _ _ (by decide), Nat.div_eq_of_lt l, Nat.zero_add]
  rw [key, key, wordN_shift 12 _ (fun a => (g a).toNat) _ (q + (40 + 12 * (i / 8))) fun j hj => ?_]
  show (f _).toNat = (g _).toNat
  rw [show p + (40 + 12 * (i / 8)) + j = p + 40 + (12 * (i / 8) + j) by omega, h _ (by omega), show q + 40 + (12 * (i / 8) + j) = q + (40 + 12 * (i / 8)) + j by omega]

/-- The fields of the key are read from 28 words. -/
theorem kF_shift {f g : Nat → UInt8} {p q : Nat} (h : ∀ x, x < 896 → f (p + x) = g (q + x)) {i : Nat} (hi : i < 512) : kF f p i = kF g q i := by
  have w : ∀ k, k < 28 → cdword f (p + 32 * k) = cdword g (q + 32 * k) := fun k hk =>
    Falcon4x.wordAt_congr _ _ _ _ fun j hj => by
      show (f _).toNat = (g _).toNat
      rw [show p + 32 * k + j = p + (32 * k + j) by omega, h _ (by omega), show q + 32 * k + j = q + (32 * k + j) by omega]
  unfold kF
  split
  · rw [w _ (by omega)]
  · refine congrFun (congrFun rfl _) _ |>.trans ?_
    simp only [List.range, List.range.loop, List.foldr]
    rw [w _ (by omega), w _ (by omega), w _ (by omega), w _ (by omega), w _ (by omega), w _ (by omega), w _ (by omega)]

theorem norm2_mq (n : Nat) (c c' h h' s s' : Nat → Int) (ec : ∀ i, i < n → Mq (c i) (c' i)) (eh : ∀ i, i < n → Mq (h i) (h' i)) (es : ∀ i, i < n → s i = s' i) :
    Spec.norm2 n c h s = Spec.norm2 n c' h' s' := by
  have k : ∀ i, negc n s h i = negc n s' h i := fun i => by unfold negc; exact ss_eq fun p hp => by rw [es p hp]
  unfold Spec.norm2
  congr 1
  · refine ss_eq fun i hi => ?_
    have : Spec.s1 n c h s i = Spec.s1 n c' h' s' i := by
      unfold Spec.s1; rw [k i]
      exact centred_mq ((ec i hi).add (negc_mq n s' h h' eh i hi).neg)
    rw [this]
  · exact ss_eq fun i hi => by rw [es i hi]

section
variable {E : Env3} {a b : Nat} {hp kn : List Nat → Env3} (X : World E a b hp kn)
include X

/-- The arithmetic kernel on the point, the key and s2. -/
theorem kernel_ans {c : Nat → Int} {B : List Nat} (hB : H.PtB c B) (kd sd : Nat) :
    ∃ x, (x = 0 ∨ x = 1) ∧ E.toEnv.call b (B ++ (cdL E kd 896 ++ cdL E (sd + 40) 768)) = some (w32 x) ∧
      (x = 1 ↔ Fields E.toEnv.cd sd kd ∧ Spec.norm2 512 c (wireH 64 192 zeta512 E.toEnv.cd kd) (Falcon4x.s2 E.toEnv.cd sd) ≤ Spec.bound 512) := by
  obtain ⟨b1, b2, b3⟩ := hB
  have l1 := cdL_len E kd 896
  have l2 := cdL_len E (sd + 40) 768
  generalize hQ : B ++ (cdL E kd 896 ++ cdL E (sd + 40) 768) = Q
  have lQ : Q.length = 2688 := by rw [← hQ, List.length_append, List.length_append, b1, l1, l2]
  have bQ : ∀ v ∈ Q, v < 256 := by rw [← hQ]; exact app_lt b2 (app_lt (cdL_lt E _ _) (cdL_lt E _ _))
  have hl : Q.length < 2^32 := by rw [lQ]; decide
  have k := X.kernel.cdb Q bQ hl
  have hc := X.kernel.code Q
  have g0 : ∀ x, x < 1024 → ((kn Q).toEnv.cd x).toNat = B.getD x 0 := fun x hx => by rw [k.byte, ← hQ, gd_l _ _ _ (by omega)]
  have g1 : ∀ x, x < 896 → (kn Q).toEnv.cd (1024 + x) = E.toEnv.cd (kd + x) := fun x hx => by
    apply UInt8.toNat_inj.mp
    rw [k.byte, ← hQ, gd_r _ _ _ (by omega), b1, gd_l _ _ _ (by omega), cdL_get E _ _ _ (by omega), show 1024 + x - 1024 = x by omega]
  have g2 : ∀ x, x < 768 → (kn Q).toEnv.cd (1880 + 40 + x) = E.toEnv.cd (sd + 40 + x) := fun x hx => by
    apply UInt8.toNat_inj.mp
    rw [k.byte, ← hQ, gd_r _ _ _ (by omega), b1, gd_r _ _ _ (by omega), l1, cdL_get E _ _ _ (by omega), show 1880 + 40 + x - 1024 - 896 = x by omega]
  have c1 : ∀ i, i < 512 → cF (kn Q).toEnv.cd i = 256 * B.getD (1022 - 2 * i) 0 + B.getD (1023 - 2 * i) 0 := fun i hi => cF_pair b2 b1 g0 hi
  have hI : Falcon512.img.Ok (fun _ => 0) (kn Q) := by
    refine ⟨fun p hp => ?_, fun d hd => ?_, nofun⟩
    · refine hc.code p ?_
      have hp : ([(0, Falcon512.size)].any fun w => Nat.ble w.1 p && Nat.ble (p + 1) w.2) = true := hp
      simp only [List.any_cons, List.any_nil, Bool.or_false, Bool.and_eq_true, Nat.ble_eq] at hp
      exact hp.2
    · refine hc.jd d ?_
      have hd : (false || Falcon512.J.any (Nat.beq d)) = true := hd
      simpa using hd
  obtain ⟨m', T, R, bm, h1, h0⟩ := kernel_run (mem := fun _ => 0) (rds := 0) hI (by rw [k.size, lQ]; decide)
    (fun x hx => by rw [k.byte, List.getD_eq_getElem?_getD, List.getElem?_eq_none (by rw [← k.size]; exact hx)]; rfl) (fun _ => by decide) (by decide) [] fun i hi => by rw [c1 i hi]; exact (b3 i hi).1
  have es : ∀ i, i < 512 → sC (kn Q).toEnv.cd i = sF E.toEnv.cd sd i := fun i hi => sF_shift g2 hi
  have ek : ∀ i, i < 512 → kC (kn Q).toEnv.cd i = kF E.toEnv.cd kd i := fun i hi => kF_shift g1 hi
  have eF : Fld (kn Q).toEnv.cd ↔ Fields E.toEnv.cd sd kd := by
    unfold Fld Fields
    constructor
    · exact fun h => ⟨fun i q => by rw [← es i q]; exact h.1 i q, fun i q => by rw [← ek i q]; exact h.2 i q⟩
    · exact fun h => ⟨fun i q => by rw [es i q]; exact h.1 i q, fun i q => by rw [ek i q]; exact h.2 i q⟩
  have eN : Spec.norm2 512 (fun i => cF (kn Q).toEnv.cd i) (hK (kn Q).toEnv.cd) (sS (kn Q).toEnv.cd) = Spec.norm2 512 c (wireH 64 192 zeta512 E.toEnv.cd kd) (Falcon4x.s2 E.toEnv.cd sd) := by
    refine norm2_mq 512 _ _ _ _ _ _ (fun i hi => ?_) (fun i _ => keyPoly_mq 64 192 zeta512 (fun w v hw hv => ?_) i) fun i hi => ?_
    · show Mq ((cF (kn Q).toEnv.cd i : Nat) : Int) _
      rw [c1 i hi, (b3 i hi).2]
      generalize 256 * B.getD (1022 - 2 * i) 0 + B.getD (1023 - 2 * i) 0 = z
      exact ⟨z / 12289, by omega⟩
    · rw [ek _ (kix_lt (M := 64) rfl hw hv)]; exact Mq.rfl' _
    · show ((sC (kn Q).toEnv.cd i : Nat) : Int) - 2048 = (sF E.toEnv.cd sd i : Nat) - 2048
      rw [es i hi]
  have eb : Spec.bound 512 = 34034726 := by decide
  rw [eF, eN, ← eb] at h1 h0
  have R1 := run_end R (end_return (kn Q) 24255 0 32 T m' 0 [] (isEf_code hI (by decide +kernel)))
  have out : ∀ x, x < 2^256 → wordAt m' 0 = x → readMem m' 0 32 = w32 x := by
    intro x hx e
    refine Host.rm_of_getD _ _ _ _ (by rw [w32, List.length_map, List.length_range]) fun i hi => ?_
    rw [w32, Host.getD_range_map 32 _ i hi, ← e]
    exact (MLDSA.KS.Q.wordN_byte m' 0 bm 32 i hi).symm
  by_cases q : Fields E.toEnv.cd sd kd ∧ Spec.norm2 512 c (wireH 64 192 zeta512 E.toEnv.cd kd) (Falcon4x.s2 E.toEnv.cd sd) ≤ Spec.bound 512
  · rw [out 1 (by decide) (h1 q)] at R1
    exact ⟨1, .inr rfl, X.kernel.ret Q _ hl R1, by simp [q]⟩
  · rw [out 0 (by decide) (h0 q)] at R1
    exact ⟨0, .inl rfl, X.kernel.ret Q _ hl R1, by simp [q]⟩
end

end Falcon512.V
