/- SPDX-License-Identifier: MIT
   The three kernels as the host sees them: what the call of each one answers, from a run of its own code, and the two arithmetic ones together. -/
import Falcon1024v.V.Mid
import Falcon1024v.H.Kern
import Falcon1024v.Kern
import Falcon4x.Enc
import Falcon1024.Final
import L12.Reject65
import H4.Link
set_option autoImplicit false

namespace Falcon1024v.V
open Falcon1024 (Ends ends_unique w32_inj cF Fields s2W hW)
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- What the contract finds around it: E runs its bytecode, its three immutables are the addresses a, b and c, and a has the code hash that the
    contract asks for; the account a runs the code of the hash-to-point kernel, b that of the forward kernel, c that of the inverse one.
    `hp K`, `fw K` and `iv K` are the frames of a call with the calldata K. A frame that returns makes the call succeed with its bytes;
    a frame that never ends makes it fail (it spends all its gas). -/
structure World (E : Env3) (a b c : Nat) (hp fw iv : List Nat → Env3) : Prop where
  code : img.Ok (fun i => if i = 0 then a else if i = 1 then b else c) E
  hash : E.codehash a = HASH
  point : HelperAt E a H.helperN H.helperLen H.sJds hp
  never : ∀ K, K.length < 2^32 → (∀ r, Evm4.Halted r → ¬ Ends (hp K) r) → E.toEnv.call a K = none
  forward : HelperAt E b F.N F.size F.J fw
  inverse : HelperAt E c I.N I.size I.J iv

theorem cd_eq {E : Env3} {K : List Nat} (c : Cd E K) : E.toEnv.cd = MLDSA.KS.Q.cdOfL K := by
  funext x
  apply UInt8.toNat_inj.mp
  rw [c.byte, L12.cdOfL_toNat]
  refine (Nat.mod_eq_of_lt ?_).symm
  rw [← c.byte]; exact UInt8.toNat_lt _

theorem cd_z {E : Env3} {K : List Nat} (c : Cd E K) : ∀ x, E.cdsize ≤ x → (E.toEnv.cd x).toNat = 0 := fun x hx => by
  rw [c.byte, List.getD_eq_getElem?_getD, List.getElem?_eq_none (by rw [← c.size]; exact hx)]; rfl

theorem imgF {E : Env3} (hc : HCode E F.N F.size F.J) : F.img.Ok (fun _ => 0) E := by
  refine ⟨fun p hp => ?_, fun d hd => ?_, nofun⟩
  · refine hc.code p ?_
    have hp : ([(0, F.size)].any fun w => Nat.ble w.1 p && Nat.ble (p + 1) w.2) = true := hp
    simp only [List.any_cons, List.any_nil, Bool.or_false, Bool.and_eq_true, Nat.ble_eq] at hp
    exact hp.2
  · refine hc.jd d ?_
    have hd : (false || F.J.any (Nat.beq d)) = true := hd
    simpa using hd

theorem imgI {E : Env3} (hc : HCode E I.N I.size I.J) : I.img.Ok (fun _ => 0) E := by
  refine ⟨fun p hp => ?_, fun d hd => ?_, nofun⟩
  · refine hc.code p ?_
    have hp : ([(0, I.size)].any fun w => Nat.ble w.1 p && Nat.ble (p + 1) w.2) = true := hp
    simp only [List.any_cons, List.any_nil, Bool.or_false, Bool.and_eq_true, Nat.ble_eq] at hp
    exact hp.2
  · refine hc.jd d ?_
    have hd : (false || I.J.any (Nat.beq d)) = true := hd
    simpa using hd

/-- A word of the bytes that are read from the memory. -/
theorem rm_word (m : Nat → Nat) (a n o : Nat) (h : o + 32 ≤ n) : wordAt (fun i => (readMem m a n).getD i 0) o = wordAt m (a + o) :=
  Falcon4x.wordAt_congr _ _ _ _ fun j hj => by rw [MLDSA.KS.Q.rm_getD _ _ _ _ (by omega), Nat.add_assoc]

theorem rm_byte (m : Nat → Nat) (hm : ∀ x, m x < 256) (a n : Nat) : ∀ v ∈ readMem m a n, v < 256 := by
  intro v hv
  obtain ⟨i, _, rfl⟩ := List.mem_map.mp hv
  exact hm _

/-- A word of a calldata, as a word of its bytes. -/
theorem cd_word {E : Env3} {K : List Nat} (c : Cd E K) (o : Nat) : cdword E.toEnv.cd o = wordAt (fun i => K.getD i 0) o := by
  unfold cdword
  exact Falcon4x.wordAt_congr _ _ _ _ fun j _ => c.byte _

/-- A word of a part of the calldata of the contract. -/
theorem cdL_word (E : Env3) (o n a : Nat) (h : a + 32 ≤ n) : wordAt (fun i => (cdL E o n).getD i 0) a = cdword E.toEnv.cd (o + a) := by
  unfold cdword
  exact Falcon4x.wordAt_congr _ _ _ _ fun j hj => by rw [cdL_get E _ _ _ (by omega), Nat.add_assoc]

section
variable {E : Env3} {a b c : Nat} {hp fw iv : List Nat → Env3} (X : World E a b c hp fw iv)
include X

theorem point_some {I : List Nat} (hI : ∀ v ∈ I, v < 256) (h40 : 40 ≤ I.length) (hl : I.length < 2^32) {p : Nat → Int} (hc : Spec.HashToPoint (Spec.xof I) 1024 p) :
    ∃ B, E.toEnv.call a I = some B ∧ H.PtB p B := by
  have k := X.point.cdb I hI hl
  have hE : H.HCode (hp I) H.sJds := ⟨(X.point.code I).code, (X.point.code I).jd⟩
  obtain ⟨B, r, p⟩ := H.h2p_point hE hI (cd_eq k) k.size h40 (Nat.lt_trans (Nat.add_lt_add_right hl 136) (by decide)) 0 [] hc
  exact ⟨B, X.point.ret I B hl r, p⟩

theorem point_none {I : List Nat} (hI : ∀ v ∈ I, v < 256) (h40 : 40 ≤ I.length) (hl : I.length < 2^32) (hc : ¬ ∃ p, Spec.HashToPoint (Spec.xof I) 1024 p) :
    E.toEnv.call a I = none := by
  have k := X.point.cdb I hI hl
  have hE : H.HCode (hp I) H.sJds := ⟨(X.point.code I).code, (X.point.code I).jd⟩
  exact X.never I hl fun r hr => (H.h2p_never hE hI (cd_eq k) k.size h40 (Nat.lt_trans (Nat.add_lt_add_right hl 136) (by decide)) 0 [] hc).not_end r hr

/-- The forward kernel on s2. -/
theorem fwd_ans (sd : Nat) : ∃ O, E.toEnv.call b (cdL E sd 2048) = some O ∧ O.length = 4160 ∧ (∀ v ∈ O, v < 256) ∧
    (wordAt (fun i => O.getD i 0) 4096 = 0 ↔ ∀ i, i < 1024 → cF E.toEnv.cd sd i ≤ 12288) ∧
    ((∀ i, i < 1024 → cF E.toEnv.cd sd i ≤ 12288) →
      ((wordAt (fun i => O.getD i 0) 4128 : Nat) : Int) = (ss 1024 fun i => s2W E.toEnv.cd sd i * s2W E.toEnv.cd sd i) ∧
      ∀ w, w < 128 → ∀ j, j < 8 → dg (wordAt (fun i => O.getD i 0) (32 * w)) j ≤ 12288 ∧
        Mq (dg (wordAt (fun i => O.getD i 0) (32 * w)) j) (ss 64 fun k => (F.cfg.zs.getD (w / 2) 0 : Int) ^ k * s2W E.toEnv.cd sd (16 * k + 8 * (w % 2) + j))) := by
  have lz := cdL_len E sd 2048
  have hl : (cdL E sd 2048).length < 2^32 := by rw [lz]; decide
  have k := X.forward.cdb _ (cdL_lt E sd 2048) hl
  have hI := imgF (X.forward.code (cdL E sd 2048))
  obtain ⟨m', T, R, bm, h0, h1⟩ := fwd_run (mem := fun _ => 0) (rds := 0) hI (by rw [k.size, lz]; decide) (cd_z k) (fun _ => by decide) (by decide) []
  have R1 := run_end R (end_return (fw (cdL E sd 2048)) 20576 0 4160 T m' 0 [] (isEf_code hI (by decide +kernel)))
  have e : ∀ i, i < 1024 → fl (fw (cdL E sd 2048)).toEnv.cd 0 i = cF E.toEnv.cd sd i := fun i hi => by
    unfold fl cF
    rw [cd_word k, cdL_word E _ _ _ (by omega), Nat.zero_add]
  have g : (∀ i, i < 1024 → fl (fw (cdL E sd 2048)).toEnv.cd 0 i ≤ 12288) ↔ ∀ i, i < 1024 → cF E.toEnv.cd sd i ≤ 12288 :=
    ⟨fun h i hi => by rw [← e i hi]; exact h i hi, fun h i hi => by rw [e i hi]; exact h i hi⟩
  refine ⟨_, X.forward.ret _ _ hl R1, MLDSA.KS.Q.rm_length _ _ _, rm_byte _ bm _ _, ?_, fun f => ?_⟩
  · rw [rm_word _ _ _ _ (by decide), Nat.zero_add, h0, g]
  · obtain ⟨n1, n2⟩ := h1 (g.mpr f)
    refine ⟨?_, fun w hw j hj => ?_⟩
    · rw [rm_word _ _ _ _ (by decide), Nat.zero_add, n1]
      exact ss_eq fun i hi => by rw [e i hi]; rfl
    · rw [rm_word _ _ _ _ (by omega), Nat.zero_add]
      refine ⟨(n2 w hw j hj).1, (n2 w hw j hj).2.trans (ss_mq fun k hk => (Mq.rfl' _).mul ?_)⟩
      rw [e _ (by omega)]; exact centred_self _
end

theorem s1_mq (h s : Nat → Int) {c c' : Nat → Int} {i : Nat} (e : Mq (c i) (c' i)) : Spec.s1 1024 c h s i = Spec.s1 1024 c' h s i := by
  unfold Spec.s1
  generalize negc 1024 s h i = z
  exact centred_mq (e.add (Mq.rfl' (-z)))

/-! The calldata of the inverse kernel. -/

/-- Coefficient i of the point: the big-endian pair at 2046 - 2 i, in the field i of the words from the end. -/
theorem hp_pair {cd : Nat → UInt8} {P : List Nat} (hb : ∀ v ∈ P, v < 256) (hP : P.length = 2048) (h : ∀ x, x < 2048 → (cd (6144 + x)).toNat = P.getD x 0) {i : Nat} (hi : i < 1024) :
    hp cd i = 256 * P.getD (2046 - 2 * i) 0 + P.getD (2047 - 2 * i) 0 := by
  have lt : ∀ x, P.getD x 0 < 256 := fun x => by
    by_cases q : x < P.length
    · rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem q]; exact hb _ (List.getElem_mem q)
    · rw [List.getD_eq_getElem?_getD, List.getElem?_eq_none (by omega)]; decide
  have g := digit_of (fun x => (cd x).toNat) (fun _ => UInt8.toNat_lt _) (fun _ e => 256 * P.getD (2046 - 2 * (16 * (i / 16) + e)) 0 + P.getD (2047 - 2 * (16 * (i / 16) + e)) 0)
    (fun _ e => by have := lt (2046 - 2 * (16 * (i / 16) + e)); have := lt (2047 - 2 * (16 * (i / 16) + e)); omega) (8160 - 32 * (i / 16)) 0 (i % 16) (by omega) fun j hj => by
      show (cd (8160 - 32 * (i / 16) + (32 * 0 + j))).toNat = _
      rw [show 8160 - 32 * (i / 16) + (32 * 0 + j) = 6144 + (2016 - 32 * (i / 16) + j) by omega, h _ (by omega)]
      unfold dByte
      have := lt (2046 - 2 * (16 * (i / 16) + (15 - (32 * 0 + j) % 32 / 2)))
      have := lt (2047 - 2 * (16 * (i / 16) + (15 - (32 * 0 + j) % 32 / 2)))
      dsimp only
      split
      · rw [show 2016 - 32 * (i / 16) + j = 2046 - 2 * (16 * (i / 16) + (15 - (32 * 0 + j) % 32 / 2)) by omega]; omega
      · rw [show 2016 - 32 * (i / 16) + j = 2047 - 2 * (16 * (i / 16) + (15 - (32 * 0 + j) % 32 / 2)) by omega]; omega
  rw [show 16 * (i / 16) + i % 16 = i by omega] at g
  exact g

section
variable {E : Env3} {a b c : Nat} {hp' fw iv : List Nat → Env3} (X : World E a b c hp' fw iv)
include X

/-- The inverse kernel on what the forward one returned, the key and the point. -/
theorem inv_ans {p : Nat → Int} {P O : List Nat} (hP : H.PtB p P) (kd sd : Nat) (lO : O.length = 4160) (bO : ∀ v ∈ O, v < 256) :
    ∃ L, E.toEnv.call c (O.take 4096 ++ (cdL E kd 2048 ++ P)) = some L ∧ L.length = 64 ∧
      (wordAt (fun i => L.getD i 0) 0 = 0 ↔ ∀ i, i < 1024 → cF E.toEnv.cd kd i ≤ 12288) ∧
      ((∀ i, i < 1024 → cF E.toEnv.cd kd i ≤ 12288) →
        (∀ w, w < 128 → ∀ j, j < 8 → dg (wordAt (fun i => O.getD i 0) (32 * w)) j ≤ 12288 ∧
          Mq (dg (wordAt (fun i => O.getD i 0) (32 * w)) j) (ss 64 fun k => (F.cfg.zs.getD (w / 2) 0 : Int) ^ k * s2W E.toEnv.cd sd (16 * k + 8 * (w % 2) + j))) →
        ((wordAt (fun i => L.getD i 0) 32 : Nat) : Int) =
          ss 1024 fun i => Spec.s1 1024 p (hW E.toEnv.cd kd) (s2W E.toEnv.cd sd) i * Spec.s1 1024 p (hW E.toEnv.cd kd) (s2W E.toEnv.cd sd) i) := by
  obtain ⟨b1, b2, b3⟩ := hP
  have l1 := cdL_len E kd 2048
  have lt : (O.take 4096).length = 4096 := by rw [List.length_take, lO]; decide
  have bt : ∀ v ∈ O.take 4096, v < 256 := fun v hv => bO v (List.mem_of_mem_take hv)
  generalize hQ : O.take 4096 ++ (cdL E kd 2048 ++ P) = Q
  have lQ : Q.length = 8192 := by rw [← hQ, List.length_append, List.length_append, lt, l1, b1]
  have bQ : ∀ v ∈ Q, v < 256 := by rw [← hQ]; exact app_lt bt (app_lt (cdL_lt E _ _) b2)
  have hl : Q.length < 2^32 := by rw [lQ]; decide
  have k := X.inverse.cdb Q bQ hl
  have hI := imgI (X.inverse.code Q)
  obtain ⟨m', T, R, bm, h0, h1⟩ := inv_run (mem := fun _ => 0) (rds := 0) hI (by rw [k.size, lQ]; decide) (cd_z k) (fun _ => by decide) (by decide) []
  have R1 := run_end R (end_return (iv Q) 20135 4096 64 T m' 0 [] (isEf_code hI (by decide +kernel)))
  have g0 : ∀ o, o + 32 ≤ 4096 → cdword (iv Q).toEnv.cd o = wordAt (fun i => O.getD i 0) o := fun o ho => by
    rw [cd_word k, ← hQ]
    exact Falcon4x.wordAt_congr _ _ _ _ fun j hj => by
      rw [gd_l _ _ _ (by omega), List.getD_eq_getElem?_getD, List.getElem?_take_of_lt (by omega), ← List.getD_eq_getElem?_getD]
  have g1 : ∀ i, i < 1024 → fl (iv Q).toEnv.cd 4096 i = cF E.toEnv.cd kd i := fun i hi => by
    unfold fl cF
    rw [cd_word k, ← hQ, ← cdL_word E kd 2048 _ (by omega)]
    refine congrArg (d16 · _) (Falcon4x.wordAt_congr _ _ _ _ fun j hj => ?_)
    rw [gd_r _ _ _ (by omega), lt, gd_l _ _ _ (by omega), show 4096 + 32 * (i / 16) + j - 4096 = 32 * (i / 16) + j by omega]
  have g2 : ∀ i, i < 1024 → Mq (hp (iv Q).toEnv.cd i : Nat) (p i) := fun i hi => by
    rw [hp_pair b2 b1 (fun x hx => by rw [k.byte, ← hQ, gd_r _ _ _ (by omega), gd_r _ _ _ (by omega), lt, l1, show 6144 + x - 4096 - 2048 = x by omega]) hi, (b3 i hi).2]
    exact (Mq.mod _).symm
  have g : (∀ i, i < 1024 → fl (iv Q).toEnv.cd 4096 i ≤ 12288) ↔ ∀ i, i < 1024 → cF E.toEnv.cd kd i ≤ 12288 :=
    ⟨fun h i hi => by rw [← g1 i hi]; exact h i hi, fun h i hi => by rw [g1 i hi]; exact h i hi⟩
  refine ⟨_, X.inverse.ret _ _ hl R1, MLDSA.KS.Q.rm_length _ _ _, ?_, fun f hO => ?_⟩
  · rw [rm_word _ _ _ _ (by decide), h0, g]
  · have ea : ∀ w, w < 128 → ∀ j, al (iv Q).toEnv.cd w j = dg (wordAt (fun i => O.getD i 0) (32 * w)) j := fun w hw j => by
      unfold al; rw [g0 _ (by omega)]
    have n := h1 (g.mpr f) (fun w hw j hj => by rw [ea w hw]; exact (hO w hw j hj).1) (s2W E.toEnv.cd sd) (hW E.toEnv.cd kd)
      (fun w hw j hj => by
        have q1 := (hO (2 * (w / 2)) (by omega) j hj).2
        have q2 := (hO (2 * (w / 2) + 1) (by omega) j hj).2
        rw [show 2 * (w / 2) / 2 = w / 2 by omega, show 2 * (w / 2) % 2 = 0 by omega] at q1
        rw [show (2 * (w / 2) + 1) / 2 = w / 2 by omega, show (2 * (w / 2) + 1) % 2 = 1 by omega] at q2
        rw [ea _ (by omega), ea _ (by omega)]
        exact layer7 (root hw).2 q1 q2)
      (fun w hw v hv => by
        rw [g1 _ (by have := sg_lt hw; unfold kix; omega), (root hw).1]
        exact keyPoly_ok z1024 (fun w v => (cF E.toEnv.cd kd (kix w v) : Nat)) (sg w) v (sg_lt hw) hv)
    rw [rm_word _ _ _ _ (by decide), n]
    refine ss_eq fun i hi => ?_
    have : Spec.s1 1024 (fun i => hp (iv Q).toEnv.cd i) (hW E.toEnv.cd kd) (s2W E.toEnv.cd sd) i = Spec.s1 1024 p (hW E.toEnv.cd kd) (s2W E.toEnv.cd sd) i := by
      exact s1_mq _ _ (g2 i hi)
    rw [this]
end

/-- The norm of centred numbers fits a word. -/
theorem centred_abs (x : Int) : -6144 ≤ Spec.centred x ∧ Spec.centred x ≤ 6144 := by unfold Spec.centred; omega

theorem ss_small {f : Nat → Int} (h : ∀ i, f i ≤ 37748736) : ∀ n, ss n f ≤ n * 37748736
  | 0 => by simp [ss]
  | n + 1 => by simp only [ss]; have := ss_small h n; have := h n; omega

theorem sq_small {x : Int} (h : -6144 ≤ x ∧ x ≤ 6144) : x * x ≤ 37748736 := by
  have a : 0 ≤ (6144 - x) * (6144 + x) := Int.mul_nonneg (by omega) (by omega)
  have e : (6144 - x) * (6144 + x) = 37748736 - x * x := by grind
  omega

theorem norm2_small (c h s : Nat → Int) (hs : ∀ i, -6144 ≤ s i ∧ s i ≤ 6144) : Spec.norm2 1024 c h s ≤ 2 * (1024 * 37748736) := by
  have a := ss_small (f := fun i => Spec.s1 1024 c h s i * Spec.s1 1024 c h s i) (fun i => sq_small (centred_abs _)) 1024
  have b := ss_small (f := fun i => s i * s i) (fun i => sq_small (hs i)) 1024
  have e : Spec.norm2 1024 c h s = ss 1024 (fun i => Spec.s1 1024 c h s i * Spec.s1 1024 c h s i) + ss 1024 (fun i => s i * s i) := rfl
  rw [e]; omega

end Falcon1024v.V
