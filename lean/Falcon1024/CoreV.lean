/- SPDX-License-Identifier: MIT
   _verify from the arrays in memory to its answer, the squared norm, in the words of the specification. -/
import Falcon1024.SmpL
import Falcon1024.AbsR
import Falcon1024.NormL
import Falcon4x.End
import Falcon4x.Key
set_option autoImplicit false

namespace Falcon1024
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim MLDSA.KS.Host

/-- The candidates of the contract are those of the stream. -/
theorem cand_xof (I : List Nat) (t : Nat) : lcand (Lane (absorb keccakF I) (t / 4)) (t % 4) = Spec.cand (Spec.xof I) t := by
  have a : Spec.xof I (2 * t) = Lane (absorb keccakF I) (t / 4) / 256^(2 * (t % 4)) % 256 := by
    unfold Spec.xof Lane
    rw [show 2 * t / 136 = t / 4 / 17 by omega, show 2 * t % 136 / 8 = t / 4 % 17 by omega, show 2 * t % 136 % 8 = 2 * (t % 4) by omega]
  have b : Spec.xof I (2 * t + 1) = Lane (absorb keccakF I) (t / 4) / 256^(2 * (t % 4) + 1) % 256 := by
    unfold Spec.xof Lane
    rw [show (2 * t + 1) / 136 = t / 4 / 17 by omega, show (2 * t + 1) % 136 / 8 = t / 4 % 17 by omega, show (2 * t + 1) % 136 % 8 = 2 * (t % 4) + 1 by omega]
  unfold Spec.cand lcand
  rw [a, b]

theorem absorbN_lt : ∀ (k : Nat) (S : Nat → Nat) (I : List Nat) (i : Nat), absorbN keccakF k S I i < 2^64
  | 0, _, _, _ => keccakF_lt _ _
  | n + 1, S, I, i => absorbN_lt n (keccakF (xorBlock S (I.take 136))) (I.drop 136) i
theorem absorb_lt (I : List Nat) (i : Nat) : absorb keccakF I i < 2^64 := absorbN_lt _ _ _ _

/-- The coefficients of s2 between -6144 and 6144, from the fields of the words at a. -/
def cS (m : Nat → Nat) (a i : Nat) : Int := Spec.centred (fA m a i : Nat)

theorem centred_mq' (a : Int) : Mq a (Spec.centred a) := ⟨(a + 6144) / 12289, by unfold Spec.centred; omega⟩

theorem negc_mqs (n : Nat) (s s' h : Nat → Int) (e : ∀ i, i < n → Mq (s i) (s' i)) (i : Nat) : Mq (negc n s h i) (negc n s' h i) := by
  unfold negc
  exact ss_mq fun p hp => (e p hp).mul (Mq.rfl' _)

theorem rsum16 (f : Nat → Nat) : ∀ n, rsum (fun i => rsum (fun j => f (16 * i + j)) 16) n = rsum f (16 * n)
  | 0 => rfl
  | n + 1 => by rw [show 16 * (n + 1) = 16 * n + 16 by omega, rsum_add f, ← rsum16 f n]; rfl

/-- The squared norm of s2. -/
theorem n2_sum {m : Nat → Nat} {N : Nat} (h : N + rsum (fun i => wsum (wordAt m (160 + 32 * i))) 64 = 38654705664) :
    (N : Int) = ss 1024 fun i => cS m 160 i * cS m 160 i := by
  have e : rsum (fun i => wsum (wordAt m (160 + 32 * i))) 64 = rsum (fun i => cen (fA m 160 i) 0) 1024 := by
    rw [show 1024 = 16 * 64 by rfl, ← rsum16]
    refine rsum_congr 64 fun i _ => rsum_congr 16 fun j hj => ?_
    unfold fA
    rw [show (16 * i + j) / 16 = i by omega, show (16 * i + j) % 16 = j by omega]
  have q := rsum_ss (fun i => cen (fA m 160 i) 0) (fun i => cS m 160 i * cS m 160 i) 37748736 1024 fun i _ => by
    rw [cen_sq]; unfold cS; rw [show ((fA m 160 i : Nat) : Int) + ((0 : Nat) : Int) = (fA m 160 i : Nat) by omega]
  rw [e] at h
  rw [← q]; omega

/-- The fields are below q. -/
def FieldsM (m : Nat → Nat) : Prop := (∀ i, i < 1024 → fA m 160 i ≤ 12288) ∧ (∀ i, i < 1024 → fA m 2240 i ≤ 12288)

theorem fields_words (m : Nat → Nat) (a : Nat) : (∀ i, i < 64 → ∀ j, j < 16 → d16 (wordAt m (a + 32 * i)) j ≤ 12288) ↔ ∀ i, i < 1024 → fA m a i ≤ 12288 := by
  constructor
  · intro h i hi; exact h (i / 16) (by omega) (i % 16) (by omega)
  · intro h i hi j hj
    have := h (16 * i + j) (by omega)
    unfold fA at this
    rwa [show (16 * i + j) / 16 = i by omega, show (16 * i + j) % 16 = j by omega] at this

/-- The first groups that hold the point. -/
theorem point_enough {s : Nat → Nat} : (∃ c, Spec.HashToPoint s 1024 c) ↔ ∃ G, 1024 ≤ (accd (Spec.cand s) G).length := by
  constructor
  · rintro ⟨c, k, h, -⟩
    refine ⟨k, ?_⟩
    obtain ⟨l, e⟩ := kept_prefix s k (15 * k)
    have : (Spec.kept s (16 * k)).length = (Spec.kept s k ++ l).length := by rw [← e]; congr 2; omega
    rw [kept_accd', List.length_map, List.length_append] at this
    omega
  · rintro ⟨G, h⟩
    exact ⟨_, pt_h2p s 1024 G h _ (fun j hj i hi => accd_agree (Spec.cand s) 1024 j G i hj h hi)⟩

theorem s1_part {s : Nat → Nat} {G : Nat} (hG : 1024 ≤ (accd (Spec.cand s) G).length) {c h s2 : Nat → Int} {g : Nat → Nat} (hc : Spec.HashToPoint s 1024 c)
    (hg : ∀ i, i < 1024 → Mq (g i) (- negc 1024 s2 h i)) :
    ((K0 - ssum (accd (Spec.cand s) G) g 1024 : Nat) : Int) = ss 1024 fun i => Spec.s1 1024 c h s2 i * Spec.s1 1024 c h s2 i := by
  have P := pt_h2p s 1024 G hG (fun i => (accd (Spec.cand s) G).getD i 0) (fun j hj i hi => accd_agree (Spec.cand s) 1024 j G i hj hG hi)
  have e := h2p_unique hc P
  exact s1_sum 1024 (fun i => (accd (Spec.cand s) G).getD i 0) g c h s2 (fun i hi => by rw [e i hi]; exact (Mq.mod _).symm) hg

section
variable {E : Env3} {a : Nat} (hI : ∀ G : Nat → Nat, G 0 = a → img.Ok G E) (hs : E.cdsize < 2^64) (hz : ∀ x, E.cdsize ≤ x → (E.toEnv.cd x).toNat = 0)
  (ha : a < 2^256) (hP : PermH E a) {m : Nat → Nat} {B : Nat} (M : Mem0 m B) {T : List Nat} {r : Nat} (hr : r < 2^256) {b : List Nat} {salt msg : List Nat}
  (hml : msg.length < 2^33) (G : MsgM m salt msg) (hB : 4416 + msg.length ≤ B)
include hI hs hz ha hP M hr hml G hB

omit hP hml G hB in
/-- A field out of range: the answer is 2^256 - 1. -/
theorem core_bad (hf : ¬ FieldsM m) : ∃ m' r' b', Run E ⟨1428, [4288, 4384, a, 128, 2208, 1344] ++ T, m, r⟩ b ⟨1344, [2^256 - 1] ++ T, m', r'⟩ b' := by
  have hI0 := hI (fun _ => a) rfl
  obtain ⟨n1, n2⟩ := norm_run hI0 hs M.byte (T := T) hr (b := b) ha M.l1
  by_cases h : ∀ i, i < 64 → ∀ j, j < 16 → d16 (wordAt m (160 + 32 * i)) j ≤ 12288
  · obtain ⟨N, hN, r1⟩ := n1 h
    obtain ⟨m', -, -, -, -, k1, -⟩ := arith_run (F := fun _ => a) hI hs hz M (T := T) hr (b := b) ha (N := N) (by omega)
    exact ⟨m', r, b, run_trans r1 (k1 fun k => hf ⟨(fields_words m 160).mp h, k⟩)⟩
  · exact ⟨m, r, b, n2 h⟩

/-- The fields in range: the squared norm if there is a point, and no end if there is none. -/
theorem core_ok (hf : FieldsM m) {h : Nat → Int} (hK : KeyM m 2240 h) :
    (∀ c, Spec.HashToPoint (Spec.xof (salt ++ msg)) 1024 c → ∃ (x : Nat) (m' : Nat → Nat) (r' : Nat) (b' : List Nat), (x : Int) = Spec.norm2 1024 c h (cS m 160) ∧ x ≤ 2 * K0 ∧
      Run E ⟨1428, [4288, 4384, a, 128, 2208, 1344] ++ T, m, r⟩ b ⟨1344, [x] ++ T, m', r'⟩ b') ∧
    ((¬ ∃ c, Spec.HashToPoint (Spec.xof (salt ++ msg)) 1024 c) → NoEnd E ⟨1428, [4288, 4384, a, 128, 2208, 1344] ++ T, m, r⟩ b) := by
  have hI0 := hI (fun _ => a) rfl
  have lo := M.lo
  have hi := M.hi
  obtain ⟨N, hN, r1⟩ := (norm_run hI0 hs M.byte (T := T) hr (b := b) ha M.l1).1 ((fields_words m 160).mpr hf.1)
  obtain ⟨m1, y1, p1, p2, f1, -, k2⟩ := arith_run (F := fun _ => a) hI hs hz M (T := T) hr (b := b) ha (N := N) (by omega)
  obtain ⟨r2, k3⟩ := k2 hf.2
  have k3 := k3 hf.1 h hK
  have G1 : MsgM m1 salt msg := by
    obtain ⟨l1, l2, sl, b1, b2⟩ := G
    refine ⟨?_, ?_, sl, fun j hj => ?_, fun j hj => ?_⟩
    · rw [Rec.wordAt_congr m1 m _ fun j hj => f1 _ (by omega) (by omega)]; exact l1
    · rw [Rec.wordAt_congr m1 m _ fun j hj => f1 _ (by omega) (by omega)]; exact l2
    · rw [f1 _ (by omega) (by omega)]; exact b1 j hj
    · rw [f1 _ (by omega) (by omega)]; exact b2 j hj
  obtain ⟨m2, r', b2, hr', r3, y2, st, f2⟩ := absorb_run hI0 hs hz (T := T) ha hP (p := B + 8512) (n2 := N) (X := B + 10592) y1 hr (b := b) (by omega) hml p1 p2 G1 (by omega) (by omega) (by omega)
  have run := run_trans r1 (run_trans r2 r3)
  have hA : ∀ i, absorb keccakF (salt ++ msg) i < 2^64 := absorb_lt _
  have V : BI m2 (absorb keccakF (salt ++ msg)) (B + 10592) 0 m2 := by
    refine ⟨y2, st, fun j hj => ?_, fun _ _ => rfl⟩
    rw [bc_zero] at hj; exact absurd hj (Nat.not_lt_zero _)
  have hci : ∀ j, j < 1024 → fA m2 (B + 8512 + 32) j = fA m1 (B + 8544) j := by
    intro j hj
    unfold fA
    rw [show B + 8512 + 32 = B + 8544 by omega, Rec.wordAt_congr m2 m1 _ fun x hx => f2 _ (by omega) (by omega)]
  have e0 : ([0, B + 8512, B + 10592, 0, N, 38654705664, 1344, B + 10592 + 96, a] : List Nat) =
      bst a (B + 8512) (B + 10592) (accd (Spec.cand (Spec.xof (salt ++ msg))) (bg 0)).length N (lft (Spec.cand (Spec.xof (salt ++ msg))) (fA m1 (B + 8544)) (bg 0)) (bc 0) := by
    rw [bg_zero, bc_zero]; rfl
  rw [e0] at run
  constructor
  · intro c hc
    obtain ⟨g, hg⟩ := point_enough.mp ⟨c, hc⟩
    obtain ⟨m3, r3', b3, -, r4⟩ := sample_run hI0 hs (T := T) ha hP hA (by omega) (by omega) (s1 := B + 8512) (n2 := N) (by omega) (by omega) hci (fun j hj => (k3 j hj).1) (cand_xof _) hg g 0
      (b := b2) (by rw [Nat.zero_add]; exact bg_ge g) V hr' (by rw [bg_zero]; exact (by decide : 0 < 1024))
    refine ⟨_, m3, r3', b3, ?_, ?_, run_trans run r4⟩
    · have a1 := n2_sum hN
      have a2 := s1_part hg hc (h := h) (s2 := cS m 160) (g := fA m1 (B + 8544)) fun i hi => (k3 i hi).2.trans (negc_mqs 1024 _ _ h (fun i _ => centred_mq' _) i).neg
      unfold Spec.norm2
      rw [← a1, ← a2]; omega
    · have := Nat.sub_le K0 (ssum (accd (Spec.cand (Spec.xof (salt ++ msg))) g) (fA m1 (B + 8544)) 1024)
      unfold K0 at *; omega
  · intro hn
    refine NoEnd.back run ?_
    exact sample_never hI0 hs (T := T) ha hP hA (by omega) (by omega) (s1 := B + 8512) (n2 := N) (by omega) (by omega) hci (fun j hj => (k3 j hj).1) (cand_xof _)
      (fun g => Nat.lt_of_not_le fun q => hn (point_enough.mpr ⟨g, q⟩)) V hr'
end

end Falcon1024
