/- SPDX-License-Identifier: MIT
   Calls that ZKNOX_falcon512 accepts and refuses, with no hypothesis left: the salt and the digest are 72 zero bytes, s2 = 1 and h is the
   point of the hash, so that s1 = 0. SHAKE256 is computed by the kernel of Lean. The count of the candidates is that of Falcon4x/Vac.lean. -/
import Falcon512.V.Wit
import Falcon4x.Zero
set_option autoImplicit false
set_option maxRecDepth 8000

namespace Falcon512.V
open Falcon1024 (Ends)
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- The number of candidates under 5 q among those that a list of bytes holds. -/
def cnt : List Nat → Nat
  | a :: b :: l => (if 256 * a + b < 61445 then 1 else 0) + cnt l
  | _ => 0

theorem cnt_ok (s : Nat → Nat) : ∀ (k o : Nat) (l : List Nat), l.length = 2 * k → (∀ x, x < 2 * k → s (2 * o + x) = l.getD x 0) →
    ((((List.range' o k).map (Spec.cand s)).filter (· < 5 * 12289)).length) = cnt l
  | 0, _, l, h, _ => by rw [List.length_eq_zero_iff.mp (by omega : l.length = 0)]; rfl
  | k + 1, o, l, h, hs => by
    match l, h with
    | a :: b :: l, h =>
      have h0 := hs 0 (by omega)
      have h1 := hs 1 (by omega)
      have e : Spec.cand s o = 256 * a + b := by unfold Spec.cand; rw [show 2 * o = 2 * o + 0 from rfl, h0, show 2 * o + 0 + 1 = 2 * o + 1 from rfl, h1]; rfl
      have ih := cnt_ok s k (o + 1) l (by simpa using by simp at h; omega) fun x hx => by
        have := hs (x + 2) (by omega)
        rw [show 2 * (o + 1) + x = 2 * o + (x + 2) by omega, this]; rfl
      rw [List.range'_succ, List.map_cons, List.filter_cons, e, cnt]
      by_cases c : 256 * a + b < 61445
      · rw [if_pos (by simpa using c), if_pos c, List.length_cons, ih]; omega
      · rw [if_neg (by simpa using c), if_neg c, ih]; omega

/-- The same, evaluated from the left. -/
def cntA : Nat → List Nat → Nat → Nat
  | 0, _, n => n
  | k + 1, l, n => H4.fN (n + if 256 * l.headD 0 + l.tail.headD 0 < 61445 then 1 else 0) fun n => cntA k l.tail.tail n

theorem cntA_eq : ∀ (k : Nat) (l : List Nat) (n : Nat), l.length = 2 * k → cntA k l n = n + cnt l
  | 0, l, n, h => by rw [List.length_eq_zero_iff.mp (by omega : l.length = 0)]; rfl
  | k + 1, a :: b :: l, n, h => by
    rw [cntA, H4.fN_eq, cntA_eq k _ _ (by simp at h ⊢; omega), cnt]
    show n + (if 256 * a + b < 61445 then 1 else 0) + cnt l = _
    omega

/-- n blocks from the state S, a counted already. -/
def runB : Nat → List Nat → Nat → Nat
  | 0, _, a => a
  | n + 1, S, a => runB n (Host.keccakL S) (cntA 68 (Host.squeezeL S 136) a)

theorem runB_step {n : Nat} {S S' : List Nat} {a a' : Nat} (h : Host.keccakL S = S') (c : Nat.beq (cntA 68 (Host.squeezeL S 136) a) a' = true) :
    runB (n + 1) S a = runB n S' a' := by rw [runB, h, Nat.eq_of_beq_eq_true c]

theorem keccakL_congr {S S' : List Nat} (h : ∀ i, i < 25 → S.getD i 0 = S'.getD i 0) : Host.keccakL S = Host.keccakL S' := by
  unfold Host.keccakL
  have : ((Array.range 25).map fun i => UInt64.ofNat (S.getD i 0)) = (Array.range 25).map fun i => UInt64.ofNat (S'.getD i 0) := by
    apply Array.map_congr_left; intro i hi; rw [h i (by simpa using hi)]
  rw [this]

theorem runB_ok (T : List Nat) : ∀ (n b : Nat) (S : List Nat) (a : Nat), (∀ i, i < 25 → S.getD i 0 = pw b (Host.absorb Host.keccakF T) i) →
    runB n S a = a + (((List.range' (68 * b) (68 * n)).map (Spec.cand (Spec.xof T))).filter (· < 5 * 12289)).length
  | 0, _, _, _, _ => rfl
  | n + 1, b, S, a, h => by
    have e : ∀ i, i < 25 → (Host.keccakL S).getD i 0 = pw (b + 1) (Host.absorb Host.keccakF T) i := by
      intro i _
      exact congrArg (fun l => l.getD i 0) (keccakL_congr fun i hi => (h i hi).trans (Host.getD_range_map 25 _ i hi).symm)
    have c := cnt_ok (Spec.xof T) 68 (68 * b) (Host.squeezeL S 136) (by simp [Host.squeezeL]) fun x hx => by
      unfold Spec.xof Host.squeezeL
      rw [Host.getD_range_map 136 _ x (by omega), show (2 * (68 * b) + x) / 136 = b by omega, show (2 * (68 * b) + x) % 136 = x by omega, h _ (by omega)]
    rw [runB, cntA_eq 68 _ _ (by simp [Host.squeezeL]), ← c, runB_ok T n (b + 1) _ _ e, Nat.mul_add 68 n 1,
      Nat.add_comm (68 * n), List.range'_append_1.symm, List.map_append, List.filter_append, List.length_append]
    rw [show 68 * b + 68 * 1 = 68 * (b + 1) by omega, Nat.mul_one]
    omega

theorem drawn_of (n L m : Nat) (T : List Nat) (hT : T.length < 136) (hm : 68 * m ≤ 16 * ((544 * L + 816) / 32))
    (h : n ≤ runB m (Host.keccakL (Host.xorBlockL (List.replicate 25 0) (Host.padBlock T))) 0) : Drawn n L T := by
  rw [runB_ok T m 0 _ 0 fun i hi => ?_] at h
  · unfold Drawn Spec.kept
    rw [List.length_map, List.range_eq_range', show 16 * ((544 * L + 816) / 32) = 68 * m + (16 * ((544 * L + 816) / 32) - 68 * m) by omega,
      ← List.range'_append_1, List.map_append, List.filter_append, List.length_append]
    rw [Nat.mul_zero] at h
    omega
  · show _ = Host.absorbN Host.keccakF (T.length / 136) (fun _ => 0) T i
    rw [Nat.div_eq_of_lt hT]
    exact (Host.absorbN_list Host.keccakL 0 (fun _ => 0) (List.replicate 25 0) T (fun i hi => by
      rw [List.getD_eq_getElem?_getD, List.getElem?_replicate]; split <;> rfl) i).symm

/-- s2 = 1 and h = the point: Falcon accepts. -/
def sOne (i : Nat) : Int := if i = 0 then 1 else 0

theorem forge (n : Nat) (hn : 0 < n) (s : Nat → Nat) (c : Nat → Int) (hc : Spec.HashToPoint s n c) : Spec.Verify n s c sOne := by
  refine ⟨c, hc, ?_⟩
  have e : ∀ i, i < n → negc n sOne c i = c i := by
    intro i _
    unfold negc
    rw [ss_one n 0 hn _ fun p _ hp => by rw [sOne, if_neg hp, Int.zero_mul], sOne, if_pos rfl, if_pos (Nat.zero_le _), Int.one_mul]; rfl
  have e1 : ss n (fun i => Spec.s1 n c c sOne i * Spec.s1 n c c sOne i) = 0 := by
    rw [ss_eq (g := fun _ => 0) fun i hi => ?_, ss_zero]
    unfold Spec.s1; rw [e i hi, Int.sub_self]; rfl
  have e2 : ss n (fun i => sOne i * sOne i) = 1 := by
    rw [ss_one n 0 hn _ fun p _ hp => by rw [sOne, if_neg hp, Int.zero_mul]]; rfl
  unfold Spec.norm2
  rw [e1, e2]
  unfold Spec.bound
  split <;> decide

theorem forge_of {n L : Nat} (hn : 0 < n) {T : List Nat} (hd : Drawn n L T) : ∃ h, Spec.Verify n (Spec.xof T) h sOne :=
  ⟨_, forge n hn _ _ ⟨_, hd, fun _ _ => rfl⟩⟩

theorem sOne_rng (i : Nat) : -2047 ≤ sOne i ∧ sOne i ≤ 2047 := by unfold sOne; split <;> decide

theorem drawn512 : Drawn 512 2 (Zero.z40 ++ Zero.z32) := by
  refine drawn_of 512 2 8 _ (by decide) (by decide) ?_
  rw [Zero.k0]
  have e : runB 8 Zero.s0 0 = 513 := by
    refine
    ((runB_step (S := Zero.s0) (a := 0) (a' := 66) Zero.k1 (by decide +kernel)).trans
    ((runB_step (S := Zero.s1) (a := 66) (a' := 132) Zero.k2 (by decide +kernel)).trans
    ((runB_step (S := Zero.s2) (a := 132) (a' := 194) Zero.k3 (by decide +kernel)).trans
    ((runB_step (S := Zero.s3) (a := 194) (a' := 260) Zero.k4 (by decide +kernel)).trans
    ((runB_step (S := Zero.s4) (a := 260) (a' := 321) Zero.k5 (by decide +kernel)).trans
    ((runB_step (S := Zero.s5) (a := 321) (a' := 384) Zero.k6 (by decide +kernel)).trans
    ((runB_step (S := Zero.s6) (a := 384) (a' := 447) Zero.k7 (by decide +kernel)).trans
    ((runB_step (S := Zero.s7) (a := 447) (a' := 513) Zero.k8 (by decide +kernel)).trans
    rfl))))))))
  rw [e]
  decide

/-- **ZKNOX_falcon512 accepts a call, by each entry**: a key, and the closed calldata of 32 zero bytes. -/
theorem accepts : ∃ h : Nat → Int, World (vE (cdV (keyB h) Zero.z32 (sigB Zero.z40 sOne))) 101 102 hpF knF ∧
    Ends (vE (cdV (keyB h) Zero.z32 (sigB Zero.z40 sOne))) (.ret (w32 (0x24ad318 * 2^224))) ∧
    Ends (vE (cdW (keyB h) Zero.z32 (sigB Zero.z40 sOne))) (.ret (w32 (0xde8f50a1 * 2^224))) := by
  obtain ⟨h, V⟩ := forge_of (by decide) drawn512
  have c := complete h sOne Zero.z40 Zero.z32 rfl rfl (by decide) (by decide) fun i _ => sOne_rng i
  have c' := complete2 h sOne Zero.z40 Zero.z32 rfl (by decide) (by decide) (by decide) fun i _ => sOne_rng i
  exact ⟨h, c.1, c.2.mpr V, c'.2.mpr V⟩

theorem cdL_take (E : Env3) (s : Nat) : cdL E s 40 = (cdL E s 808).take 40 := by
  unfold cdL; rw [← List.map_take, List.take_range]; rfl

/-- **And it refuses one**: the closed calldata of a key, a digest and a signature of zero bytes, whose s2 is -2048 everywhere. -/
theorem refuses : World (vE (cdV (List.replicate 896 0) Zero.z32 (List.replicate 808 0))) 101 102 hpF knF ∧
    Ends (vE (cdV (List.replicate 896 0) Zero.z32 (List.replicate 808 0))) (.ret (w32 FAILW)) := by
  have z : ∀ n, ∀ v ∈ List.replicate n 0, v < 256 := fun n v h => by rw [List.eq_of_mem_replicate h]; decide
  obtain ⟨H, A, D, c1, c2, c3⟩ := call1 (List.replicate 896 0) Zero.z32 (List.replicate 808 0) rfl (by rw [List.length_replicate]; decide) (by rw [List.length_replicate]; decide) (z _) (by decide) (z _)
  simp only [List.length_replicate] at A D c1 c3
  refine ⟨world _, (digest_fail (world _) H A D).mpr ?_⟩
  have e : cdL (vE (cdV (List.replicate 896 0) Zero.z32 (List.replicate 808 0))) (4 + (128 + 896) + 32) 40 = Zero.z40 := by
    rw [cdL_take, c3, List.take_replicate]; rfl
  rw [e, c2]
  refine ⟨_, ⟨_, drawn512, fun _ _ => rfl⟩, .inl fun f => f.1 0 (by decide) ?_⟩
  refine (sF_enc _ _ 512 (by decide) (fun _ => 0) (fun x hx => ?_) 0 (by decide)).trans rfl
  rw [← Nat.add_assoc, Nat.add_assoc _ 40, ← cdL_get _ _ 808 _ (by omega), c3, List.getD_eq_getElem?_getD, List.getElem?_replicate]
  unfold fByte
  split <;> (simp <;> split <;> simp <;> split <;> rfl)

end Falcon512.V
