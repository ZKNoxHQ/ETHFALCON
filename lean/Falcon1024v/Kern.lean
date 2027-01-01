/- SPDX-License-Identifier: MIT
   The two arithmetic kernels of ZKNOX_falcon1024_verity: from their first instruction to their RETURN, and what the two together say of Falcon-1024. -/
import Falcon1024v.F.A
import Falcon1024v.I.A
import Falcon1024v.ArI
import Falcon4x.Key
set_option autoImplicit false

namespace Falcon1024v
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4
open MLDSA.KS.H4.Sim (Img)

theorem img_okF {E : Env3} {G : Nat → Nat} (h : F.img.Ok G E) (G' : Nat → Nat) : F.img.Ok G' E := ⟨h.code, h.jd, fun _ h => by cases h⟩
theorem img_okI {E : Env3} {G : Nat → Nat} (h : I.img.Ok G E) (G' : Nat → Nat) : I.img.Ok G' E := ⟨h.code, h.jd, fun _ h => by cases h⟩

/-- The forward kernel: the range flag and the squared norm of s2, and its residues modulo the X^16 - y, 8 coefficients a word. -/
theorem fwd_run {E : Env3} {G : Nat → Nat} (hI : F.img.Ok G E) (hs : E.cdsize < 2^64) (hz : ∀ x, E.cdsize ≤ x → (E.toEnv.cd x).toNat = 0)
    {mem : Nat → Nat} (hm : ∀ x, mem x < 256) {rds : Nat} (hr : rds < 2^256) (buf : List Nat) :
    ∃ (mem' : Nat → Nat) (T : List Nat), Run E ⟨0, [], mem, rds⟩ buf ⟨20576, 0 :: 4160 :: T, mem', rds⟩ buf ∧ (∀ x, mem' x < 256) ∧
      (wordAt mem' 4096 = 0 ↔ ∀ i, i < 1024 → fl E.toEnv.cd 0 i ≤ 12288) ∧
      ((∀ i, i < 1024 → fl E.toEnv.cd 0 i ≤ 12288) →
        ((wordAt mem' 4128 : Nat) : Int) = (ss 1024 fun i => Spec.centred (fl E.toEnv.cd 0 i) * Spec.centred (fl E.toEnv.cd 0 i)) ∧
        ∀ w, w < 128 → ∀ j, j < 8 → dg (wordAt mem' (32 * w)) j ≤ 12288 ∧
          Mq (dg (wordAt mem' (32 * w)) j) (ss 64 fun k => (F.cfg.zs.getD (w / 2) 0 : Int) ^ k * fl E.toEnv.cd 0 (16 * k + 8 * (w % 2) + j))) := by
  obtain ⟨ρ, mem', r, b, h0, h1⟩ := F.cert.run (E := E) (ρ0 := ⟨fun _ => 0, fun _ => 96⟩) (T := []) (mem := mem) (buf := buf)
    ⟨fun _ => by show 96 + B20 < _; decide, Nat.le_refl _, fun _ => by show 0 < _; decide, hs, hz⟩ (fun ρ => img_okF hI ρ.n) hr
    (fun ρ => ⟨⟨(fun _ _ h => by cases h), hm, (fun _ h => by cases h)⟩, rfl⟩)
  exact ⟨mem', _, r, b, h0, fun h => ⟨nrm2 (h1 h).1, (h1 h).2⟩⟩

/-- The inverse kernel: the range flag of the key and the squared norm of s1. -/
theorem inv_run {E : Env3} {G : Nat → Nat} (hI : I.img.Ok G E) (hs : E.cdsize < 2^64) (hz : ∀ x, E.cdsize ≤ x → (E.toEnv.cd x).toNat = 0)
    {mem : Nat → Nat} (hm : ∀ x, mem x < 256) {rds : Nat} (hr : rds < 2^256) (buf : List Nat) :
    ∃ (mem' : Nat → Nat) (T : List Nat), Run E ⟨0, [], mem, rds⟩ buf ⟨20135, 4096 :: 64 :: T, mem', rds⟩ buf ∧ (∀ x, mem' x < 256) ∧
      (wordAt mem' 4096 = 0 ↔ ∀ i, i < 1024 → fl E.toEnv.cd 4096 i ≤ 12288) ∧
      ((∀ i, i < 1024 → fl E.toEnv.cd 4096 i ≤ 12288) → (∀ w, w < 128 → ∀ j, j < 8 → al E.toEnv.cd w j ≤ 12288) → ∀ s h : Nat → Int,
        (∀ w, w < 128 → ∀ j, j < 8 → Mq (al E.toEnv.cd (2 * (w / 2)) j + I.cfg.zs.getD w 0 * al E.toEnv.cd (2 * (w / 2) + 1) j)
          (ss 128 fun k => (I.cfg.zs.getD w 0 : Int) ^ k * s (8 * k + j))) →
        (∀ w, w < 128 → ∀ v, v < 8 → Mq (fl E.toEnv.cd 4096 (kix (sg w) v)) (ss 128 fun l => (I.cfg.zs.getD w 0 : Int) ^ l * h (8 * l + v))) →
        ((wordAt mem' 4128 : Nat) : Int) = ss 1024 fun i => Spec.s1 1024 (fun i => hp E.toEnv.cd i) h s i * Spec.s1 1024 (fun i => hp E.toEnv.cd i) h s i) := by
  obtain ⟨ρ, mem', r, b, h0, h1⟩ := I.cert.run (E := E) (ρ0 := ⟨fun _ => 0, fun _ => 96⟩) (T := []) (mem := mem) (buf := buf)
    ⟨fun _ => by show 96 + B20 < _; decide, Nat.le_refl _, fun _ => by show 0 < _; decide, hs, hz⟩ (fun ρ => img_okI hI ρ.n) hr
    (fun ρ => ⟨⟨(fun _ _ h => by cases h), hm, (fun _ h => by cases h)⟩, rfl⟩)
  exact ⟨mem', _, r, b, h0, h1⟩

/-- The roots: the one of the product w is that of the block sg w of the key, and its square is that of the residues w / 2 of the forward kernel. -/
theorem roots : ((List.range 128).all fun w => Nat.beq (I.cfg.zs.getD w 0) (zeta1024.getD (sg w) 0) &&
    Nat.beq (I.cfg.zs.getD w 0 * I.cfg.zs.getD w 0 % 12289) (F.cfg.zs.getD (w / 2) 0)) = true := by decide +kernel

theorem root {w : Nat} (hw : w < 128) : I.cfg.zs.getD w 0 = zeta1024.getD (sg w) 0 ∧
    Mq ((I.cfg.zs.getD w 0 : Int) * (I.cfg.zs.getD w 0 : Int)) (F.cfg.zs.getD (w / 2) 0 : Nat) := by
  have h := List.all_eq_true.mp roots w (List.mem_range.mpr hw)
  rw [Bool.and_eq_true] at h
  refine ⟨Nat.eq_of_beq_eq_true h.1, ?_⟩
  rw [← Nat.eq_of_beq_eq_true h.2, ← Int.natCast_mul]
  exact (Mq.mod _).symm

theorem Mq.pow {a b : Int} (h : Mq a b) : ∀ n : Nat, Mq (a ^ n) (b ^ n)
  | 0 => Mq.of_eq (by rw [Int.pow_zero, Int.pow_zero])
  | n + 1 => by rw [Int.pow_succ, Int.pow_succ]; exact (Mq.pow h n).mul h

theorem ss_two (f : Nat → Int) : ∀ n, ss (2 * n) f = ss n (fun k => f (2 * k)) + ss n (fun k => f (2 * k + 1))
  | 0 => rfl
  | n + 1 => by
    rw [show 2 * (n + 1) = 2 * n + 1 + 1 by omega]
    simp only [ss]; rw [ss_two f n]; omega

/-- The seventh layer: two residues modulo X^16 - z^2 give the one modulo X^8 - z. -/
theorem layer7 {z y : Nat} (hz : Mq ((z : Int) * z) y) {a b : Int} {s : Nat → Int} {j : Nat}
    (ha : Mq a (ss 64 fun k => (y : Int) ^ k * s (16 * k + 8 * 0 + j))) (hb : Mq b (ss 64 fun k => (y : Int) ^ k * s (16 * k + 8 * 1 + j))) :
    Mq (a + z * b) (ss 128 fun k => (z : Int) ^ k * s (8 * k + j)) := by
  rw [show 128 = 2 * 64 by rfl, ss_two]
  refine (ha.add ((Mq.rfl' (z : Int)).mul hb)).trans ?_
  rw [ss_mul]
  refine Mq.add (ss_mq fun k _ => ?_) (ss_mq fun k _ => ?_)
  · rw [show 8 * (2 * k) + j = 16 * k + 8 * 0 + j by omega, Int.pow_mul, show (z : Int) ^ 2 = z * z by rw [Int.pow_succ, Int.pow_succ, Int.pow_zero, Int.one_mul]]
    exact (Mq.pow hz.symm k).mul (Mq.rfl' _)
  · rw [show 8 * (2 * k + 1) + j = 16 * k + 8 * 1 + j by omega, Int.pow_succ, Int.pow_mul, show (z : Int) ^ 2 = z * z by rw [Int.pow_succ, Int.pow_succ, Int.pow_zero, Int.one_mul]]
    refine Mq.trans (Mq.of_eq ?_) (((Mq.pow hz.symm k).mul (Mq.rfl' (z : Int))).mul (Mq.rfl' (s (16 * k + 8 * 1 + j))))
    grind

theorem centred_self (x : Int) : Mq x (Spec.centred x) := by
  unfold Spec.centred; exact ⟨(x + 6144) / 12289, by omega⟩

end Falcon1024v
