/- SPDX-License-Identifier: MIT
   The squared norms of the two kernels as sums of squares of centred numbers. -/
import Falcon1024v.ChkS
import Falcon512.ArS
set_option autoImplicit false

namespace Falcon1024v
open Falcon4x
open Falcon512 (qs ss_split ss_blk)

theorem rsum_blk (f : Nat → Nat) : ∀ n, rsum (fun c => rsum (fun j => f (16 * c + j)) 16) n = rsum f (16 * n)
  | 0 => rfl
  | n + 1 => by
    have h : ∀ m, rsum f (16 * n + m) = rsum f (16 * n) + rsum (fun j => f (16 * n + j)) m := by
      intro m
      induction m with
      | zero => rfl
      | succ m ih => rw [← Nat.add_assoc]; simp only [rsum]; rw [ih, Nat.add_assoc]
    rw [show 16 * (n + 1) = 16 * n + 16 by omega, h 16, ← rsum_blk f n]; rfl

theorem tq_sq (x : Nat) : (tq x : Int) + Spec.centred x * Spec.centred x = 37748736 := by
  unfold tq Spec.centred
  have e : ((x : Int) + 6144) % 12289 = (((x + 6144) % 12289 : Nat) : Int) := by omega
  have h : (x + 6144) % 12289 ≤ 12288 := by omega
  rw [e]
  generalize (x + 6144) % 12289 = a at *
  rw [Int.natCast_mul, Int.natCast_sub h]; grind

theorem ss_const (x : Int) (n : Nat) : (ss n fun _ => x) = n * x := by
  induction n with
  | zero => simp [ss]
  | succ n ih => simp only [ss]; rw [ih, Int.natCast_add]; grind

theorem norm_of {nrm : Nat} {t : Nat → Nat} {u : Nat → Int} (e : nrm + rsum t 1024 = NHH) (h : ∀ i, i < 1024 → (t i : Int) + u i * u i = 37748736) :
    (nrm : Int) = ss 1024 fun i => u i * u i := by
  have a : (ss 1024 fun i => (t i : Int)) + ss 1024 (fun i => u i * u i) = ss 1024 fun _ => 37748736 := by
    rw [← ss_add]; exact ss_eq h
  rw [ss_const] at a
  have e' : (nrm : Int) + ((rsum t 1024 : Nat) : Int) = NHH := by rw [← e, Int.natCast_add]
  rw [Falcon512.rsum_ss] at e'
  have n : (NHH : Int) = 1024 * 37748736 := by unfold NHH; rfl
  omega

/-- The squared norm of s2. -/
theorem nrm2 {cd : Nat → UInt8} {nrm : Nat} (e : nrm + rsum (sW cd) 64 = NHH) :
    (nrm : Int) = ss 1024 fun i => Spec.centred (fl cd 0 i) * Spec.centred (fl cd 0 i) := by
  have k : rsum (sW cd) 64 = rsum (fun i => tq (fl cd 0 i)) 1024 := rsum_blk (fun i => tq (fl cd 0 i)) 64
  rw [k] at e
  exact norm_of e fun i _ => tq_sq _

/-- The squared norm of s1, from the words of (x + H) mod q. -/
theorem nrm1 {os : Nat → Nat} {nrm : Nat} {x : Nat → Int} (e : nrm + rsum (fun w => qs 12288 (os w) + qs 12288 (os (w + 64))) 64 = NHH)
    (ho : ∀ w, w < 128 → ∀ j, j < 8 → dg (os w) j ≤ 12288 ∧ Mq (dg (os w) j : Nat) (6144 + x (8 * w + j))) :
    (nrm : Int) = ss 1024 fun i => Spec.centred (x i) * Spec.centred (x i) := by
  have s : ((rsum (fun w => qs 12288 (os w) + qs 12288 (os (w + 64))) 64 : Nat) : Int) =
      ((rsum (fun i => dg (os (i / 8)) (i % 8) * (12288 - dg (os (i / 8)) (i % 8))) 1024 : Nat) : Int) := by
    rw [Falcon512.rsum_ss, Falcon512.rsum_ss, show 1024 = 8 * 128 by rfl, ss_blk, show 128 = 64 + 64 by rfl, ss_split, ← ss_add]
    apply ss_eq; intro w _
    have q : ∀ w, ((qs 12288 (os w) : Nat) : Int) = ss 8 fun j => ((dg (os ((8 * w + j) / 8)) ((8 * w + j) % 8) * (12288 - dg (os ((8 * w + j) / 8)) ((8 * w + j) % 8)) : Nat) : Int) := by
      intro w; unfold qs; rw [Falcon512.rsum_ss]
      apply ss_eq; intro j hj
      rw [show (8 * w + j) / 8 = w by omega, show (8 * w + j) % 8 = j by omega]
    rw [Int.natCast_add, q w, q (w + 64), show 64 + w = w + 64 by omega]
  have s := Int.ofNat_inj.mp s
  rw [s] at e
  refine norm_of e fun i hi => ?_
  obtain ⟨h1, k, h2⟩ := ho (i / 8) (by omega) (i % 8) (by omega)
  rw [show 8 * (i / 8) + i % 8 = i by omega] at h2
  have h3 : Spec.centred (x i) = (dg (os (i / 8)) (i % 8) : Int) - 6144 := by
    unfold Spec.centred; generalize x i = n at *; omega
  rw [h3, Int.natCast_mul, Int.natCast_sub h1]; grind

end Falcon1024v
