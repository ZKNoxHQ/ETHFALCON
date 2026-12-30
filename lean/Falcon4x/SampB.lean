/- SPDX-License-Identifier: MIT
   The sixteen lanes of a word in the opposite order, as the sampler computes them for its scalar product. -/
import Falcon4x.SampA
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm3 MLDSA.KS.H4 MLDSA.KS.H4.Sim

def putAll : List (Nat × Nat × List V) → Tt
  | [] => .l
  | (i, o, a) :: l => (putAll l).put 12 i ⟨o, a, .no⟩

theorem putAll_ok {E : Env3} {ρ : Va} : ∀ (l : List (Nat × Nat × List V)),
    (∀ x ∈ l, ρ.n x.1 = pv E x.2.1 (vals ρ x.2.2) (fun _ => 0) 0 ∧ ∀ v ∈ x.2.2, v.val ρ < 2^256) → OpT E ρ (putAll l)
  | [], _ => fun _ _ h => by cases h
  | (i, o, a) :: l, h => by
    intro j e hj
    rcases Tb.get_put 12 _ _ _ _ _ hj with ⟨rfl, rfl⟩ | h1
    · exact ⟨rfl, h _ List.mem_cons_self⟩
    · exact putAll_ok l (fun x hx => h x (List.mem_cons_of_mem _ hx)) j e h1.2

/-- The operations of the sampler between v = 45 and u = 46 (2H - v) and the four factors 65, 63, 70, 69. -/
def opsR : List (Nat × Nat × List V) :=
  [(47, 28, [.c 128, .v 46]),
   (48, 27, [.c 128, .v 46]),
   (49, 23, [.v 48, .v 47]),
   (50, 28, [.c 64, .v 49]),
   (51, 27, [.c 64, .v 49]),
   (52, 22, [.c 0xffffffffffffffff0000000000000000ffffffffffffffff, .v 50]),
   (53, 22, [.c 0xffffffffffffffff0000000000000000ffffffffffffffff0000000000000000, .v 51]),
   (54, 23, [.v 53, .v 52]),
   (55, 28, [.c 32, .v 54]),
   (56, 22, [.c 0xffffffff000000000000000000000000ffffffff0000000000000000, .v 51]),
   (57, 22, [.c 0xffffffff000000000000000000000000ffffffff, .v 50]),
   (58, 23, [.v 57, .v 56]),
   (59, 27, [.c 32, .v 58]),
   (60, 22, [.c 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff, .v 55]),
   (61, 23, [.v 59, .v 60]),
   (62, 28, [.c 16, .v 61]),
   (63, 22, [.c 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff, .v 62]),
   (64, 28, [.c 16, .v 45]),
   (65, 22, [.c 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff, .v 64]),
   (67, 22, [.c 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff, .v 59]),
   (68, 22, [.c 0xffff000000000000ffff000000000000ffff000000000000ffff, .v 55]),
   (69, 23, [.v 68, .v 67]),
   (70, 22, [.c 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff, .v 45])]

def lanR : Bool := (List.range 8).all fun k =>
  decide (fv (form (putAll opsR) .l 64) (.v 65) (32 * k) 32 = some (45, 16 * (2 * k + 1), 16)) &&
  decide (fv (form (putAll opsR) .l 64) (.v 63) (32 * k) 32 = some (46, 16 * (2 * (7 - k) + 1), 16)) &&
  decide (fv (form (putAll opsR) .l 64) (.v 70) (32 * k) 32 = some (45, 16 * (2 * k), 16)) &&
  decide (fv (form (putAll opsR) .l 64) (.v 69) (32 * k) 32 = some (46, 16 * (2 * (7 - k)), 16))

theorem lanR_ok : lanR = true := by decide +kernel

/-- The even and odd lanes of v, and those of u in the opposite order. -/
theorem revR {E : Env3} {ρ : Va} (hv : ∀ i, ρ.n i < 2^256)
    (H : ∀ x ∈ opsR, ρ.n x.1 = pv E x.2.1 (vals ρ x.2.2) (fun _ => 0) 0 ∧ ∀ v ∈ x.2.2, v.val ρ < 2^256) {k : Nat} (hk : k < 8) :
    dg (ρ.n 65) k = d16 (ρ.n 45) (2 * k + 1) ∧ dg (ρ.n 63) k = d16 (ρ.n 46) (2 * (7 - k) + 1) ∧
    dg (ρ.n 70) k = d16 (ρ.n 45) (2 * k) ∧ dg (ρ.n 69) k = d16 (ρ.n 46) (2 * (7 - k)) := by
  have tk := (putAll_ok opsR H).tok (fun _ _ => 0) (fun _ _ => 0)
  have B : FoOK ρ (form (putAll opsR) .l 64) := fun x L h =>
    form_ok (xs := fun _ _ => 0) (xp := fun _ _ => 0) tk (fun _ _ h => by cases h) hv 64 x L h
  have h := List.all_eq_true.mp lanR_ok k (List.mem_range.mpr hk)
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  obtain ⟨⟨⟨h1, h2⟩, h3⟩, h4⟩ := h
  exact ⟨fv_ok B h1, fv_ok B h2, fv_ok B h3, fv_ok B h4⟩

/-- `top_lane` of ChkS.lean for lanes up to 12288. -/
theorem top_lane' (x1 z1 x2 z2 : Nat) (h1 : x1 < 2^256) (h2 : z1 < 2^256) (h3 : x2 < 2^256) (h4 : z2 < 2^256)
    (l1 : ∀ j, j < 8 → dg x1 j ≤ 12288) (l2 : ∀ j, j < 8 → dg z1 j ≤ 12288) (l3 : ∀ j, j < 8 → dg x2 j ≤ 12288) (l4 : ∀ j, j < 8 → dg z2 j ≤ 12288) :
    wshr 224 (wadd (wmul x1 z1) (wmul x2 z2)) = T (dg x1) (dg z1) 7 + T (dg x2) (dg z2) 7 := by
  have m : ∀ x z, x < 2^256 → z < 2^256 → (∀ j, j < 8 → dg x j ≤ 12288) → (∀ j, j < 8 → dg z j ≤ 12288) →
      wmul x z = P 8 (T (dg x) (dg z)) ∧ ∀ j, T (dg x) (dg z) j ≤ 1207959552 := by
    intro x z hx hz lx lz
    have t := fun j => T_le (dg x) (dg z) _ _ j lx lz
    refine ⟨?_, fun j => Nat.le_trans (t j) (by decide)⟩
    show x * z % 2^256 = _
    conv => lhs; rw [← P_dg 8 x hx, ← P_dg 8 z hz]
    rw [P_prod, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt (P_lt 8 _ (fun j _ => Nat.lt_of_le_of_lt (t j) (by decide)))]
  obtain ⟨a1, a2⟩ := m x1 z1 h1 h2 l1 l2
  obtain ⟨b1, b2⟩ := m x2 z2 h3 h4 l3 l4
  have l : ∀ j, j < 8 → T (dg x1) (dg z1) j + T (dg x2) (dg z2) j < 2^32 := by
    intro j _; have := a2 j; have := b2 j; omega
  rw [a1, b1]
  have e : wadd (P 8 (T (dg x1) (dg z1))) (P 8 (T (dg x2) (dg z2))) = P 8 fun j => T (dg x1) (dg z1) j + T (dg x2) (dg z2) j := by
    show (_ + _) % 2^256 = _
    rw [P_add, Nat.mod_eq_of_lt (P_lt 8 _ l)]
  rw [e]
  show _ / 2^224 = _
  exact P_top _ l

/-- The scalar product: the sum of the v_j u_j. -/
theorem prodR {E : Env3} {ρ : Va} (hv : ∀ i, ρ.n i < 2^256)
    (H : ∀ x ∈ opsR, ρ.n x.1 = pv E x.2.1 (vals ρ x.2.2) (fun _ => 0) 0 ∧ ∀ v ∈ x.2.2, v.val ρ < 2^256)
    (h1 : ∀ j, j < 16 → d16 (ρ.n 45) j ≤ 12288) (h2 : ∀ j, j < 16 → d16 (ρ.n 46) j ≤ 12288) :
    wshr 224 (wadd (wmul (ρ.n 70) (ρ.n 69)) (wmul (ρ.n 65) (ρ.n 63))) = rsum (fun j => d16 (ρ.n 45) j * d16 (ρ.n 46) j) 16 := by
  have R := fun k hk => revR hv H (k := k) hk
  rw [top_lane' _ _ _ _ (hv _) (hv _) (hv _) (hv _) (fun j hj => by rw [(R j hj).2.2.1]; exact h1 _ (by omega))
    (fun j hj => by rw [(R j hj).2.2.2]; exact h2 _ (by omega)) (fun j hj => by rw [(R j hj).1]; exact h1 _ (by omega))
    (fun j hj => by rw [(R j hj).2.1]; exact h2 _ (by omega)), T7, T7]
  have r0 := R 0 (by omega); have r1 := R 1 (by omega); have r2 := R 2 (by omega); have r3 := R 3 (by omega)
  have r4 := R 4 (by omega); have r5 := R 5 (by omega); have r6 := R 6 (by omega); have r7 := R 7 (by omega)
  simp only [Nat.sub_zero, show 7 - 1 = 6 by rfl, show 7 - 2 = 5 by rfl, show 7 - 3 = 4 by rfl, show 7 - 4 = 3 by rfl, show 7 - 5 = 2 by rfl,
    show 7 - 6 = 1 by rfl, show 7 - 7 = 0 by rfl, Nat.reduceMul, Nat.reduceAdd] at r0 r1 r2 r3 r4 r5 r6 r7
  rw [r0.1, r0.2.1, r0.2.2.1, r0.2.2.2, r1.1, r1.2.1, r1.2.2.1, r1.2.2.2, r2.1, r2.2.1, r2.2.2.1, r2.2.2.2, r3.1, r3.2.1, r3.2.2.1, r3.2.2.2,
    r4.1, r4.2.1, r4.2.2.1, r4.2.2.2, r5.1, r5.2.1, r5.2.2.1, r5.2.2.2, r6.1, r6.2.1, r6.2.2.1, r6.2.2.2, r7.1, r7.2.1, r7.2.2.1, r7.2.2.2]
  simp only [rsum]
  omega

end Falcon4x
