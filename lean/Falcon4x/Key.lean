/- SPDX-License-Identifier: MIT
   The polynomial h that a key denotes. A key is given by the residues of h modulo X^8 - z for the M roots z of X^M + 1
   (n = 8 M): `keyPoly` is the inverse of this transform, so every key has its h. -/
import Falcon4x.WorldS
import Falcon4x.Zeta
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

theorem tele (a b : Int) (m : Nat) : (a - b) * ss m (fun l => a ^ l * b ^ (m - l)) = b * (a ^ m - b ^ m) := by
  induction m with
  | zero => simp [ss]
  | succ m ih =>
    have e : ss m (fun l => a ^ l * b ^ (m + 1 - l)) = b * ss m (fun l => a ^ l * b ^ (m - l)) := by
      rw [ss_mul]
      apply ss_eq; intro l hl
      rw [show m + 1 - l = m - l + 1 by omega, Int.pow_succ]; grind
    simp only [ss]
    rw [e, show m + 1 - m = 1 by omega, Int.pow_succ, Int.pow_succ, Int.pow_succ, Int.pow_zero]
    grind

/-- What is checked on the roots: z^M = -1, and the differences are invertible. -/
def zOK (M g : Nat) (zs : List Nat) : Bool :=
  Nat.beq ((M * g + 1) % 12289) 0 && (List.range M).all fun w =>
    Nat.beq ((zs.getD w 0 ^ M + 1) % 12289) 0 && Nat.ble (zs.getD w 0) 12288 &&
      (List.range M).all fun w' => Nat.beq w' w || Nat.beq (Nat.gcd (zs.getD w 0 + 12289 - zs.getD w' 0) 12289) 1

theorem cancel {d : Nat} (h : Nat.gcd d 12289 = 1) {x : Int} (hx : Mq ((d : Int) * x) 0) : Mq x 0 := by
  obtain ⟨z, hz⟩ := hx
  have h1 : (12289 : Int) ∣ (d : Int) * x := ⟨z, by omega⟩
  have h2 : (12289 : Int) ∣ x := by
    have h3 := Int.natAbs_dvd_natAbs.mpr h1
    rw [Int.natAbs_mul, Int.natAbs_natCast] at h3
    exact Int.natAbs_dvd_natAbs.mp (Nat.Coprime.dvd_of_dvd_mul_left (Nat.Coprime.symm h) h3)
  obtain ⟨y, hy⟩ := h2
  exact ⟨y, by omega⟩

/-- The polynomial h of the residues k w v (root w, coefficient v). -/
def keyPoly (M g : Nat) (zs : List Nat) (k : Nat → Nat → Int) (i : Nat) : Int :=
  g * ss M fun w => (zs.getD w 0 : Int) ^ (M - i / 8) * k w (i % 8)

theorem keyPoly_ok {M g : Nat} {zs : List Nat} (H : zOK M g zs = true) (k : Nat → Nat → Int) (w v : Nat) (hw : w < M) (hv : v < 8) :
    Mq (k w v) (ss M fun l => (zs.getD w 0 : Int) ^ l * keyPoly M g zs k (8 * l + v)) := by
  unfold zOK at H
  rw [Bool.and_eq_true] at H
  obtain ⟨Hg, H⟩ := H
  have Hg := Nat.eq_of_beq_eq_true Hg
  have H1 : ∀ w, w < M → Mq ((zs.getD w 0 : Int) ^ M) (-1) ∧ zs.getD w 0 ≤ 12288 ∧
      ∀ w', w' < M → w' ≠ w → Nat.gcd (zs.getD w 0 + 12289 - zs.getD w' 0) 12289 = 1 := by
    intro w hw
    have h := List.all_eq_true.mp H w (List.mem_range.mpr hw)
    rw [Bool.and_eq_true, Bool.and_eq_true] at h
    obtain ⟨⟨h1, h2⟩, h3⟩ := h
    have h1 := Nat.eq_of_beq_eq_true h1
    refine ⟨⟨((zs.getD w 0 ^ M + 1) / 12289 : Nat), ?_⟩, Nat.le_of_ble_eq_true h2, fun w' hw' hne => ?_⟩
    · have e := Nat.mod_add_div (zs.getD w 0 ^ M + 1) 12289
      have c : ((zs.getD w 0 ^ M : Nat) : Int) = (zs.getD w 0 : Int) ^ M := by rw [Int.natCast_pow]
      rw [← c]; omega
    · have h := List.all_eq_true.mp h3 w' (List.mem_range.mpr hw')
      rcases Bool.or_eq_true _ _ ▸ h with h | h
      · exact absurd (Nat.eq_of_beq_eq_true h) hne
      · exact Nat.eq_of_beq_eq_true h
  obtain ⟨a1, a2, a3⟩ := H1 w hw
  -- the sums of powers
  have S : ∀ w', w' < M → Mq (ss M fun l => (zs.getD w 0 : Int) ^ l * (zs.getD w' 0 : Int) ^ (M - l)) (if w' = w then -(M : Int) else 0) := by
    intro w' hw'
    split
    · rename_i e; subst e
      have : ∀ n, ss n (fun _ => (zs.getD w' 0 : Int) ^ M) = n * (zs.getD w' 0 : Int) ^ M := by
        intro n
        induction n with
        | zero => simp [ss]
        | succ n ih => simp only [ss]; rw [ih, Int.natCast_succ]; grind
      rw [ss_eq (g := fun _ => (zs.getD w' 0 : Int) ^ M) fun l hl => by rw [← Int.pow_add, show l + (M - l) = M by omega], this M]
      exact ((Mq.rfl' _).mul a1).trans (Mq.of_eq (by omega))
    · rename_i e
      obtain ⟨b1, b2, -⟩ := H1 w' hw'
      refine cancel (a3 w' hw' e) ?_
      have t := tele (zs.getD w 0) (zs.getD w' 0) M
      have c : ((zs.getD w 0 + 12289 - zs.getD w' 0 : Nat) : Int) = (zs.getD w 0 : Int) - zs.getD w' 0 + 12289 := by omega
      rw [c]
      refine Mq.trans (b := ((zs.getD w 0 : Int) - zs.getD w' 0) * ss M fun l => (zs.getD w 0 : Int) ^ l * (zs.getD w' 0 : Int) ^ (M - l))
        (Mq.mul ⟨1, by omega⟩ (Mq.rfl' _)) ?_
      rw [t]
      exact ((Mq.rfl' _).mul (a1.add b1.neg)).trans (Mq.of_eq (by omega))
  refine Mq.symm ?_
  have e : (ss M fun l => (zs.getD w 0 : Int) ^ l * keyPoly M g zs k (8 * l + v)) =
      ss M fun w' => (g * k w' v) * ss M fun l => (zs.getD w 0 : Int) ^ l * (zs.getD w' 0 : Int) ^ (M - l) := by
    rw [ss_eq (g := fun l => ss M fun w' => (g * k w' v) * ((zs.getD w 0 : Int) ^ l * (zs.getD w' 0 : Int) ^ (M - l))) fun l _ => ?_, ss_comm]
    · apply ss_eq; intro w' _; rw [ss_mul]
    · unfold keyPoly
      rw [show (8 * l + v) / 8 = l by omega, show (8 * l + v) % 8 = v by omega, ← Int.mul_assoc, ss_mul]
      apply ss_eq; intro w' _; grind
  rw [e]
  refine (ss_mq (g := fun w' => (g * k w' v) * if w' = w then -(M : Int) else 0) fun w' h => (Mq.rfl' _).mul (S w' h)).trans ?_
  rw [ss_one M w hw _ fun i _ hne => by rw [if_neg hne, Int.mul_zero], if_pos rfl]
  refine Mq.trans (b := 1 * k w v) ?_ (Mq.of_eq (Int.one_mul _))
  rw [show (g : Int) * k w v * -(M : Int) = (-(M * g : Int)) * k w v by grind]
  refine Mq.mul ⟨-((M * g + 1) / 12289 : Nat), ?_⟩ (Mq.rfl' _)
  have e := Nat.mod_add_div (M * g + 1) 12289
  have c : ((M * g : Nat) : Int) = (M : Int) * g := Int.natCast_mul _ _
  rw [← c]; omega

theorem z512 : zOK 64 192 zeta512 = true := by decide +kernel
theorem z1024 : zOK 128 96 zeta1024 = true := by decide +kernel

/-- The public key h of a key in the calldata at kd. -/
def wireH (M g : Nat) (zs : List Nat) (cd : Nat → UInt8) (kd : Nat) : Nat → Int := keyPoly M g zs fun w v => (kF cd kd (kix w v) : Nat)

/-- Coefficient i of the first (d = 0) or of the second (d = 1) half of a stored key: 16 of 16 bits in a word. -/
def sK (E : Env3) (a d i : Nat) : Nat := kW E a (2 * (i / 16) + d) / 2^(16 * (i % 16)) % 2^16

/-- The public key h of a key stored at a. -/
def storedH (M g : Nat) (zs : List Nat) (E : Env3) (a : Nat) : Nat → Int := keyPoly M g zs fun w v => (sK E a 0 (kix w v) : Nat)

/-- What `setKey` must have written: the residues, reduced, and their products by the roots. -/
structure Prepared (M : Nat) (zs : List Nat) (E : Env3) (a : Nat) : Prop where
  le : ∀ i, i < 8 * M → sK E a 0 i ≤ 12288 ∧ sK E a 1 i ≤ 12288
  mul : ∀ w v, w < M → v < 8 → Mq (sK E a 1 (kix w v)) (zs.getD w 0 * sK E a 0 (kix w v))

theorem kix_lt {M : Nat} (hM : M % 2 = 0) {w v : Nat} (hw : w < M) (hv : v < 8) : kix w v < 8 * M := by unfold kix; omega

theorem key_wire {C : Cf} {g : Nat} (hz : zOK C.M g C.zs = true) (hs : C.st = false) (hM : C.M % 2 = 0) {E : Env3} {fp sd kd a len : Nat} {w : Nat → Nat} :
    Fields C E.toEnv.cd sd kd → KeyOf C E (va fp sd kd a len w) (wireH C.M g C.zs E.toEnv.cd kd) := by
  intro F
  have e : ∀ d i, kL C.st E (va fp sd kd a len w) d i = kF E.toEnv.cd kd i := by intro d i; rw [kL, hs]; rfl
  refine ⟨fun i hi => by rw [e, e]; exact ⟨F.2 hs i hi, F.2 hs i hi⟩, fun w v hw hv => ?_, fun h => by rw [hs] at h; cases h⟩
  rw [e]
  exact keyPoly_ok hz (fun w v => (kF E.toEnv.cd kd (kix w v) : Nat)) w v hw hv

theorem key_stored {C : Cf} {g : Nat} (hz : zOK C.M g C.zs = true) (hs : C.st = true) (hM : C.M % 2 = 0) {E : Env3} {fp sd kd a len b : Nat}
    (P : Prepared C.M C.zs E b) : KeyOf C E (va fp sd kd a len (kW E b)) (storedH C.M g C.zs E b) := by
  have e : ∀ d i, kL C.st E (va fp sd kd a len (kW E b)) d i = sK E b d i := by
    intro d i; rw [kL, hs, if_pos rfl, show 2 + 2 * (i / 16) + d = 2 * (i / 16) + d + 2 by omega]; rfl
  refine ⟨fun i hi => by rw [e, e]; exact P.le i hi, fun w v hw hv => ?_, fun _ w v hw hv => by rw [e, e]; exact P.mul w v hw hv⟩
  rw [e]
  exact keyPoly_ok hz (fun w v => (sK E b 0 (kix w v) : Nat)) w v hw hv

/-! The other way: the residues of h give h back. -/

/-- The residues of h. -/
def resid (M : Nat) (zs : List Nat) (h : Nat → Int) (w v : Nat) : Int := ss M fun l => (zs.getD w 0 : Int) ^ l * h (8 * l + v)

theorem keyPoly_resid {M g : Nat} {zs : List Nat} (hz : zs.length = M) (H : eOK M zs (3 * M) 0 (zs.map fun _ => 12289 - g) = true) (hg : g ≤ 12289) (h : Nat → Int) (i : Nat) (hi : i < 8 * M) :
    Mq (keyPoly M g zs (resid M zs h) i) (h i) := by
  have S := eOK_ok M (-(g : Int)) zs hz (3 * M) 0 (zs.map fun _ => 12289 - g) (by simp [hz]) (by
    intro i hi
    have : ((zs.map fun _ => 12289 - g).getD i 0) = 12289 - g := by simp [show i < zs.length by omega]
    rw [this]; exact ⟨1, by rw [Int.pow_zero]; omega⟩) H
  have e : keyPoly M g zs (resid M zs h) i = ss M fun l => - h (8 * l + i % 8) * ss M fun w => -(g : Int) * (zs.getD w 0 : Int) ^ (M - i / 8 + l) := by
    unfold keyPoly resid
    rw [ss_mul]
    rw [ss_eq (g := fun w => ss M fun l => - h (8 * l + i % 8) * (-(g : Int) * (zs.getD w 0 : Int) ^ (M - i / 8 + l))) fun w _ => ?_, ss_comm]
    · apply ss_eq; intro l _; rw [ss_mul]
    · rw [← Int.mul_assoc, ss_mul]
      apply ss_eq; intro l _; rw [Int.pow_add]; grind
  rw [e]
  refine (ss_mq (g := fun l => - h (8 * l + i % 8) * if l = i / 8 then -1 else 0) fun l hl => (Mq.rfl' _).mul ?_).trans ?_
  · refine (S (M - i / 8 + l) (by omega) (by omega)).trans (Mq.of_eq ?_)
    by_cases c : l = i / 8
    · rw [c, show M - i / 8 + i / 8 = M by omega, Nat.mod_self, if_pos rfl, Nat.div_self (by omega), if_pos rfl, if_pos rfl]
    · rw [if_neg c, if_neg]
      intro h0
      obtain ⟨k, hk⟩ := Nat.dvd_of_mod_eq_zero h0
      rcases Nat.lt_or_ge l (i / 8) with a | a
      · rcases k with _ | k
        · omega
        · rw [Nat.mul_succ] at hk; omega
      · rcases k with _ | _ | k
        · omega
        · omega
        · rw [Nat.mul_succ, Nat.mul_succ] at hk; omega
  · rw [ss_one M (i / 8) (by omega) _ fun l _ hne => by rw [if_neg hne, Int.mul_zero], if_pos rfl, show 8 * (i / 8) + i % 8 = i by omega]
    exact Mq.of_eq (by omega)

theorem e512 : eOK 64 zeta512 (3 * 64) 0 (zeta512.map fun _ => 12289 - 192) = true := by decide +kernel
theorem e1024 : eOK 128 zeta1024 (3 * 128) 0 (zeta1024.map fun _ => 12289 - 96) = true := by decide +kernel

theorem keyPoly_mq (M g : Nat) (zs : List Nat) {k k' : Nat → Nat → Int} (h : ∀ w v, w < M → v < 8 → Mq (k w v) (k' w v)) (i : Nat) :
    Mq (keyPoly M g zs k i) (keyPoly M g zs k' i) :=
  (Mq.rfl' _).mul (ss_mq fun w hw => (Mq.rfl' _).mul (h w _ hw (by omega)))

theorem negc_mq (n : Nat) (s h h' : Nat → Int) (e : ∀ i, i < n → Mq (h i) (h' i)) (i : Nat) (hi : i < n) : Mq (negc n s h i) (negc n s h' i) := by
  unfold negc
  refine ss_mq fun p hp => (Mq.rfl' _).mul ?_
  split
  · exact e _ (by omega)
  · exact (e _ (by omega)).neg

/-- Falcon verification depends on h modulo q only. -/
theorem verify_mq (n : Nat) (s : Nat → Nat) (h h' s2 : Nat → Int) (e : ∀ i, i < n → Mq (h i) (h' i)) : Spec.Verify n s h s2 ↔ Spec.Verify n s h' s2 := by
  have k : ∀ c, Spec.norm2 n c h s2 = Spec.norm2 n c h' s2 := by
    intro c
    unfold Spec.norm2
    congr 1
    apply ss_eq
    intro i hi
    have : Spec.s1 n c h s2 i = Spec.s1 n c h' s2 i := centred_mq ((Mq.rfl' _).add (negc_mq n s2 h h' e i hi).neg)
    rw [this]
  unfold Spec.Verify
  simp only [k]

end Falcon4x
