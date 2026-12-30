/- SPDX-License-Identifier: MIT
   Soundness of the analysis of `Falcon4x/Lin.lean`. -/
import Falcon4x.Lin
import Falcon4x.ExecS
set_option autoImplicit false

namespace Falcon4x
open MLDSA.KS.Evm MLDSA.KS.Evm3
open MLDSA.KS (wadd wmul wsub wshr wshl wand wmulmod)
open MLDSA.KS.H4 (fN fN_eq)
open MLDSA.KS.H4.Sim (pv)

/-! Signed lanes. -/

def PI : Nat → (Nat → Int) → Int
  | 0, _ => 0
  | n + 1, l => l 0 + 2^32 * PI n fun j => l (j + 1)

theorem PI_congr : ∀ (n : Nat) (l m : Nat → Int), (∀ j, j < n → l j = m j) → PI n l = PI n m
  | 0, _, _, _ => rfl
  | n + 1, l, m, h => by
    simp only [PI]
    rw [h 0 (by omega), PI_congr n _ (fun j => m (j + 1)) (fun j hj => h _ (by omega))]

theorem PI_cast : ∀ (n : Nat) (l : Nat → Nat), PI n (fun j => (l j : Int)) = (P n l : Nat)
  | 0, _ => rfl
  | n + 1, l => by simp only [PI, P]; rw [PI_cast n fun j => l (j + 1)]; omega

theorem PI_add : ∀ (n : Nat) (l m : Nat → Int), PI n l + PI n m = PI n fun j => l j + m j
  | 0, _, _ => rfl
  | n + 1, l, m => by simp only [PI]; rw [← PI_add n]; omega

theorem PI_sub : ∀ (n : Nat) (l m : Nat → Int), PI n l - PI n m = PI n fun j => l j - m j
  | 0, _, _ => rfl
  | n + 1, l, m => by simp only [PI]; rw [← PI_sub n]; omega

theorem PI_mul (c : Int) : ∀ (n : Nat) (l : Nat → Int), c * PI n l = PI n fun j => c * l j
  | 0, _ => Int.mul_zero c
  | n + 1, l => by simp only [PI]; rw [← PI_mul c n, Int.mul_add, Int.mul_left_comm]

/-! Combinations. -/

def dot : List Nat → (Nat → Nat) → Nat
  | [], _ => 0
  | c :: l, x => c * x 0 + dot l fun i => x (i + 1)

theorem cAdd_eq {β : Type} : ∀ (c d : List Nat) (k : List Nat → β), cAdd c d k = k (cAdd c d id)
  | [], _, _ => rfl
  | _ :: _, [], _ => rfl
  | a :: c, b :: d, k => by
    simp only [cAdd, fN_eq]
    rw [cAdd_eq c d (fun l => k ((a + b) % 12289 :: l)), cAdd_eq c d (fun l => id ((a + b) % 12289 :: l))]; rfl

theorem cMul_eq {β : Type} (m : Nat) : ∀ (c : List Nat) (k : List Nat → β), cMul m c k = k (cMul m c id)
  | [], _ => rfl
  | a :: c, k => by
    simp only [cMul, fN_eq]
    rw [cMul_eq m c (fun l => k (m * a % 12289 :: l)), cMul_eq m c (fun l => id (m * a % 12289 :: l))]; rfl

theorem mkL_eq {β : Type} (f : Fam) (lp ln hp hn : Nat) (c : List Nat) (n u d : Nat) (k : Lf → β) :
    mkL f lp ln hp hn c n u d k = k ⟨f, lp, ln, hp, hn, c, n, u, d⟩ := by simp only [mkL, fN_eq]

/-- Equal modulo q. -/
def Mq (a b : Int) : Prop := ∃ z : Int, a = b + 12289 * z

theorem mod_mul_q (a x : Nat) : ∃ z : Int, ((a % 12289 * x : Nat) : Int) = (a * x : Nat) + 12289 * z := by
  refine ⟨-((a / 12289 : Nat) * (x : Int)), ?_⟩
  have e := Nat.mod_add_div a 12289
  have : ((a : Nat) : Int) = (a % 12289 : Nat) + 12289 * (a / 12289 : Nat) := by omega
  rw [Int.natCast_mul, Int.natCast_mul, this]
  grind

theorem dot_add : ∀ (c d : List Nat) (x : Nat → Nat), Mq (dot (cAdd c d id) x) (dot c x + dot d x : Nat)
  | [], d, x => ⟨0, by simp [cAdd, dot]⟩
  | a :: c, [], x => ⟨0, by simp [cAdd, dot]⟩
  | a :: c, b :: d, x => by
    simp only [cAdd, fN_eq]
    rw [cAdd_eq]
    obtain ⟨z, hz⟩ := dot_add c d fun i => x (i + 1)
    obtain ⟨y, hy⟩ := mod_mul_q (a + b) (x 0)
    rw [Nat.add_mul] at hy
    refine ⟨z + y, ?_⟩
    simp only [dot, id]
    omega

theorem dot_mul (m : Nat) : ∀ (c : List Nat) (x : Nat → Nat), Mq (dot (cMul m c id) x) (m * dot c x : Nat)
  | [], x => ⟨0, by simp [cMul, dot]⟩
  | a :: c, x => by
    simp only [cMul, fN_eq]
    rw [cMul_eq]
    obtain ⟨z, hz⟩ := dot_mul m c fun i => x (i + 1)
    obtain ⟨y, hy⟩ := mod_mul_q (m * a) (x 0)
    refine ⟨z + y, ?_⟩
    simp only [dot, id]
    rw [Nat.mul_add, ← Nat.mul_assoc]
    omega

theorem dot_congr : ∀ (c : List Nat) (x y : Nat → Nat), (∀ i, c.getD i 0 ≠ 0 → x i = y i) → dot c x = dot c y
  | [], _, _, _ => rfl
  | a :: c, x, y, h => by
    simp only [dot]
    rw [dot_congr c _ (fun i => y (i + 1)) (fun i hi => h (i + 1) (by simpa using hi))]
    by_cases ha : a = 0
    · rw [ha, Nat.zero_mul, Nat.zero_mul]
    · rw [h 0 (by simpa using ha)]

theorem dot_unit : ∀ (k : Nat) (x : Nat → Nat), dot (unit k) x = x k
  | 0, x => by simp [unit, dot]
  | k + 1, x => by simp only [unit, dot]; rw [dot_unit k]; omega

/-! Facts. -/

section
variable (xs xp : Nat → Nat → Nat) (ρ : Va)

/-- Lane j of the word i of a family. -/
def X : Fam → Nat → Nat → Nat
  | .s, i, j => xs i j
  | .p, i, j => xp i j
  | .t a b c, i, j => if i = 0 then T (dg (ρ.n a)) (dg (ρ.n b)) j else if i = 1 then T (dg (ρ.n a)) (dg (ρ.n c)) (j + 8) else 0

/-- Upper bound of lane j. -/
def Lf.hi (L : Lf) (j : Nat) : Int := (L.hp : Int) - L.hn + (L.u * j + L.d * (7 - j) : Nat)

theorem tilt (u d j : Nat) (hj : j < 8) : u * j + d * (7 - j) ≤ 7 * max u d := by
  have h1 := Nat.mul_le_mul_right j (Nat.le_max_left u d)
  have h2 := Nat.mul_le_mul_right (7 - j) (Nat.le_max_right u d)
  have h3 : max u d * j + max u d * (7 - j) = 7 * max u d := by
    rw [← Nat.mul_add, show j + (7 - j) = 7 by omega, Nat.mul_comm]
  omega

theorem Lf.hi_le (L : Lf) (j : Nat) (hj : j < 8) : L.hi j ≤ (L.hp : Int) - L.hn + 7 * (max L.u L.d : Nat) := by
  have := tilt L.u L.d j hj
  unfold Lf.hi; omega

def LinOK (L : Lf) (v : Nat) : Prop :=
  ∃ l : Nat → Int, (∃ k : Int, (v : Int) = PI 8 l + 2^256 * k) ∧ ∀ j, j < 8 →
    (L.lp : Int) - L.ln ≤ l j ∧ l j ≤ L.hi j ∧ Mq (l j) ((dot L.c (fun i => X xs xp ρ L.f i j) + L.n : Nat) : Int)

/-- The lanes of v are at most h, and are the combination. -/
def Proper (L : Lf) (h v : Nat) : Prop :=
  ∀ j, j < 8 → dg v j ≤ h ∧ Mq (dg v j) ((dot L.c (fun i => X xs xp ρ L.f i j) + L.n : Nat) : Int)

def FOK : F → Nat → Prop
  | .no, _ => True
  | .key, v => ∀ j, j < 8 → dg v j ≤ 12288
  | .lin L, v => LinOK xs xp ρ L v

variable {xs xp ρ}

theorem LinOK.proper {L : Lf} {v h : Nat} (H : LinOK xs xp ρ L v) (ht : L.top = some h) (hv : v < 2^256) :
    Proper xs xp ρ L h v ∧ h < 2^32 := by
  unfold Lf.top at ht
  cases c : (Nat.ble L.ln L.lp && Nat.ble L.hn (L.hp + 7 * max L.u L.d) && Nat.blt (L.hp + 7 * max L.u L.d - L.hn) (2^32))
  · rw [c] at ht; cases ht
  rw [c] at ht
  simp only [Bool.cond_true, Option.some.injEq] at ht
  simp only [Bool.and_eq_true, Nat.ble_eq, Nat.blt_eq] at c
  obtain ⟨l, ⟨k, e⟩, hl⟩ := H
  have hl : ∀ j, j < 8 → (L.lp : Int) - L.ln ≤ l j ∧ l j ≤ (L.hp : Int) - L.hn + 7 * (max L.u L.d : Nat) ∧
      Mq (l j) ((dot L.c (fun i => X xs xp ρ L.f i j) + L.n : Nat) : Int) := by
    intro j hj
    obtain ⟨a, b, c⟩ := hl j hj
    exact ⟨a, Int.le_trans b (L.hi_le j hj), c⟩
  have e1 : PI 8 l = (P 8 fun j => (l j).toNat : Nat) := by
    rw [← PI_cast]
    apply PI_congr
    intro j hj
    have := hl j hj
    omega
  have l1 : ∀ j, j < 8 → (l j).toNat < 2^32 := by intro j hj; have := hl j hj; omega
  have l2 := P_lt 8 _ l1
  rw [show 32 * 8 = 256 by rfl] at l2
  have e2 : v = P 8 fun j => (l j).toNat := by
    generalize P 8 (fun j => (l j).toNat) = p at *
    omega
  refine ⟨fun j hj => ?_, by omega⟩
  rw [e2, dg_P 8 _ l1 j hj]
  obtain ⟨h1, h2, z, h3⟩ := hl j hj
  refine ⟨by omega, z, by omega⟩

theorem LinOK.lane {L : Lf} {v h : Nat} (H : LinOK xs xp ρ L v) (ht : L.top = some h) (hv : v < 2^256) :
    ∀ j, j < 8 → (dg v j : Int) ≤ L.hi j := by
  unfold Lf.top at ht
  cases c : (Nat.ble L.ln L.lp && Nat.ble L.hn (L.hp + 7 * max L.u L.d) && Nat.blt (L.hp + 7 * max L.u L.d - L.hn) (2^32))
  · rw [c] at ht; cases ht
  simp only [Bool.and_eq_true, Nat.ble_eq, Nat.blt_eq] at c
  obtain ⟨l, ⟨k, e⟩, hl⟩ := H
  have hb : ∀ j, j < 8 → 0 ≤ l j ∧ l j < 2^32 := by
    intro j hj
    obtain ⟨a, b, _⟩ := hl j hj
    have := L.hi_le j hj
    omega
  have e1 : PI 8 l = (P 8 fun j => (l j).toNat : Nat) := by
    rw [← PI_cast]
    apply PI_congr
    intro j hj
    have := hb j hj
    omega
  have l1 : ∀ j, j < 8 → (l j).toNat < 2^32 := by intro j hj; have := hb j hj; omega
  have l2 := P_lt 8 _ l1
  rw [show 32 * 8 = 256 by rfl] at l2
  have e2 : v = P 8 fun j => (l j).toNat := by
    generalize P 8 (fun j => (l j).toNat) = p at *
    omega
  intro j hj
  rw [e2, dg_P 8 _ l1 j hj]
  have := hb j hj
  have := (hl j hj).2.1
  omega

theorem linOK_of {f : Fam} {h : Nat} {c : List Nat} {n v : Nat} (m : Nat → Nat) (e : v = P 8 m)
    (H : ∀ j, j < 8 → m j ≤ h ∧ Mq (m j) ((dot c (fun i => X xs xp ρ f i j) + n : Nat) : Int)) :
    LinOK xs xp ρ ⟨f, 0, 0, h, 0, c, n, 0, 0⟩ v := by
  refine ⟨fun j => (m j : Int), ⟨0, by rw [PI_cast, e]; omega⟩, fun j hj => ?_⟩
  have := H j hj
  exact ⟨by show (0:Int) - 0 ≤ (m j : Int); omega, by simp only [Lf.hi, Nat.zero_mul]; omega, this.2⟩

theorem fam_ok {f g r : Fam} {c d : List Nat} (h : fam f g c d = some r) (j : Nat) :
    dot c (fun i => X xs xp ρ f i j) = dot c (fun i => X xs xp ρ r i j) ∧
    dot d (fun i => X xs xp ρ g i j) = dot d (fun i => X xs xp ρ r i j) := by
  unfold fam at h
  split at h
  · cases h; exact ⟨rfl, rfl⟩
  · cases h; exact ⟨rfl, rfl⟩
  · rename_i x c y d
    cases e : f.eq g
    · rw [e, Bool.cond_false] at h
      split at h
      · rename_i a b b' a' e e'
        cases ea : Nat.beq a a'
        · rw [ea] at h; cases h
        rw [ea, Bool.cond_true] at h
        have ea := Nat.eq_of_beq_eq_true ea
        subst ea
        cases c1 : (c.isEmpty && Nat.beq y 0)
        · rw [c1, Bool.cond_false] at h
          cases c2 : (d.isEmpty && Nat.beq x 0)
          · rw [c2] at h; cases h
          rw [c2] at h; cases h
          simp only [Bool.and_eq_true, List.isEmpty_iff] at c2
          obtain ⟨rfl, c3⟩ := c2
          have c3 := Nat.eq_of_beq_eq_true c3
          subst c3
          constructor <;> apply dot_congr <;> intro i hi <;> cases i <;> simp [X] at hi ⊢
        · rw [c1] at h; cases h
          simp only [Bool.and_eq_true, List.isEmpty_iff] at c1
          obtain ⟨rfl, c3⟩ := c1
          have c3 := Nat.eq_of_beq_eq_true c3
          subst c3
          constructor <;> apply dot_congr <;> intro i hi <;> cases i <;> simp [X] at hi ⊢
      · cases h
    · rw [e] at h; cases h
      rw [Fam.eq_sound e]; exact ⟨rfl, rfl⟩

theorem linOK_tilt {f : Fam} {h u d : Nat} {c : List Nat} {n v : Nat} (m : Nat → Nat) (e : v = P 8 m)
    (H : ∀ j, j < 8 → m j ≤ h + (u * j + d * (7 - j)) ∧ Mq (m j) ((dot c (fun i => X xs xp ρ f i j) + n : Nat) : Int)) :
    LinOK xs xp ρ ⟨f, 0, 0, h, 0, c, n, u, d⟩ v := by
  refine ⟨fun j => (m j : Int), ⟨0, by rw [PI_cast, e]; omega⟩, fun j hj => ?_⟩
  have := H j hj
  exact ⟨by show (0:Int) - 0 ≤ (m j : Int); omega, by simp only [Lf.hi]; omega, this.2⟩

/-! The rules. -/

theorem rAdd_ok {x y : F} {a b : Nat} (hx : FOK xs xp ρ x a) (hy : FOK xs xp ρ y b) : FOK xs xp ρ (rAdd x y) (wadd a b) := by
  unfold rAdd
  split
  · rename_i L M
    split
    · rename_i f hf
      rw [cAdd_eq, mkL_eq]
      obtain ⟨l, ⟨k, e⟩, hl⟩ := hx
      obtain ⟨m, ⟨k', e'⟩, hm⟩ := hy
      refine ⟨fun j => l j + m j, ⟨k + k' - ((a + b) / 2^256 : Nat), ?_⟩, fun j hj => ?_⟩
      · rw [← PI_add]
        have : wadd a b = (a + b) % 2^256 := rfl
        rw [this]; omega
      · obtain ⟨h1, h2, z, h3⟩ := hl j hj
        obtain ⟨h1', h2', z', h3'⟩ := hm j hj
        obtain ⟨f1, f2⟩ := fam_ok (xs := xs) (xp := xp) (ρ := ρ) hf j
        obtain ⟨w, hw⟩ := dot_add L.c M.c (fun i => X xs xp ρ f i j)
        rw [f1] at h3
        rw [f2] at h3'
        refine ⟨by simp only; omega, by simp only [Lf.hi, Nat.add_mul] at *; omega, z + z' - w + ((L.n + M.n) / 12289 : Nat), ?_⟩
        simp only
        omega
    · trivial
  · trivial

theorem rSub_ok {L M : Lf} {a b : Nat} (hx : LinOK xs xp ρ L a) (hy : LinOK xs xp ρ M b) : FOK xs xp ρ (rSub L M) (wsub a b) := by
  unfold rSub
  split
  · rename_i f hf
    rw [cMul_eq, cAdd_eq, mkL_eq]
    obtain ⟨l, ⟨k, e⟩, hl⟩ := hx
    obtain ⟨m, ⟨k', e'⟩, hm⟩ := hy
    refine ⟨fun j => l j - m j, ⟨k - k' + 1 + (b / 2^256 : Nat) - ((a + (2^256 - b % 2^256)) / 2^256 : Nat), ?_⟩, fun j hj => ?_⟩
    · rw [← PI_sub]
      have : wsub a b = (a + (2^256 - b % 2^256)) % 2^256 := rfl
      rw [this]; omega
    · obtain ⟨h1, h2, z, h3⟩ := hl j hj
      obtain ⟨h1', h2', z', h3'⟩ := hm j hj
      obtain ⟨f1, f2⟩ := fam_ok (xs := xs) (xp := xp) (ρ := ρ) hf j
      obtain ⟨w, hw⟩ := dot_add L.c (cMul 12288 M.c id) (fun i => X xs xp ρ f i j)
      obtain ⟨u, hu⟩ := dot_mul 12288 M.c (fun i => X xs xp ρ f i j)
      rw [f1] at h3
      rw [f2] at h3'
      have h4 := M.hi_le j hj
      refine ⟨by simp only; omega, by simp only [Lf.hi] at *; omega,
        z - z' - w - u + ((L.n + 12288 * M.n) / 12289 : Nat) - dot M.c (fun i => X xs xp ρ f i j) - M.n, ?_⟩
      simp only
      omega
  · trivial

theorem rMul_ok (k : Nat) {L : Lf} {a : Nat} (hx : LinOK xs xp ρ L a) : FOK xs xp ρ (rMul k L) (wmul k a) := by
  unfold rMul
  rw [cMul_eq, mkL_eq]
  obtain ⟨l, ⟨c, e⟩, hl⟩ := hx
  refine ⟨fun j => k * l j, ⟨k * c - ((k * a) / 2^256 : Nat), ?_⟩, fun j hj => ?_⟩
  · rw [← PI_mul]
    have : wmul k a = (k * a) % 2^256 := rfl
    have e2 : ((k * a : Nat) : Int) = k * PI 8 l + 2^256 * (k * c) := by rw [Int.natCast_mul, e]; grind
    rw [this]; omega
  · obtain ⟨h1, h2, z, h3⟩ := hl j hj
    obtain ⟨u, hu⟩ := dot_mul k L.c (fun i => X xs xp ρ L.f i j)
    have a1 := Int.mul_le_mul_of_nonneg_left h1 (Int.natCast_nonneg k)
    have a2 := Int.mul_le_mul_of_nonneg_left h2 (Int.natCast_nonneg k)
    refine ⟨?_, ?_, k * z - u + ((k * L.n) / 12289 : Nat), ?_⟩
    · simp only [Int.natCast_mul]; rw [Int.mul_sub] at a1; exact a1
    · simp only [Lf.hi, Int.natCast_mul, Int.natCast_add] at a2 ⊢
      refine Int.le_trans a2 (Int.le_of_eq ?_)
      simp only [Int.mul_add, Int.mul_sub, Int.mul_assoc]
    · simp only
      have e3 : (k : Int) * l j = (k * dot L.c (fun i => X xs xp ρ L.f i j) : Nat) + (k * L.n : Nat) + 12289 * (k * z) := by
        rw [h3]; grind
      rw [e3]; omega


theorem R1_P (d : Nat) : rep d = P 8 fun _ => d := by 
  have e : R1 = P 8 fun _ => 1 := by decide
  rw [rep, e, P_mul]; simp only [Nat.mul_one]

/-- Montgomery reduction of the lanes. -/
theorem mont_val (v h : Nat) (hv : v < 2^256) (hl : ∀ j, j < 8 → dg v j ≤ h) (hh : h + 805359615 < 2^32) :
    let r := wshr 16 (wadd (wmul 12289 (wand M16 (wmul 12287 (wand M16 v)))) v)
    ∃ m : Nat → Nat, r = P 8 m ∧ ∀ j, j < 8 → 2^16 * m j ≤ dg v j + 805359615 ∧
      (∃ z : Nat, 2^16 * m j = dg v j + 12289 * z) ∧ (dg v j = 0 → m j = 0) := by
  intro r
  have e0 : v = P 8 (dg v) := (P_dg 8 v hv).symm
  have l0 : ∀ j, j < 8 → dg v j < 2^32 := fun j _ => dg_lt v j
  have W : MLDSA.KS.W = 2^256 := rfl
  have M : M16 = P 8 fun _ => 0xffff := R1_P _
  have e1 : wand M16 v = P 8 fun j => dg v j % 2^16 := by
    show M16 &&& v = _
    rw [Nat.and_comm, M]; conv => lhs; rw [e0]
    exact P_mask16 8 _ l0
  have b2 : ∀ j, j < 8 → 12287 * (dg v j % 2^16) < 2^32 := by intro j _; omega
  have e2 : wmul 12287 (wand M16 v) = P 8 fun j => 12287 * (dg v j % 2^16) := by
    have := P_lt 8 _ b2
    rw [e1]; show 12287 * _ % 2^256 = _
    rw [P_mul, Nat.mod_eq_of_lt this]
  have e3 : wand M16 (wmul 12287 (wand M16 v)) = P 8 fun j => 12287 * (dg v j % 2^16) % 2^16 := by
    rw [e2]; show M16 &&& _ = _
    rw [Nat.and_comm, M]; exact P_mask16 8 _ b2
  have b4 : ∀ j, j < 8 → 12289 * (12287 * (dg v j % 2^16) % 2^16) < 2^32 := by intro j _; omega
  have e4 : wmul 12289 (wand M16 (wmul 12287 (wand M16 v))) = P 8 fun j => 12289 * (12287 * (dg v j % 2^16) % 2^16) := by
    have := P_lt 8 _ b4
    rw [e3]; show 12289 * _ % 2^256 = _
    rw [P_mul, Nat.mod_eq_of_lt this]
  have b5 : ∀ j, j < 8 → 12289 * (12287 * (dg v j % 2^16) % 2^16) + dg v j < 2^32 := by
    intro j hj; have := hl j hj; omega
  have e5 : wadd (wmul 12289 (wand M16 (wmul 12287 (wand M16 v)))) v =
      P 8 fun j => 12289 * (12287 * (dg v j % 2^16) % 2^16) + dg v j := by
    have := P_lt 8 _ b5
    rw [e4]; show (_ + v) % 2^256 = _
    have e6 := (congrArg ((P 8 fun j => 12289 * (12287 * (dg v j % 2^16) % 2^16)) + ·) e0).trans (P_add 8 _ _)
    exact (congrArg (· % 2^256) e6).trans (Nat.mod_eq_of_lt this)
  refine ⟨fun j => (12289 * (12287 * (dg v j % 2^16) % 2^16) + dg v j) / 2^16, ?_, fun j hj => ⟨?_, ⟨12287 * (dg v j % 2^16) % 2^16, ?_⟩, ?_⟩⟩
  · show (if 16 < 256 then _ / 2^16 else 0) = _
    rw [if_pos (by decide), e5]
    exact P_shr16 8 _ (fun j _ => by omega)
  · simp only; omega
  · simp only; omega
  · intro h; simp only [h, Nat.zero_mod, Nat.mul_zero, Nat.zero_add, Nat.zero_div]

theorem rMont_ok {L : Lf} {a : Nat} (hx : LinOK xs xp ρ L a) (ha : a < 2^256) :
    FOK xs xp ρ (rMont L) (wshr 16 (wadd (wmul 12289 (wand M16 (wmul 12287 (wand M16 a)))) a)) := by
  unfold rMont
  split
  · rename_i h ht
    cases c : Nat.blt (h + 805359615) (2^32)
    · trivial
    rw [Bool.cond_true, cMul_eq, mkL_eq, mkL_eq, Bool.cond_eq_ite]
    obtain ⟨p, _⟩ := hx.proper ht ha
    have hb := hx.lane ht ha
    obtain ⟨m, e, hm⟩ := mont_val a h ha (fun j hj => (p j hj).1) (Nat.blt_eq.mp c)
    have cong : ∀ j, j < 8 → Mq (m j) ((dot (cMul 2304 L.c id) (fun i => X xs xp ρ L.f i j) + 2304 * L.n % 12289 : Nat) : Int) := by
      intro j hj
      obtain ⟨_, z, h1⟩ := p j hj
      obtain ⟨w, h2⟩ := (hm j hj).2.1
      obtain ⟨u, hu⟩ := dot_mul 2304 L.c (fun i => X xs xp ρ L.f i j)
      refine ⟨2304 * z - u + 2304 * w - 12287 * m j + ((2304 * L.n) / 12289 : Nat), ?_⟩
      clear p e hm
      generalize dot (cMul 2304 L.c id) (fun i => X xs xp ρ L.f i j) = d1 at *
      generalize dot L.c (fun i => X xs xp ρ L.f i j) = d2 at *
      generalize dg a j = d3 at *
      generalize m j = d4 at *
      generalize L.n = d5 at *
      clear hx ha
      rw [Int.natCast_add, Int.natCast_emod, Int.natCast_ediv]
      rw [Int.natCast_add] at h1
      rw [Int.natCast_mul] at hu
      have h2' : (65536 : Int) * d4 = d3 + 12289 * w := by omega
      rw [Int.natCast_mul]
      have q := Int.emod_add_mul_ediv ((2304 : Nat) * (d5 : Int)) 12289
      generalize ((2304 : Nat) * (d5 : Int)) % ((12289 : Nat) : Int) = r1 at *
      generalize ((2304 : Nat) * (d5 : Int)) / ((12289 : Nat) : Int) = r2 at *
      omega
    split
    · rename_i cz
      simp only [Bool.and_eq_true] at cz
      have z1 := Nat.eq_of_beq_eq_true cz.1
      have z2 := Nat.eq_of_beq_eq_true cz.2
      refine linOK_tilt m e fun j hj => ⟨?_, cong j hj⟩
      have h1 := (hm j hj).1
      have h2 := hb j hj
      simp only [Lf.hi, z1, z2, Nat.zero_mul, Nat.zero_add] at h2 ⊢
      by_cases h7 : j = 7
      · subst h7
        rw [(hm 7 hj).2.2 (by omega)]; omega
      · have e1 : L.d * (7 - j) + 805359615 ≤ (L.d + 805359615) * (7 - j) := by
          rw [Nat.add_mul]; exact Nat.add_le_add_left (Nat.le_mul_of_pos_right _ (by omega)) _
        have e2 : (L.d + 805359615) * (7 - j) ≤ 2^16 * (((L.d + 805359615) / 2^16 + 1) * (7 - j)) := by
          rw [← Nat.mul_assoc]; exact Nat.mul_le_mul_right _ (by omega)
        generalize ((L.d + 805359615) / 2^16 + 1) * (7 - j) = x1 at *
        generalize (L.d + 805359615) * (7 - j) = x2 at *
        generalize L.d * (7 - j) = x3 at *
        clear hx p e hm hb cong
        omega
    · refine linOK_tilt m e fun j hj => ⟨?_, cong j hj⟩
      have h1 := (hm j hj).1
      have h2 := hb j hj
      simp only [Lf.hi] at h2
      have e1 : L.u * j = 2^16 * (L.u / 2^16 * j) + L.u % 2^16 * j := by
        rw [← Nat.mul_assoc, ← Nat.add_mul, Nat.div_add_mod]
      have e2 : L.d * (7 - j) = 2^16 * (L.d / 2^16 * (7 - j)) + L.d % 2^16 * (7 - j) := by
        rw [← Nat.mul_assoc, ← Nat.add_mul, Nat.div_add_mod]
      have e3 : L.u % 2^16 * j ≤ L.u % 2^16 * 7 := Nat.mul_le_mul_left _ (by omega)
      have e4 : L.d % 2^16 * (7 - j) ≤ L.d % 2^16 * 7 := Nat.mul_le_mul_left _ (by omega)
      rw [e1, e2] at h2
      clear hx p e hm hb cong
      generalize L.u / 2^16 * j = x1 at *
      generalize L.d / 2^16 * (7 - j) = x2 at *
      generalize L.u % 2^16 * j = x3 at *
      generalize L.d % 2^16 * (7 - j) = x4 at *
      omega
  · trivial

/-- Barrett reduction of the lanes. -/
theorem barr_val (v h : Nat) (hv : v < 2^256) (hl : ∀ j, j < 8 → dg v j ≤ h) (hh : 21 * h < 2^23) :
    let r := wsub v (wmul 12289 (wand (rep 31) (wshr 18 (wmul 21 v))))
    r = P 8 fun j => dg v j - 12289 * (21 * dg v j / 2^18) := by
  intro r
  have e0 : v = P 8 (dg v) := (P_dg 8 v hv).symm
  have b1 : ∀ j, j < 8 → 21 * dg v j < 2^32 := by intro j hj; have := hl j hj; omega
  have e1 : wmul 21 v = P 8 fun j => 21 * dg v j := by
    have := P_lt 8 _ b1
    conv => lhs; rw [e0]
    show 21 * _ % 2^256 = _
    rw [P_mul, Nat.mod_eq_of_lt this]
  have e2 : wand (rep 31) (wshr 18 (wmul 21 v)) = P 8 fun j => 21 * dg v j / 2^18 := by
    have wd : ∀ a b, wand a b = b &&& a := fun _ _ => Nat.and_comm _ _
    have we : ∀ v, wshr 18 v = v / 2^18 := fun _ => rfl
    rw [wd, we, R1_P, e1, P_shr18 8 _ b1]
    apply P_congr; intro j hj; have := hl j hj; omega
  have b3 : ∀ j, j < 8 → 12289 * (21 * dg v j / 2^18) < 2^32 := by intro j hj; have := hl j hj; omega
  have e3 : wmul 12289 (wand (rep 31) (wshr 18 (wmul 21 v))) = P 8 fun j => 12289 * (21 * dg v j / 2^18) := by
    have := P_lt 8 _ b3
    rw [e2]; show 12289 * _ % 2^256 = _
    rw [P_mul, Nat.mod_eq_of_lt this]
  have e4 : v = P 8 (fun j => 12289 * (21 * dg v j / 2^18)) + P 8 fun j => dg v j - 12289 * (21 * dg v j / 2^18) := by
    rw [P_add]; conv => lhs; rw [e0]
    apply P_congr; intro j _; omega
  have ws : ∀ a b, wsub a b = (a + (2^256 - b % 2^256)) % 2^256 := fun _ _ => rfl
  show wsub _ _ = _
  rw [e3, ws]
  have := P_lt 8 _ b3
  rw [show 32 * 8 = 256 by rfl] at this
  generalize P 8 (fun j => 12289 * (21 * dg v j / 2^18)) = x at *
  generalize P 8 (fun j => dg v j - 12289 * (21 * dg v j / 2^18)) = y at *
  omega

theorem rBar_ok {L : Lf} {a : Nat} (hx : LinOK xs xp ρ L a) (ha : a < 2^256) :
    FOK xs xp ρ (rBar L) (wsub a (wmul 12289 (wand (rep 31) (wshr 18 (wmul 21 a))))) := by
  unfold rBar
  split
  · rename_i h ht
    cases c : Nat.blt (21 * h) (2^23)
    · trivial
    rw [Bool.cond_true, fN_eq, mkL_eq]
    have c := Nat.blt_eq.mp c
    obtain ⟨p, _⟩ := hx.proper ht ha
    have e := barr_val a h ha (fun j hj => (p j hj).1) c
    refine linOK_of _ e fun j hj => ⟨?_, ?_⟩
    · have := (p j hj).1
      rw [bif_beq]
      split
      · omega
      · show dg a j - 12289 * (21 * dg a j / 2^18) ≤ _
        by_cases g : 21 * dg a j / 2^18 = 21 * h / 2^18
        · rw [g]; exact Nat.le_trans (by omega) (Nat.le_max_left _ _)
        · exact Nat.le_trans (by omega) (Nat.le_max_right _ _)
    · obtain ⟨_, z, h1⟩ := p j hj
      refine ⟨z - (21 * dg a j / 2^18 : Nat), ?_⟩
      show ((dg a j - 12289 * (21 * dg a j / 2^18) : Nat) : Int) = _
      clear p e hx
      omega
  · trivial

end
end Falcon4x
