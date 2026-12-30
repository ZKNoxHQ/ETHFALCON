/- SPDX-License-Identifier: MIT
   Soundness of the checks on the arithmetic: the result is -(s2 h) modulo q and X^n + 1. -/
import Falcon4x.ChkB
import Falcon4x.Ring
set_option autoImplicit false

namespace Falcon4x
open MLDSA.KS.Evm MLDSA.KS.Evm3
open MLDSA.KS.H4 (fN fN_eq)
open MLDSA.KS.H4.Sim (pv)

/-! Lists as functions. -/

theorem leq_ok : ∀ {l m : List Nat}, leq l m = true → l = m
  | [], [], _ => rfl
  | a :: l, b :: m, h => by
    simp only [leq, Bool.and_eq_true] at h
    rw [Nat.eq_of_beq_eq_true h.1, leq_ok h.2]
  | [], _ :: _, h | _ :: _, [], h => by cases h

theorem ss_front (n : Nat) (f : Nat → Int) : ss (n + 1) f = f 0 + ss n fun i => f (i + 1) := by
  induction n with
  | zero => simp [ss]
  | succ n ih => rw [ss, ih]; simp only [ss]; omega

theorem dot_ss : ∀ (c : List Nat) (x : Nat → Nat), (dot c x : Int) = ss c.length fun i => (c.getD i 0 : Int) * x i
  | [], _ => rfl
  | a :: c, x => by
    simp only [dot, List.length_cons]
    rw [ss_front, Int.natCast_add, dot_ss c]; simp

theorem sumL_eq : ∀ (l : List Nat) (a : Nat), sumL l a = a + dot l fun _ => 1
  | [], a => rfl
  | x :: l, a => by simp only [sumL, fN_eq, dot]; rw [sumL_eq l]; omega

theorem pows_ok (z : Nat) : ∀ (n x : Nat), (pows z n x).length = n ∧ ∀ i, i < n → Mq ((pows z n x).getD i 0) (x * (z : Int) ^ i)
  | 0, x => ⟨rfl, fun _ h => by omega⟩
  | n + 1, x => by
    simp only [pows, fN_eq]
    obtain ⟨h1, h2⟩ := pows_ok z n (x * z % 12289)
    refine ⟨by simp [h1], fun i hi => ?_⟩
    cases i with
    | zero => simp; exact Mq.rfl' _
    | succ i =>
      rw [List.getD_cons_succ]
      refine (h2 i (by omega)).trans (((Mq.mod _).mul (Mq.rfl' _)).trans (Mq.of_eq ?_))
      rw [Int.natCast_mul, Int.pow_succ]; grind

theorem vMul_ok {β : Type} (g : Int) (e : Nat) : ∀ (v zs : List Nat) (k : List Nat → β), v.length = zs.length →
    (∀ i, i < zs.length → Mq (v.getD i 0) (g * (zs.getD i 0 : Int) ^ e)) →
    ∃ v', vMul v zs k = k v' ∧ v'.length = zs.length ∧ ∀ i, i < zs.length → Mq (v'.getD i 0) (g * (zs.getD i 0 : Int) ^ (e + 1))
  | [], [], k, _, _ => ⟨[], rfl, rfl, fun _ h => by simp at h⟩
  | x :: v, z :: zs, k, hl, h => by
    simp only [vMul, fN_eq]
    obtain ⟨v', e1, e2, e3⟩ := vMul_ok g e v zs (fun r => k (x * z % 12289 :: r)) (by simpa using hl) (fun i hi => by
      have := h (i + 1) (by simpa using hi); simpa using this)
    refine ⟨x * z % 12289 :: v', e1, by simp [e2], fun i hi => ?_⟩
    cases i with
    | zero =>
      have := h 0 (by simp)
      simp only [List.getD_cons_zero] at this ⊢
      refine (Mq.mod _).trans (((Mq.of_eq (Int.natCast_mul _ _)).trans (this.mul (Mq.rfl' _))).trans (Mq.of_eq ?_))
      rw [Int.pow_succ]; grind
    | succ i => simpa using e3 i (by simpa using hi)
  | [], _ :: _, _, h, _ | _ :: _, [], _, h, _ => by simp at h

theorem lin_ss {M : Nat} {v : List Nat} {g : Int} {z : Nat → Int} {e : Nat} (hl : v.length = M)
    (h : ∀ i, i < M → Mq (v.getD i 0) (g * z i ^ e)) (x : Nat → Nat) : Mq (dot v x) (ss M fun i => g * z i ^ e * x i) := by
  rw [dot_ss, hl]
  exact ss_mq fun i hi => (h i hi).mul (Mq.rfl' _)

/-! The table of the sums of powers. -/

theorem eOK_ok (M : Nat) (g : Int) (zs : List Nat) (hz : zs.length = M) : ∀ (n t : Nat) (v : List Nat), v.length = M →
    (∀ i, i < M → Mq (v.getD i 0) (g * (zs.getD i 0 : Int) ^ t)) → eOK M zs n t v = true →
    ∀ s, t ≤ s → s < t + n → Mq (ss M fun w => g * (zs.getD w 0 : Int) ^ s) (if s % M = 0 then if s / M % 2 = 1 then -1 else 1 else 0)
  | 0, _, _, _, _, _ => fun s h1 h2 => by omega
  | n + 1, t, v, hl, hv, h => by
    simp only [eOK, fN_eq] at h
    rw [Bool.and_eq_true] at h
    obtain ⟨h1, h2⟩ := h
    subst hz
    obtain ⟨v', e1, e2, e3⟩ := vMul_ok g t v zs (fun v => eOK zs.length zs n (t + 1) v) hl hv
    rw [e1] at h2
    intro s hs1 hs2
    by_cases c : s = t
    · subst c
      have l := lin_ss hl hv fun _ => 1
      have q : sumL v 0 = dot v fun _ => 1 := by rw [sumL_eq]; omega
      rw [q] at h1
      refine (Mq.of_eq (ss_eq fun i _ => ?_)).trans (l.symm.trans ((Mq.mod _).symm.trans ?_))
      · simp
      · simp only [bif_beq] at h1
        split at h1
        · rename_i a; rw [if_pos a]
          have h1 := Nat.eq_of_beq_eq_true h1
          rw [h1]
          split
          · exact ⟨1, by omega⟩
          · exact Mq.rfl' _
        · rename_i a; rw [if_neg a, Nat.eq_of_beq_eq_true h1]; exact Mq.rfl' _
    · exact eOK_ok zs.length g zs rfl n (t + 1) v' e2 e3 h2 s (by omega) (by omega)

/-! The products. -/

theorem T_ss (a b : Nat → Nat) (j : Nat) (hj : j < 8) :
    (T a b j : Int) = ss 8 (fun u => (a u : Int) * if u ≤ j then (b (j - u) : Int) else 0) ∧
    (T a b (j + 8) : Int) = ss 8 (fun u => (a u : Int) * if u ≤ j then 0 else (b (j + 8 - u) : Int)) := by
  rcases (by omega : j = 0 ∨ j = 1 ∨ j = 2 ∨ j = 3 ∨ j = 4 ∨ j = 5 ∨ j = 6 ∨ j = 7) with h | h | h | h | h | h | h | h <;> subst h <;>
    constructor <;> simp [T, List.range, List.range.loop, ss]

section
variable {E : Env3} {ρ : Va} {t0 : Tt} {b : Fo}

theorem prds_ok (C : Cf) (t t0 : Tt) (b0 : Fo) : ∀ (l : List (Nat × Nat × Lf)) (w : Nat) (zs ks ps zs' ks' ps' : List Nat),
    prds C t t0 b0 l w zs ks ps = some (zs', ks', ps') → ∃ za ka pa, zs' = za ++ zs ∧ ks' = ka ++ ks ∧ ps' = pa ++ ps ∧ za.length = w ∧ pa.length = w ∧
      (∀ i, i < w → ∃ x j L a k k', (x, j, L) ∈ l ∧ prd C t t0 b0 i L = some (za.getD i 0) ∧ pa.getD i 0 = j ∧ L.f = .t a k k') ∧
      ∀ k ∈ ka, ∃ i j L a k1 k2, i < w ∧ (∃ x, (x, j, L) ∈ l) ∧ (∃ z, prd C t t0 b0 i L = some z) ∧ L.f = .t a k1 k2 ∧ (k = k1 ∨ k = k2)
  | [], w, zs, ks, ps, zs', ks', ps', h => by
    unfold prds at h
    split at h
    · cases h; exact ⟨[], [], [], rfl, rfl, rfl, rfl, rfl, fun _ h => by omega, fun _ h => by cases h⟩
    · cases h
  | (x, j, L) :: l, w, zs, ks, ps, zs', ks', ps', h => by
    unfold prds at h
    split at h
    · cases h
    rename_i w
    split at h
    · rename_i z hz
      split at h
      · rename_i a k k' hf
        obtain ⟨za, ka, pa, e1, e2, e3, e4, e5, e6, e7⟩ := prds_ok C t t0 b0 l w _ _ _ _ _ _ h
        refine ⟨za ++ [z], ka ++ [k, k'], pa ++ [j], by simp [e1], by simp [e2], by simp [e3], by simp [e4], by simp [e5], ?_, ?_⟩
        · intro i hi
          by_cases c : i = w
          · subst c
            exact ⟨x, j, L, a, k, k', List.mem_cons_self .., by rw [hz]; simp [← e4], by simp [← e5], hf⟩
          · obtain ⟨x', j', L', a', k1, k1', q1, q2, q3, q4⟩ := e6 i (by omega)
            refine ⟨x', j', L', a', k1, k1', List.mem_cons_of_mem _ q1, ?_, ?_, q4⟩
            · rw [q2]; simp [List.getElem?_append_left (show i < za.length by omega)]
            · rw [← q3]; simp [List.getElem?_append_left (show i < pa.length by omega)]
        · intro k1 hk
          rcases List.mem_append.mp hk with hk | hk
          · obtain ⟨i, j', L', a', k1, k2, q1, ⟨x', q2⟩, q3, q4, q5⟩ := e7 k1 hk
            exact ⟨i, j', L', a', k1, k2, by omega, ⟨x', List.mem_cons_of_mem _ q2⟩, q3, q4, q5⟩
          · refine ⟨w, j, L, a, k, k', by omega, ⟨x, List.mem_cons_self ..⟩, ⟨z, hz⟩, hf, ?_⟩
            simpa using hk
      · cases h
    · cases h

/-- What `prd` checks. -/
theorem prd_inv {C : Cf} {t t0 : Tt} {b0 : Fo} {w : Nat} {L : Lf} {z a k k' : Nat} (h : prd C t t0 b0 w L = some z) (hf : L.f = .t a k k') :
    ∃ c1 A m, L.c = [2304, c1] ∧ L.n = 0 ∧ fct t (.v a) = .lin A ∧ A.f = .s ∧ A.top = some m ∧ A.c = pows z C.M 1 ∧
      (A.n + 2048 * sumL A.c 0) % 12289 = 0 ∧ lanK C.st t0 b0 k w 0 = true ∧ lanK C.st t0 b0 k' w 1 = true ∧
      c1 = if C.st then 2304 else 2304 * z % 12289 := by
  unfold prd at h
  split at h
  · rename_i a' k1 k1' c0 c1 hf' hc hn
    rw [hf] at hf'; cases hf'
    split at h
    · rename_i A hA
      split at h
      · rename_i z' r hs hz
        cases c : (A.top.isSome && leq A.c (pows z' C.M 1) && Nat.beq ((A.n + 2048 * sumL A.c 0) % 12289) 0 && Nat.beq c0 2304 &&
          lanK C.st t0 b0 k w 0 && lanK C.st t0 b0 k' w 1 && (bif C.st then Nat.beq c1 2304 else Nat.beq c1 (2304 * z' % 12289)))
        · rw [c] at h; cases h
        rw [c, Bool.cond_true] at h
        cases h
        simp only [Bool.and_eq_true] at c
        obtain ⟨⟨⟨⟨⟨⟨c1', c2⟩, c3⟩, c4⟩, c5⟩, c6⟩, c7⟩ := c
        obtain ⟨m, hm⟩ := Option.isSome_iff_exists.mp c1'
        refine ⟨c1, A, m, by rw [hc, Nat.eq_of_beq_eq_true c4], hn, hA, hs, hm, leq_ok c2, Nat.eq_of_beq_eq_true c3, c5, c6, ?_⟩
        cases hst : C.st <;> rw [hst] at c7 <;> exact Nat.eq_of_beq_eq_true c7
      · cases h
    · cases h
  · cases h


/-- s2 with its sign. -/
def s2 (cd : Nat → UInt8) (sp i : Nat) : Int := sF cd sp i - 2048

theorem fin8 (j : Nat) (hj : j < 8) : ∀ u, u < 8 → (u ≤ j → j - u < 8) ∧ (¬ u ≤ j → j + 8 - u < 8) := by omega

/-- One product. -/
theorem block_ok (H : OpT E ρ t0) (B : FoOK ρ b) (hv : ∀ i, ρ.n i < 2^256) {xp : Nat → Nat → Nat} {t : Tt}
    (F : TOK E (fun k j => sF E.toEnv.cd (ρ.b 1) (8 * k + j)) xp ρ t) {C : Cf} {w : Nat} {L : Lf} {z a k k' p m : Nat}
    (h : prd C t t0 b w L = some z) (hf : L.f = .t a k k')
    (hp : Proper (fun k j => sF E.toEnv.cd (ρ.b 1) (8 * k + j)) xp ρ L m p) (h' : Nat → Int)
    (hK : ∀ v, v < 8 → Mq (kL C.st E ρ 0 (kix w v)) (ss C.M fun l => (z : Int) ^ l * h' (8 * l + v)))
    (hZ : C.st = true → ∀ v, v < 8 → Mq (kL C.st E ρ 1 (kix w v)) (z * kL C.st E ρ 0 (kix w v))) (j : Nat) (hj : j < 8) :
    Mq (dg p j) (2304 * mulz z (fun a => ss C.M fun k => (z : Int) ^ k * s2 E.toEnv.cd (ρ.b 1) (8 * k + a)) (fun v => ss C.M fun l => (z : Int) ^ l * h' (8 * l + v)) j) := by
  obtain ⟨c1, A, mm, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10⟩ := prd_inv h hf
  have fA := fct_ok F (.v a)
  rw [a3] at fA
  obtain ⟨pA, _⟩ := LinOK.proper fA a5 (hv a)
  have kA := lanK_ok H B a8
  have kB := lanK_ok H B a9
  obtain ⟨pl, pr⟩ := pows_ok z C.M 1
  have pr' : ∀ i, i < C.M → Mq ((pows z C.M 1).getD i 0) ((z : Int) ^ i) := fun i hi => (pr i hi).trans (Mq.of_eq (by simp))
  -- the transform of s2
  have eA : ∀ u, u < 8 → Mq (dg (ρ.n a) u) (ss C.M fun k => (z : Int) ^ k * s2 E.toEnv.cd (ρ.b 1) (8 * k + u)) := by
    intro u hu
    have q := (pA u hu).2
    rw [a4, a6] at q
    have q1 := lin_ss (g := 1) (z := fun _ => 1) (e := 0) (M := C.M) (v := pows z C.M 1) pl
    have r1 : Mq (dot (pows z C.M 1) fun i => X (fun k j => sF E.toEnv.cd (ρ.b 1) (8 * k + j)) xp ρ .s i u) (ss C.M fun k => (z : Int) ^ k * sF E.toEnv.cd (ρ.b 1) (8 * k + u)) := by
      rw [dot_ss, pl]
      exact ss_mq fun i hi => (pr' i hi).mul (Mq.rfl' _)
    have r2 : Mq (dot (pows z C.M 1) fun _ => 1) (ss C.M fun k => (z : Int) ^ k) := by
      rw [dot_ss, pl]
      exact ss_mq fun i hi => ((pr' i hi).mul (Mq.rfl' _)).trans (Mq.of_eq (by simp))
    rw [a6, sumL_eq, Nat.zero_add] at a7
    have r3 : Mq (A.n : Int) (-2048 * ss C.M fun k => (z : Int) ^ k) := by
      refine Mq.trans ⟨((A.n + 2048 * dot (pows z C.M 1) fun _ => 1) / 12289 : Nat), ?_⟩ ((Mq.rfl' (-2048)).mul r2)
      omega
    refine q.trans ((Mq.of_eq (Int.natCast_add _ _)).trans ((r1.add r3).trans (Mq.of_eq ?_)))
    rw [ss_mul, ← ss_add]
    apply ss_eq; intro i _; unfold s2; grind
  have eK : ∀ v, v < 8 → Mq (dg (ρ.n k) v) (ss C.M fun l => (z : Int) ^ l * h' (8 * l + v)) := by
    intro v hv; rw [kA v hv]; exact hK v hv
  -- the product
  have q := (hp j hj).2
  rw [a1, a2, hf] at q
  obtain ⟨t1, _⟩ := T_ss (dg (ρ.n a)) (dg (ρ.n k)) j hj
  obtain ⟨_, t2⟩ := T_ss (dg (ρ.n a)) (dg (ρ.n k')) j hj
  have q2 : ((dot [2304, c1] (fun i => X (fun k j => sF E.toEnv.cd (ρ.b 1) (8 * k + j)) xp ρ (.t a k k') i j) + 0 : Nat) : Int) =
      2304 * (T (dg (ρ.n a)) (dg (ρ.n k)) j : Int) + c1 * (T (dg (ρ.n a)) (dg (ρ.n k')) (j + 8) : Int) := by
    simp [dot, X]
  rw [q2, t1, t2, ss_mul, ss_mul, ← ss_add] at q
  refine q.trans ?_
  unfold mulz
  rw [ss_mul]
  apply ss_mq
  intro u hu
  obtain ⟨f1, f2⟩ := fin8 j hj u hu
  by_cases c : u ≤ j
  · simp only [if_pos c, Int.mul_zero, Int.add_zero]
    exact (Mq.rfl' _).mul ((eA u hu).mul (eK _ (f1 c)))
  · simp only [if_neg c, Int.mul_zero, Int.zero_add]
    have g : Mq (c1 * (dg (ρ.n k') (j + 8 - u) : Int)) (2304 * (z * ss C.M fun l => (z : Int) ^ l * h' (8 * l + (j + 8 - u)))) := by
      rw [kB _ (f2 c)]
      cases hst : C.st
      · rw [hst] at a10 hK
        rw [a10, if_neg (by decide)]
        have : kL false E ρ 1 (kix w (j + 8 - u)) = kL false E ρ 0 (kix w (j + 8 - u)) := rfl
        rw [this]
        refine ((Mq.mod _).mul (hK _ (f2 c))).trans (Mq.of_eq ?_)
        rw [Int.natCast_mul]; grind
      · rw [hst] at a10 hK hZ
        rw [a10, if_pos rfl]
        exact (Mq.rfl' _).mul ((hZ rfl _ (f2 c)).trans ((Mq.rfl' _).mul (hK _ (f2 c))))
    refine Mq.trans (Mq.of_eq ?_) (((eA u hu).mul g).trans (Mq.of_eq ?_)) <;> grind

/-- What the caller said is right. -/
theorem evK_ok (H : OpT E ρ t0) (B : FoOK ρ b) (C : Cf) (ks ps : List Nat) (hk : ∀ k ∈ ks, ∀ j, j < 8 → dg (ρ.n k) j ≤ 12288)
    (h : C.ev.all (evK t0 b ks ps) = true) :
    ∀ e ∈ C.ev, EvOK (xs := fun k j => sF E.toEnv.cd (ρ.b 1) (8 * k + j)) (xp := fun k j => dg (ρ.n (ps.getD k 0)) j) (ρ := ρ) e := by
  intro e he
  have h := List.all_eq_true.mp h e he
  obtain ⟨i, e⟩ := e
  cases e with
  | s k =>
    intro j hj
    have := List.all_eq_true.mp h j (List.mem_range.mpr hj)
    split at this
    · rename_i x hx
      have := Nat.eq_of_beq_eq_true this
      subst this
      have l := sF_lt E.toEnv.cd (ρ.b 1) (8 * k + j)
      exact ⟨sId_ok H B hx, by show sF _ _ _ ≤ _; omega⟩
    · cases this
  | k =>
    obtain ⟨k, h1, h2⟩ := List.any_eq_true.mp h
    rw [Nat.eq_of_beq_eq_true h2]; exact hk k h1
  | p k =>
    intro j _
    have h : (match ps[k]? with | some x => Nat.beq x i | none => false) = true := h
    split at h
    · rename_i x hx
      rw [← Nat.eq_of_beq_eq_true h]
      show _ = dg (ρ.n (ps.getD k 0)) j
      rw [List.getD_eq_getElem?_getD, hx]; rfl
    · cases h

/-- The words of the key hold numbers below q when the fields do. -/
theorem key_lanes (H : OpT E ρ t0) (B : FoOK ρ b) (C : Cf) {t : Tt} {po : List (Nat × Nat × Lf)} {ks ps : List Nat} (hM : C.M % 2 = 0)
    (h : chkP C t t0 b po ks ps = true) (hk : ∀ i, i < 8 * C.M → kL C.st E ρ 0 i ≤ 12288 ∧ kL C.st E ρ 1 i ≤ 12288) :
    ∀ k ∈ ks, ∀ j, j < 8 → dg (ρ.n k) j ≤ 12288 := by
  unfold chkP at h
  split at h
  · rename_i zs ks' ps' hp
    simp only [Bool.and_eq_true] at h
    obtain ⟨_, ka, _, _, e2, _, _, _, _, e7⟩ := prds_ok C t t0 b po _ _ _ _ _ _ _ hp
    rw [leq_ok h.1.2, e2, List.append_nil]
    intro k hk' j hj
    obtain ⟨i, _, L, a, k1, k2, q1, _, ⟨z, q3⟩, q4, q5⟩ := e7 k hk'
    obtain ⟨_, _, _, _, _, _, _, _, _, _, a8, a9, _⟩ := prd_inv q3 q4
    have r : kix i j < 8 * C.M := by unfold kix; omega
    rcases q5 with rfl | rfl
    · rw [lanK_ok H B a8 j hj]; exact (hk _ r).1
    · rw [lanK_ok H B a9 j hj]; exact (hk _ r).2
  · cases h

theorem dsOK_ok (C : Cf) (t : Tt) (b : Fo) (m : Tr) (zs : List Nat) (hz : zs.length = C.M) (g : Int) : ∀ (n : Nat) (v : List Nat), n ≤ C.M → v.length = C.M →
    (∀ i, i < C.M → Mq (v.getD i 0) (g * (zs.getD i 0 : Int) ^ (C.M - n + 1))) → dsOK C t b m zs n v = true →
    ∀ u, u < n → ∃ v, dOK C t b m u v = true ∧ v.length = C.M ∧ ∀ i, i < C.M → Mq (v.getD i 0) (g * (zs.getD i 0 : Int) ^ (C.M - u))
  | 0, _, _, _, _, _ => fun u hu => by omega
  | n + 1, v, hn, hl, hv, h => by
    simp only [dsOK, Bool.and_eq_true] at h
    obtain ⟨h1, h2⟩ := h
    rw [show C.M - (n + 1) + 1 = C.M - n by omega] at hv
    obtain ⟨v', e1, e2, e3⟩ := vMul_ok g (C.M - n) v zs (fun v => dsOK C t b m zs n v) (by rw [hl, hz]) (by rw [hz]; exact hv)
    rw [e1] at h2
    rw [hz] at e2 e3
    intro u hu
    by_cases c : u = n
    · subst c; exact ⟨v, h1, hl, hv⟩
    · exact dsOK_ok C t b m zs hz g n v' (by omega) e2 e3 h2 u (by omega)

theorem famP_ok {f : Fam} (h : famP f = true) : f = .p := by cases f <;> first | rfl | cases h

/-- The result: coefficient i is a number of 16 bits at most 2 q, which is -(s2 h) modulo q. -/
theorem res_ok (H : OpT E ρ t0) (C : Cf) (hv : ∀ i, ρ.n i < 2^256) {P : Ps} {ks ps : List Nat} {b' : Fo} (B : FoOK ρ b) (B' : FoOK ρ b')
    (F : PsOK E (fun k j => sF E.toEnv.cd (ρ.b 1) (8 * k + j)) (fun k j => dg (ρ.n (ps.getD k 0)) j) ρ P)
    (hP : chkP C P.t t0 b P.po ks ps = true) (m : Tr) (hD : chkD C P.t b' m = true) (hE : chkE C = true) (hz : C.zs.length = C.M)
    (h' : Nat → Int) (hK : ∀ w v, w < C.M → v < 8 → Mq (kL C.st E ρ 0 (kix w v)) (ss C.M fun l => (C.zs.getD w 0 : Int) ^ l * h' (8 * l + v)))
    (hZ : C.st = true → ∀ w v, w < C.M → v < 8 → Mq (kL C.st E ρ 1 (kix w v)) (C.zs.getD w 0 * kL C.st E ρ 0 (kix w v))) :
    ∀ i, i < 8 * C.M → ∃ v, m.get (C.c0 + (C.M / 2 - 1 - i / 16)) = some v ∧ v.val ρ / 2^(16 * (i % 16)) % 2^16 ≤ 24578 ∧
      Mq (v.val ρ / 2^(16 * (i % 16)) % 2^16 : Nat) (- negc (8 * C.M) (s2 E.toEnv.cd (ρ.b 1)) h' i) := by
  -- the products
  have hB : ∀ w, w < C.M → ∀ j, j < 8 → Mq (dg (ρ.n (ps.getD w 0)) j) (2304 * mulz (C.zs.getD w 0)
      (fun a => ss C.M fun k => (C.zs.getD w 0 : Int) ^ k * s2 E.toEnv.cd (ρ.b 1) (8 * k + a)) (fun v => ss C.M fun l => (C.zs.getD w 0 : Int) ^ l * h' (8 * l + v)) j) := by
    unfold chkP at hP
    split at hP
    · rename_i zs ks' ps' hp
      simp only [Bool.and_eq_true] at hP
      obtain ⟨za, _, pa, e1, _, e3, _, _, e6, _⟩ := prds_ok C P.t t0 b P.po _ _ _ _ _ _ _ hp
      rw [List.append_nil] at e1 e3
      have e1 := e1.symm.trans (leq_ok hP.1.1)
      have e3 := e3.symm.trans (leq_ok hP.2).symm
      intro w hw j hj
      obtain ⟨x, j', L, a, k, k', q1, q2, q3, q4⟩ := e6 w hw
      rw [e1] at q2
      rw [e3] at q3
      obtain ⟨mm, _, pr⟩ := F.po _ q1
      rw [← q3] at pr
      exact block_ok H B hv F.t q2 q4 pr h' (fun v hv => hK w v hw hv) (fun h v hv => hZ h w v hw hv) j hj
    · cases hP
  -- the coefficients
  have hS : ∀ t, t < 3 * C.M → Mq (ss C.M fun w => (C.G * 2304 : Int) * (C.zs.getD w 0 : Int) ^ t) (if t % C.M = 0 then if t / C.M % 2 = 1 then -1 else 1 else 0) := by
    intro t ht
    unfold chkE at hE
    rw [fN_eq] at hE
    refine eOK_ok C.M _ C.zs hz (3 * C.M) 0 _ (by simp [hz]) ?_ hE t (by omega) (by omega)
    intro i hi
    have : ((C.zs.map fun _ => C.G * 2304 % 12289).getD i 0) = C.G * 2304 % 12289 := by simp [show i < C.zs.length by omega]
    rw [this]
    exact (Mq.mod _).trans (Mq.of_eq (by rw [Int.natCast_mul]; simp))
  intro i hi
  unfold chkD at hD
  obtain ⟨v0, e1, e2, e3⟩ := vMul_ok (C.G : Int) 0 (C.zs.map fun _ => C.G) C.zs (fun v => dsOK C P.t b' m C.zs C.M v) (by simp) (by
    intro i hi; simp [hi]; exact Mq.rfl' _)
  rw [e1] at hD
  rw [hz] at e2 e3
  obtain ⟨v, d1, d2, d3⟩ := dsOK_ok C P.t b' m C.zs hz C.G C.M v0 (Nat.le_refl _) e2 (by rw [Nat.sub_self]; exact e3) hD (i / 8) (by omega)
  unfold dOK at d1
  split at d1
  · rename_i d hd
    rw [Bool.and_eq_true] at d1
    obtain ⟨g1, g2⟩ := d1
    have g1 := List.all_eq_true.mp g1 (i % 8) (List.mem_range.mpr (by omega))
    rw [show 8 * (i / 8) + i % 8 = i by omega] at g1
    split at g1
    · rename_i d' hd'
      have := Nat.eq_of_beq_eq_true g1
      subst this
      -- the cell
      have g3 : ∃ v, m.get (C.c0 + (C.M / 2 - 1 - i / 16)) = some v ∧ v.val ρ / 2^(16 * (i % 16)) % 2^16 = dg (ρ.n d) (i % 8) % 2^16 := by
        unfold dOf at hd'
        split at hd'
        · rename_i v hv'
          refine ⟨v, hv', ?_⟩
          split at hd'
          · rename_i d1 p hf
            rw [bif_beq] at hd'
            split at hd'
            · rename_i hp; cases hd'
              rw [fv_ok B' hf, hp]
              unfold dg; omega
            · cases hd'
          · cases hd'
        · cases hd'
      obtain ⟨v1, c1, c2⟩ := g3
      refine ⟨v1, c1, ?_⟩
      rw [c2]
      split at g2
      · rename_i L hL
        simp only [Bool.and_eq_true] at g2
        obtain ⟨⟨⟨f1, f2⟩, f3⟩, f4⟩ := g2
        split at f4
        · rename_i hh ht
          have f4 := Nat.ble_eq.mp f4
          have fD := fct_ok F.t (.v d)
          rw [hL] at fD
          obtain ⟨p1, _⟩ := LinOK.proper fD ht (hv d)
          obtain ⟨p2, p3⟩ := p1 (i % 8) (by omega)
          have p2 : dg (ρ.n d) (i % 8) ≤ hh := p2
          rw [Nat.mod_eq_of_lt (by omega)]
          refine ⟨by omega, ?_⟩
          rw [famP_ok f1, Nat.eq_of_beq_eq_true f2, leq_ok f3, Nat.add_zero] at p3
          have p3 : Mq (dg (ρ.n d) (i % 8)) (dot v fun w => dg (ρ.n (ps.getD w 0)) (i % 8)) := p3
          refine p3.trans ((lin_ss d2 d3 _).trans ?_)
          have rm := ring_main C.M (C.G * 2304) (fun w => C.zs.getD w 0) (s2 E.toEnv.cd (ρ.b 1)) h' hS (i / 8) (i % 8) (by omega) (by omega)
          rw [show 8 * (i / 8) + i % 8 = i by omega] at rm
          refine Mq.trans (ss_mq fun w hw => ?_) rm
          refine ((Mq.rfl' _).mul (hB w hw (i % 8) (by omega))).trans (Mq.of_eq ?_)
          grind
        · cases f4
      · cases g2
    · cases g1
  · cases d1

end
end Falcon4x
