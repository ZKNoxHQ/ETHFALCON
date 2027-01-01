/- SPDX-License-Identifier: MIT
   Soundness of the checks on the products: the words of the result are, modulo q, 6144 + the hashed point - s2 h in Z[X] / (X^512 + 1). -/
import Falcon512.NrmS
set_option autoImplicit false

namespace Falcon512
open Falcon4x MLDSA.KS.Evm MLDSA.KS.Evm3
open MLDSA.KS.H4 (fN fN_eq)
open MLDSA.KS.H4.Sim (pv)

section
variable {E : Env3} {ρ : Va} {t0 : Tt} {b : Fo}

theorem prdsG_ok (t : Tg) (t0 : Tt) (b0 : Fo) : ∀ (l : List (Nat × Nat × Lp)) (w : Nat) (zs ks ps zs' ks' ps' : List Nat),
    prdsG t t0 b0 l w zs ks ps = some (zs', ks', ps') → ∃ za ka pa, zs' = za ++ zs ∧ ks' = ka ++ ks ∧ ps' = pa ++ ps ∧ za.length = w ∧ pa.length = w ∧
      (∀ i, i < w → ∃ x j L a k, (x, j, L) ∈ l ∧ prdG t t0 b0 i L = some (za.getD i 0) ∧ pa.getD i 0 = j ∧ L.f = .t a k) ∧
      ∀ k ∈ ka, ∃ i j L a, i < w ∧ (∃ x, (x, j, L) ∈ l) ∧ (∃ z, prdG t t0 b0 i L = some z) ∧ L.f = .t a k
  | [], w, zs, ks, ps, zs', ks', ps', h => by
    unfold prdsG at h
    split at h
    · cases h; exact ⟨[], [], [], rfl, rfl, rfl, rfl, rfl, fun _ h => by omega, fun _ h => by cases h⟩
    · cases h
  | (x, j, L) :: l, w, zs, ks, ps, zs', ks', ps', h => by
    unfold prdsG at h
    split at h
    · cases h
    rename_i w
    split at h
    · rename_i z hz
      split at h
      · rename_i a k hf
        obtain ⟨za, ka, pa, e1, e2, e3, e4, e5, e6, e7⟩ := prdsG_ok t t0 b0 l w _ _ _ _ _ _ h
        refine ⟨za ++ [z], ka ++ [k], pa ++ [j], by simp [e1], by simp [e2], by simp [e3], by simp [e4], by simp [e5], ?_, ?_⟩
        · intro i hi
          by_cases c : i = w
          · subst c
            exact ⟨x, j, L, a, k, List.mem_cons_self .., by rw [hz]; simp [← e4], by simp [← e5], hf⟩
          · obtain ⟨x', j', L', a', k1, q1, q2, q3, q4⟩ := e6 i (by omega)
            refine ⟨x', j', L', a', k1, List.mem_cons_of_mem _ q1, ?_, ?_, q4⟩
            · rw [q2]; simp [List.getElem?_append_left (show i < za.length by omega)]
            · rw [← q3]; simp [List.getElem?_append_left (show i < pa.length by omega)]
        · intro k1 hk
          rcases List.mem_append.mp hk with hk | hk
          · obtain ⟨i, j', L', a', q1, ⟨x', q2⟩, q3, q4⟩ := e7 k1 hk
            exact ⟨i, j', L', a', by omega, ⟨x', List.mem_cons_of_mem _ q2⟩, q3, q4⟩
          · have : k1 = k := by simpa using hk
            subst this
            exact ⟨w, j, L, a, by omega, ⟨x, List.mem_cons_self ..⟩, ⟨z, hz⟩, hf⟩
      · cases h
    · cases h

/-- What `prdG` checks. -/
theorem prdG_inv {t : Tg} {t0 : Tt} {b0 : Fo} {w : Nat} {L : Lp} {z a k : Nat} (h : prdG t t0 b0 w L = some z) (hf : L.f = .t a k) :
    ∃ c3 A, L.c = [1, 4091, z, c3] ∧ L.n = 0 ∧ fctG t (.v a) = .lin A ∧ A.f = .s ∧ can A = true ∧ A.c = pows z 64 1 ∧
      (A.n + 2048 * sumL A.c 0) % 12289 = 0 ∧ lanC t0 b0 k w = true ∧ c3 = 65536 * z % 12289 := by
  unfold prdG at h
  split at h
  · rename_i a' k1 z' c3 hf' hc hn
    rw [hf] at hf'; cases hf'
    split at h
    · rename_i A hA
      split at h
      · rename_i hs
        cases c : (can A && leq A.c (pows z' 64 1) && Nat.beq ((A.n + 2048 * sumL A.c 0) % 12289) 0 && lanC t0 b0 k w && Nat.beq c3 (65536 * z' % 12289))
        · rw [c] at h; cases h
        rw [c, Bool.cond_true] at h
        cases h
        simp only [Bool.and_eq_true] at c
        obtain ⟨⟨⟨⟨c1, c2⟩, c3'⟩, c4⟩, c5⟩ := c
        exact ⟨c3, A, hc, hn, hA, hs, c1, leq_ok c2, Nat.eq_of_beq_eq_true c3', c4, Nat.eq_of_beq_eq_true c5⟩
      · cases h
    · cases h
  · cases h

/-- s2 with its sign. -/
def sS (cd : Nat → UInt8) (i : Nat) : Int := sC cd i - 2048

/-- One product. -/
theorem block_ok (H : OpT E ρ t0) (B : FoOK ρ b) (hv : ∀ i, ρ.n i < 2^256) {xp : Nat → Nat → Nat} {t : Tg}
    (F : TGK E (fun k j => sC E.toEnv.cd (8 * k + j)) xp ρ t) {w : Nat} {L : Lp} {z a k : Nat}
    (h : prdG t t0 b w L = some z) (hf : L.f = .t a k)
    (h' : Nat → Int)
    (hK : ∀ v, v < 8 → Mq (kC E.toEnv.cd (kix w v)) (ss 64 fun l => (z : Int) ^ l * h' (8 * l + v))) (j : Nat) (hj : j < 8) :
    Mq (cb (fun k j => sC E.toEnv.cd (8 * k + j)) xp ρ L.f L.c L.n j : Nat)
      (mulz z (fun a => ss 64 fun k => (z : Int) ^ k * sS E.toEnv.cd (8 * k + a)) (fun v => ss 64 fun l => (z : Int) ^ l * h' (8 * l + v)) j) := by
  obtain ⟨c3, A, a1, a2, a3, a4, a5, a6, a7, a8, a9⟩ := prdG_inv h hf
  have fA := fctG_ok F (.v a)
  rw [a3] at fA
  have pA := LpOK.can fA a5 (hv a)
  have kA := lanC_ok H B a8
  obtain ⟨pl, pr⟩ := pows_ok z 64 1
  have pr' : ∀ i, i < 64 → Mq ((pows z 64 1).getD i 0) ((z : Int) ^ i) := fun i hi => (pr i hi).trans (Mq.of_eq (by simp))
  -- the transform of s2
  have eA : ∀ u, u < 8 → Mq (dg (ρ.n a) u) (ss 64 fun k => (z : Int) ^ k * sS E.toEnv.cd (8 * k + u)) := by
    intro u hu
    have q := (pA u hu).2
    unfold cb at q
    rw [a4, a6] at q
    have r1 : Mq (dot (pows z 64 1) fun i => Xg (fun k j => sC E.toEnv.cd (8 * k + j)) xp ρ .s i u) (ss 64 fun k => (z : Int) ^ k * sC E.toEnv.cd (8 * k + u)) := by
      rw [dot_ss, pl]
      exact ss_mq fun i hi => (pr' i hi).mul (Mq.rfl' _)
    have r2 : Mq (dot (pows z 64 1) fun _ => 1) (ss 64 fun k => (z : Int) ^ k) := by
      rw [dot_ss, pl]
      exact ss_mq fun i hi => ((pr' i hi).mul (Mq.rfl' _)).trans (Mq.of_eq (by simp))
    rw [a6, sumL_eq, Nat.zero_add] at a7
    have r3 : Mq (A.n : Int) (-2048 * ss 64 fun k => (z : Int) ^ k) := by
      refine Mq.trans ⟨((A.n + 2048 * dot (pows z 64 1) fun _ => 1) / 12289 : Nat), ?_⟩ ((Mq.rfl' (-2048)).mul r2)
      omega
    refine q.trans ((Mq.of_eq (Int.natCast_add _ _)).trans ((r1.add r3).trans (Mq.of_eq ?_)))
    rw [ss_mul, ← ss_add]
    apply ss_eq; intro i _; unfold sS; grind
  have eK : ∀ v, v < 8 → Mq (dg (ρ.n k) v) (ss 64 fun l => (z : Int) ^ l * h' (8 * l + v)) := by
    intro v hv; rw [kA v hv]; exact hK v hv
  -- the product
  obtain ⟨t1, t2⟩ := T_ss (dg (ρ.n a)) (dg (ρ.n k)) j hj
  have q : Mq (cb (fun k j => sC E.toEnv.cd (8 * k + j)) xp ρ L.f L.c L.n j : Nat) ((T (dg (ρ.n a)) (dg (ρ.n k)) j : Int) + z * (T (dg (ρ.n a)) (dg (ρ.n k)) (j + 8) : Int)) := by
    unfold cb
    rw [a1, a2, hf, a9]
    have e : ∀ x y : Nat, dot [1, 4091, z, 65536 * z % 12289] (fun i => Xg (fun k j => sC E.toEnv.cd (8 * k + j)) xp ρ (.t a k) i j) + 0 =
        T (dg (ρ.n a)) (dg (ρ.n k)) j % 2^16 + 4091 * (T (dg (ρ.n a)) (dg (ρ.n k)) j / 2^16) + z * (T (dg (ρ.n a)) (dg (ρ.n k)) (j + 8) % 2^16) +
          65536 * z % 12289 * (T (dg (ρ.n a)) (dg (ρ.n k)) (j + 8) / 2^16) := by
      intro _ _; simp [dot, Xg]; omega
    rw [e 0 0]
    generalize T (dg (ρ.n a)) (dg (ρ.n k)) j = X
    generalize T (dg (ρ.n a)) (dg (ρ.n k)) (j + 8) = Y
    have m1 : Mq (4091 : Int) (2^16) := ⟨-5, by decide⟩
    have m2 : Mq ((65536 * z % 12289 : Nat) : Int) (2^16 * z) := (Mq.mod _).trans (Mq.of_eq (by simp))
    have s := ((Mq.rfl' (X % 2^16 : Nat)).add (m1.mul (Mq.rfl' (X / 2^16 : Nat)))).add ((Mq.rfl' (z * (Y % 2^16) : Nat)).add (m2.mul (Mq.rfl' (Y / 2^16 : Nat))))
    refine Mq.trans (Mq.of_eq ?_) (s.trans (Mq.of_eq ?_))
    · simp only [Int.natCast_add, Int.natCast_mul]; grind
    · have x1 : (X : Int) = (X % 2^16 : Nat) + 2^16 * (X / 2^16 : Nat) := by omega
      have y1 : (Y : Int) = (Y % 2^16 : Nat) + 2^16 * (Y / 2^16 : Nat) := by omega
      rw [Int.natCast_mul]
      generalize ((X % 2^16 : Nat) : Int) = x0 at *; generalize ((X / 2^16 : Nat) : Int) = x1' at *
      generalize ((Y % 2^16 : Nat) : Int) = y0 at *; generalize ((Y / 2^16 : Nat) : Int) = y1' at *
      rw [x1, y1]; grind
  rw [t1, t2, ss_mul, ← ss_add] at q
  refine q.trans ?_
  unfold mulz
  apply ss_mq
  intro u hu
  obtain ⟨f1, f2⟩ := fin8 j hj u hu
  by_cases c : u ≤ j
  · simp only [if_pos c, Int.mul_zero, Int.add_zero]
    exact (eA u hu).mul (eK _ (f1 c))
  · simp only [if_neg c, Int.mul_zero, Int.zero_add]
    refine Mq.trans (Mq.of_eq ?_) (((Mq.rfl' (z : Int)).mul ((eA u hu).mul (eK _ (f2 c)))).trans (Mq.of_eq ?_)) <;> grind

/-- The words of the key hold numbers below q when the coefficients do. -/
theorem key_lanes (H : OpT E ρ t0) (B : FoOK ρ b) (C : Cg) {t : Tg} {po : List (Nat × Nat × Lp)}
    (h : chkP C t t0 b po = true) (hk : ∀ i, i < 512 → kC E.toEnv.cd i ≤ 12288) : ∀ k ∈ C.ks, ∀ j, j < 8 → dg (ρ.n k) j ≤ 12288 := by
  unfold chkP at h
  split at h
  · rename_i zs ks' ps' hp
    simp only [Bool.and_eq_true] at h
    obtain ⟨_, ka, _, _, e2, _, _, _, _, e7⟩ := prdsG_ok t t0 b po _ _ _ _ _ _ _ hp
    rw [leq_ok h.1.2, e2, List.append_nil]
    intro k hk' j hj
    obtain ⟨i, _, L, a, q1, _, ⟨z, q3⟩, q4⟩ := e7 k hk'
    obtain ⟨_, _, _, _, _, _, _, _, _, a8, _⟩ := prdG_inv q3 q4
    rw [lanC_ok H B a8 j hj]
    exact hk _ (by unfold kix; omega)
  · cases h

/-- What the caller said is right. -/
theorem evG_ok (H : OpT E ρ t0) (B : FoOK ρ b) (C : Cg) (hk : ∀ k ∈ C.ks, ∀ j, j < 8 → dg (ρ.n k) j ≤ 12288) (hc : ∀ i, i < 512 → cF E.toEnv.cd i ≤ 61444)
    (hr : ∀ e ∈ C.ev, ∀ k, e.2 = .p k ∨ e.2 = .h k → k < 64)
    (h : C.ev.all (evG t0 b C.ks C.ps) = true) :
    ∀ e ∈ C.ev, EhOK (xs := fun k j => sC E.toEnv.cd (8 * k + j)) (xp := fun k j => if k < 64 then dg (ρ.n (C.ps.getD k 0)) j else cF E.toEnv.cd (8 * (k - 64) + j)) (ρ := ρ) e := by
  intro e he
  have hr := hr e he
  have h := List.all_eq_true.mp h e he
  obtain ⟨i, e⟩ := e
  cases e with
  | s k =>
    intro j hj
    have q := lan8_ok (v := .v i) (F := sC E.toEnv.cd) (fun _ _ _ h => sIdC_ok H B h) h j hj
    have l := sF_lt E.toEnv.cd 1880 (8 * k + j)
    exact ⟨q, by show sF _ _ _ ≤ _; omega⟩
  | h k =>
    intro j hj
    have q := lan8_ok (v := .v i) (F := cF E.toEnv.cd) (fun _ _ _ h => hIdC_ok H B h) h j hj
    have := hr k (Or.inr rfl)
    simp only [if_neg (show ¬ 64 + k < 64 by omega), show 64 + k - 64 = k by omega]
    exact ⟨q, hc _ (by omega)⟩
  | k =>
    obtain ⟨k, h1, h2⟩ := List.any_eq_true.mp h
    rw [Nat.eq_of_beq_eq_true h2]; exact hk k h1
  | p k =>
    intro j _
    have := hr k (Or.inl rfl)
    simp only [if_pos this]
    have h : (match C.ps[k]? with | some x => Nat.beq x i | none => false) = true := h
    split at h
    · rename_i x hx
      rw [← Nat.eq_of_beq_eq_true h, List.getD_eq_getElem?_getD, hx]; rfl
    · cases h

theorem dsG_ok (C : Cg) (t : Tg) (zs : List Nat) (hz : zs.length = 64) (g : Int) : ∀ (n : Nat) (v : List Nat), n ≤ 64 → v.length = 64 →
    (∀ i, i < 64 → Mq (v.getD i 0) (g * (zs.getD i 0 : Int) ^ (64 - n + 1))) → dsG C t zs n v = true →
    ∀ u, u < n → ∃ v, dOG C t u v = true ∧ v.length = 64 ∧ ∀ i, i < 64 → Mq (v.getD i 0) (g * (zs.getD i 0 : Int) ^ (64 - u))
  | 0, _, _, _, _, _ => fun u hu => by omega
  | n + 1, v, hn, hl, hv, h => by
    simp only [dsG, Bool.and_eq_true] at h
    obtain ⟨h1, h2⟩ := h
    rw [show 64 - (n + 1) + 1 = 64 - n by omega] at hv
    obtain ⟨v', e1, e2, e3⟩ := vMul_ok g (64 - n) v zs (fun v => dsG C t zs n v) (by rw [hl, hz]) (by rw [hz]; exact hv)
    rw [e1] at h2
    rw [hz] at e2 e3
    intro u hu
    by_cases c : u = n
    · subst c; exact ⟨v, h1, hl, hv⟩
    · exact dsG_ok C t zs hz g n v' (by omega) e2 e3 h2 u (by omega)

theorem dot_app : ∀ (a c : List Nat) (x : Nat → Nat), dot (a ++ c) x = dot a x + dot c fun i => x (a.length + i)
  | [], c, x => by simp [dot]
  | a :: l, c, x => by
    simp only [List.cons_append, dot, List.length_cons]
    rw [dot_app l c]
    simp only [show ∀ i, l.length + i + 1 = l.length + 1 + i from fun i => by omega]; omega

/-- The words of the result: coefficient i is in [0, q - 1] and is 6144 + c - s2 h modulo q. -/
theorem res_ok (H : OpT E ρ t0) (C : Cg) (hv : ∀ i, ρ.n i < 2^256) {P : Qs} (B : FoOK ρ b)
    (F : QsOK E (fun k j => sC E.toEnv.cd (8 * k + j)) (fun k j => if k < 64 then dg (ρ.n (C.ps.getD k 0)) j else cF E.toEnv.cd (8 * (k - 64) + j)) ρ P)
    (hP : chkP C P.t t0 b P.po = true) (hD : chkD C P.t = true) (hE : chkE C = true) (hz : C.zs.length = 64)
    (h' : Nat → Int) (hK : ∀ w v, w < 64 → v < 8 → Mq (kC E.toEnv.cd (kix w v)) (ss 64 fun l => (C.zs.getD w 0 : Int) ^ l * h' (8 * l + v))) :
    ∀ u, u < 64 → ∀ j, j < 8 → dg (ρ.n (C.os.getD u 0)) j ≤ 12288 ∧
      Mq (dg (ρ.n (C.os.getD u 0)) j : Nat) (6144 + cF E.toEnv.cd (8 * u + j) - negc 512 (sS E.toEnv.cd) h' (8 * u + j)) := by
  -- the products
  have hB : ∀ w, w < 64 → ∀ j, j < 8 → Mq (dg (ρ.n (C.ps.getD w 0)) j) (mulz (C.zs.getD w 0)
      (fun a => ss 64 fun k => (C.zs.getD w 0 : Int) ^ k * sS E.toEnv.cd (8 * k + a)) (fun v => ss 64 fun l => (C.zs.getD w 0 : Int) ^ l * h' (8 * l + v)) j) := by
    unfold chkP at hP
    split at hP
    · rename_i zs ks' ps' hp
      simp only [Bool.and_eq_true] at hP
      obtain ⟨za, _, pa, e1, _, e3, _, _, e6, _⟩ := prdsG_ok P.t t0 b P.po _ _ _ _ _ _ _ hp
      rw [List.append_nil] at e1 e3
      have e1 := e1.symm.trans (leq_ok hP.1.1)
      have e3 := e3.symm.trans (leq_ok hP.2).symm
      intro w hw j hj
      obtain ⟨x, j', L, a, k, q1, q2, q3, q4⟩ := e6 w hw
      rw [e1] at q2
      rw [e3] at q3
      have pr := (F.po _ q1 j hj).2
      simp only [← q3] at pr
      exact pr.trans (block_ok H B hv F.t q2 q4 h' (fun v hv => hK w v hw hv) j hj)
    · cases hP
  -- the coefficients
  have hS : ∀ t, t < 3 * 64 → Mq (ss 64 fun w => (12097 : Int) * (C.zs.getD w 0 : Int) ^ t) (if t % 64 = 0 then if t / 64 % 2 = 1 then -1 else 1 else 0) := by
    intro t ht
    unfold chkE at hE
    refine eOK_ok 64 _ C.zs hz 192 0 _ (by simp [hz]) ?_ hE t (by omega) (by omega)
    intro i hi
    have : ((C.zs.map fun _ => 12097).getD i 0) = 12097 := by simp [show i < C.zs.length by omega]
    rw [this]
    exact Mq.of_eq (by simp)
  intro u hu j hj
  unfold chkD at hD
  obtain ⟨v0, e1, e2, e3⟩ := vMul_ok (12097 : Int) 0 (C.zs.map fun _ => 12097) C.zs (fun v => dsG C P.t C.zs 64 v) (by simp) (by
    intro i hi; simp [hi]; exact Mq.rfl' _)
  rw [e1] at hD
  rw [hz] at e2 e3
  obtain ⟨v, d1, d2, d3⟩ := dsG_ok C P.t C.zs hz 12097 64 v0 (Nat.le_refl _) e2 (by rw [Nat.sub_self]; exact e3) hD u hu
  unfold dOG at d1
  split at d1
  · rename_i L hL
    simp only [Bool.and_eq_true] at d1
    obtain ⟨⟨⟨f1, f2⟩, f3⟩, f4⟩ := d1
    have fD := fctG_ok F.t (.v (C.os.getD u 0))
    rw [hL] at fD
    obtain ⟨p1, p2⟩ := LpOK.can fD f4 (hv _) j hj
    refine ⟨p1, p2.trans ?_⟩
    have f1 : L.f = .p := by cases hf : L.f <;> rw [hf] at f1 <;> first | rfl | cases f1
    unfold cb
    rw [f1, Nat.eq_of_beq_eq_true f2, leq_ok f3, dot_app, dot_unit, d2]
    have g1 : ∀ x y z : Nat, ((x + y + z : Nat) : Int) = z + y + x := by intros; omega
    rw [g1]
    have g2 : Xg (fun k j => sC E.toEnv.cd (8 * k + j)) (fun k j => if k < 64 then dg (ρ.n (C.ps.getD k 0)) j else cF E.toEnv.cd (8 * (k - 64) + j)) ρ .p (64 + u) j = cF E.toEnv.cd (8 * u + j) := by
      show (if 64 + u < 64 then _ else _) = _
      rw [if_neg (by omega), show 64 + u - 64 = u by omega]
    rw [g2]
    have rm := ring_main 64 12097 (fun w => C.zs.getD w 0) (sS E.toEnv.cd) h' hS u j hu hj
    simp only [Nat.reduceMul] at rm
    have g3 : Mq (dot v fun i => Xg (fun k j => sC E.toEnv.cd (8 * k + j)) (fun k j => if k < 64 then dg (ρ.n (C.ps.getD k 0)) j else cF E.toEnv.cd (8 * (k - 64) + j)) ρ .p i j : Nat)
        (- negc 512 (sS E.toEnv.cd) h' (8 * u + j)) := by
      refine (lin_ss d2 d3 _).trans (Mq.trans (ss_mq fun w hw => ?_) rm)
      have e : Xg (fun k j => sC E.toEnv.cd (8 * k + j)) (fun k j => if k < 64 then dg (ρ.n (C.ps.getD k 0)) j else cF E.toEnv.cd (8 * (k - 64) + j)) ρ .p w j = dg (ρ.n (C.ps.getD w 0)) j := by
        show (if w < 64 then _ else _) = _
        rw [if_pos hw]
      rw [e]
      exact (Mq.rfl' _).mul (hB w hw j hj)
    exact ((Mq.rfl' _).add g3).trans (Mq.of_eq (by omega))
  · cases d1

end
end Falcon512
