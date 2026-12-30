/- SPDX-License-Identifier: MIT
   Soundness of the symbolic execution of `Falcon4x/Exec.lean`. -/
import Falcon4x.Exec
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4
open MLDSA.KS.H4.Sim (Img natCode_lt kind_move pures pv step_pure step_write step_jumpi mstore_write wv wa)

theorem run_one {E : Env3} {a b : St} {buf : List Nat}
    (h : ∀ g, ∃ g', step4 E ((.run a, g), buf) = ((.run b, g'), buf)) : Run E a buf b buf := fun g => by
  obtain ⟨g', e⟩ := h g
  exact ⟨g', reach4_step e⟩

theorem run_refl (E : Env3) (a : St) (buf : List Nat) : Run E a buf a buf := fun g => ⟨g, reach4_refl _ _⟩

/-- What is assumed of the frame and of the bases. -/
structure Bas (E : Env3) (ρ : Va) : Prop where
  b : ∀ b, ρ.b b + B20 < 2^64
  m : 96 ≤ ρ.b 0
  v : ∀ i, ρ.n i < 2^256
  sz : E.cdsize < 2^64
  z : ∀ x, E.cdsize ≤ x → (E.toEnv.cd x).toNat = 0

/-- The machine memory and the stack against the abstract state; m0: the memory at the start. -/
structure Rel (ρ : Va) (m0 : Nat → Nat) (s : S) (mem : Nat → Nat) : Prop where
  cell : ∀ i v, s.m.get i = some v → wordAt mem (ρ.b 0 + 32 * i) = v.val ρ ∧ v.val ρ < 2^256
  lo : wordAt mem 64 = s.lo.val ρ ∧ s.lo.val ρ < 2^256
  byte : ∀ x, mem x < 256
  frame : ∀ x, x < ρ.b 0 → (x < 64 ∨ 96 ≤ x) → mem x = m0 x
  st : ∀ v ∈ s.st, v.val ρ < 2^256

/-! Bounds of the pure instructions. -/

theorem b2 (p : Prop) [Decidable p] : (if p then (1:Nat) else 0) < 2^256 := by split <;> decide

theorem pv_lt (E : Env3) (hs : E.cdsize < 2^64) (o : Nat) (l : List Nat) (m : Nat → Nat) (r : Nat) (hr : r < 2^256)
    (hl : ∀ x ∈ l, x < 2^256) (hok : okO o l.length = true) : pv E o l m r < 2^256 := by
  have W : MLDSA.KS.W = 2^256 := rfl
  match l with
  | [] =>
    simp only [okO, List.length_nil] at hok
    have := Nat.eq_of_beq_eq_true hok
    subst this
    show E.cdsize < _
    omega
  | [a] =>
    simp only [okO, List.length_cons, List.length_nil, Bool.or_eq_true] at hok
    rcases hok with (h | h) | h <;> have := Nat.eq_of_beq_eq_true h <;> subst this
    · show 2^256 - 1 - a < _; omega
    · exact b2 _
    · show wordN 32 (fun a => (E.toEnv.cd a).toNat) a < 256 ^ 32
      exact wordN_lt 32 _ _ (fun i _ => UInt8.toNat_lt _)
  | [a, b] =>
    have ha := hl a (by simp)
    have hb := hl b (by simp)
    unfold pv
    dsimp only
    have I : ∀ (p : Prop) [Decidable p] (x y : Nat), x < 2^256 → y < 2^256 → (if p then x else y) < 2^256 := by
      intro p _ x y h1 h2; split <;> assumption
    have M : ∀ x : Nat, x % MLDSA.KS.W < 2^256 := fun x => Nat.mod_lt _ (by decide)
    refine I _ _ _ (M _) (I _ _ _ (M _) (I _ _ _ (M _) (I _ _ _ (Nat.and_lt_two_pow _ hb) (I _ _ _ (Nat.or_lt_two_pow ha hb)
      (I _ _ _ (Nat.xor_lt_two_pow ha hb) (I _ _ _ (I _ _ _ (M _) (by decide)) (I _ _ _ (I _ _ _ ?_ (by decide)) (I _ _ _
      (I _ _ _ (by decide) ?_) (I _ _ _ (b2 _) (I _ _ _ (b2 _) (I _ _ _ (b2 _) (I _ _ _ (I _ _ _ ?_ (by decide))
      (I _ _ _ (I _ _ _ (by decide) ?_) (b2 _))))))))))))))
    · exact Nat.lt_of_le_of_lt (Nat.div_le_self _ _) hb
    · exact Nat.lt_of_le_of_lt (Nat.mod_le _ _) ha
    · exact Nat.lt_of_lt_of_le (Nat.mod_lt _ (by decide)) (by decide)
    · exact Nat.lt_of_le_of_lt (Nat.div_le_self _ _) ha
  | [a, b, n] =>
    show wmulmod a b n < _
    have := hl n (by simp)
    unfold wmulmod
    split
    · decide
    · exact Nat.lt_trans (Nat.mod_lt _ (by omega)) this
  | _ :: _ :: _ :: _ :: _ => show 0 < _; decide

/-! Simplification. -/

theorem cst_eq (E : Env3) (m : Nat → Nat) (r o a b : Nat) : cst o a b = pv E o [a, b] m r := by
  unfold cst pv
  simp only [bif_beq]
  have hb : ∀ x y : Nat, (bif Nat.blt x y then 1 else 0) = (if x < y then 1 else 0) := by
    intro x y
    by_cases h : x < y
    · rw [Nat.blt_eq.mpr h, if_pos h]; rfl
    · rw [if_neg h, Bool.not_eq_true _ |>.mp (fun e => h (Nat.blt_eq.mp e))]; rfl
  simp only [hb]
  by_cases h1 : o = 0x01
  · subst h1; rfl
  by_cases h2 : o = 0x1b
  · subst h2; rfl
  by_cases h3 : o = 0x1c
  · subst h3; rfl
  by_cases h4 : o = 0x16
  · subst h4; rfl
  by_cases h5 : o = 0x03
  · subst h5; rfl
  by_cases h6 : o = 0x02
  · subst h6; rfl
  by_cases h7 : o = 0x10
  · subst h7; rfl
  by_cases h8 : o = 0x11
  · subst h8; rfl
  by_cases h9 : o = 0x14
  · subst h9; rfl
  by_cases h10 : o = 0x17
  · subst h10; rfl
  by_cases h11 : o = 0x18
  · subst h11; rfl
  by_cases h12 : o = 0x06
  · subst h12; rfl
  simp only [h1, h2, h3, h4, h5, h6, h7, h8, h9, h10, h11, h12, if_false]

def Sm.ok (E : Env3) (ρ : Va) (o : Nat) (a : List V) (m : Nat → Nat) (r : Nat) : Sm → Prop
  | .val v => pv E o (vals ρ a) m r = v.val ρ
  | .nd a' => pv E o (vals ρ a) m r = pv E o (vals ρ a') m r ∧ a'.length = a.length

theorem comm_ok (E : Env3) (m : Nat → Nat) (r o a b : Nat) (h : comm o = true) : pv E o [a, b] m r = pv E o [b, a] m r := by
  simp only [comm, Bool.or_eq_true] at h
  rcases h with ((((h | h) | h) | h) | h) | h <;> have := Nat.eq_of_beq_eq_true h <;> subst this
  · show wadd a b = wadd b a; unfold wadd; rw [Nat.add_comm]
  · show wmul a b = wmul b a; unfold wmul; rw [Nat.mul_comm]
  · exact Nat.and_comm _ _
  · exact Nat.or_comm _ _
  · exact Nat.xor_comm _ _
  · show (if a = b then 1 else 0) = (if b = a then 1 else 0)
    simp only [eq_comm]

theorem padd_ok (E : Env3) (ρ : Va) (hB : Bas E ρ) (m : Nat → Nat) (r o a b k : Nat) (e : List V)
    (he : vals ρ e = [a, ρ.b b + k]) (e0 : List V) (h0 : pv E o (vals ρ e0) m r = pv E o [a, ρ.b b + k] m r)
    (hl : e0.length = 2) : (padd o a b k e).ok E ρ o e0 m r := by
  have hb := hB.b b
  have hel : e.length = 2 := by have := congrArg List.length he; simpa using this
  unfold padd
  have B : B20 = 1048576 := rfl
  cases c1 : (Nat.blt k B20 && Nat.beq o 0x01)
  · exact ⟨by rw [h0, he], by rw [hel, hl]⟩
  simp only [Bool.and_eq_true, Nat.blt_eq] at c1
  obtain ⟨c1, c0⟩ := c1
  have := Nat.eq_of_beq_eq_true c0
  subst this
  rw [Bool.cond_true]
  cases c2 : Nat.blt a B20
  · rw [Bool.cond_false]
    cases c3 : (Nat.ble (2^256 - B20) a && Nat.ble (2^256 - a) k && Nat.blt a (2^256))
    · exact ⟨by rw [h0, he], by rw [hel, hl]⟩
    simp only [Bool.and_eq_true, Nat.blt_eq, Nat.ble_eq] at c3
    simp only [Bool.cond_true, fN_eq]
    show pv E 1 (vals ρ e0) m r = _
    rw [h0]
    show (a + (ρ.b b + k)) % 2^256 = ρ.b b + (k - (2^256 - a))
    omega
  · have c2 := Nat.blt_eq.mp c2
    simp only [Bool.cond_true, fN_eq]
    show pv E 1 (vals ρ e0) m r = _
    rw [h0]
    show (a + (ρ.b b + k)) % 2^256 = ρ.b b + (k + a)
    omega

theorem sm_ok (E : Env3) (ρ : Va) (hB : Bas E ρ) (m : Nat → Nat) (r o : Nat) (a : List V) : (sm o a).ok E ρ o a m r := by
  have B : B20 = 1048576 := rfl
  unfold sm
  split
  · simp only [fN_eq]; exact (cst_eq E m r o _ _).symm
  · exact padd_ok E ρ hB m r o _ _ _ _ rfl _ rfl rfl
  · rename_i b k a
    have hb := hB.b b
    cases c1 : (Nat.blt k B20 && Nat.beq o 0x03 && Nat.ble a k)
    · rw [Bool.cond_false]
      cases c2 : (Nat.blt k B20 && Nat.beq o 0x11 && Nat.ble (2^64 - 1) a)
      · rw [Bool.cond_false]
        cases c3 : comm o
        · exact ⟨rfl, rfl⟩
        · rw [Bool.cond_true]
          exact padd_ok E ρ hB m r o _ _ _ _ rfl _ (comm_ok E m r o _ _ c3) rfl
      · simp only [Bool.and_eq_true, Nat.blt_eq, Nat.ble_eq] at c2
        obtain ⟨⟨c2, c0⟩, c3⟩ := c2
        have := Nat.eq_of_beq_eq_true c0
        subst this
        show (if a < ρ.b b + k then 1 else 0) = 0
        rw [if_neg (by omega)]
    · simp only [Bool.and_eq_true, Nat.blt_eq, Nat.ble_eq] at c1
      obtain ⟨⟨c1, c0⟩, c3⟩ := c1
      have := Nat.eq_of_beq_eq_true c0
      subst this
      simp only [Bool.cond_true, fN_eq]
      show (ρ.b b + k + (2^256 - a % 2^256)) % 2^256 = ρ.b b + (k - a)
      omega
  · rename_i b k b' k'
    cases c1 : (Nat.beq b b' && Nat.blt k B20 && Nat.blt k' B20)
    · exact ⟨rfl, rfl⟩
    simp only [Bool.and_eq_true, Nat.blt_eq] at c1
    obtain ⟨⟨c0, c1⟩, c2⟩ := c1
    have := Nat.eq_of_beq_eq_true c0
    subst this
    have hb := hB.b b
    rw [Bool.cond_true]
    cases c3 : (Nat.beq o 0x03 && Nat.ble k' k)
    · rw [Bool.cond_false]
      cases c4 : (Nat.beq o 0x10 || Nat.beq o 0x11 || Nat.beq o 0x14)
      · exact ⟨rfl, rfl⟩
      simp only [Bool.or_eq_true] at c4
      simp only [Bool.cond_true, fN_eq]
      show pv E o _ m r = cst o k k'
      rw [cst_eq E m r]
      rcases c4 with (h | h) | h <;> have := Nat.eq_of_beq_eq_true h <;> subst this
      · show (if ρ.b b + k < ρ.b b + k' then 1 else 0) = (if k < k' then 1 else 0)
        simp only [Nat.add_lt_add_iff_left]
      · show (if ρ.b b + k' < ρ.b b + k then 1 else 0) = (if k' < k then 1 else 0)
        simp only [Nat.add_lt_add_iff_left]
      · show (if ρ.b b + k = ρ.b b + k' then 1 else 0) = (if k = k' then 1 else 0)
        simp only [Nat.add_left_cancel_iff]
    · simp only [Bool.and_eq_true, Nat.ble_eq] at c3
      obtain ⟨c3, c4⟩ := c3
      have := Nat.eq_of_beq_eq_true c3
      subst this
      simp only [Bool.cond_true, fN_eq]
      show (ρ.b b + k + (2^256 - (ρ.b b + k') % 2^256)) % 2^256 = k - k'
      omega
  · cases c : comm o
    · exact ⟨rfl, rfl⟩
    · exact ⟨comm_ok E m r o _ _ c, rfl⟩
  · rename_i a
    simp only [bif_beq]
    split
    · rename_i h; subst h; rfl
    · split
      · rename_i h; subst h; simp only [fN_eq]; rfl
      · exact ⟨rfl, rfl⟩
  · exact ⟨rfl, rfl⟩

theorem padd_nd {o a b k : Nat} {e a' : List V} (h : padd o a b k e = .nd a') : a' = e := by
  unfold padd at h
  simp only [fN_eq, Bool.cond_eq_ite] at h
  repeat' split at h
  all_goals cases h
  all_goals rfl

theorem sm_nd {o : Nat} {a a' : List V} (h : sm o a = .nd a') : ∀ v ∈ a', v ∈ a := by
  unfold sm at h
  split at h
  · rw [fN_eq] at h; cases h
  · rw [padd_nd h]; exact fun _ h => h
  · simp only [fN_eq, Bool.cond_eq_ite] at h
    split at h
    · cases h
    split at h
    · cases h
    split at h
    · rw [padd_nd h]; intro v hv; simp at hv ⊢; exact hv.symm
    · cases h; exact fun _ h => h
  · simp only [fN_eq, Bool.cond_eq_ite] at h
    split at h
    · split at h
      · cases h
      split at h <;> cases h
      exact fun _ h => h
    · cases h; exact fun _ h => h
  · simp only [Bool.cond_eq_ite] at h
    split at h <;> cases h
    · intro v hv; simp at hv ⊢; exact hv.symm
    · exact fun _ h => h
  · simp only [fN_eq, Bool.cond_eq_ite] at h
    split at h
    · cases h
    split at h <;> cases h
    exact fun _ h => h
  · cases h; exact fun _ h => h

/-- Where the values of the stack after a move come from. -/
def From (st : List V) (x : V) : Prop := x ∈ st ∨ (∃ k, x = .c k ∧ k < 2^256) ∨ ∃ i, x = .v i

theorem swS_from {st st' : List V} {i j : Nat} (h : swS st i j = some st') : ∀ x ∈ st', From st x := by
  unfold swS at h
  split at h
  · rename_i a b ha hb
    cases h
    intro x hx
    rcases List.mem_or_eq_of_mem_set hx with hx | rfl
    · rcases List.mem_or_eq_of_mem_set hx with hx | rfl
      · exact Or.inl hx
      · exact Or.inl (List.mem_of_getElem? hb)
    · exact Or.inl (List.mem_of_getElem? ha)
  · cases h

theorem mv1_from (I : Img) (pc : Nat) (st : List V) (p : Nat) (s : List V) (h : mv1 I pc st = .go p s) :
    ∀ x ∈ s, From st x := by
  have cons : ∀ {a : V} {l : List V}, From st a → (∀ x ∈ l, x ∈ st) → ∀ x ∈ a :: l, From st x := by
    intro a l ha hl x hx
    rcases List.mem_cons.mp hx with rfl | hx
    · exact ha
    · exact Or.inl (hl x hx)
  unfold mv1 at h
  simp only [fN_eq, fS_eq, bif_beq] at h
  split at h
  · simp only [Bool.cond_eq_ite] at h
    split at h
    · cases h; exact cons (Or.inr (Or.inr ⟨_, rfl⟩)) (fun _ h => h)
    · cases h
  split at h
  · rename_i hk
    simp only [Bool.cond_eq_ite] at h
    split at h
    · cases h
      refine cons (Or.inr (Or.inl ⟨_, rfl, ?_⟩)) (fun _ h => h)
      have km := List.all_eq_true.mp kind_move _ (List.mem_range.mpr (natCode_lt I.N I.n pc))
      simp only [Bool.and_eq_true, Bool.or_eq_true, Bool.not_eq_true', Nat.ble_eq] at km
      have k8 := km.1.1.1.1.1.1.resolve_left (by rw [hk]; decide)
      refine Nat.lt_of_lt_of_le (Nat.mod_lt _ (Nat.pow_pos (by decide))) ?_
      rw [show (2:Nat)^256 = 256^32 by decide]
      exact Nat.pow_le_pow_right (by decide) (by omega)
    · cases h
  have id' : ∀ {s : List V}, s = st → ∀ x ∈ s, From st x := by intro s e x hx; subst e; exact Or.inl hx
  (try rw [Bool.cond_eq_ite] at h); split at h
  rotate_left
  · cases h
  (try rw [Bool.cond_eq_ite] at h); split at h
  · (try rw [Bool.cond_eq_ite] at h); split at h
    · rename_i a ha
      cases h; exact cons (Or.inl (List.mem_of_getElem? ha)) (fun _ h => h)
    · cases h
  (try rw [Bool.cond_eq_ite] at h); split at h
  · (try rw [Bool.cond_eq_ite] at h); split at h
    · rename_i a st
      (try rw [Bool.cond_eq_ite] at h); split at h
      · rename_i b hb
        cases h
        intro x hx
        rcases List.mem_cons.mp hx with rfl | hx
        · exact Or.inl (List.mem_cons_of_mem _ (List.mem_of_getElem? hb))
        · rcases List.mem_or_eq_of_mem_set hx with hx | rfl
          · exact Or.inl (List.mem_cons_of_mem _ hx)
          · exact Or.inl (List.mem_cons_self ..)
      · cases h
    · cases h
  (try rw [Bool.cond_eq_ite] at h); split at h
  · (try rw [Bool.cond_eq_ite] at h); split at h <;> cases h
  (try rw [Bool.cond_eq_ite] at h); split at h
  · (try rw [Bool.cond_eq_ite] at h); split at h
    · cases h; exact fun x hx => Or.inl (List.mem_cons_of_mem _ hx)
    · cases h
  (try rw [Bool.cond_eq_ite] at h); split at h
  · cases h; exact id' rfl
  (try rw [Bool.cond_eq_ite] at h); split at h
  · (try rw [Bool.cond_eq_ite] at h); split at h
    · (try rw [Bool.cond_eq_ite] at h); split at h
      · cases h; exact fun x hx => Or.inl (List.mem_cons_of_mem _ hx)
      · cases h
    · cases h
  (try rw [Bool.cond_eq_ite] at h); split at h
  · (try rw [Bool.cond_eq_ite] at h); split at h
    · cases h
    (try rw [Bool.cond_eq_ite] at h); split at h
    · (try rw [Bool.cond_eq_ite] at h); split at h
      · (try rw [Bool.cond_eq_ite] at h); split at h
        · rename_i a ha
          cases h; exact cons (Or.inl (List.mem_of_getElem? ha)) (fun _ h => h)
        · cases h
      · cases h
    (try rw [Bool.cond_eq_ite] at h); split at h
    · (try rw [Bool.cond_eq_ite] at h); split at h
      · (try rw [Bool.cond_eq_ite] at h); split at h
        · rename_i hs; cases h; exact swS_from hs
        · cases h
      · cases h
    · (try rw [Bool.cond_eq_ite] at h); split at h
      · (try rw [Bool.cond_eq_ite] at h); split at h
        · rename_i hs; cases h; exact swS_from hs
        · cases h
      · cases h
  (try rw [Bool.cond_eq_ite] at h); split at h
  · (try rw [Bool.cond_eq_ite] at h); split at h
    · (try rw [Bool.cond_eq_ite] at h); split at h
      · cases h; exact fun x hx => Or.inl (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ hx))
      · (try rw [Bool.cond_eq_ite] at h); split at h
        · cases h; exact fun x hx => Or.inl (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ hx))
        · cases h
    · cases h
  · cases h

/-! Memory. -/

theorem get_put_cell {ρ : Va} {t : Tr} {mem : Nat → Nat} (f i : Nat) (v : V)
    (h : ∀ i v, t.get i = some v → wordAt mem (ρ.b 0 + 32 * i) = v.val ρ ∧ v.val ρ < 2^256) (hv : v.val ρ < 2^256) :
    ∀ j w, (t.put f i v).get j = some w →
      wordAt (mstore mem (ρ.b 0 + 32 * i) (v.val ρ)) (ρ.b 0 + 32 * j) = w.val ρ ∧ w.val ρ < 2^256 := by
  intro j w hj
  rcases Tr.get_put f t i v j w hj with ⟨rfl, rfl⟩ | ⟨hn, hg⟩
  · exact ⟨Rec.wordAt_mstore mem _ _ hv, hv⟩
  · obtain ⟨e, l⟩ := h j w hg
    refine ⟨?_, l⟩
    rw [← e]
    apply Rec.wordAt_congr
    intro x hx
    unfold mstore
    rw [if_neg (by omega)]

theorem mstore_byte {mem : Nat → Nat} (h : ∀ x, mem x < 256) (a v : Nat) : ∀ x, mstore mem a v x < 256 := by
  intro x; unfold mstore; split
  · exact Nat.mod_lt _ (by decide)
  · exact h x

theorem two_words {mem : Nat → Nat} (hb : ∀ x, mem x < 256) (c k : Nat) :
    wordAt mem (c + k) = wordAt mem (c + 32 * (k / 32)) % 256 ^ (32 - k % 32) * 256 ^ (k % 32) +
      wordAt mem (c + 32 * (k / 32 + 1)) / 256 ^ (32 - k % 32) := by
  have hr : k % 32 < 32 := Nat.mod_lt _ (by decide)
  generalize hr' : k % 32 = r at hr
  rw [show c + 32 * (k / 32 + 1) = (c + 32 * (k / 32)) + 32 by omega, show c + k = c + 32 * (k / 32) + r by omega]
  generalize c + 32 * (k / 32) = p at *
  rw [wordAt_eq, wordAt_eq, wordAt_eq]
  have s1 := wordN_add r (32 - r) mem p
  have s2 := wordN_add r (32 - r) mem (p + 32)
  have s3 := wordN_add (32 - r) r mem (p + r)
  rw [show r + (32 - r) = 32 by omega] at s1 s2
  rw [show 32 - r + r = 32 by omega, show p + r + (32 - r) = p + 32 by omega] at s3
  have l1 := wordN_lt (32 - r) mem (p + r) (fun i _ => hb _)
  have l2 := wordN_lt (32 - r) mem (p + 32 + r) (fun i _ => hb _)
  rw [s1, s2, s3, Nat.mul_comm _ (256 ^ (32 - r)), Nat.mul_add_mod, Nat.mod_eq_of_lt l1,
    Nat.mul_comm _ (256 ^ (32 - r)), Nat.mul_add_div (Nat.pow_pos (by decide)), Nat.div_eq_of_lt l2]
  rfl

theorem load_ok {ρ : Va} {t : Tr} {mem : Nat → Nat} (hb : ∀ x, mem x < 256)
    (h : ∀ i v, t.get i = some v → wordAt mem (ρ.b 0 + 32 * i) = v.val ρ ∧ v.val ρ < 2^256) (k : Nat) (v : V)
    (hl : load t k = some v) : wordAt mem (ρ.b 0 + k) = v.val ρ := by
  unfold load at hl
  rw [bif_beq] at hl
  split at hl
  · have := (h _ _ hl).1
    rw [← this]; congr 1; omega
  · split at hl
    · rename_i a b ha hb'
      cases hl
      rw [two_words hb, (h _ _ ha).1, (h _ _ hb').1]
      rfl
    · cases hl

/-! One step. -/

/-- s' has the operations and the recorded sides of s, and more. -/
def Ext (s s' : S) : Prop :=
  (∃ l, s'.ns = l ++ s.ns ∧ s'.n = s.n + l.length) ∧ ∃ c, s'.cs = c ++ s.cs

theorem Ext.refl (s : S) : Ext s s := ⟨⟨[], rfl, rfl⟩, [], rfl⟩

theorem Ext.trans {a b c : S} (h : Ext a b) (g : Ext b c) : Ext a c := by
  obtain ⟨⟨l, e1, e2⟩, x, e3⟩ := h
  obtain ⟨⟨l', e1', e2'⟩, x', e3'⟩ := g
  exact ⟨⟨l' ++ l, by rw [e1', e1, List.append_assoc], by rw [e2', e2, List.length_append]; omega⟩,
    x' ++ x, by rw [e3', e3, List.append_assoc]⟩

/-- The sides recorded are right. -/
def Sides (ρ : Va) (cs : List (V × Bool)) : Prop := ∀ c ∈ cs, (c.2 = true ↔ c.1.val ρ ≠ 0)

theorem Sat.of_append {E : Env3} {ρ : Va} {n0 : Nat} : ∀ {l m : List Nd}, Sat E ρ n0 (l ++ m) → Sat E ρ n0 m
  | [], _, h => h
  | _ :: _, _, h => Sat.of_append h.2

theorem Ext.sat {E : Env3} {ρ : Va} {n0 : Nat} {s s' : S} (h : Ext s s') (g : Sat E ρ n0 s'.ns) : Sat E ρ n0 s.ns := by
  obtain ⟨⟨l, e, _⟩, _⟩ := h
  rw [e] at g; exact g.of_append

theorem Ext.sides {ρ : Va} {s s' : S} (h : Ext s s') (g : Sides ρ s'.cs) : Sides ρ s.cs := by
  obtain ⟨_, c, e⟩ := h
  rw [e] at g; exact fun x hx => g x (List.mem_append_right _ hx)

/-- What one step has to give. -/
def Good (E : Env3) (ρ : Va) (n0 : Nat) (T : List Nat) (m0 : Nat → Nat) (rds : Nat) (buf : List Nat) (s s' : S) : Prop :=
  Ext s s' ∧ (s.n = n0 + s.ns.length → Sat E ρ n0 s'.ns → Sides ρ s'.cs → ∀ mem, Rel ρ m0 s mem →
    ∃ mem', Run E ⟨s.pc, vals ρ s.st ++ T, mem, rds⟩ buf ⟨s'.pc, vals ρ s'.st ++ T, mem', rds⟩ buf ∧ Rel ρ m0 s' mem')

section
variable {E : Env3} {ρ : Va} (hB : Bas E ρ) {n0 : Nat} {T : List Nat} {m0 : Nat → Nat} {rds : Nat} {buf : List Nat}
include hB

theorem run_pure {pc o : Nat} {a st : List V} (hc : E.toEnv.code pc = o) (hp : (o, a.length) ∈ pures) (mem : Nat → Nat) :
    Run E ⟨pc, vals ρ (a ++ st) ++ T, mem, rds⟩ buf ⟨pc + 1, pv E o (vals ρ a) mem rds :: (vals ρ st ++ T), mem, rds⟩ buf := by
  apply run_one
  intro g
  rw [show vals ρ (a ++ st) ++ T = vals ρ a ++ (vals ρ st ++ T) by simp [vals]]
  exact step_pure E pc o a.length hc hp (vals ρ a) _ (by simp) mem rds g buf

theorem push1_good {s s' : S} {o : Nat} {a st : List V} {v : V} (hc : E.toEnv.code s.pc = o) (hp : (o, a.length) ∈ pures)
    (hs : s.st = a ++ st) (h : push1 s v st = .cont s')
    (hv : s.n = n0 + s.ns.length → Sat E ρ n0 s.ns → ∀ mem, Rel ρ m0 s mem → pv E o (vals ρ a) mem rds = v.val ρ ∧ v.val ρ < 2^256) :
    Good E ρ n0 T m0 rds buf s s' := by
  simp only [push1, fN_eq, R.cont.injEq] at h
  subst h
  refine ⟨⟨⟨[], rfl, rfl⟩, [], rfl⟩, fun hn hS _ mem H => ⟨mem, ?_, ?_⟩⟩
  · obtain ⟨e, _⟩ := hv hn hS mem H
    have := run_pure hB (T := T) (st := st) (rds := rds) (buf := buf) hc hp mem
    rw [e, ← hs] at this
    exact this
  · obtain ⟨e, l⟩ := hv hn hS mem H
    refine ⟨H.cell, H.lo, H.byte, H.frame, ?_⟩
    intro x hx
    rcases List.mem_cons.mp hx with rfl | hx
    · exact l
    · exact H.st x (by rw [hs]; exact List.mem_append_right _ hx)

omit hB in
theorem Rel.arg {s : S} {mem : Nat → Nat} (H : Rel ρ m0 s mem) {a st : List V} (hs : s.st = a ++ st) :
    ∀ x ∈ vals ρ a, x < 2^256 := by
  intro x hx
  obtain ⟨v, hv, rfl⟩ := List.mem_map.mp hx
  exact H.st v (by rw [hs]; exact List.mem_append_left _ hv)

omit hB in
theorem pv_env (o : Nat) (l : List Nat) (m1 m2 : Nat → Nat) (r1 r2 : Nat) (hok : okO o l.length = true) :
    pv E o l m1 r1 = pv E o l m2 r2 := by
  match l with
  | [] =>
    have := Nat.eq_of_beq_eq_true hok
    subst this; rfl
  | [a] =>
    simp only [okO, List.length_cons, List.length_nil, Bool.or_eq_true] at hok
    rcases hok with (h | h) | h <;> have := Nat.eq_of_beq_eq_true h <;> subst this <;> rfl
  | [_, _] | [_, _, _] | _ :: _ :: _ :: _ :: _ => rfl

theorem top2_ok {s : S} {o x : Nat} {a : List V} (h : top2 s o a = some x) (hn : s.n = n0 + s.ns.length)
    (hS : Sat E ρ n0 s.ns) (hl : ∀ v ∈ vals ρ a, v < 2^256) (m : Nat → Nat) (r : Nat) :
    pv E o (vals ρ a) m r = x := by
  unfold top2 at h
  split at h
  · rename_i x A y j z l hns
    rw [hns] at hS hn
    simp only [List.length_cons] at hn
    cases c : (Nat.beq o 0x1c && Nat.beq (x + 1) s.n && Nat.beq (y + 2) s.n && Nat.ble 16 j && Nat.blt j 256 &&
        Nat.beq (A % 2 ^ (256 - j)) 0 && Nat.blt A (2^256))
    · rw [c] at h; cases h
    rw [c] at h
    cases h
    simp only [Bool.and_eq_true, Nat.ble_eq, Nat.blt_eq] at c
    obtain ⟨⟨⟨⟨⟨⟨c1, c2⟩, c3⟩, c4⟩, c5⟩, c6⟩, c7⟩ := c
    have c1 := Nat.eq_of_beq_eq_true c1
    have c2 := Nat.eq_of_beq_eq_true c2
    have c3 := Nat.eq_of_beq_eq_true c3
    have c6 := Nat.eq_of_beq_eq_true c6
    subst c1
    obtain ⟨s1, s2, _⟩ := hS
    have e1 : ρ.n x = (A + ρ.n y) % 2^256 := by
      rw [show x = n0 + (l.length + 1) by omega]; exact s1
    have e2 : ρ.n y = if j < 256 then ρ.n z / 2^j else 0 := by
      rw [show y = n0 + l.length by omega]; exact s2
    rw [if_pos c5] at e2
    have hz := hB.v z
    show (if 240 < 256 then ρ.n x / 2^240 else 0) = _
    rw [if_pos (by decide)]
    have b : ρ.n y < 2^(256 - j) := by
      rw [e2]; apply Nat.div_lt_of_lt_mul; rw [← Nat.pow_add, show j + (256 - j) = 256 by omega]; exact hz
    rw [e1]
    generalize ρ.n y = t at b
    have p1 : 0 < 2^(256 - j) := Nat.pow_pos (by decide)
    have e3 : (2:Nat)^240 = 2^(256 - j) * 2^(240 - (256 - j)) := by rw [← Nat.pow_add]; congr 1; omega
    have e4 : (2:Nat)^256 = 2^(256 - j) * 2^j := by rw [← Nat.pow_add]; congr 1; omega
    have e5 := Nat.div_add_mod A (2^(256 - j))
    rw [c6, Nat.add_zero] at e5
    have q1 : A / 2^(256 - j) < 2^j := by apply Nat.div_lt_of_lt_mul; rw [← e4]; exact c7
    have q2 : A + t < 2^256 := by
      have : 2^(256 - j) * (A / 2^(256 - j) + 1) ≤ 2^(256 - j) * 2^j := Nat.mul_le_mul_left _ q1
      rw [Nat.mul_add, Nat.mul_one, e5, ← e4] at this
      omega
    rw [Nat.mod_eq_of_lt q2, e3, ← Nat.div_div_eq_div_mul, ← Nat.div_div_eq_div_mul]
    congr 1
    conv => lhs; rw [← e5, Nat.mul_add_div p1, Nat.div_eq_of_lt b, Nat.add_zero]
  · cases h

theorem nd_good {s s' : S} {o : Nat} {a a' st : List V} (hc : E.toEnv.code s.pc = o) (hp : (o, a.length) ∈ pures)
    (hs : s.st = a ++ st) (hok : okO o a.length = true) (hl : a'.length = a.length)
    (he : ∀ m r, pv E o (vals ρ a) m r = pv E o (vals ρ a') m r)
    (h : (.cont ⟨s.pc + 1, .v s.n :: st, s.m, s.lo, s.n + 1, ⟨o, a'⟩ :: s.ns, s.br, s.cs⟩ : R) = .cont s') :
    Good E ρ n0 T m0 rds buf s s' := by
  cases h
  refine ⟨⟨⟨[_], rfl, rfl⟩, [], rfl⟩, fun hn hS _ mem H => ⟨mem, ?_, ?_⟩⟩
  · have := run_pure hB (T := T) (st := st) (rds := rds) (buf := buf) hc hp mem
    rw [← hs, he, pv_env o _ mem (fun _ => 0) rds 0 (by simpa [hl] using hok)] at this
    have e : ρ.n s.n = pv E o (vals ρ a') (fun _ => 0) 0 := by rw [hn]; exact hS.1
    rw [← e] at this
    exact this
  · refine ⟨H.cell, H.lo, H.byte, H.frame, ?_⟩
    intro x hx
    rcases List.mem_cons.mp hx with rfl | hx
    · exact hB.v _
    · exact H.st x (by rw [hs]; exact List.mem_append_right _ hx)

theorem split_good {s s' : S} {k : Nat} {st : List V} (hc : E.toEnv.code s.pc = 0x51) (hs : s.st = [.p 0 k] ++ st)
    (h0 : k % 32 ≠ 0) (h : split s k st = .cont s') : Good E ρ n0 T m0 rds buf s s' := by
  unfold split at h
  split at h
  · rename_i a y ha hy
    simp only [fN_eq] at h
    cases h
    refine ⟨⟨⟨[_, _], rfl, rfl⟩, [], rfl⟩, fun hn hS _ mem H => ⟨mem, ?_, ?_⟩⟩
    · have := run_pure hB (T := T) (st := st) (rds := rds) (buf := buf) (a := [.p 0 k]) hc (by simp [pures]) mem
      rw [← hs] at this
      have e : pv E 0x51 (vals ρ [.p 0 k]) mem rds = ρ.n (s.n + 1) := by
        obtain ⟨s1, s2, _⟩ := hS
        simp only [List.length_cons] at s1 s2
        rw [show n0 + (s.ns.length + 1) = s.n + 1 by omega] at s1
        rw [show n0 + s.ns.length = s.n by omega] at s2
        rw [s1]
        show wordAt mem (ρ.b 0 + k) = (a % 256 ^ (32 - k % 32) * 256 ^ (k % 32) + ρ.n s.n) % 2^256
        rw [s2]
        have hr : k % 32 < 32 := Nat.mod_lt _ (by decide)
        have hj : (2:Nat) ^ (8 * (32 - k % 32)) = 256 ^ (32 - k % 32) := by rw [Nat.pow_mul]
        show _ = (a % 256 ^ (32 - k % 32) * 256 ^ (k % 32) + (if 8 * (32 - k % 32) < 256 then ρ.n y / 2 ^ (8 * (32 - k % 32)) else 0)) % 2^256
        rw [if_pos (by omega), hj]
        have e3 := two_words H.byte (ρ.b 0) k
        rw [(H.cell _ _ ha).1, (H.cell _ _ hy).1] at e3
        have l3 : wordAt mem (ρ.b 0 + k) < 2^256 := wordN_lt 32 mem (ρ.b 0 + k) (fun i _ => H.byte _)
        rw [e3] at l3 ⊢
        exact (Nat.mod_eq_of_lt l3).symm
      rw [e] at this
      exact this
    · refine ⟨H.cell, H.lo, H.byte, H.frame, ?_⟩
      intro x hx
      rcases List.mem_cons.mp hx with rfl | hx
      · exact hB.v _
      · exact H.st x (by rw [hs]; exact List.mem_append_right _ hx)
  · cases h

theorem pur_good {s s' : S} {o : Nat} {a st : List V} (hc : E.toEnv.code s.pc = o) (hp : (o, a.length) ∈ pures)
    (hs : s.st = a ++ st) (hr : rds < 2^256) (h : pur s o a st = .cont s') : Good E ρ n0 T m0 rds buf s s' := by
  unfold pur at h
  rw [bif_beq] at h
  split at h
  · rename_i ho
    subst ho
    split at h
    · rename_i k
      have L : ∀ v, load s.m k = some v → push1 s v st = .cont s' → Good E ρ n0 T m0 rds buf s s' := by
        intro v hl hv
        refine push1_good hB hc hp hs hv fun _ _ mem H => ?_
        have e := load_ok H.byte H.cell k v hl
        have l : wordAt mem (ρ.b 0 + k) < 2^256 := wordN_lt 32 mem (ρ.b 0 + k) (fun i _ => H.byte _)
        exact ⟨e, by rw [← e]; exact l⟩
      split at h
      · exact L _ (by assumption) h
      · rw [fN_eq] at h; exact L _ (by assumption) h
      · exact L _ (by assumption) h
      · rw [bif_beq] at h
        split at h
        · cases h
        · exact split_good hB hc hs (by assumption) h
    · rename_i k
      rw [bif_beq] at h
      split at h
      · rename_i hk
        subst hk
        exact push1_good hB hc hp hs h fun _ _ mem H => H.lo
      · cases h
    · cases h
  · cases ho : okO o a.length
    · rw [ho] at h; cases h
    rw [ho, Bool.cond_true] at h
    have hsm := fun m r => sm_ok E ρ hB m r o a
    split at h
    · rename_i v hv
      rw [hv] at hsm
      refine push1_good hB hc hp hs h fun _ _ mem H => ⟨hsm mem rds, ?_⟩
      have := pv_lt E hB.sz o (vals ρ a) mem rds hr (H.arg hs) (by simpa using ho)
      rw [hsm mem rds] at this; exact this
    · rename_i a' hv
      rw [hv] at hsm
      split at h
      · rename_i x hx
        rw [fN_eq] at h
        refine push1_good hB hc hp hs h fun hn hS mem H => ?_
        have l1 : ∀ v ∈ vals ρ a', v < 2^256 := by
          intro v hv'
          obtain ⟨w, hw, rfl⟩ := List.mem_map.mp hv'
          exact H.arg hs _ (List.mem_map_of_mem (sm_nd hv w hw))
        have e := top2_ok hB hx hn hS l1 mem rds
        have := pv_lt E hB.sz o (vals ρ a) mem rds hr (H.arg hs) (by simpa using ho)
        rw [(hsm mem rds).1, e] at this
        exact ⟨by rw [(hsm mem rds).1, e]; rfl, this⟩
      · simp only [fN_eq] at h
        exact nd_good hB hc hp hs ho (hsm (fun _ => 0) 0).2 (fun m r => (hsm m r).1) h

omit hB in
theorem zero_eq {β : Type} : ∀ (n : Nat) (t : Tr) (i : Nat) (k : Tr → β), zero n t i k = k (zero n t i id)
  | 0, _, _, _ => rfl
  | n + 1, t, i, k => by
    simp only [zero, Tr.set_eq, fN_eq]
    exact zero_eq n _ _ k

omit hB in
theorem zero_cell : ∀ (n : Nat) (t : Tr) (i : Nat) (mem mem' : Nat → Nat),
    (∀ i v, t.get i = some v → wordAt mem (ρ.b 0 + 32 * i) = v.val ρ ∧ v.val ρ < 2^256) →
    (∀ x, (x < ρ.b 0 + 32 * i ∨ ρ.b 0 + 32 * (i + n) ≤ x) → mem' x = mem x) →
    (∀ x, ρ.b 0 + 32 * i ≤ x → x < ρ.b 0 + 32 * (i + n) → mem' x = 0) →
    ∀ j v, (zero n t i id).get j = some v → wordAt mem' (ρ.b 0 + 32 * j) = v.val ρ ∧ v.val ρ < 2^256
  | 0, t, i, mem, mem', h, h1, _ => by
    intro j v hj
    have := h j v hj
    refine ⟨?_, this.2⟩
    rw [← this.1]
    apply Rec.wordAt_congr
    intro x _
    exact h1 _ (by omega)
  | n + 1, t, i, mem, mem', h, h1, h2 => by
    simp only [zero, Tr.set_eq, fN_eq]
    have h0 : V.val ρ (.c 0) < 2^256 := by show 0 < _; decide
    refine zero_cell n _ (i + 1) (mstore mem (ρ.b 0 + 32 * i) 0) mem' (get_put_cell 24 i (.c 0) h h0) ?_ ?_
    · intro x hx
      unfold mstore
      split
      · rw [Nat.zero_div, Nat.zero_mod]; exact h2 x (by omega) (by omega)
      · exact h1 x (by omega)
    · intro x hx hx'
      exact h2 x (by omega) (by omega)

omit hB in
theorem kd_ok : ∀ (l : List Nd) (i o : Nat), kd l i = some o → Sat E ρ n0 l → ρ.n (n0 + i) = pv E o [] (fun _ => 0) 0
  | [], _, _, h, _ => by cases h
  | d :: l, i, o, h, hS => by
    unfold kd at h
    rw [bif_beq] at h
    split at h
    · rename_i e
      split at h
      · rename_i ha
        cases h
        have := hS.1
        rw [e] at this
        rw [this]; unfold Nd.val; rw [ha]; rfl
      · cases h
    · exact kd_ok l i o h hS.2

theorem eff_good (I : Img) (hI : I.Ok ρ.n E) {s s' : S} {o : Nat} (hc : E.toEnv.code s.pc = o)
    (h : eff I o s = .cont s') : Good E ρ n0 T m0 rds buf s s' := by
  unfold eff at h
  simp only [bif_beq] at h
  split at h
  · rename_i ho
    subst ho
    split at h
    · rename_i k v st hs
      split at h
      · rename_i hk
        simp only [Tr.set_eq, fN_eq] at h
        cases h
        refine ⟨⟨⟨[], rfl, rfl⟩, [], rfl⟩, fun hn hS _ mem H => ⟨mstore mem (ρ.b 0 + k) (v.val ρ), ?_, ?_⟩⟩
        · apply run_one
          intro g
          obtain ⟨g', e⟩ := step_write E s.pc 0x52 2 hc (by simp [MLDSA.KS.H4.Sim.writes]) [ρ.b 0 + k, v.val ρ] (vals ρ st ++ T) rfl mem rds g buf
          refine ⟨g', ?_⟩
          rw [hs, mstore_write]
          exact e
        · have hv : v.val ρ < 2^256 := H.st v (by rw [hs]; simp)
          have ek : ρ.b 0 + k = ρ.b 0 + 32 * (k / 32) := by omega
          have hm := hB.m
          refine ⟨?_, ⟨?_, H.lo.2⟩, mstore_byte H.byte _ _, ?_, fun x hx => H.st x (by rw [hs]; simp [hx])⟩
          · rw [ek]; exact get_put_cell 24 _ v H.cell hv
          · rw [← H.lo.1]
            apply Rec.wordAt_congr
            intro x hx
            unfold mstore; rw [if_neg (by omega)]
          · intro x hx hx'
            unfold mstore; rw [if_neg (by omega)]; exact H.frame x hx hx'
      · cases h
    · rename_i a v st hs
      split at h
      · rename_i hk
        subst hk
        simp only [fN_eq] at h
        cases h
        refine ⟨⟨⟨[], rfl, rfl⟩, [], rfl⟩, fun hn hS _ mem H => ⟨mstore mem 64 (v.val ρ), ?_, ?_⟩⟩
        · apply run_one
          intro g
          obtain ⟨g', e⟩ := step_write E s.pc 0x52 2 hc (by simp [MLDSA.KS.H4.Sim.writes]) [64, v.val ρ] (vals ρ st ++ T) rfl mem rds g buf
          refine ⟨g', ?_⟩
          rw [hs, mstore_write]
          exact e
        · have hv : v.val ρ < 2^256 := H.st v (by rw [hs]; simp)
          have hm := hB.m
          refine ⟨?_, ⟨Rec.wordAt_mstore mem _ _ hv, hv⟩, mstore_byte H.byte _ _, ?_, fun x hx => H.st x (by rw [hs]; simp [hx])⟩
          · intro i w hi
            refine ⟨?_, (H.cell i w hi).2⟩
            rw [← (H.cell i w hi).1]
            apply Rec.wordAt_congr
            intro x hx
            unfold mstore; rw [if_neg (by omega)]
          · intro x hx hx'
            unfold mstore; rw [if_neg (by omega)]; exact H.frame x hx hx'
      · cases h
    · cases h
  split at h
  · rename_i ho
    subst ho
    split at h
    · rename_i d v st hs
      split at h
      · rename_i br hbr
        cases hj : I.jd d
        · rw [hj] at h; cases h
        rw [hj, Bool.cond_true] at h
        cases h
        refine ⟨⟨⟨[], rfl, rfl⟩, [_], rfl⟩, fun hn hS hC mem H => ⟨mem, ?_, H.cell, H.lo, H.byte, H.frame, fun x hx => H.st x (by rw [hs]; simp [hx])⟩⟩
        have hv := (hC (v, true) (by simp)).mp rfl
        apply run_one
        intro g
        obtain ⟨g', e⟩ := step_jumpi E s.pc hc d (v.val ρ) (hI.jd d hj) (vals ρ st ++ T) mem rds g buf
        rw [if_neg hv] at e
        exact ⟨g', by rw [hs]; exact e⟩
      · rename_i br hbr
        cases hj : I.jd d
        · rw [hj] at h; cases h
        rw [hj, Bool.cond_true, fN_eq] at h
        cases h
        refine ⟨⟨⟨[], rfl, rfl⟩, [_], rfl⟩, fun hn hS hC mem H => ⟨mem, ?_, H.cell, H.lo, H.byte, H.frame, fun x hx => H.st x (by rw [hs]; simp [hx])⟩⟩
        have hv : v.val ρ = 0 := by
          have := hC (v, false) (by simp)
          simp only [Bool.false_eq_true, false_iff, Decidable.not_not] at this
          exact this
        apply run_one
        intro g
        obtain ⟨g', e⟩ := step_jumpi E s.pc hc d (v.val ρ) (hI.jd d hj) (vals ρ st ++ T) mem rds g buf
        rw [if_pos hv] at e
        exact ⟨g', by rw [hs]; exact e⟩
      · cases h
    · cases h
  split at h
  · rename_i ho
    subst ho
    split at h
    · rename_i k z n st hs
      split at h
      · rename_i hz
        cases c : (Nat.beq (k % 32) 0 && Nat.beq (n % 32) 0 && Nat.ble (s.n - s.ns.length) z)
        · rw [c] at h; cases h
        rw [c, Bool.cond_true, zero_eq] at h
        simp only [fN_eq] at h
        cases h
        simp only [Bool.and_eq_true, Nat.ble_eq] at c
        obtain ⟨⟨c1, c2⟩, c3⟩ := c
        have c1 := Nat.eq_of_beq_eq_true c1
        have c2 := Nat.eq_of_beq_eq_true c2
        refine ⟨⟨⟨[], rfl, rfl⟩, [], rfl⟩, fun hn hS _ mem H => ?_⟩
        have ez : ρ.n z = E.cdsize := by
          have := kd_ok _ _ _ hz hS
          rw [show n0 + (z - (s.n - s.ns.length)) = z by omega] at this
          exact this
        refine ⟨writeMem mem (ρ.b 0 + k) ((List.range n).map fun i => (E.toEnv.cd (ρ.n z + i)).toNat), ?_, ?_⟩
        · apply run_one
          intro g
          obtain ⟨g', e⟩ := step_write E s.pc 0x37 3 hc (by simp [MLDSA.KS.H4.Sim.writes]) [ρ.b 0 + k, ρ.n z, n] (vals ρ st ++ T) rfl mem rds g buf
          refine ⟨g', ?_⟩
          rw [hs]
          exact e
        · have hin : ∀ x, ρ.b 0 + k ≤ x → x < ρ.b 0 + k + n →
              writeMem mem (ρ.b 0 + k) ((List.range n).map fun i => (E.toEnv.cd (ρ.n z + i)).toNat) x = 0 := by
            intro x h1 h2
            unfold writeMem
            rw [if_pos (by simp; omega), List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range (by omega)]
            exact hB.z _ (by omega)
          have hout : ∀ x, (x < ρ.b 0 + k ∨ ρ.b 0 + k + n ≤ x) →
              writeMem mem (ρ.b 0 + k) ((List.range n).map fun i => (E.toEnv.cd (ρ.n z + i)).toNat) x = mem x := by
            intro x hx
            unfold writeMem
            rw [if_neg (by simp; omega)]
          have hm := hB.m
          refine ⟨zero_cell _ _ _ mem _ H.cell (fun x hx => hout x (by omega)) (fun x h1 h2 => hin x (by omega) (by omega)),
            ⟨?_, H.lo.2⟩, ?_, ?_, fun x hx => H.st x (by rw [hs]; simp [hx])⟩
          · rw [← H.lo.1]
            apply Rec.wordAt_congr
            intro x hx
            exact hout _ (by omega)
          · intro x
            by_cases hx : ρ.b 0 + k ≤ x ∧ x < ρ.b 0 + k + n
            · rw [hin x hx.1 hx.2]; decide
            · rw [hout x (by omega)]; exact H.byte x
          · intro x hx hx'
            rw [hout x (by omega)]; exact H.frame x hx hx'
      · cases h
    · cases h
  · cases h

omit hB in
theorem go_cont {r : R} {s : S} (h : r.go = .cont s) : r = .cont s := by
  cases r <;> first | exact h | cases h

theorem step1_good (I : Img) (hI : I.Ok ρ.n E) (stop : Nat) (hr : rds < 2^256) {s s' : S} (h : step1 I stop s = .cont s') :
    Good E ρ n0 T m0 rds buf s s' := by
  unfold step1 at h
  rw [bif_beq] at h
  split at h
  · cases h
  have M := fun mem g => mv1_sound I ρ.n E hI s.pc s.st ρ (fun _ _ => rfl) T mem rds g buf
  split at h
  · rename_i p st hm
    rw [hm] at M
    cases h
    refine ⟨⟨⟨[], rfl, rfl⟩, [], rfl⟩, fun hn hS _ mem H => ⟨mem, run_one (M mem), H.cell, H.lo, H.byte, H.frame, ?_⟩⟩
    intro x hx
    rcases mv1_from I _ _ _ _ hm x hx with h | ⟨k, rfl, h⟩ | ⟨i, rfl⟩
    · exact H.st x h
    · exact h
    · exact hB.v i
  · rename_i o a st hm
    rw [hm] at M
    obtain ⟨m1, m2, m3⟩ := M (fun _ => 0) 0
    exact pur_good hB m1 m2 m3 hr (go_cont h)
  · rename_i o hm
    rw [hm] at M
    exact eff_good hB I hI (M (fun _ => 0) 0) (go_cont h)
  · cases h

/-- The result of `iter` when it has not failed. -/
def R.st : R → Option S
  | .cont s => some s
  | .done s => some s
  | .fail => none

omit hB in
theorem Good.refl (s : S) : Good E ρ n0 T m0 rds buf s s :=
  ⟨Ext.refl s, fun _ _ _ mem H => ⟨mem, run_refl _ _ _, H⟩⟩

omit hB in
theorem Good.trans {a b c : S} (h : Good E ρ n0 T m0 rds buf a b) (g : Good E ρ n0 T m0 rds buf b c) :
    Good E ρ n0 T m0 rds buf a c := by
  refine ⟨h.1.trans g.1, fun hn hS hC mem H => ?_⟩
  obtain ⟨m1, r1, H1⟩ := h.2 hn (g.1.sat hS) (g.1.sides hC) mem H
  obtain ⟨m2, r2, H2⟩ := g.2 (by
    obtain ⟨⟨l, e1, e2⟩, _⟩ := h.1
    rw [e1, e2, List.length_append]; omega) hS hC m1 H1
  exact ⟨m2, run_trans r1 r2, H2⟩

theorem iter_good (I : Img) (hI : I.Ok ρ.n E) (stop : Nat) (hr : rds < 2^256) : ∀ (k : Nat) (s s' : S),
    (iter I stop k s = .cont s' → Good E ρ n0 T m0 rds buf s s') ∧
    (iter I stop k s = .done s' → Good E ρ n0 T m0 rds buf s s' ∧ s'.pc = stop)
  | 0, s, s' => by
    refine ⟨fun h => step1_good hB I hI stop hr h, fun h => ?_⟩
    simp only [iter, step1, bif_beq] at h
    split at h
    · rename_i hp; cases h; exact ⟨Good.refl s, hp⟩
    · exfalso
      split at h
      · cases h
      · unfold R.go at h; split at h <;> cases h
      · unfold R.go at h; split at h <;> cases h
      · cases h
  | k + 1, s, s' => by
    simp only [iter]
    cases hk : iter I stop k s with
    | cont t =>
      have g := (iter_good I hI stop hr k s t).1 hk
      have i := iter_good I hI stop hr k t s'
      exact ⟨fun h => g.trans (i.1 h), fun h => ⟨g.trans (i.2 h).1, (i.2 h).2⟩⟩
    | done t =>
      exact ⟨fun h => (by cases h), fun h => (by cases h; exact (iter_good I hI stop hr k s _).2 hk)⟩
    | fail => exact ⟨fun h => (by cases h), fun h => (by cases h)⟩

end

end Falcon4x
