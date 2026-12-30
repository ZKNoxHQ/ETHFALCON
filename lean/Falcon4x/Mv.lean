/- SPDX-License-Identifier: MIT
   One instruction of a frame whose stack is a list of abstract values.

   A value is a constant (`c k`), a numbered variable (`v n`) or an address `p b k`: k bytes after the
   base number b. Instructions that only move the stack are carried out; a pure instruction is reported
   with its arguments; every other instruction is reported as an effect. Same construction as
   `H4/SimM.lean` of ETHDILITHIUM, with the addresses added; `Img`, `kind`, `natCode` and the step
   lemmas of the machine come from there. -/
import H4.SimM
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4
open MLDSA.KS.H4.Sim (Img imF imF_sound kind kinds kind_pure kind_move natCode_lt sOK pOK sOK_iff pOK_iff wordN_nat pures pv
  step_push step_dup step_swap step_pop step_jd step_jump step_jumpi step_jumpi0 step_dupn step_swapn step_exch step_pure
  step_write)

/-- A valuation: of the variables and of the bases. -/
structure Va where
  n : Nat → Nat
  b : Nat → Nat

inductive V where
  | v (n : Nat)
  | c (k : Nat)
  | p (b k : Nat)
deriving DecidableEq, Repr

def V.val (ρ : Va) : V → Nat
  | .v n => ρ.n n
  | .c k => k
  | .p b k => ρ.b b + k

/-- `k l`, with the list and its slots evaluated. -/
def fS {β : Type} : List V → (List V → β) → β
  | [], k => k []
  | .v n :: l, k => fS l fun l => k (.v n :: l)
  | .c n :: l, k => fS l fun l => k (.c n :: l)
  | .p b n :: l, k => fS l fun l => k (.p b n :: l)

theorem fS_eq {β : Type} (l : List V) : ∀ k : List V → β, fS l k = k l := by
  induction l with
  | nil => intro k; rfl
  | cons a l ih => intro k; cases a <;> simp only [fS, ih]

/-- What a side does next. -/
inductive Mv where
  | go (pc : Nat) (st : List V)
  | pu (o : Nat) (a : List V) (st : List V)
  | ef (o : Nat)
  | no

/-- The two slots exchanged. -/
def swS (st : List V) (i j : Nat) : Option (List V) :=
  match st[i]?, st[j]? with
  | some a, some b => some ((st.set i b).set j a)
  | _, _ => none

def mv1 (I : Img) (pc : Nat) (st : List V) : Mv :=
  match imF I.im pc with
  | some i => bif Nat.blt i I.nf then fN (pc + 33) fun pc => .go pc (.v i :: st) else .no
  | none =>
  fN (natCode I.N I.n pc) fun o => fN (kind o) fun k =>
  bif Nat.beq k 8 then
    fN (o - 0x5f) fun w =>
    bif I.has pc (pc + 1 + w) && Nat.blt (pc + w) I.n then
      fN (I.N / 256 ^ (I.n - 1 - pc - w) % 256 ^ w) fun x => fN (pc + 1 + w) fun pc => .go pc (.c x :: st)
    else .no
  else bif I.has pc (pc + 1) then
    bif Nat.beq k 9 then
      match st[o - 0x80]? with
      | some a => fN (pc + 1) fun pc => .go pc (a :: st)
      | none => .no
    else bif Nat.beq k 10 then
      match st with
      | a :: st => match st[o - 0x90]? with
        | some b => fS (b :: st.set (o - 0x90) a) fun st => fN (pc + 1) fun pc => .go pc st
        | none => .no
      | [] => .no
    else bif Nat.blt k 4 then
      match k, st with
      | 0, st => .pu o [] st
      | 1, a :: st => .pu o [a] st
      | 2, a :: b :: st => .pu o [a, b] st
      | 3, a :: b :: c :: st => .pu o [a, b, c] st
      | _, _ => .no
    else bif Nat.beq k 11 then
      match st with
      | _ :: st => fN (pc + 1) fun pc => .go pc st
      | [] => .no
    else bif Nat.beq k 12 then fN (pc + 1) fun pc => .go pc st
    else bif Nat.beq k 13 then
      match st with
      | .c d :: st => bif I.jd d then .go d st else .no
      | _ => .no
    else bif Nat.beq k 14 then
      bif !I.has pc (pc + 2) then .no else
      fN (natCode I.N I.n (pc + 1)) fun x =>
      bif Nat.beq o 0xe6 then
        bif sOK x && Nat.blt 0 (decodeSingle x) then
          match st[decodeSingle x - 1]? with
          | some a => fN (pc + 2) fun pc => .go pc (a :: st)
          | none => .no
        else .no
      else bif Nat.beq o 0xe7 then
        bif sOK x then
          match swS st 0 (decodeSingle x) with
          | some st => fS st fun st => fN (pc + 2) fun pc => .go pc st
          | none => .no
        else .no
      else bif pOK x then
        match swS st (decodePair x).1 (decodePair x).2 with
        | some st => fS st fun st => fN (pc + 2) fun pc => .go pc st
        | none => .no
      else .no
    else bif Nat.beq o 0x57 then
      match st with
      | .c d :: .c k :: st =>
        bif Nat.beq k 0 then fN (pc + 1) fun pc => .go pc st else bif I.jd d then .go d st else .no
      | _ => .ef o
    else .ef o
  else .no

abbrev vals (ρ : Va) (l : List V) : List Nat := l.map (V.val ρ)

theorem vals_get {ρ : Va} {st : List V} {i : Nat} {a : V} (h : st[i]? = some a) (T : List Nat) :
    (vals ρ st ++ T)[i]? = some (a.val ρ) := by
  obtain ⟨hi, e⟩ := List.getElem?_eq_some_iff.mp h
  rw [List.getElem?_append_left (by simpa using hi), List.getElem?_map, h]
  rfl

theorem vals_set (ρ : Va) (st : List V) (i : Nat) (hi : i < st.length) (a : V) (T : List Nat) :
    (vals ρ st ++ T).set i (a.val ρ) = vals ρ (st.set i a) ++ T := by
  rw [List.set_append_left _ _ (by simpa using hi)]; simp only [vals, List.map_set]

theorem swS_sound {ρ : Va} {st st' : List V} {i j : Nat} (h : swS st i j = some st') (T : List Nat) :
    swapAt (vals ρ st ++ T) i j = vals ρ st' ++ T ∧ i < st.length ∧ j < st.length := by
  unfold swS at h
  split at h
  · rename_i a b ha hb
    cases h
    have hi := (List.getElem?_eq_some_iff.mp ha).1
    have hj := (List.getElem?_eq_some_iff.mp hb).1
    refine ⟨?_, hi, hj⟩
    unfold swapAt
    rw [List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD, vals_get ha, vals_get hb]
    show ((vals ρ st ++ T).set i (b.val ρ)).set j (a.val ρ) = _
    rw [vals_set ρ st i hi, vals_set ρ (st.set i b) j (by simpa using hj)]
  · cases h

theorem mv1_sound (I : Img) (F : Nat → Nat) (E : Env3) (hI : I.Ok F E) (pc : Nat) (st : List V) (ρ : Va)
    (hF : ∀ i, i < I.nf → ρ.n i = F i) (T : List Nat)
    (mem : Nat → Nat) (rds g : Nat) (buf : List Nat) :
    match mv1 I pc st with
    | .go p s => ∃ g', step4 E ((.run ⟨pc, vals ρ st ++ T, mem, rds⟩, g), buf) =
        ((.run ⟨p, vals ρ s ++ T, mem, rds⟩, g'), buf)
    | .pu o a s => E.toEnv.code pc = o ∧ (o, a.length) ∈ pures ∧ st = a ++ s
    | .ef o => E.toEnv.code pc = o
    | .no => True := by
  unfold mv1
  simp only [fN_eq, fS_eq]
  cases hm : imF I.im pc with
  | some i =>
    dsimp only
    by_cases hi : Nat.blt i I.nf = true
    · rw [hi, Bool.cond_true]
      obtain ⟨c1, c2⟩ := hI.imm _ (imF_sound hm)
      obtain ⟨g', e⟩ := step_push E pc 0x7f 32 c1 (by omega) (by omega) (vals ρ st ++ T) mem rds g buf
      refine ⟨g', e.trans ?_⟩
      rw [c2, ← hF i (Nat.blt_eq.mp hi)]
      rfl
    · rw [Bool.not_eq_true _ |>.mp hi]; trivial
  | none =>
  dsimp only
  generalize ho : natCode I.N I.n pc = o
  have olt : o < 256 := by rw [← ho]; exact natCode_lt _ _ _
  have km := List.all_eq_true.mp kind_move o (List.mem_range.mpr olt)
  have kp := List.all_eq_true.mp kind_pure o (List.mem_range.mpr olt)
  generalize kind o = k at km kp
  simp only [Bool.and_eq_true, Bool.or_eq_true, Bool.not_eq_true', Nat.ble_eq] at km kp
  obtain ⟨⟨⟨⟨⟨⟨k8, k9⟩, k10⟩, k11⟩, k12⟩, k13⟩, k14⟩ := km
  by_cases h8 : Nat.beq k 8 = true
  · rw [h8, Bool.cond_true]
    obtain ⟨o1, o2⟩ := k8.resolve_left (by rw [h8]; decide)
    by_cases hw : (I.has pc (pc + 1 + (o - 0x5f)) && Nat.blt (pc + (o - 0x5f)) I.n) = true
    · rw [hw, Bool.cond_true]
      simp only [Bool.and_eq_true, Nat.blt_eq] at hw
      have hc := hI.code pc (I.has_mono _ _ _ _ hw.1 (Nat.le_refl _) (by omega))
      obtain ⟨g', e⟩ := step_push E pc o (o - 0x5f) (hc.trans ho) (by omega) (by omega) (vals ρ st ++ T) mem rds g buf
      refine ⟨g', ?_⟩
      rw [e, wordN_nat I.N I.n _ _ (pc + 1) (by omega) (fun i hi => hI.code _
        (I.has_mono _ _ _ _ hw.1 (by omega) (by omega))), show I.n - (pc + 1) - (o - 0x5f) = I.n - 1 - pc - (o - 0x5f) by omega]
      rfl
    · rw [Bool.not_eq_true _ |>.mp hw]; trivial
  rw [Bool.not_eq_true _ |>.mp h8, Bool.cond_false]
  by_cases hh : I.has pc (pc + 1) = true
  rotate_left
  · rw [Bool.not_eq_true _ |>.mp hh]; trivial
  rw [hh, Bool.cond_true]
  have hc : E.toEnv.code pc = o := (hI.code pc (I.has_mono _ _ _ _ hh (Nat.le_refl _) (by omega))).trans ho
  by_cases h9 : Nat.beq k 9 = true
  · rw [h9, Bool.cond_true]
    obtain ⟨o1, o2⟩ := k9.resolve_left (by rw [h9]; decide)
    cases hg : st[o - 0x80]? with
    | none => trivial
    | some a => exact step_dup E pc (o - 0x80) (by omega) (by omega) _ _ (vals_get hg T) mem rds g buf
  rw [Bool.not_eq_true _ |>.mp h9, Bool.cond_false]
  by_cases h10 : Nat.beq k 10 = true
  · rw [h10, Bool.cond_true]
    obtain ⟨o1, o2⟩ := k10.resolve_left (by rw [h10]; decide)
    cases st with
    | nil => trivial
    | cons a st =>
      cases hg : st[o - 0x90]? with
      | none => dsimp only; rw [hg]; trivial
      | some b =>
        dsimp only
        rw [hg]
        obtain ⟨g', e⟩ := step_swap E pc (o - 0x90) (by omega) (by omega) (a.val ρ) (vals ρ st ++ T) _ (vals_get hg T)
          mem rds g buf
        rw [vals_set ρ st _ (List.getElem?_eq_some_iff.mp hg).1] at e
        exact ⟨g', e⟩
  rw [Bool.not_eq_true _ |>.mp h10, Bool.cond_false]
  by_cases h4 : Nat.blt k 4 = true
  · rw [h4, Bool.cond_true]
    have hp := of_decide_eq_true (kp.resolve_left (by rw [h4]; decide))
    have k4 : k = 0 ∨ k = 1 ∨ k = 2 ∨ k = 3 := by have := Nat.blt_eq.mp h4; omega
    clear kp k8 k9 k10 k11 k12 k13 k14 h8 h9 h10 h4
    rcases k4 with rfl | rfl | rfl | rfl
    · exact ⟨hc, hp, rfl⟩
    · match st with
      | [] => trivial
      | a :: st => exact ⟨hc, hp, rfl⟩
    · match st with
      | [] | [_] => trivial
      | a :: b :: st => exact ⟨hc, hp, rfl⟩
    · match st with
      | [] | [_] | [_, _] => trivial
      | a :: b :: c :: st => exact ⟨hc, hp, rfl⟩
  rw [Bool.not_eq_true _ |>.mp h4, Bool.cond_false]
  by_cases h11 : Nat.beq k 11 = true
  · rw [h11, Bool.cond_true]
    have := Nat.eq_of_beq_eq_true (k11.resolve_left (by rw [h11]; decide))
    subst this
    cases st with
    | nil => trivial
    | cons a st => exact step_pop E pc hc _ _ mem rds g buf
  rw [Bool.not_eq_true _ |>.mp h11, Bool.cond_false]
  by_cases h12 : Nat.beq k 12 = true
  · rw [h12, Bool.cond_true]
    have := Nat.eq_of_beq_eq_true (k12.resolve_left (by rw [h12]; decide))
    subst this
    exact step_jd E pc hc _ mem rds g buf
  rw [Bool.not_eq_true _ |>.mp h12, Bool.cond_false]
  by_cases h13 : Nat.beq k 13 = true
  · rw [h13, Bool.cond_true]
    have := Nat.eq_of_beq_eq_true (k13.resolve_left (by rw [h13]; decide))
    subst this
    match st with
    | [] | .v _ :: _ | .p _ _ :: _ => trivial
    | .c d :: st' =>
      dsimp only
      by_cases hd : I.jd d = true
      · rw [hd, Bool.cond_true]
        exact step_jump E pc hc d (hI.jd d hd) _ mem rds g buf
      · rw [Bool.not_eq_true _ |>.mp hd]; trivial
  rw [Bool.not_eq_true _ |>.mp h13, Bool.cond_false]
  by_cases h14 : Nat.beq k 14 = true
  rotate_left
  · rw [Bool.not_eq_true _ |>.mp h14, Bool.cond_false]
    by_cases h57 : Nat.beq o 0x57 = true
    · rw [h57, Bool.cond_true]
      have := Nat.eq_of_beq_eq_true h57
      subst this
      match st with
      | [] | [.v _] | [.c _] | [.p _ _] | .v _ :: _ :: _ | .p _ _ :: _ :: _ | .c _ :: .v _ :: _ | .c _ :: .p _ _ :: _ => exact hc
      | .c d :: .c k :: st' =>
        dsimp only
        by_cases hk : Nat.beq k 0 = true
        · rw [hk, Bool.cond_true]
          have := Nat.eq_of_beq_eq_true hk
          subst this
          obtain ⟨g', e⟩ := step_jumpi0 E pc hc d (vals ρ st' ++ T) mem rds g buf
          exact ⟨g', e⟩
        · rw [Bool.not_eq_true _ |>.mp hk, Bool.cond_false]
          by_cases hd : I.jd d = true
          · rw [hd, Bool.cond_true]
            obtain ⟨g', e⟩ := step_jumpi E pc hc d k (hI.jd d hd) (vals ρ st' ++ T) mem rds g buf
            rw [if_neg (fun h => hk (by rw [h]; rfl))] at e
            exact ⟨g', e⟩
          · rw [Bool.not_eq_true _ |>.mp hd]; trivial
    · rw [Bool.not_eq_true _ |>.mp h57, Bool.cond_false]; exact hc
  rw [h14, Bool.cond_true]
  have o14 := k14.resolve_left (by rw [h14]; decide)
  by_cases h2 : I.has pc (pc + 2) = true
  rotate_left
  · rw [Bool.not_eq_true _ |>.mp h2]; trivial
  rw [h2, Bool.not_true, Bool.cond_false]
  have hx := hI.code (pc + 1) (I.has_mono _ _ _ _ h2 (by omega) (by omega))
  generalize natCode I.N I.n (pc + 1) = x at hx
  by_cases e6 : Nat.beq o 0xe6 = true
  · rw [e6, Bool.cond_true]
    have := Nat.eq_of_beq_eq_true e6
    subst this
    by_cases hs : (sOK x && Nat.blt 0 (decodeSingle x)) = true
    · rw [hs, Bool.cond_true]
      simp only [Bool.and_eq_true, Nat.blt_eq] at hs
      cases hg : st[decodeSingle x - 1]? with
      | none => trivial
      | some a => exact step_dupn E pc x hc hx (sOK_iff hs.1) _ _ (vals_get hg T) hs.2 mem rds g buf
    · rw [Bool.not_eq_true _ |>.mp hs]; trivial
  rw [Bool.not_eq_true _ |>.mp e6, Bool.cond_false]
  by_cases e7 : Nat.beq o 0xe7 = true
  · rw [e7, Bool.cond_true]
    have := Nat.eq_of_beq_eq_true e7
    subst this
    by_cases hs : sOK x = true
    · rw [hs, Bool.cond_true]
      cases hg : swS st 0 (decodeSingle x) with
      | none => trivial
      | some st' =>
        obtain ⟨e, -, l⟩ := swS_sound (ρ := ρ) hg T
        show ∃ g', _ = ((Res.run ⟨pc + 2, vals ρ st' ++ T, mem, rds⟩, g'), buf)
        rw [← e]
        exact step_swapn E pc x hc hx (sOK_iff hs) _ (by simp; omega) mem rds g buf
    · rw [Bool.not_eq_true _ |>.mp hs]; trivial
  rw [Bool.not_eq_true _ |>.mp e7, Bool.cond_false]
  have := Nat.eq_of_beq_eq_true ((o14.resolve_left (by simp [e6, e7])))
  subst this
  by_cases hs : pOK x = true
  · rw [hs, Bool.cond_true]
    cases hg : swS st (decodePair x).1 (decodePair x).2 with
    | none => trivial
    | some st' =>
      obtain ⟨e, -, l⟩ := swS_sound (ρ := ρ) hg T
      show ∃ g', _ = ((Res.run ⟨pc + 2, vals ρ st' ++ T, mem, rds⟩, g'), buf)
      rw [← e]
      exact step_exch E pc x hc hx (pOK_iff hs) _ (by simp; omega) mem rds g buf
  · rw [Bool.not_eq_true _ |>.mp hs]; trivial


end Falcon4x
