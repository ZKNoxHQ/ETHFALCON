/- SPDX-License-Identifier: MIT
   From the proof of the SHAKE helper V20 of ETHDILITHIUM (lean/L23a/H), whose 24 rounds are those of this kernel.
   Changes of valuation. -/
import Falcon512.H.Round
set_option autoImplicit false

namespace Falcon512.H
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.Host MLDSA.KS.Q MLDSA.KS.Helper

/-- The atom read by the formula `.lin (2 ^ a) false` at position P. -/
def atomAt (P a : Nat) : Nat := 64 * (a / 64) + (a % 64 + (64 - P % 64)) % 64

def cellR (σ : Nat → Option (Nat × Bool)) (P : Nat) (c d : Cell) : Bool :=
  (cst3 d && cellLe c d) ||
  match d, c with
  | some (.lin md false), some (.lin mc cc) =>
    md == 2 ^ md.log2 && decide (md.log2 < 64 * NB) &&
    match σ (atomAt P md.log2) with
    | some (m, b) => rotM (64 - P % 64) mc == m && cc == b
    | none => false
  | _, _ => false

theorem atomAt_eval (ρ : Nat → Bool) (P a : Nat) (ha : a < 64 * NB) :
    evalF (posV ρ P) (.lin (2 ^ a) false) = ρ (atomAt P a) := by
  simp only [evalF, Bool.xor_false, posV]
  rw [par_pow _ _ ha]
  rfl

theorem cellR_ok (ρ ρ' : Nat → Bool) (σ : Nat → Option (Nat × Bool))
    (hσ : ∀ α p, σ α = some p → ρ' α = (par ρ p.1 ^^ p.2)) (P : Nat) (b : Bool) (c d : Cell)
    (h : cellR σ P c d = true) (hc : cellOK (posV ρ P) b c) : cellOK (posV ρ' P) b d := by
  unfold cellR at h
  simp only [Bool.or_eq_true, Bool.and_eq_true] at h
  rcases h with ⟨h1, h2⟩ | h
  · exact cst3_ok _ _ _ d h1 (cellLe_ok _ _ _ _ h2 hc)
  · split at h
    · next md mc cc =>
      simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at h
      obtain ⟨⟨hm, ha⟩, h3⟩ := h
      split at h3
      · next m b' hs =>
        simp only [Bool.and_eq_true, beq_iff_eq] at h3
        obtain ⟨h4, h5⟩ := h3
        simp only [cellOK] at hc ⊢
        rw [hm, atomAt_eval ρ' P _ ha, hσ _ _ hs, ← hc]
        simp only [evalF, posV]
        rw [← par_rotM, h4, h5]
      · cases h3
    · cases h

def revalW (σ : Nat → Option (Nat × Bool)) (w e : Word) : Bool :=
  wlen w == 256 && wlen e == 256 && (List.range 256).all fun P => cellR σ P (cellAt w P) (cellAt e P)

theorem revalW_ok (ρ ρ' : Nat → Bool) (σ : Nat → Option (Nat × Bool))
    (hσ : ∀ α p, σ α = some p → ρ' α = (par ρ p.1 ^^ p.2)) (x : Nat) (w e : Word) (hw : WordOK ρ x w)
    (h : revalW σ w e = true) : WordOK ρ' x e := by
  unfold revalW at h
  simp only [Bool.and_eq_true, beq_iff_eq, List.all_eq_true, List.mem_range] at h
  obtain ⟨⟨_, he⟩, h3⟩ := h
  refine ⟨hw.1, he, (segsOK_iff _ _ _ 0).2 fun p hp => ?_⟩
  rw [he] at hp
  have := (segsOK_iff _ _ _ 0).1 hw.2.2 p (by rw [hw.2.1]; exact hp)
  rw [Nat.zero_add] at this ⊢
  exact cellR_ok ρ ρ' σ hσ _ _ _ _ (h3 p hp) this

def revalWs (σ : Nat → Option (Nat × Bool)) : List Word → List Word → Bool
  | [], [] => true
  | w :: ws, e :: es => revalW σ w e && revalWs σ ws es
  | _, _ => false

theorem revalWs_ok (ρ ρ' : Nat → Bool) (σ : Nat → Option (Nat × Bool))
    (hσ : ∀ α p, σ α = some p → ρ' α = (par ρ p.1 ^^ p.2)) :
    ∀ (xs : List Nat) (ws es : List Word), WordsOK ρ xs ws → revalWs σ ws es = true → WordsOK ρ' xs es
  | [], [], [], _, _ => trivial
  | x :: xs, w :: ws, e :: es, ⟨h1, h2⟩, h => by
    simp only [revalWs, Bool.and_eq_true] at h
    exact ⟨revalW_ok ρ ρ' σ hσ x w e h1 h.1, revalWs_ok ρ ρ' σ hσ xs ws es h2 h.2⟩
  | [], _ :: _, _, h, _ | _ :: _, [], _, h, _ => by simp [WordsOK] at h
  | _, [], _ :: _, _, h | _, _ :: _, [], _, h => by simp [revalWs] at h

/-- The same for memory: positions [0, n). -/
def revalM (σ : Nat → Option (Nat × Bool)) (n : Nat) (ms es : List Seg) : Bool :=
  decide (wlen es = n) && decide (n ≤ wlen ms) && (List.range n).all fun P => cellR σ P (cellAt ms P) (cellAt es P)

theorem revalM_ok (ρ ρ' : Nat → Bool) (σ : Nat → Option (Nat × Bool))
    (hσ : ∀ α p, σ α = some p → ρ' α = (par ρ p.1 ^^ p.2)) (bit : Nat → Bool) (n : Nat) (ms es : List Seg)
    (hm : SegsOK ρ bit 0 ms) (h : revalM σ n ms es = true) : SegsOK ρ' bit 0 es := by
  unfold revalM at h
  simp only [Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true, List.mem_range] at h
  obtain ⟨⟨he, hn⟩, h3⟩ := h
  refine (segsOK_iff _ _ _ 0).2 fun p hp => ?_
  rw [he] at hp
  have := (segsOK_iff _ _ _ 0).1 hm p (by omega)
  rw [Nat.zero_add] at this ⊢
  exact cellR_ok ρ ρ' σ hσ _ _ _ _ (h3 p hp) this

/-- The image of the atoms of a mask m, read at position P: the XOR of the masks and of the constants
    `σ α` of its atoms α (at most f atoms). -/
def imgM (σ : Nat → Option (Nat × Bool)) (P : Nat) : Nat → Nat → Option (Nat × Bool)
  | 0, m => if m = 0 then some (0, false) else none
  | f + 1, m =>
    if m = 0 then some (0, false) else
    match σ (atomAt P m.log2), imgM σ P f (m ^^^ 2 ^ m.log2) with
    | some (a, b), some (c, d) => some (a ^^^ c, b ^^ d)
    | _, _ => none

theorem log2_xor_lt (m : Nat) (hm : m ≠ 0) (B : Nat) (hB : m < 2 ^ B) : m ^^^ 2 ^ m.log2 < 2 ^ B := by
  have h1 := Nat.lt_log2_self (n := m)
  have h2 : m.log2 < B := (Nat.log2_lt hm).2 hB
  apply Nat.lt_of_lt_of_le _ (Nat.pow_le_pow_right (by decide) h2)
  apply Nat.lt_pow_two_of_testBit
  intro i hi
  rw [Nat.testBit_xor, Nat.testBit_two_pow]
  by_cases e : m.log2 = i
  · subst e; simp only [decide_true, Bool.xor_true]
    have := Nat.testBit_log2 hm
    rw [this]; rfl
  · have : m.testBit i = false := Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le h1 (Nat.pow_le_pow_right (by decide) (by omega)))
    simp [this, e]

theorem imgM_ok (ρ ρ' : Nat → Bool) (σ : Nat → Option (Nat × Bool))
    (hσ : ∀ α p, σ α = some p → ρ' α = (par ρ p.1 ^^ p.2)) (P : Nat) :
    ∀ (f m : Nat) (r : Nat × Bool), m < 2 ^ (64 * NB) → imgM σ P f m = some r →
      par (posV ρ' P) m = (par ρ r.1 ^^ r.2)
  | 0, m, r, _, h => by
    simp only [imgM] at h
    split at h
    · next hm => cases h; subst hm; simp [par_zero]
    · cases h
  | f + 1, m, r, hb, h => by
    simp only [imgM] at h
    split at h
    · next hm => cases h; subst hm; simp [par_zero]
    · next hm =>
      split at h
      · next a b c d h1 h2 =>
        cases h
        have ha : m.log2 < 64 * NB := (Nat.log2_lt hm).2 hb
        have ih := imgM_ok ρ ρ' σ hσ P f _ (c, d) (log2_xor_lt m hm _ hb) h2
        have e : m = (m ^^^ 2 ^ m.log2) ^^^ 2 ^ m.log2 := by rw [Nat.xor_assoc, Nat.xor_self, Nat.xor_zero]
        rw [e, par_xor, ih]
        have h3 := atomAt_eval ρ' P _ ha
        simp only [evalF, Bool.xor_false] at h3
        rw [h3, hσ _ _ h1, par_xor]
        simp only
        cases par ρ a <;> cases par ρ c <;> cases b <;> cases d <;> rfl
      · cases h

/-- A cell under the old valuation against a template cell under the new one. -/
def cellRG (σ : Nat → Option (Nat × Bool)) (P : Nat) (c d : Cell) : Bool :=
  cellR σ P c d ||
  match d, c with
  | some (.lin md cd), some (.lin mc cc) =>
    decide (md < 2 ^ (64 * NB)) &&
    match imgM σ P 64 md with
    | some (m, b) => rotM (64 - P % 64) mc == m && cc == (cd ^^ b)
    | none => false
  | _, _ => false

theorem cellRG_ok (ρ ρ' : Nat → Bool) (σ : Nat → Option (Nat × Bool))
    (hσ : ∀ α p, σ α = some p → ρ' α = (par ρ p.1 ^^ p.2)) (P : Nat) (b : Bool) (c d : Cell)
    (h : cellRG σ P c d = true) (hc : cellOK (posV ρ P) b c) : cellOK (posV ρ' P) b d := by
  unfold cellRG at h
  simp only [Bool.or_eq_true] at h
  rcases h with h | h
  · exact cellR_ok ρ ρ' σ hσ P b c d h hc
  · split at h
    · next md cd mc cc =>
      simp only [Bool.and_eq_true, decide_eq_true_eq] at h
      obtain ⟨hb, h3⟩ := h
      split at h3
      · next m b' hs =>
        simp only [Bool.and_eq_true, beq_iff_eq] at h3
        obtain ⟨h4, h5⟩ := h3
        simp only [cellOK] at hc ⊢
        have hi := imgM_ok ρ ρ' σ hσ P 64 md (m, b') hb hs
        simp only [evalF] at hc ⊢
        rw [hi, ← hc]
        simp only [posV]
        rw [← par_rotM, h4, h5]
        cases par ρ m <;> cases cd <;> cases b' <;> rfl
      · cases h3
    · cases h

def revalWG (σ : Nat → Option (Nat × Bool)) (w e : Word) : Bool :=
  wlen w == 256 && wlen e == 256 && (List.range 256).all fun P => cellRG σ P (cellAt w P) (cellAt e P)

theorem revalWG_ok (ρ ρ' : Nat → Bool) (σ : Nat → Option (Nat × Bool))
    (hσ : ∀ α p, σ α = some p → ρ' α = (par ρ p.1 ^^ p.2)) (x : Nat) (w e : Word) (hw : WordOK ρ x w)
    (h : revalWG σ w e = true) : WordOK ρ' x e := by
  unfold revalWG at h
  simp only [Bool.and_eq_true, beq_iff_eq, List.all_eq_true, List.mem_range] at h
  obtain ⟨⟨_, he⟩, h3⟩ := h
  refine ⟨hw.1, he, (segsOK_iff _ _ _ 0).2 fun p hp => ?_⟩
  rw [he] at hp
  have := (segsOK_iff _ _ _ 0).1 hw.2.2 p (by rw [hw.2.1]; exact hp)
  rw [Nat.zero_add] at this ⊢
  exact cellRG_ok ρ ρ' σ hσ _ _ _ _ (h3 p hp) this

def revalWsG (σ : Nat → Option (Nat × Bool)) : List Word → List Word → Bool
  | [], [] => true
  | w :: ws, e :: es => revalWG σ w e && revalWsG σ ws es
  | _, _ => false

theorem revalWsG_ok (ρ ρ' : Nat → Bool) (σ : Nat → Option (Nat × Bool))
    (hσ : ∀ α p, σ α = some p → ρ' α = (par ρ p.1 ^^ p.2)) :
    ∀ (xs : List Nat) (ws es : List Word), WordsOK ρ xs ws → revalWsG σ ws es = true → WordsOK ρ' xs es
  | [], [], [], _, _ => trivial
  | x :: xs, w :: ws, e :: es, ⟨h1, h2⟩, h => by
    simp only [revalWsG, Bool.and_eq_true] at h
    exact ⟨revalWG_ok ρ ρ' σ hσ x w e h1 h.1, revalWsG_ok ρ ρ' σ hσ xs ws es h2 h.2⟩
  | [], _ :: _, _, h, _ | _ :: _, [], _, h, _ => by simp [WordsOK] at h
  | _, [], _ :: _, _, h | _, _ :: _, [], _, h => by simp [revalWsG] at h

/-- Memory positions [0, n). -/
def revalMG (σ : Nat → Option (Nat × Bool)) (n : Nat) (ms es : List Seg) : Bool :=
  decide (wlen es = n) && decide (n ≤ wlen ms) && (List.range n).all fun P => cellRG σ P (cellAt ms P) (cellAt es P)

theorem revalMG_ok (ρ ρ' : Nat → Bool) (σ : Nat → Option (Nat × Bool))
    (hσ : ∀ α p, σ α = some p → ρ' α = (par ρ p.1 ^^ p.2)) (bit : Nat → Bool) (n : Nat) (ms es : List Seg)
    (hm : SegsOK ρ bit 0 ms) (h : revalMG σ n ms es = true) : SegsOK ρ' bit 0 es := by
  unfold revalMG at h
  simp only [Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true, List.mem_range] at h
  obtain ⟨⟨he, hn⟩, h3⟩ := h
  refine (segsOK_iff _ _ _ 0).2 fun p hp => ?_
  rw [he] at hp
  have := (segsOK_iff _ _ _ 0).1 hm p (by omega)
  rw [Nat.zero_add] at this ⊢
  exact cellRG_ok ρ ρ' σ hσ _ _ _ _ (h3 p hp) this

/-- A whole symbolic state under a new valuation. -/
def revalSt (σ : Nat → Option (Nat × Bool)) (s e : SState) : Bool :=
  revalWsG σ s.stack e.stack && revalMG σ (wlen e.mem) s.mem e.mem

theorem revalSt_ok (ρ ρ' : Nat → Bool) (σ : Nat → Option (Nat × Bool))
    (hσ : ∀ α p, σ α = some p → ρ' α = (par ρ p.1 ^^ p.2)) (st : List Nat) (mem : Nat → Nat) (s e : SState)
    (hs : StOK ρ st mem s) (h : revalSt σ s e = true) : StOK ρ' st mem e := by
  unfold revalSt at h
  simp only [Bool.and_eq_true] at h
  exact ⟨revalWsG_ok ρ ρ' σ hσ st _ _ hs.1 h.1, hs.2.1, revalMG_ok ρ ρ' σ hσ _ _ _ _ hs.2.2 h.2⟩

/-! Pieces in two parts. -/

theorem pRun_append (C : SCtx) (jds : List Nat) : ∀ (ps qs : List Piece) (pc : Nat) (s : SState),
    pRun C jds (ps ++ qs) pc s = (pRun C jds ps pc s).bind fun (pc', s') => pRun C jds qs pc' s'
  | [], qs, pc, s => rfl
  | p :: ps, qs, pc, s => by
    simp only [List.cons_append, pRun]
    cases pStep C jds pc s p with
    | none => rfl
    | some r => exact pRun_append C jds ps qs r.1 r.2

theorem pRunS_append (C : SCtx) (jds : List Nat) : ∀ (ps qs : List PieceS) (pc : Nat) (s : SState),
    pRunS C jds (ps ++ qs) pc s = (pRunS C jds ps pc s).bind fun (pc', s') => pRunS C jds qs pc' s'
  | [], qs, pc, s => rfl
  | p :: ps, qs, pc, s => by
    simp only [List.cons_append, pRunS]
    cases pStepS C jds pc s p with
    | none => rfl
    | some r => exact pRunS_append C jds ps qs r.1 r.2

end Falcon512.H
