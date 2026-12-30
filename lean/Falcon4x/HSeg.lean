/- SPDX-License-Identifier: MIT
   `segOK` of H4/Seg.lean of ETHDILITHIUM for a segment that starts with known words in memory (the write pointers of the
   helper). The proof is the one of `seg_sound`. -/
import H4.Seg
import H4.H65
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4

/-- The known words, address and value. -/
abbrev Kn := List (Nat × Nat)

def knM (kn : Kn) : Mem := kn.map fun p => (p.1, .c p.2)

def knOK (M : Mem) (kn : Kn) : Bool := kn.all fun p => match load p.1 M with | some (.c v) => Nat.beq v p.2 | _ => false

/-- The general form: any known initial memory `M0`. -/
def segGn (B : List Blk) (J : List Nat) (M0 : Mem) (Q : Mem → Bool) (s : Sg) : Bool :=
  match exec B J s.stop s.fuel ⟨s.pc, (constV s.st, M0), s.br, []⟩ with
  | none => false
  | some y => eqStk y.a.1 s.st' && tstEq y.hyp s.hyp && s.goals.all (goalOK y.a.2) && s.ors.all (orOK y.a.2) &&
      inR s.rng y.a.2 && Q y.a.2

def KnAt (m : Nat → Nat) (kn : Kn) : Prop := ∀ p ∈ kn, wordAt m p.1 = p.2

theorem segGn_sound (E : Env3) (B : List Blk) (J : List Nat) (C : Has E B J) (M0 : Mem) (Q : Mem → Bool) (s : Sg) (h : segGn B J M0 Q s = true)
    (hz : Assume E.cdsize s.hyp) (m0 : Nat → Nat) (hm0 : ∀ x, m0 x < 256) (hk : ∀ p ∈ M0, wordAt m0 p.1 = p.2.val (sig E.toEnv.cd m0) E.cdsize) (S : List Nat) (rds : Nat) (buf : List Nat) :
    ∃ m', Run E ⟨s.pc, s.st ++ S, m0, rds⟩ buf ⟨s.stop, s.st' ++ S, m', rds⟩ buf ∧ (∀ x, m' x < 256) ∧
      (∃ M, Q M = true ∧ ∀ a v, load a M = some v → v.val (sig E.toEnv.cd m0) E.cdsize = wordAt m' a) ∧
      (∀ g ∈ s.goals, ∀ p, p < 256 → (wordAt m' g.a).testBit p = xorS E.toEnv.cd m0 (g.e p)) ∧
      (∀ g ∈ s.ors, (wordAt m' g.a = 0 ↔ ∀ i, i < g.n → ∀ p, p < 256 → xorS E.toEnv.cd m0 (g.e i p) = false)) ∧
      ∀ x, (∀ r ∈ s.rng, x < r.1 ∨ r.2 ≤ x) → m' x = m0 x := by
  unfold segGn at h
  split at h
  · cases h
  rename_i y hy
  simp only [Bool.and_eq_true, List.all_eq_true] at h
  obtain ⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩ := h
  have h2 := tstEq_eq _ _ h2
  have H0 : SR E m0 S (constV s.st, M0) (s.st ++ S) m0 := by
    exact ⟨by rw [constV_val], ⟨hm0, hk, fun _ _ => rfl⟩⟩
  obtain ⟨_, _, st', m', R, H⟩ := exec_sound E B J C m0 hm0 S rds buf s.stop s.fuel _ y hy (by rw [h2]; exact hz) _ _ H0
  obtain ⟨hst, hM⟩ := H
  rw [eqStk_map (V.val (sig E.toEnv.cd m0) E.cdsize) (fun _ => rfl) _ _ h1] at hst
  subst hst
  refine ⟨m', R, hM.lt, ?_, ?_, ?_, ?_⟩
  · exact ⟨_, h6, fun a v hv => load_ev E.toEnv.cd m0 hm0 E.cdsize _ m' hM a v hv⟩
  · intro g hg p hp
    have := h3 g hg
    unfold goalOK at this
    split at this
    · rename_i v hv
      split at this
      · rename_i L hL
        rw [fL_eq] at this
        rw [← load_ev E.toEnv.cd m0 hm0 E.cdsize _ m' hM g.a v hv, ← toL_ev _ rfl _ v L hL]
        exact chk256_ev _ _ hm0 L g.e this p hp
      · cases this
    · cases this
  · intro g hg
    have := h4 g hg
    unfold orOK at this
    split at this
    · rename_i Ls hv
      rw [fLs_eq] at this
      simp only [Bool.and_eq_true, List.all_eq_true, List.mem_range] at this
      obtain ⟨⟨a1, a2⟩, a3⟩ := this
      rw [← load_ev E.toEnv.cd m0 hm0 E.cdsize _ m' hM g.a _ hv]
      show orAll _ Ls = 0 ↔ _
      rw [orAll_zero]
      have ltL : ∀ L ∈ Ls, ev (sig E.toEnv.cd m0) L < 2^256 := by
        intro L hL
        clear a1 a2 hv
        induction Ls with
        | nil => simp at hL
        | cons L' Ls ih =>
          simp only [allLt, Bool.and_eq_true] at a3
          rcases List.mem_cons.mp hL with rfl | hL
          · exact ev_lt _ _ (Nat.blt_eq.mp a3.1)
          · exact ih a3.2 hL
      constructor
      · intro hz i hi p hp
        obtain ⟨L, hL, hc⟩ := zipOK_r _ _ _ _ a1 i (memN_mem _ _ (a2 i hi))
        rw [← chk256_ev _ _ hm0 L _ hc p hp, hz L hL, Nat.zero_testBit]
      · intro hz L hL
        obtain ⟨i, hi, hc⟩ := zipOK_l _ _ _ _ a1 L hL
        rw [zero_of_bits _ (ltL L hL)]
        intro p hp
        rw [chk256_ev _ _ hm0 L _ hc p hp, hz i hi p hp]
    · cases this
  · intro x hx
    apply hM.out
    intro p hp
    simp only [inR, List.all_eq_true, List.any_eq_true, Bool.and_eq_true] at h5
    obtain ⟨r, hr, r1, r2⟩ := h5 p hp
    have r1 := Nat.le_of_ble_eq_true r1
    have r2 : p.1 + 32 ≤ r.2 := Nat.le_of_ble_eq_true r2
    have := hx r hr
    omega

def segK (B : List Blk) (J : List Nat) (kn : Kn) (s : Sg) : Bool := segGn B J (knM kn) (fun M => knOK M kn) s

theorem segK_sound (E : Env3) (B : List Blk) (J : List Nat) (C : Has E B J) (kn : Kn) (s : Sg) (h : segK B J kn s = true)
    (hz : Assume E.cdsize s.hyp) (m0 : Nat → Nat) (hm0 : ∀ x, m0 x < 256) (hk : KnAt m0 kn) (S : List Nat) (rds : Nat) (buf : List Nat) :
    ∃ m', Run E ⟨s.pc, s.st ++ S, m0, rds⟩ buf ⟨s.stop, s.st' ++ S, m', rds⟩ buf ∧ (∀ x, m' x < 256) ∧ KnAt m' kn ∧
      (∀ g ∈ s.goals, ∀ p, p < 256 → (wordAt m' g.a).testBit p = xorS E.toEnv.cd m0 (g.e p)) ∧
      (∀ g ∈ s.ors, (wordAt m' g.a = 0 ↔ ∀ i, i < g.n → ∀ p, p < 256 → xorS E.toEnv.cd m0 (g.e i p) = false)) ∧
      ∀ x, (∀ r ∈ s.rng, x < r.1 ∨ r.2 ≤ x) → m' x = m0 x := by
  obtain ⟨m', R, l, ⟨M, hQ, hM⟩, r⟩ := segGn_sound E B J C _ _ s h hz m0 hm0 (by
    intro p hp
    obtain ⟨q, hq, rfl⟩ := List.mem_map.mp hp
    exact hk q hq) S rds buf
  refine ⟨m', R, l, ?_, r⟩
  intro p hp
  have hQ : knOK M kn = true := hQ
  unfold knOK at hQ
  have := List.all_eq_true.mp hQ p hp
  split at this
  · rename_i v hv
    rw [← hM p.1 _ hv]
    exact Nat.eq_of_beq_eq_true this
  · cases this

/-! Words below 2^64 at the start. -/

def cl64 (a : Nat) : Lin := [⟨2 * (a + 1), 256, 2^64 - 1⟩]
def clM (cl : List Nat) : Mem := cl.map fun a => (a, .l (cl64 a))
def isCl (a : Nat) : V → Bool
  | .l [⟨n, 256, k⟩] => Nat.beq n (2 * (a + 1)) && Nat.beq k (2^64 - 1)
  | _ => false
def clOK (cl : List Nat) (M : Mem) : Bool := cl.all fun a => match load a M with | some v => isCl a v | none => false

theorem isCl_eq (a : Nat) (v : V) (h : isCl a v = true) : v = .l (cl64 a) := by
  unfold isCl at h
  split at h
  · rename_i n k
    rw [Bool.and_eq_true] at h
    rw [Nat.eq_of_beq_eq_true h.1, Nat.eq_of_beq_eq_true h.2]; rfl
  · cases h

theorem cl64_ev (cd : Nat → UInt8) (m0 : Nat → Nat) (z a : Nat) (h : wordAt m0 a < 2^64) :
    (V.l (cl64 a)).val (sig cd m0) z = wordAt m0 a := by
  show ev _ [⟨2 * (a + 1), 256, 2^64 - 1⟩] = _
  have e : sig cd m0 (2 * (a + 1)) = wordAt m0 a := by
    unfold sig
    rw [if_neg (by omega), if_neg (by omega), show 2 * (a + 1) / 2 - 1 = a by omega]
  simp only [ev, T.ev, e, Nat.xor_zero, Nat.shiftLeft_shiftRight]
  rw [Nat.and_two_pow_sub_one_eq_mod, Nat.mod_eq_of_lt h]

def segCl (B : List Blk) (J : List Nat) (cl : List Nat) (s : Sg) : Bool := segGn B J (clM cl) (clOK cl) s

theorem segCl_sound (E : Env3) (B : List Blk) (J : List Nat) (C : Has E B J) (cl : List Nat) (s : Sg) (h : segCl B J cl s = true)
    (hz : Assume E.cdsize s.hyp) (m0 : Nat → Nat) (hm0 : ∀ x, m0 x < 256) (hk : ∀ a ∈ cl, wordAt m0 a < 2^64) (S : List Nat) (rds : Nat) (buf : List Nat) :
    ∃ m', Run E ⟨s.pc, s.st ++ S, m0, rds⟩ buf ⟨s.stop, s.st' ++ S, m', rds⟩ buf ∧ (∀ x, m' x < 256) ∧ (∀ a ∈ cl, wordAt m' a = wordAt m0 a) ∧
      (∀ g ∈ s.goals, ∀ p, p < 256 → (wordAt m' g.a).testBit p = xorS E.toEnv.cd m0 (g.e p)) ∧
      (∀ g ∈ s.ors, (wordAt m' g.a = 0 ↔ ∀ i, i < g.n → ∀ p, p < 256 → xorS E.toEnv.cd m0 (g.e i p) = false)) ∧
      ∀ x, (∀ r ∈ s.rng, x < r.1 ∨ r.2 ≤ x) → m' x = m0 x := by
  obtain ⟨m', R, l, ⟨M, hQ, hM⟩, r⟩ := segGn_sound E B J C _ _ s h hz m0 hm0 (by
    intro p hp
    obtain ⟨a, ha, rfl⟩ := List.mem_map.mp hp
    exact (cl64_ev _ _ _ a (hk a ha)).symm) S rds buf
  refine ⟨m', R, l, ?_, r⟩
  intro a ha
  have := List.all_eq_true.mp hQ a ha
  split at this
  · rename_i v hv
    rw [← hM a _ hv, isCl_eq a v this]
    exact cl64_ev _ _ _ a (hk a ha)
  · cases this

end Falcon4x
