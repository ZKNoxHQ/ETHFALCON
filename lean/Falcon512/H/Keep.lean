/- SPDX-License-Identifier: MIT
   The symbolic step of ETHDILITHIUM (MLDSA/KS/Helper/Step.lean) leaves the memory above its template as it is. -/
import MLDSA.KS.Helper.Step
set_option autoImplicit false
namespace Falcon512.H
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.Helper

/-- The memory from bit n on is as it was. -/
def Keeps (n : Nat) (mem mem' : Nat → Nat) : Prop := ∀ x, n ≤ 8 * x → mem' x = mem x

theorem Keeps.refl (n : Nat) (mem : Nat → Nat) : Keeps n mem mem := fun _ _ => rfl
theorem Keeps.trans {n n' : Nat} {a b c : Nat → Nat} (e : n' = n) (h : Keeps n a b) (h' : Keeps n' b c) : Keeps n a c :=
  fun x hx => (h' x (by omega)).trans (h x hx)

/-- The instructions of `sStep` that do not write the memory. -/
def quiet : Op → Bool
  | .mstore => false
  | .other b => b == 0x19 || b == 0x36 || b == 0x14 || b == 0x10 || b == 0x11 || b == 0x15
  | _ => true

theorem sStep_quiet (C : SCtx) (s s' : SState) (op : Op) (ho : op ≠ .mstore) (h : sStep C s op = some s') :
    quiet op = true ∧ s'.mem = s.mem := by
  unfold sStep at h
  split at h <;> first | (exact absurd rfl ho) | (simp at h; done) | skip
  all_goals refine ⟨rfl, ?_⟩
  all_goals try simp only [Option.bind_eq_some_iff, Option.map_eq_some_iff] at h
  all_goals repeat' split at h
  all_goals first | (simp at h; done) | skip
  all_goals try simp only [Option.bind_eq_some_iff, Option.map_eq_some_iff, Option.some.injEq] at h
  all_goals first
    | (subst h; rfl)
    | (obtain ⟨_, _, rfl⟩ := h; rfl)
    | (obtain ⟨_, _, _, _, rfl⟩ := h; rfl)
    | (obtain ⟨_, _, h⟩ := h; split at h <;> simp only [Option.map_eq_some_iff, Option.some.injEq, reduceCtorEq] at h
       first | (subst h; rfl) | (obtain ⟨_, _, rfl⟩ := h; rfl))

theorem step1_quiet (E : Env3) (op : Op) (hq : quiet op = true) (st st' : List Nat) (mem mem' : Nat → Nat) (m m' : Nat)
    (h : step1 E (.running ⟨st, mem⟩, m) op = (.running ⟨st', mem'⟩, m')) : mem' = mem := by
  cases op with
  | other b =>
    simp only [quiet, Bool.or_eq_true, beq_iff_eq] at hq
    rcases hq with ((((rfl | rfl) | rfl) | rfl) | rfl) | rfl <;> rcases st with _ | ⟨a, _ | ⟨b, st⟩⟩ <;> simp [step1, ext1] at h
    all_goals simp_all
  | mstore => cases hq
  | _ =>
    simp only [step1, step] at h
    first
      | (simp at h; done)
      | (repeat' split at h) <;> simp_all

theorem sStep_ok' (ρ : Nat → Bool) (E : Env3) (C : SCtx) (hC : CtxOK ρ E C) (op : Op) (s s' : SState)
    (st : List Nat) (mem : Nat → Nat) (hs : StOK ρ st mem s) (h : sStep C s op = some s') :
    ∃ st' mem', StOK ρ st' mem' s' ∧ (wlen s'.mem = wlen s.mem ∧ Keeps (wlen s.mem) mem mem') ∧
      ∀ m, ∃ m', step1 E (.running ⟨st, mem⟩, m) op = (.running ⟨st', mem'⟩, m') := by
  by_cases ho : op = .mstore
  · subst ho
    obtain ⟨hst, hmem⟩ := hs
    obtain ⟨S, M⟩ := s
    simp only at hst hmem
    unfold sStep at h
    dsimp only at h
    split at h <;> rename_i e <;> first | (cases e; done) | skip
    · next a b S =>
      obtain ⟨n, hn, h2⟩ := Option.bind_eq_some_iff.1 h
      split at h2
      · next hl =>
        cases h2
        obtain ⟨x, xs, rfl, hxa, hxs⟩ := wordsOK_cons ρ st a _ hst
        obtain ⟨y, ys, rfl, hyb, hys⟩ := wordsOK_cons ρ xs b _ hxs
        rw [← val_eq ρ x n a hxa hn] at hl ⊢
        have := storeM_ok ρ mem M hmem x y b hyb hl
        refine ⟨ys, mstore mem x y, ⟨hys, this.1⟩, ⟨this.2, fun z hz => ?_⟩, fun m => ⟨_, rfl⟩⟩
        unfold mstore; rw [if_neg]; dsimp only at hz; omega
      · cases h2
    · cases h
  · obtain ⟨st', mem', h1, h2⟩ := sStep_ok ρ E C hC op s s' st mem hs h
    obtain ⟨q1, q2⟩ := sStep_quiet C s s' op ho h
    obtain ⟨m', h3⟩ := h2 0
    refine ⟨st', mem', h1, ⟨by rw [q2], ?_⟩, h2⟩
    rw [step1_quiet E op q1 _ _ _ _ _ _ h3]; exact Keeps.refl _ _

theorem sRun_ok' (ρ : Nat → Bool) (E : Env3) (C : SCtx) (hC : CtxOK ρ E C) :
    ∀ (P : List Op) (s s' : SState) (st : List Nat) (mem : Nat → Nat), StOK ρ st mem s → sRun C P s = some s' →
    ∃ st' mem', StOK ρ st' mem' s' ∧ (wlen s'.mem = wlen s.mem ∧ Keeps (wlen s.mem) mem mem') ∧
      ∀ m, ∃ m', run1 E P (.running ⟨st, mem⟩, m) = (.running ⟨st', mem'⟩, m')
  | [], s, s', st, mem, hs, h => by
    cases h; exact ⟨st, mem, hs, ⟨rfl, .refl _ _⟩, fun m => ⟨m, rfl⟩⟩
  | op :: P, s, s', st, mem, hs, h => by
    obtain ⟨s1, h1, h2⟩ := Option.bind_eq_some_iff.1 h
    obtain ⟨st1, mem1, hs1, k1, hr1⟩ := sStep_ok' ρ E C hC op s s1 st mem hs h1
    obtain ⟨st2, mem2, hs2, k2, hr2⟩ := sRun_ok' ρ E C hC P s1 s' st1 mem1 hs1 h2
    refine ⟨st2, mem2, hs2, ⟨k2.1.trans k1.1, k1.2.trans k1.1 k2.2⟩, fun m => ?_⟩
    obtain ⟨m1, e1⟩ := hr1 m
    obtain ⟨m2, e2⟩ := hr2 m1
    exact ⟨m2, by simp only [run1, List.foldl_cons]; rw [e1]; exact e2⟩

theorem keeps_write (n a : Nat) (mem : Nat → Nat) (L : List Nat) (h : 8 * a + 8 * L.length ≤ n) : Keeps n mem (writeMem mem a L) := by
  intro x hx
  unfold writeMem; rw [if_neg (by omega)]

end Falcon512.H
