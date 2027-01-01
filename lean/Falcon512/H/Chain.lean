/- SPDX-License-Identifier: MIT
   From the proof of the SHAKE helper V20 of ETHDILITHIUM (lean/L23a/H), whose 24 rounds are those of this kernel.
   The 24 rounds. -/
import Falcon512.H.RA
import Falcon512.H.RB
import Falcon512.H.RC
import Falcon512.H.RD
set_option autoImplicit false

namespace Falcon512.H
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.Host MLDSA.KS.Q MLDSA.KS.Helper

/-- The lanes of a state, then other values from lane 25 on. -/
def extL (a : Array UInt64) (G : Nat → Nat) : Nat → Nat := fun s => if s < 25 then (a[s]!).toNat else G s

theorem extL_lo (a : Array UInt64) (G : Nat → Nat) (s : Nat) (hs : s < 25) : extL a G s = (a[s]!).toNat := by
  simp [extL, hs]

theorem extL_hi (a : Array UInt64) (G : Nat → Nat) (s : Nat) (hs : 25 ≤ s) : extL a G s = G s := by
  simp [extL, show ¬ s < 25 by omega]

theorem kB_congr (A A' : Nat → Nat) (h : ∀ s, s < 25 → A s = A' s) (j e : Nat) : kB A j e = kB A' j e := by
  unfold kB kcol
  have hs := piT_lt j
  generalize piT.getD j 0 = i at hs ⊢
  dsimp only
  have hx := Nat.mod_lt (i % 5 + 4) (show 0 < 5 by decide)
  have hy := Nat.mod_lt (i % 5 + 1) (show 0 < 5 by decide)
  rw [h i hs, h ((i % 5 + 4) % 5) (by omega), h ((i % 5 + 4) % 5 + 5) (by omega),
    h ((i % 5 + 4) % 5 + 10) (by omega), h ((i % 5 + 4) % 5 + 15) (by omega), h ((i % 5 + 4) % 5 + 20) (by omega),
    h ((i % 5 + 1) % 5) (by omega), h ((i % 5 + 1) % 5 + 5) (by omega),
    h ((i % 5 + 1) % 5 + 10) (by omega), h ((i % 5 + 1) % 5 + 15) (by omega), h ((i % 5 + 1) % 5 + 20) (by omega)]

theorem slot_transS (a : Array UInt64) (G : Nat → Nat) (c : UInt64) (r l p : Nat) (b : Bool) (hr : r < 64)
    (hl : l < 25) (h : cellOK (posV (ρA (extL a G)) p) b (slotCell chiF c.toNat r l (p % 64))) :
    cellOK (posV (ρA (extL (kRound a c) G)) p) b (slotCell atomF 0 r l (p % 64)) := by
  have hj : p % 64 < 64 := Nat.mod_lt _ (by decide)
  have he : (127 - p % 64 - r) % 64 < 64 := Nat.mod_lt _ (by decide)
  have key := kRound_bit a c l _ hl he
  have hB : ∀ j e, kB (extL a G) j e = kB (fun s => (a[s]!).toNat) j e :=
    kB_congr _ _ (fun s hs => extL_lo a G s hs)
  unfold slotCell at h ⊢
  rw [posV_eq] at h ⊢
  split
  · next hl0 =>
    subst hl0
    rw [if_pos rfl] at h
    have hb := cxor_inv _ _ _ _ h
    rw [eval_slot _ r _ _ hr hj, eval_chiF _ _ _ he] at hb
    simp only [evalF_const] at hb
    have := cxor_ok (rotV (64 - p % 64) (ρA (extL (kRound a c) G)))
      (((kRound a c)[0]!).toNat.testBit ((127 - p % 64 - r) % 64)) false (some (rotF ((63 - r) % 64) (atomF 0)))
      (some (Form.lin 0 ((0 : Nat).testBit ((127 - p % 64 - r) % 64))))
      (by simp only [cellOK]; rw [eval_slot _ r _ _ hr hj, eval_atomF _ 0 _ (by decide) he, extL_lo _ _ 0 (by decide)])
      (by simp only [cellOK, evalF_const, Nat.zero_testBit])
    rw [Bool.xor_false, key] at this
    rw [hb, hB, hB, hB]
    simpa [kO] using this
  · next hl0 =>
    rw [if_neg hl0] at h
    simp only [cellOK] at h ⊢
    rw [eval_slot _ r _ _ hr hj] at h ⊢
    rw [eval_atomF _ l _ hl he, extL_lo _ _ l hl, key, ← h, eval_chiF _ _ _ he, hB, hB, hB]
    have h0 : (l == 0) = false := by simp [hl0]
    simp only [kO, h0, Bool.false_and, Bool.xor_false]

theorem word_transS (a : Array UInt64) (G : Nat → Nat) (c : UInt64) (r t x : Nat) (hr : r < 64) (ht : t < 7)
    (h : WordOK (ρA (extL a G)) x (tmplW chiF c.toNat r t)) :
    WordOK (ρA (extL (kRound a c) G)) x (tmplW atomF 0 r t) := by
  obtain ⟨h1, h2, h3⟩ := h
  refine ⟨h1, wlen_tmplW _ _ _ _ ht, ?_⟩
  rw [segsOK_iff] at h3 ⊢
  intro p hp
  rw [wlen_tmplW _ _ _ _ ht] at hp
  have := h3 p (by rw [wlen_tmplW _ _ _ _ ht]; exact hp)
  rw [Nat.zero_add] at this ⊢
  rw [cellAt_tmplW _ _ _ _ _ ht hp] at this ⊢
  split
  · trivial
  · next hd =>
    rw [if_neg hd] at this
    exact slot_transS a G c r _ p _ hr (layout_lt t _) this

/-! Cells that read only lanes 25 to 63. -/

def hiC : Cell → Bool
  | some (.lin m false) => m == 0 ||
      (m == 2 ^ m.log2 && decide (1600 ≤ m.log2) && decide (m.log2 < 4096) && m.log2 % 64 == 63)
  | c => cst3 c

theorem hiC_ok (A A' : Nat → Nat) (hA : ∀ L, 25 ≤ L → L < 64 → A L = A' L) (p : Nat) (b : Bool) (c : Cell)
    (hc : hiC c = true) (h : cellOK (posV (ρA A) p) b c) : cellOK (posV (ρA A') p) b c := by
  match c, hc with
  | none, _ => trivial
  | some (.lin m true), hc => exact cst3_ok _ _ _ _ hc h
  | some (.and _ _), hc | some (.or _ _), hc | some (.xor _ _), hc | some (.not _), hc => simp [hiC, cst3] at hc
  | some (.lin m false), hc =>
    simp only [hiC, Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hc
    rcases hc with h0 | ⟨⟨⟨h1, h2⟩, h3⟩, h4⟩
    · subst h0; exact cst3_ok _ _ _ _ rfl h
    · simp only [cellOK, evalF, Bool.xor_false] at h ⊢
      have hL1 : 25 ≤ m.log2 / 64 := by omega
      have hL2 : m.log2 / 64 < 64 := by omega
      have e : m = 2 ^ (64 * (m.log2 / 64) + 63) := by
        have : 64 * (m.log2 / 64) + 63 = m.log2 := by omega
        rw [this]; exact h1
      have ex : ∃ L, 25 ≤ L ∧ L < 64 ∧ m = 2 ^ (64 * L + 63) := ⟨m.log2 / 64, hL1, hL2, e⟩
      clear h1 h2 h3 h4 hL1 hL2 e
      obtain ⟨L, g1, g2, hm⟩ := ex
      rw [hm, posV_eq, par_atom A _ _ 63 (by decide) g2] at h
      rw [hm, posV_eq, par_atom A' _ _ 63 (by decide) g2, ← hA _ g1 g2]
      exact h

theorem segs_hi (A A' : Nat → Nat) (hA : ∀ L, 25 ≤ L → L < 64 → A L = A' L) (bit : Nat → Bool) :
    ∀ (w : List Seg) (q : Nat), w.all (fun s => hiC s.2) = true → SegsOK (ρA A) bit q w → SegsOK (ρA A') bit q w
  | [], _, _, _ => trivial
  | (n, c) :: w, q, hw, ⟨h1, h2⟩ => by
    simp only [List.all_cons, Bool.and_eq_true] at hw
    exact ⟨fun j hj => hiC_ok A A' hA _ _ c hw.1 (h1 j hj), segs_hi A A' hA bit w (q + n) hw.2 h2⟩

theorem words_hi (A A' : Nat → Nat) (hA : ∀ L, 25 ≤ L → L < 64 → A L = A' L) : ∀ (xs : List Nat) (ws : List Word),
    ws.all (fun w => w.all fun s => hiC s.2) = true → WordsOK (ρA A) xs ws → WordsOK (ρA A') xs ws
  | [], [], _, _ => trivial
  | x :: xs, w :: ws, hw, ⟨h1, h2⟩ => by
    simp only [List.all_cons, Bool.and_eq_true] at hw
    exact ⟨⟨h1.1, h1.2.1, segs_hi A A' hA _ w 0 hw.1 h1.2.2⟩, words_hi A A' hA xs ws hw.2 h2⟩
  | [], _ :: _, _, h | _ :: _, [], _, h => by simp [WordsOK] at h

theorem lowStackS_hi : lowStackS.all (fun w => w.all fun s => hiC s.2) = true := by decide +kernel
theorem memS_hi : memS.all (fun s => hiC s.2) = true := by decide +kernel

theorem state_transS (a : Array UInt64) (G : Nat → Nat) (c : UInt64) (r : Nat) (hr : r < 64) (ord : List Nat)
    (hord : ∀ t ∈ ord, t < 7) (st : List Nat) (mem : Nat → Nat)
    (h : StOK (ρA (extL a G)) st mem ⟨stateK chiF c.toNat r ord ++ lowStackS, memS⟩) :
    StOK (ρA (extL (kRound a c) G)) st mem ⟨stateK atomF 0 r ord ++ lowStackS, memS⟩ := by
  have hA : ∀ L, 25 ≤ L → L < 64 → extL a G L = extL (kRound a c) G L := fun L h1 _ => by
    rw [extL_hi _ _ _ h1, extL_hi _ _ _ h1]
  obtain ⟨h1, h2⟩ := h
  refine ⟨?_, h2.1, segs_hi _ _ hA _ memS 0 memS_hi h2.2⟩
  exact words_map _ _ _ _ lowStackS (fun t ht x hx => word_transS a G c r t x hr (List.mem_range.1 ht) hx)
    (fun xs hx => words_hi _ _ hA xs lowStackS lowStackS_hi hx) ord.reverse st
    (fun t ht => hord t (List.mem_reverse.1 ht)) h1

theorem roundOKS_all (k : Nat) (hk : k < 24) : roundOKS k = true := by
  match k, hk with
  | 0, _ => exact roundS0_ok | 1, _ => exact roundS1_ok | 2, _ => exact roundS2_ok | 3, _ => exact roundS3_ok
  | 4, _ => exact roundS4_ok | 5, _ => exact roundS5_ok | 6, _ => exact roundS6_ok | 7, _ => exact roundS7_ok
  | 8, _ => exact roundS8_ok | 9, _ => exact roundS9_ok | 10, _ => exact roundS10_ok | 11, _ => exact roundS11_ok
  | 12, _ => exact roundS12_ok | 13, _ => exact roundS13_ok | 14, _ => exact roundS14_ok | 15, _ => exact roundS15_ok
  | 16, _ => exact roundS16_ok | 17, _ => exact roundS17_ok | 18, _ => exact roundS18_ok | 19, _ => exact roundS19_ok
  | 20, _ => exact roundS20_ok | 21, _ => exact roundS21_ok | 22, _ => exact roundS22_ok | 23, _ => exact roundS23_ok
  | _ + 24, h => exact absurd h (by omega)

/-- The state after the rounds, for the sponge path. -/
def finStateS : SState := ⟨stateK atomF 0 (rotK 24) [0, 4, 1, 2, 3, 5, 6] ++ lowStackS, memS⟩

theorem rounds_uptoS (a0 : Array UInt64) (G : Nat → Nat) (E : Env3) (hE : HCode E sJds) (rds : Nat)
    (buf : List Nat) (st : List Nat) (mem : Nat → Nat) (hs : StOK (ρA (extL a0 G)) st mem (inStateS 0)) :
    ∀ k, k < 24 → ∃ st' mem', StOK (ρA (extL (aK a0 (k + 1)) G)) st' mem'
        ⟨stateK atomF 0 (rotK (k + 1)) (ordOut k) ++ lowStackS, memS⟩ ∧ Keeps 4352 mem mem' ∧
      Run E ⟨roundStart 0, st, mem, rds⟩ buf ⟨roundEnd k, st', mem', rds⟩ buf := by
  intro k
  induction k with
  | zero =>
    intro _
    obtain ⟨st1, mem1, h1, k1, r1⟩ := roundOKS_run 0 (roundOKS_all 0 (by decide)) _ E hE st mem rds buf hs
    have h2 := state_transS a0 G (kRC.toList.getD 0 0) (rotK 1) (rotK_lt 1) (ordOut 0) (by decide) st1 mem1
      (by rw [rc_eq 0 (by decide)]; exact h1)
    refine ⟨st1, mem1, ?_, k1, r1⟩
    rw [aK_succ a0 0 (by decide)]
    exact h2
  | succ k ih =>
    intro hk
    obtain ⟨st1, mem1, h1, k1, r1⟩ := ih (by omega)
    have hin : StOK (ρA (extL (aK a0 (k + 1)) G)) st1 mem1 (inStateS (k + 1)) := by
      have e : ordOut k = ordIn := by unfold ordOut; rw [if_neg (by omega)]
      rw [e] at h1; exact h1
    obtain ⟨st2, mem2, h2, k2, r2⟩ := roundOKS_run (k + 1) (roundOKS_all (k + 1) hk) _ E hE st1 mem1 rds buf hin
    have h3 := state_transS (aK a0 (k + 1)) G (kRC.toList.getD (k + 1) 0) (rotK (k + 1 + 1)) (rotK_lt _)
      (ordOut (k + 1)) (by unfold ordOut ordIn; split <;> decide) st2 mem2 (by rw [rc_eq (k + 1) hk]; exact h2)
    refine ⟨st2, mem2, ?_, k1.trans rfl k2, run_trans r1 ?_⟩
    · rw [aK_succ a0 (k + 1) hk]; exact h3
    · rw [start_end k (by omega)]
      exact r2

/-- **The 24 rounds of the sponge path.** -/
theorem rounds_runS (a0 : Array UInt64) (G : Nat → Nat) (E : Env3) (hE : HCode E sJds) (rds : Nat)
    (buf : List Nat) (st : List Nat) (mem : Nat → Nat) (hs : StOK (ρA (extL a0 G)) st mem (inStateS 0)) :
    ∃ st' mem', StOK (ρA (extL (kRC.foldl kRound a0) G)) st' mem' finStateS ∧ Keeps 4352 mem mem' ∧
      Run E ⟨622, st, mem, rds⟩ buf ⟨11992, st', mem', rds⟩ buf := by
  have := rounds_uptoS a0 G E hE rds buf st mem hs 23 (by decide)
  rw [aK_24] at this
  exact this

end Falcon512.H
