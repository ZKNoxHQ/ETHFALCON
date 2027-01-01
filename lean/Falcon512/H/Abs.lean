/- SPDX-License-Identifier: MIT
   From the proof of the SHAKE helper V20 of ETHDILITHIUM (lean/L23a/H), whose 24 rounds are those of this kernel.
   The absorption of the whole input, from the checks (Cks.lean) and the runs by hand (Hand.lean). After k full blocks the lanes
   are `chainS keccakF I k`, the label is 319 (CONTINUE), the word at 288 is 136 k. -/
import Falcon512.H.Cks
import Falcon512.H.Hand
import MLDSA.KS.Helper.T.Absorb
import Falcon512.H.Fin
set_option autoImplicit false

namespace Falcon512.H
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.Host MLDSA.KS.Q MLDSA.KS.Helper

/-! Virtual tapes. -/

/-- A frame whose calldata is `cd` and whose size is `sz`, the rest as in E. -/
def envV (E : Env3) (cd : Nat → UInt8) (sz : Nat) : Env3 := { E with toEnv := { E.toEnv with cd := cd }, cdsize := sz }

/-- The tape of the loop at `off` (see U/Defs.lean): the block, the 32 bytes of `off + 136`, memory [216, 288)
    and memory [72, 80) of `mem`. -/
def tapeL (I : List Nat) (off : Nat) (mem : Nat → Nat) : Nat → UInt8 := fun j =>
  if j < 136 then cdOfL I (off + j)
  else if j < 168 then UInt8.ofNat ((off + 136) / 256 ^ (167 - j) % 256)
  else if j < 240 then UInt8.ofNat (mem (j + 48))
  else if j < 248 then UInt8.ofNat (mem (j - 168))
  else 0

theorem relCtxZ_ok (o w : Nat) (ho : o % 64 = 0) (hw : o + 8 * w ≤ 4096) (A : Nat → Nat) (E : Env3)
    (lo hi base : Nat) (hz : ∀ j, lo ≤ j → j < hi → E.toEnv.cd j = 0) :
    CtxOK (ρL o A E.toEnv.cd base) E (relCtxZ o w lo hi base) := by
  refine ⟨fun n h => (by simp [relCtxZ] at h), fun a w h => ?_⟩
  simp only [relCtxZ, Option.some.injEq] at h
  subst h
  have hL : ∀ s ∈ (List.range 32).map (relRunZ o w lo hi base a), s.1 = 8 := by
    intro s hs
    obtain ⟨k, _, rfl⟩ := List.mem_map.1 hs
    unfold relRunZ relAtom; split <;> (try split) <;> rfl
  have hw : wlen ((List.range 32).map (relRunZ o w lo hi base a)) = 256 := by rw [wlen_eight _ hL]; simp
  have hs : SegsOK (ρL o A E.toEnv.cd base) (wbit (cdword E.toEnv.cd a)) 0
      ((List.range 32).map (relRunZ o w lo hi base a)) := by
    rw [segsOK_iff]
    intro p hp
    rw [hw] at hp
    rw [Nat.zero_add, cellAt_eight _ p hL (by simp; omega), List.getD_eq_getElem?_getD, List.getElem?_map,
      List.getElem?_range (by omega)]
    simp only [Option.map_some, Option.getD_some]
    rw [wbit_cdw _ _ _ hp]
    unfold relRunZ
    split
    · next hin =>
      rw [cellOK_c0, hz _ hin.1 hin.2]
      simp
    · unfold relAtom
      split
      · next hin =>
        simp only [cellOK]
        rw [atomAt_eval _ _ _ (by unfold NB; omega)]
        have e : atomAt p (o + 64 * ((a + p / 8 - base) / 8) + (8 * ((a + p / 8 - base) % 8) + 8 * (p / 8) + 7) % 64) =
            o + 8 * (a + p / 8 - base) + (7 - p % 8) := by unfold atomAt; omega
        rw [e]
        unfold ρL
        rw [if_neg (by omega), show (o + 8 * (a + p / 8 - base) + (7 - p % 8) - o) / 8 = a + p / 8 - base by omega,
          show (o + 8 * (a + p / 8 - base) + (7 - p % 8) - o) % 8 = 7 - p % 8 by omega,
          show base + (a + p / 8 - base) = a + p / 8 by omega]
      · trivial
  obtain ⟨m1, m2⟩ := mergeS_ok _ _ _ 0 hs
  exact ⟨Row.cdword_lt _ _, by unfold relWZ; rw [m2, hw], m1⟩

theorem cdOfL_zero' (I : List Nat) (j : Nat) (hj : I.length ≤ j) : cdOfL I j = 0 := by
  unfold cdOfL
  rw [List.getD_eq_getElem?_getD, List.getElem?_eq_none hj]
  rfl

theorem blkAt_eq (E : Env3) (I : List Nat) (hcd : E.toEnv.cd = cdOfL I) (off : Nat) (t : Nat → UInt8)
    (ht : ∀ i, i < 136 → t (0 + i) = cdOfL I (off + i)) :
    (List.range 136).map (fun i => (t (0 + i)).toNat) = blkAt E off := by
  unfold blkAt
  apply List.map_congr_left
  intro i hi
  rw [ht i (List.mem_range.1 hi), hcd]

/-! Words of memory from templates. -/

theorem word_of_segs (ρ : Nat → Bool) (mem : Nat → Nat) (hm : ∀ x, mem x < 256) (a : Nat) (ha : (8 * a) % 64 = 0)
    (w : List Seg) (hw : wlen w = 256) (h : SegsOK ρ (bitM mem) (8 * a) w) : WordOK ρ (wordAt mem a) w := by
  refine ⟨word_lt mem hm a, hw, ?_⟩
  have := (rotW_ok ρ (bitM mem) (wbit (wordAt mem a)) 0 w (8 * a) 0 (by omega) (fun i hi => by
    rw [hw] at hi; rw [Nat.zero_add, wbit_wordAt mem hm a i hi]) h).1
  unfold rotW at this
  simpa using this

theorem segs_tail (ρ : Nat → Bool) (bit : Nat → Bool) (n : Nat) (w : List Seg) (h : SegsOK ρ bit 0 ((n, none) :: w)) :
    SegsOK ρ bit n w := by
  have := h.2; simpa using this

theorem segs_ctr (ρ : Nat → Bool) (bit : Nat → Bool) (M : List Seg) (hM : SegsOK ρ bit 0 M) (hl : 2304 ≤ wlen M) :
    SegsOK ρ bit 2304 (ctrCells M) := by
  obtain ⟨d1, _⟩ := dropS_ok ρ bit M 2304 0 hM hl
  exact (takeS_ok ρ bit _ 256 _ d1).1

/-! The start of the checks. -/

theorem wordsOK_length (ρ : Nat → Bool) : ∀ (xs : List Nat) (ws : List Word), WordsOK ρ xs ws → xs.length = ws.length
  | [], [], _ => rfl
  | _ :: xs, _ :: ws, h => congrArg (· + 1) (wordsOK_length ρ xs ws h.2)
  | [], _ :: _, h | _ :: _, [], h => by simp [WordsOK] at h

theorem finW_length : finW.length = 7 := by decide +kernel

theorem split7 (ρ : Nat → Bool) (st : List Nat) (L : List Word) (h : WordsOK ρ st (finW ++ L)) :
    ∃ w0 w1 w2 w3 w4 w5 w6 ys, st = w0 :: w1 :: w2 :: w3 :: w4 :: w5 :: w6 :: ys ∧ WordsOK ρ ys L := by
  obtain ⟨xs, ys, rfl, h1, h2⟩ := wordsOK_split ρ st finW L h
  have hl := wordsOK_length ρ xs finW h1
  rw [finW_length] at hl
  match xs, hl with
  | [w0, w1, w2, w3, w4, w5, w6], _ => exact ⟨w0, w1, w2, w3, w4, w5, w6, ys, rfl, h2⟩

theorem stack_split (A : Nat → Nat) (L : Nat) (hL : L < 2 ^ 256)
    (hA : ∀ i, i < 4 → A (57 + i) = L / 2 ^ (64 * (3 - i)) % 2 ^ 64) (st : List Nat) (mem : Nat → Nat)
    (h : StOK (ρA A) st mem finStateS) :
    ∃ w0 w1 w2 w3 w4 w5 w6 cs, st = w0 :: w1 :: w2 :: w3 :: w4 :: w5 :: w6 :: L :: cs := by
  obtain ⟨w0, w1, w2, w3, w4, w5, w6, ys, rfl, h2⟩ := split7 _ st lowStackS h.1
  obtain ⟨y, cs, rfl, k1, _⟩ := wordsOK_cons _ ys _ _ h2
  exact ⟨w0, w1, w2, w3, w4, w5, w6, cs, by rw [label_val A L y hL hA k1]⟩

theorem writeMem_same (m : Nat → Nat) (a : Nat) (L : List Nat) (h : ∀ i, i < L.length → L.getD i 0 = m (a + i)) :
    writeMem m a L = m := by
  funext x
  unfold writeMem
  split
  · next hx => rw [h _ (by omega), show a + (x - a) = x by omega]
  · rfl

theorem tape_hi (m : Nat → Nat) (hm : ∀ x, m x < 256) (I : List Nat) (off : Nat) (mem : Nat → Nat)
    (hmem : ∀ x, (x < 80 ∨ 216 ≤ x) → x < 288 → m x = mem x) :
    writeMem (writeMem m 216 ((List.range 72).map fun i => (tapeL I off mem (168 + i)).toNat)) 72
      ((List.range 8).map fun i => (tapeL I off mem (240 + i)).toNat) = m := by
  rw [writeMem_same m 216 _ (fun i hi => by
      simp only [List.length_map, List.length_range] at hi
      rw [getD_range_map 72 _ _ hi]
      unfold tapeL
      rw [if_neg (by omega), if_neg (by omega), if_pos (by omega), UInt8.toNat_ofNat', show 168 + i + 48 = 216 + i by omega,
        hmem _ (by omega) (by omega), Nat.mod_eq_of_lt]
      rw [← hmem _ (by omega) (by omega)]; exact hm _)]
  apply writeMem_same m 72 _ (fun i hi => by
      simp only [List.length_map, List.length_range] at hi
      rw [getD_range_map 8 _ _ hi]
      unfold tapeL
      rw [if_neg (by omega), if_neg (by omega), if_neg (by omega), if_pos (by omega), UInt8.toNat_ofNat',
        show 240 + i - 168 = 72 + i by omega, hmem _ (by omega) (by omega), Nat.mod_eq_of_lt]
      rw [← hmem _ (by omega) (by omega)]; exact hm _)

theorem mstore_tapeL (m : Nat → Nat) (I : List Nat) (off : Nat) (mem : Nat → Nat) :
    writeMem m 288 ((List.range 32).map fun i => (tapeL I off mem (136 + i)).toNat) = mstore m 288 (off + 136) := by
  funext x
  unfold writeMem mstore
  simp only [List.length_map, List.length_range]
  by_cases h : 288 ≤ x ∧ x < 288 + 32
  · rw [if_pos h, if_pos (by omega), getD_range_map 32 _ _ (by omega)]
    unfold tapeL
    rw [if_neg (by omega), if_pos (by omega), UInt8.toNat_ofNat', Nat.mod_mod,
      show 167 - (136 + (x - 288)) = 288 + 31 - x by omega]
  · rw [if_neg h, if_neg (by omega)]

/-- A word of memory from its value. -/
theorem segs_of_word (ρ : Nat → Bool) (mem : Nat → Nat) (hm : ∀ x, mem x < 256) (a v : Nat) (ha : (8 * a) % 64 = 0) (hv : v < 2 ^ 256)
    (h : wordAt mem a = v) : SegsOK ρ (bitM mem) (8 * a) (constW v) := by
  have k := constW_ok ρ v hv
  have := (rotW_ok ρ (wbit v) (bitM mem) 0 (constW v) 0 (8 * a) (by omega) (fun i hi => by
    rw [k.2.1] at hi; rw [Nat.zero_add, ← h, wbit_wordAt mem hm a i hi]) k.2.2).1
  unfold rotW at this
  simpa using this

theorem inS_ok (ρ : Nat → Bool) (mem : Nat → Nat) (hm : ∀ x, mem x < 256) (h : wordAt mem 320 = WP0) : SegsOK ρ (bitM mem) 2304 inS := by
  have k := segs_of_word ρ mem hm 320 WP0 (by decide) (by decide) h
  refine ⟨fun _ _ => trivial, (segsOK_append _ _ _ _ _).2 ⟨k, ?_⟩⟩
  exact ⟨fun _ _ => trivial, trivial⟩

/-- The start of `chkFull`. -/
theorem start_full (E : Env3) (I : List Nat) (hcd : E.toEnv.cd = cdOfL I) (off : Nat) (a : Array UInt64)
    (G : Nat → Nat) (hG : ∀ i, i < 4 → extL a G (57 + i) = 319 / 2 ^ (64 * (3 - i)) % 2 ^ 64)
    (st : List Nat) (mem : Nat → Nat) (hs : StOK (ρA (extL a G)) st mem finStateS) (hw : wordAt mem 320 = WP0) (M : List Seg)
    (hM : memFull = some M) :
    StOK (ρL 1600 (extL a G) (tapeL I off mem) 0) st (mstore (writeMem mem 80 (blkAt E off)) 288 (off + 136))
      ⟨stackK 319, M⟩ := by
  have h0 := start_ok a G 319 (by decide) hG (tapeL I off mem) 0 inS st mem hs (inS_ok _ mem hs.2.1 hw)
  unfold memFull at hM
  obtain ⟨M1, h1, hM⟩ := Option.bind_eq_some_iff.1 hM
  obtain ⟨M2, h2, hM⟩ := Option.bind_eq_some_iff.1 hM
  obtain ⟨M3, h3, h4⟩ := Option.bind_eq_some_iff.1 hM
  have hC := relCtxZ_ok 1600 248 (by decide) (by decide) (extL a G) (envV E (tapeL I off mem) 0) 136 136 0
    (fun j h1 h2 => absurd h2 (by omega))
  have m1 := (storeCD_ok _ _ _ hC mem memIn h0.2 80 0 136 M1 h1).1
  have m2 := (storeCD_ok _ _ _ hC _ M1 m1 288 136 32 M2 h2).1
  have m3 := (storeCD_ok _ _ _ hC _ M2 m2 216 168 72 M3 h3).1
  have m4 := (storeCD_ok _ _ _ hC _ M3 m3 72 240 8 M h4).1
  have e1 := blkAt_eq E I hcd off (envV E (tapeL I off mem) 0).toEnv.cd (fun i hi => by
    show tapeL I off mem (0 + i) = _
    unfold tapeL; rw [if_pos (by omega), Nat.zero_add])
  rw [e1] at m4
  change MemOK _ (writeMem (writeMem (writeMem (writeMem mem 80 (blkAt E off)) 288
    ((List.range 32).map fun i => (tapeL I off mem (136 + i)).toNat)) 216
    ((List.range 72).map fun i => (tapeL I off mem (168 + i)).toNat)) 72
    ((List.range 8).map fun i => (tapeL I off mem (240 + i)).toNat)) M at m4
  rw [mstore_tapeL] at m4
  have hm : ∀ x, mstore (writeMem mem 80 (blkAt E off)) 288 (off + 136) x < 256 := by
    have h2 : ∀ x, writeMem (writeMem mem 80 (blkAt E off)) 288
        ((List.range 32).map fun i => (tapeL I off mem (136 + i)).toNat) x < 256 := by rw [← e1]; exact m2.1
    rw [mstore_tapeL] at h2; exact h2
  rw [tape_hi _ hm I off mem (fun x hx hx2 => by
    rw [Rec.mstore_out _ _ _ _ (by omega)]; unfold writeMem; rw [if_neg (by unfold blkAt; simp; omega)])] at m4
  exact ⟨h0.1, m4⟩

/-- The start of `chkTail r`. -/
theorem start_tail (E : Env3) (I : List Nat) (hcd : E.toEnv.cd = cdOfL I) (off r : Nat) (hr : off + r = I.length)
    (a : Array UInt64) (G : Nat → Nat) (hG : ∀ i, i < 4 → extL a G (57 + i) = 319 / 2 ^ (64 * (3 - i)) % 2 ^ 64)
    (st : List Nat) (mem : Nat → Nat) (hs : StOK (ρA (extL a G)) st mem finStateS) (hw : wordAt mem 320 = WP0) (M : List Seg)
    (hM : memTail r = some M) (hr' : r < 2 ^ 256) :
    StOK (ρL 1600 (extL a G) (tapeL I off mem) 0) (r :: st) (writeMem mem 80 (blkAt E off))
      ⟨constW r :: stackK 319, M⟩ := by
  have h0 := start_ok a G 319 (by decide) hG (tapeL I off mem) 0 inS st mem hs (inS_ok _ mem hs.2.1 hw)
  unfold memTail at hM
  obtain ⟨M1, h1, hM⟩ := Option.bind_eq_some_iff.1 hM
  obtain ⟨M3, h3, h4⟩ := Option.bind_eq_some_iff.1 hM
  have hC := relCtxZ_ok 1600 248 (by decide) (by decide) (extL a G) (envV E (tapeL I off mem) 0) r 136 0
    (fun j h1 h2 => by
      show tapeL I off mem j = 0
      unfold tapeL; rw [if_pos h2]; exact cdOfL_zero' I _ (by omega))
  have m1 := (storeCD_ok _ _ _ hC mem memIn h0.2 80 0 136 M1 h1).1
  have m3 := (storeCD_ok _ _ _ hC _ M1 m1 216 168 72 M3 h3).1
  have m4 := (storeCD_ok _ _ _ hC _ M3 m3 72 240 8 M h4).1
  have e1 := blkAt_eq E I hcd off (envV E (tapeL I off mem) 0).toEnv.cd (fun i hi => by
    show tapeL I off mem (0 + i) = _
    unfold tapeL; rw [if_pos (by omega), Nat.zero_add])
  rw [e1] at m4
  change MemOK _ (writeMem (writeMem (writeMem mem 80 (blkAt E off)) 216
    ((List.range 72).map fun i => (tapeL I off mem (168 + i)).toNat)) 72
    ((List.range 8).map fun i => (tapeL I off mem (240 + i)).toNat)) M at m4
  have hm1 : ∀ x, writeMem mem 80 (blkAt E off) x < 256 := by rw [← e1]; exact m1.1
  rw [tape_hi _ hm1 I off mem (fun x hx hx2 => by
    unfold writeMem; rw [if_neg (by unfold blkAt; simp; omega)])] at m4
  exact ⟨⟨constW_ok _ r hr', h0.1⟩, m4⟩

/-! After a leg: the rounds. -/

theorem chainS_lt (I : List Nat) : ∀ k i, chainS keccakF I k i < 2 ^ 64
  | 0, _ => by show 0 < 2 ^ 64; decide
  | _ + 1, i => keccakF_lt _ i

/-- The same from `endOK`: the store address is still there. -/
theorem fin_abs (E : Env3) (hE : HCode E sJds) (ρ : Nat → Bool) (σ : Nat → Option (Nat × Bool)) (S' : Nat → Nat)
    (hS' : ∀ i, S' i < 2 ^ 64) (hσ : ∀ α p, σ α = some p → α < 1600 ∧ ρA S' α = (par ρ p.1 ^^ p.2)) (L : Nat)
    (hL : L < 2 ^ 256) (st1 : List Nat) (mem1 : Nat → Nat) (s : SState) (hs1 : StOK ρ st1 mem1 s)
    (h0 : endOK σ L s = true) (rds : Nat) (buf : List Nat) :
    ∃ st2 mem2, Run E ⟨622, st1, mem1, rds⟩ buf ⟨11992, st2, mem2, rds⟩ buf ∧ AtRE L (keccakF S') st2 mem2 ∧
      wordAt mem2 320 = WP0 ∧ (∀ a, 288 ≤ a → mem2 a = mem1 a) := by
  unfold endOK at h0
  rw [Bool.and_eq_true] at h0
  obtain ⟨st2, mem2, r, h1, h2⟩ := fin_round E hE ρ σ S' hS' hσ L hL st1 mem1 s hs1 h0.1 rds buf
  refine ⟨st2, mem2, r, h1, ?_, h2⟩
  have e1 : wordAt mem2 320 = wordAt mem1 320 := Rec.wordAt_congr _ _ 320 (fun j hj => h2 _ (by omega))
  have hc1 : SegsOK _ (bitM mem1) 2560 (constW WP0) := segs_tail _ _ 2560 _ (leS_ok _ _ 8192 _ _ 0 h0.2 hs1.2.2)
  have hw := word_of_segs _ mem1 hs1.2.1 320 (by decide) _ (by decide) hc1
  rw [e1, val_eq _ _ WP0 _ hw (by decide +kernel)]

/-- The lanes after the whole input. -/
theorem fin_last (E : Env3) (hE : HCode E sJds) (I : List Nat) (k : Nat) (hk : I.length / 136 = k)
    (hI : ∀ v ∈ I, v < 256) (ρ : Nat → Bool) (σ : Nat → Option (Nat × Bool))
    (hσ : ∀ α p, σ α = some p → α < 1600 ∧
      ρA (xorBlock (chainS keccakF I k) (padBlock (I.drop (136 * k)))) α = (par ρ p.1 ^^ p.2))
    (st1 : List Nat) (mem1 : Nat → Nat) (s : SState) (hs1 : StOK ρ st1 mem1 s) (h0 : endOK σ SQ s = true)
    (rds : Nat) (buf : List Nat) :
    ∃ st mem, Run E ⟨622, st1, mem1, rds⟩ buf ⟨11992, st, mem, rds⟩ buf ∧ AtRE SQ (absorb keccakF I) st mem ∧ wordAt mem 320 = WP0 := by
  have hD : ∀ v ∈ I.drop (136 * k), v < 256 := fun v hv => hI v (List.mem_of_mem_drop hv)
  obtain ⟨st2, mem2, r2, h3, h4, _⟩ := fin_abs E hE ρ σ _
    (xorBlock_lt _ (chainS_lt I k) _ (fun x => getD_byte _ (padBlock_lt _ hD) x)) hσ SQ (by decide)
    st1 mem1 s hs1 h0 rds buf
  rw [absorb_chain, hk]
  exact ⟨st2, mem2, r2, h3, h4⟩

theorem counter_same (ρ : Nat → Bool) (m1 m2 : Nat → Nat) (h1 : ∀ x, m1 x < 256) (h2 : ∀ x, m2 x < 256)
    (w : List Seg) (hk : known w = true) (hw : wlen w = 256) (s1 : SegsOK ρ (bitM m1) 2304 w)
    (s2 : SegsOK ρ (bitM m2) 2304 w) : wordAt m1 288 = wordAt m2 288 :=
  word_same ρ _ _ w hk (word_of_segs ρ m1 h1 288 (by decide) w hw s1) (word_of_segs ρ m2 h2 288 (by decide) w hw s2)

/-! A full block. -/

theorem full_step (E : Env3) (hE : HCode E sJds) (I : List Nat) (hI : ∀ v ∈ I, v < 256)
    (hcd : E.toEnv.cd = cdOfL I) (hsz : E.cdsize = I.length) (hb : I.length + 136 < 2 ^ 256) (hchk : chkFull = true)
    (k : Nat) (hk : 136 * k + 136 ≤ I.length)     (st : List Nat) (mem : Nat → Nat) (rds : Nat) (buf : List Nat) (hs : AtRE 319 (chainS keccakF I k) st mem) (hwp : wordAt mem 320 = WP0)
    (hctr : wordAt mem 288 = 136 * k) :
    ∃ st' mem', Run E ⟨11992, st, mem, rds⟩ buf ⟨11992, st', mem', rds⟩ buf ∧
      AtRE 319 (chainS keccakF I (k + 1)) st' mem' ∧ wordAt mem' 320 = WP0 ∧ wordAt mem' 288 = 136 * (k + 1) := by
  obtain ⟨a, G, hs, hG, hSA⟩ := hs
  obtain ⟨w0, w1, w2, w3, w4, w5, w6, cs, rfl⟩ := stack_split (extL a G) 319 (by decide) hG st mem hs
  have hw : wadd 136 (wordAt mem 288) = 136 * k + 136 := by
    rw [hctr]; unfold wadd W; rw [Nat.mod_eq_of_lt (by omega)]; omega
  have r1 := cont_full E hE w0 w1 w2 w3 w4 w5 w6 cs mem rds buf (by rw [hw, hsz]; omega)
  rw [hw, hctr] at r1
  unfold chkFull at hchk
  split at hchk
  · next M hM =>
    simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hchk
    obtain ⟨⟨⟨hkn, hwl⟩, hlM⟩, hchk⟩ := hchk
    split at hchk
    · next pc s hr =>
      simp only [Bool.and_eq_true, beq_iff_eq] at hchk
      obtain ⟨⟨hpc, h0⟩, hle⟩ := hchk
      subst hpc
      have hst := start_full E I hcd (136 * k) a G hG _ mem hs hwp M hM
      obtain ⟨st1, mem1, hs1, -, r2⟩ := pRunS_ok _ E C0 sJds hE (C0_ok _ E) legFull 351 622 _ s _ _ rds buf hst hr
      have hσ := σB_ok 1600 (by decide) (extL a G) (chainS keccakF I k) hSA (tapeL I (136 * k) mem) 0 0 1600 136 true
        false (by omega) (by omega) (by decide) ((I.drop (136 * k)).take 136)
        (fun v hv => hI v (List.mem_of_mem_drop (List.mem_of_mem_take hv))) (by simp; omega)
        (fun j hj => by
          rw [blk_getD I hI _ j, if_pos hj]
          show _ = (tapeL I (136 * k) mem (0 + j)).toNat
          unfold tapeL; rw [if_pos (by omega), Nat.zero_add])
        (fun _ => rfl)
      simp only [↓reduceIte, Bool.false_eq_true] at hσ
      have hB : ∀ x, ((I.drop (136 * k)).take 136).getD x 0 < 256 :=
        fun x => getD_byte _ (fun v hv => hI v (List.mem_of_mem_drop (List.mem_of_mem_take hv))) x
      obtain ⟨st2, mem2, r3, h3, w3, hfr⟩ := fin_abs E hE _ _ _ (xorBlock_lt _ (chainS_lt I k) _ hB) hσ 319
        (by decide) st1 mem1 s hs1 h0 rds buf
      refine ⟨st2, mem2, run_trans r1 (run_trans r2 r3), h3, w3, ?_⟩
      · have hm0 := hst.2
        have e1 : wordAt mem2 288 = wordAt mem1 288 :=
          Rec.wordAt_congr _ _ 288 (fun j hj => hfr _ (by omega))
        have hc1 : SegsOK _ (bitM mem1) 2304 (ctrCells M) :=
          segs_tail _ _ 2304 _ (leS_ok _ _ 8192 _ _ 0 hle hs1.2.2)
        have hc0 : SegsOK _ (bitM _) 2304 (ctrCells M) := segs_ctr _ _ M hm0.2 hlM
        rw [e1, counter_same _ mem1 _ hs1.2.1 hm0.1 _ hkn hwl hc1 hc0, Rec.wordAt_mstore _ _ _ (by omega)]
        omega
    · cases hchk
  · cases hchk

/-! The last block. -/

theorem wsub_off (n off : Nat) (h1 : off ≤ n) (h2 : n < 2 ^ 256) : wsub n off = n - off := by
  unfold wsub W
  have e : off % 2 ^ 256 = off := Nat.mod_eq_of_lt (by omega)
  rw [e, show n + (2 ^ 256 - off) = (n - off) + 2 ^ 256 by omega, Nat.add_mod_right, Nat.mod_eq_of_lt (by omega)]

theorem tail_step (E : Env3) (hE : HCode E sJds) (I : List Nat) (hI : ∀ v ∈ I, v < 256)
    (hcd : E.toEnv.cd = cdOfL I) (hsz : E.cdsize = I.length) (hb : I.length + 136 < 2 ^ 256)
    (hchk : ∀ r, r < 136 → chkTail r = true)
    (k : Nat) (hk1 : 136 * k ≤ I.length) (hk2 : I.length < 136 * k + 136)     (st : List Nat) (mem : Nat → Nat) (rds : Nat) (buf : List Nat) (hs : AtRE 319 (chainS keccakF I k) st mem) (hwp : wordAt mem 320 = WP0)
    (hctr : wordAt mem 288 = 136 * k) : ∃ st' mem', Run E ⟨11992, st, mem, rds⟩ buf ⟨11992, st', mem', rds⟩ buf ∧
      AtRE SQ (absorb keccakF I) st' mem' ∧ wordAt mem' 320 = WP0 := by
  obtain ⟨a, G, hs, hG, hSA⟩ := hs
  obtain ⟨w0, w1, w2, w3, w4, w5, w6, cs, rfl⟩ := stack_split (extL a G) 319 (by decide) hG st mem hs
  have hw : wadd 136 (wordAt mem 288) = 136 * k + 136 := by
    rw [hctr]; unfold wadd W; rw [Nat.mod_eq_of_lt (by omega)]; omega
  have r1 := cont_short E hE w0 w1 w2 w3 w4 w5 w6 cs mem rds buf (by rw [hw, hsz]; omega)
  rw [hsz, hctr, wsub_off _ _ hk1 (by omega)] at r1
  generalize hr : I.length - 136 * k = r at r1
  have hr136 : r < 136 := by omega
  have hdiv : I.length / 136 = k := by omega
  have hD : ∀ v ∈ I.drop (136 * k), v < 256 := fun v hv => hI v (List.mem_of_mem_drop hv)
  have hσ := σB_ok 1600 (by decide) (extL a G) (chainS keccakF I k) hSA (tapeL I (136 * k) mem) 0 0 1600 r true true
    (by omega) (by omega) (by decide) (I.drop (136 * k)) hD (by simp; omega)
    (fun j hj => by
      rw [drop_getD I hI]; show _ = (tapeL I (136 * k) mem (0 + j)).toNat
      unfold tapeL; rw [if_pos (by omega), Nat.zero_add])
    (fun h => by cases h)
  simp only [↓reduceIte] at hσ
  have hfin := fun st1 mem1 s hs1 h0 => fin_last E hE I k hdiv hI _ _ hσ st1 mem1 s hs1 h0 rds buf
  have hc := hchk r hr136
  unfold chkTail at hc
  split at hc
  · next M hM =>
    split at hc
    · next pc s hrun =>
      have hst := start_tail E I hcd (136 * k) r (by omega) a G hG _ mem hs hwp M hM (by omega)
      obtain ⟨st1, mem1, hs1, -, r2⟩ := pRunS_ok _ E C0 sJds hE (C0_ok _ E) (legTail r) 13274 pc _ s _ _ rds buf hst hrun
      split at hc
      · next hpc =>
        subst hpc
        obtain ⟨st2, mem2, r3, q⟩ := hfin st1 mem1 s hs1 hc
        exact ⟨st2, mem2, run_trans (run_trans r1 r2) r3, q⟩
      · simp only [Bool.and_eq_true, beq_iff_eq] at hc
        obtain ⟨hpc, ht⟩ := hc
        subst hpc
        unfold tailEnd at ht
        obtain ⟨S, Mm⟩ := s
        obtain ⟨hst1, hmem1⟩ := hs1
        simp only at ht hst1 hmem1
        split at ht
        · next x y st0 =>
          simp only [Bool.and_eq_true, beq_iff_eq] at ht
          obtain ⟨⟨hx, hy⟩, ht⟩ := ht
          obtain ⟨u, us, rfl, hu, hus⟩ := wordsOK_cons _ st1 _ _ hst1
          obtain ⟨v, vs, rfl, hv, hvs⟩ := wordsOK_cons _ us _ _ hus
          rw [val_eq _ u 136 x hu hx, val_eq _ v 56 y hv hy] at r2
          have hmod : E.cdsize % 136 = r := by rw [hsz]; omega
          split at ht
          · next hlt =>
            obtain ⟨st2, mem2, r3, q⟩ := hfin vs mem1 ⟨st0, Mm⟩ ⟨hvs, hmem1⟩ ht
            exact ⟨st2, mem2, run_trans (run_trans r1 (run_trans r2 (bridge_lo E hE vs mem1 rds buf (by omega)))) r3, q⟩
          · next hge =>
            split at ht
            · next pc' s' hrun' =>
              simp only [Bool.and_eq_true, beq_iff_eq] at ht
              obtain ⟨hpc', h0⟩ := ht
              subst hpc'
              obtain ⟨st2, mem2, hs2, -, r3⟩ := pRunS_ok _ E C0 sJds hE (C0_ok _ E) legTailB 13500 622 _ s' vs mem1 rds buf
                ⟨hvs, hmem1⟩ hrun'
              obtain ⟨st3, mem3, r4, q⟩ := hfin st2 mem2 s' hs2 h0
              exact ⟨st3, mem3, run_trans (run_trans r1 (run_trans r2 (run_trans (bridge_hi E hE vs mem1 rds buf (by omega)) r3))) r4, q⟩
            · cases ht
        · cases ht
    · cases hc
  · cases hc

/-! Leg 0. -/

theorem leg0_run (E : Env3) (hE : HCode E sJds) (I : List Nat) (hI : ∀ v ∈ I, v < 256)
    (hcd : E.toEnv.cd = cdOfL I) (hsz : E.cdsize = I.length) (hn : 136 ≤ I.length) (hchk : chkG0 = true)
    (rds : Nat) (buf : List Nat) :
    ∃ st mem, Run E ⟨0, [], fun _ => 0, rds⟩ buf ⟨11992, st, mem, rds⟩ buf ∧
      AtRE 319 (chainS keccakF I 1) st mem ∧ wordAt mem 320 = WP0 ∧ wordAt mem 288 = 136 * 1 := by
  have hC := relCtx_ok 1600 136 (by decide) (by decide) (fun _ => 0) E none 0 (fun m h => by cases h)
  unfold chkG0 at hchk
  split at hchk
  · next pc s hr1 =>
    simp only [Bool.and_eq_true, beq_iff_eq] at hchk
    obtain ⟨hpc, hchk⟩ := hchk
    subst hpc
    obtain ⟨st1, mem1, hs1, -, r1⟩ := pRunS_ok _ E ctx0 sJds hE hC legG0a 0 261 ⟨[], memZ⟩ s [] (fun _ => 0) rds buf
      ⟨trivial, memZ_ok _⟩ hr1
    have r2 := dispatch_long E hE (by omega) st1 mem1 rds buf
    split at hchk
    · next pc' s' hr2 =>
      simp only [Bool.and_eq_true, beq_iff_eq] at hchk
      obtain ⟨⟨hpc', h0⟩, hle⟩ := hchk
      subst hpc'
      obtain ⟨st2, mem2, hs2, -, r3⟩ := pRunS_ok _ E ctx0 sJds hE hC legG0b 277 622 s s' st1 mem1 rds buf hs1 hr2
      have hσ := σB_ok 1600 (by decide) (fun _ => 0) (fun _ => 0) (fun _ _ => rfl) E.toEnv.cd 0 0 1600 136 false
        false (by omega) (by omega) (by decide) ((I.drop 0).take 136)
        (fun v hv => hI v (List.mem_of_mem_drop (List.mem_of_mem_take hv))) (by simp; omega)
        (fun j hj => by rw [blk_getD I hI _ j, if_pos hj, hcd])
        (fun _ => rfl)
      simp only [Bool.false_eq_true, ↓reduceIte] at hσ
      have hB : ∀ x, ((I.drop 0).take 136).getD x 0 < 256 :=
        fun x => getD_byte _ (fun v hv => hI v (List.mem_of_mem_drop (List.mem_of_mem_take hv))) x
      obtain ⟨st3, mem3, r4, h3, w3, hfr⟩ := fin_abs E hE _ _ _
        (xorBlock_lt _ (fun _ => by decide) _ hB) hσ 319 (by decide) st2 mem2 s' hs2 h0 rds buf
      refine ⟨st3, mem3, run_trans r1 (run_trans r2 (run_trans r3 r4)), h3, w3, ?_⟩
      · have e1 : wordAt mem3 288 = wordAt mem2 288 :=
          Rec.wordAt_congr _ _ 288 (fun j hj => hfr _ (by omega))
        have hc1 : SegsOK _ (bitM mem2) 2304 (constW 136) :=
          segs_tail _ _ 2304 _ (leS_ok _ _ 8192 _ _ 0 hle hs2.2.2)
        have hw := word_of_segs _ mem2 hs2.2.1 288 (by decide) _ (by decide) hc1
        rw [e1, val_eq _ _ 136 _ hw (by decide +kernel)]
    · cases hchk
  · cases hchk

/-! The loop. -/

section
variable (E : Env3) (hE : HCode E sJds) (I : List Nat) (hI : ∀ v ∈ I, v < 256) (hcd : E.toEnv.cd = cdOfL I) (hsz : E.cdsize = I.length)
include hE hI hcd hsz

theorem loop_run (hb : I.length + 136 < 2 ^ 256) :
    ∀ m k, I.length < 136 * k + 136 * (m + 1) → 136 * k ≤ I.length → ∀ (st : List Nat) (mem : Nat → Nat) (rds : Nat) (buf : List Nat),
      AtRE 319 (chainS keccakF I k) st mem → wordAt mem 320 = WP0 → wordAt mem 288 = 136 * k →
      ∃ st' mem', Run E ⟨11992, st, mem, rds⟩ buf ⟨11992, st', mem', rds⟩ buf ∧ AtRE SQ (absorb keccakF I) st' mem' ∧ wordAt mem' 320 = WP0 := by
  intro m
  induction m with
  | zero =>
    intro k hm hk st mem rds buf hs hw hctr
    exact tail_step E hE I hI hcd hsz hb tail_all k hk (by omega) st mem rds buf hs hw hctr
  | succ m ih =>
    intro k hm hk st mem rds buf hs hw hctr
    by_cases hlt : I.length < 136 * k + 136
    · exact tail_step E hE I hI hcd hsz hb tail_all k hk hlt st mem rds buf hs hw hctr
    · obtain ⟨st', mem', r1, s1, w1, c1⟩ := full_step E hE I hI hcd hsz hb full_ok k (by omega) st mem rds buf hs hw hctr
      obtain ⟨st2, mem2, r2, q⟩ := ih (k + 1) (by omega) (by omega) st' mem' rds buf s1 w1 c1
      exact ⟨st2, mem2, run_trans r1 r2, q⟩

theorem short_run (h40 : 40 ≤ I.length) (hn : I.length < 136) (rds : Nat) (buf : List Nat) :
    ∃ st mem, Run E ⟨0, [], fun _ => 0, rds⟩ buf ⟨11992, st, mem, rds⟩ buf ∧ AtRE SQ (absorb keccakF I) st mem ∧ wordAt mem 320 = WP0 := by
  have hchk := short_all I.length h40 hn
  unfold chkShort at hchk
  split at hchk
  · next pc s hr =>
    simp only [Bool.and_eq_true, beq_iff_eq] at hchk
    obtain ⟨hpc, h0⟩ := hchk
    subst hpc
    have hC := cdCtx_ok I hI hn E hcd hsz
    obtain ⟨st1, mem1, h1, -, r1⟩ := pRunS_ok (ρI I) E (cdCtx I.length) sJds hE hC (legShort I.length) 0 622 ⟨[], memZ⟩ s []
      (fun _ => 0) rds buf ⟨trivial, memZ_ok _⟩ hr
    obtain ⟨st2, mem2, r2, q⟩ := fin_last E hE I 0 (Nat.div_eq_of_lt hn) hI (ρI I) (σF I.length) (σF_ok I hI hn) st1 mem1 s h1 h0 rds buf
    exact ⟨st2, mem2, run_trans r1 r2, q⟩
  · cases hchk

/-- **The absorption**: from the start, for any input of 40 bytes or more, to the end of the rounds, with the label of the squeeze. -/
theorem absorb_run (h40 : 40 ≤ I.length) (hb : I.length + 136 < 2 ^ 256) (rds : Nat) (buf : List Nat) :
    ∃ st mem, Run E ⟨0, [], fun _ => 0, rds⟩ buf ⟨11992, st, mem, rds⟩ buf ∧ AtRE SQ (absorb keccakF I) st mem ∧ wordAt mem 320 = WP0 := by
  by_cases hn : I.length < 136
  · exact short_run E hE I hI hcd hsz h40 hn rds buf
  · obtain ⟨st, mem, r1, hs, hw, hctr⟩ := leg0_run E hE I hI hcd hsz (by omega) g0_ok rds buf
    obtain ⟨st2, mem2, r2, q⟩ := loop_run E hE I hI hcd hsz hb I.length 1 (by omega) (by omega) st mem rds buf hs hw hctr
    exact ⟨st2, mem2, run_trans r1 r2, q⟩
end

end Falcon512.H
