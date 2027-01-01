/- SPDX-License-Identifier: MIT
   From the proof of the SHAKE helper V20 of ETHDILITHIUM (lean/L23a/H), whose 24 rounds are those of this kernel.
   Entering and leaving the rounds; the input as symbolic words. -/
import Falcon512.H.Chain
import Falcon512.H.Reval
import MLDSA.KS.Host.Sponge
set_option autoImplicit false

namespace Falcon512.H
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.Host MLDSA.KS.Q MLDSA.KS.Helper

/-- Lanes 25 to 56: memory [288, 544) in blocks of 8 bytes; lanes 57 to 60: the label L. -/
def gOf (L : Nat) (mem : Nat → Nat) : Nat → Nat :=
  fun s => if s < 57 then wordAt mem (288 + 8 * (s - 25)) / 2 ^ 192 else L / 2 ^ (64 * (60 - s)) % 2 ^ 64

/-- The check before the rounds. -/
def r0Check (σ : Nat → Option (Nat × Bool)) (L : Nat) (s : SState) : Bool :=
  match s.stack with
  | w0 :: w1 :: w2 :: w3 :: w4 :: w5 :: w6 :: lbl :: cs =>
    revalWs σ [w0, w1, w2, w3, w4, w5, w6] (stateK atomF 0 (rotK 0) ordIn) && lbl.val? == some L &&
      wordsLe cs (cvals.reverse.map constW) && leS 8192 s.mem memLo
  | _ => false

/-- The state after the rounds, with the label as a constant. -/
def finStateL (L : Nat) : SState :=
  ⟨stateK atomF 0 (rotK 24) [0, 4, 1, 2, 3, 5, 6] ++ constW L :: cvals.reverse.map constW, memS⟩

/-! Blocks of 64 bits. -/

theorem chunk_bit (A : Nat → Nat) (q L j : Nat) (hq : q % 64 = 0) (hL : L < 64) (hj : j < 64) :
    evalF (posV (ρA A) (q + j)) (.lin (2 ^ (64 * L + 63)) false) = (A L).testBit (63 - j) := by
  rw [atomAt_eval _ _ _ (by unfold NB; omega)]
  unfold atomAt ρA
  have h1 : (64 * L + 63) / 64 = L := by omega
  have h2 : (64 * L + 63) % 64 = 63 := by omega
  have h3 : (q + j) % 64 = j := by omega
  rw [h1, h2, h3, show (63 + (64 - j)) % 64 = 63 - j by omega, show (64 * L + (63 - j)) / 64 = L by omega,
    show (64 * L + (63 - j)) % 64 = 63 - j by omega]

theorem chunks_iff (A : Nat → Nat) (bit : Nat → Bool) :
    ∀ (k L0 q : Nat), q % 64 = 0 → L0 + k ≤ 64 →
      (SegsOK (ρA A) bit q ((List.range k).map fun i => chunkS (L0 + i)) ↔
        ∀ i j, i < k → j < 64 → bit (q + 64 * i + j) = (A (L0 + i)).testBit (63 - j))
  | 0, L0, q, _, _ => by simp [SegsOK]
  | k + 1, L0, q, hq, hk => by
    rw [List.range_succ_eq_map, List.map_cons, List.map_map]
    have e : ((fun i => chunkS (L0 + i)) ∘ Nat.succ) = fun i => chunkS ((L0 + 1) + i) := by
      funext i; simp only [Function.comp]; congr 1; omega
    rw [e]
    have ih := chunks_iff A bit k (L0 + 1) (q + 64) (by omega) (by omega)
    simp only [chunkS, SegsOK, cellOK] at ih ⊢
    rw [ih]
    constructor
    · rintro ⟨h1, h2⟩ i j hi hj
      cases i with
      | zero =>
        have := h1 j hj
        rw [chunk_bit A q (L0 + 0) j hq (by omega) hj] at this
        rw [Nat.mul_zero, Nat.add_zero, Nat.add_zero]; exact this.symm
      | succ i =>
        have := h2 i j (by omega) hj
        rw [show q + 64 + 64 * i + j = q + 64 * (i + 1) + j by omega, show L0 + 1 + i = L0 + (i + 1) by omega] at this
        exact this
    · intro h
      refine ⟨fun j hj => ?_, fun i j hi hj => ?_⟩
      · rw [chunk_bit A q (L0 + 0) j hq (by omega) hj]
        have := h 0 j (by omega) hj
        rw [Nat.mul_zero, Nat.add_zero, Nat.add_zero] at this; exact this.symm
      · have := h (i + 1) j (by omega) hj
        rw [show q + 64 * (i + 1) + j = q + 64 + 64 * i + j by omega, show L0 + (i + 1) = L0 + 1 + i by omega] at this
        exact this

theorem wlen_chunks (k L0 : Nat) : wlen ((List.range k).map fun i => chunkS (L0 + i)) = 64 * k := by
  induction k with
  | zero => rfl
  | succ k ih => rw [List.range_succ, List.map_append, wlen_append, ih]; simp [chunkS, wlen]; omega

theorem label_bits (L i j : Nat) (hi : i < 4) (hj : j < 64) :
    wbit L (64 * i + j) = (L / 2 ^ (64 * (3 - i)) % 2 ^ 64).testBit (63 - j) := by
  unfold wbit
  rw [Nat.testBit_mod_two_pow, Nat.testBit_div_two_pow]
  simp only [show 63 - j < 64 by omega, decide_true, Bool.true_and]
  congr 1; omega

theorem label_ok (A : Nat → Nat) (L : Nat) (hL : L < 2 ^ 256) (hA : ∀ i, i < 4 → A (57 + i) = L / 2 ^ (64 * (3 - i)) % 2 ^ 64) :
    WordOK (ρA A) L labelW := by
  refine ⟨hL, wlen_chunks 4 57, (chunks_iff A (wbit L) 4 57 0 rfl (by decide)).2 fun i j hi hj => ?_⟩
  rw [Nat.zero_add, hA i hi, label_bits L i j hi hj]

theorem label_val (A : Nat → Nat) (L x : Nat) (hL : L < 2 ^ 256)
    (hA : ∀ i, i < 4 → A (57 + i) = L / 2 ^ (64 * (3 - i)) % 2 ^ 64) (hx : WordOK (ρA A) x labelW) : x = L := by
  have hb := (chunks_iff A (wbit x) 4 57 0 rfl (by decide)).1 hx.2.2
  apply Nat.eq_of_testBit_eq
  intro p
  by_cases hp : p < 256
  · have := hb ((255 - p) / 64) ((255 - p) % 64) (by omega) (by omega)
    rw [Nat.zero_add, hA _ (by omega), ← label_bits L _ _ (by omega) (by omega)] at this
    unfold wbit at this
    rw [show 255 - (64 * ((255 - p) / 64) + (255 - p) % 64) = p by omega] at this
    exact this
  · rw [testBit_hi x 256 p hx.1 (by omega), testBit_hi L 256 p hL (by omega)]

theorem frame_bits (mem : Nat → Nat) (hm : ∀ a, mem a < 256) (c j : Nat) (hj : j < 64) :
    bitM mem (2304 + 64 * c + j) = (wordAt mem (288 + 8 * c) / 2 ^ 192).testBit (63 - j) := by
  rw [Nat.testBit_div_two_pow, show 63 - j + 192 = 255 - j by omega,
    show 2304 + 64 * c + j = 8 * (288 + 8 * c) + j by omega, ← wbit_wordAt mem hm _ j (by omega)]
  rfl

theorem frame_ok (A : Nat → Nat) (mem : Nat → Nat) (hm : ∀ a, mem a < 256)
    (hA : ∀ c, c < 32 → A (25 + c) = wordAt mem (288 + 8 * c) / 2 ^ 192) : SegsOK (ρA A) (bitM mem) 2304 frameS :=
  (chunks_iff A (bitM mem) 32 25 2304 rfl (by decide)).2 fun i j hi hj => by
    rw [hA i hi]; exact frame_bits mem hm i j hj

/-- After the rounds, memory [288, 544) is as before. -/
theorem frame_same (A : Nat → Nat) (mem mem' : Nat → Nat) (hm : ∀ a, mem a < 256)
    (hA : ∀ c, c < 32 → A (25 + c) = wordAt mem (288 + 8 * c) / 2 ^ 192) (h : MemOK (ρA A) mem' memS) :
    ∀ a, 288 ≤ a → a < 544 → mem' a = mem a := by
  have h2 := (segsOK_append _ _ _ _ 0).1 h.2
  have hb := (chunks_iff A (bitM mem') 32 25 2304 rfl (by decide)).1 (by have := h2.2; exact this)
  intro a ha1 ha2
  apply Nat.eq_of_testBit_eq
  intro b
  by_cases hb8 : b < 8
  · have := hb ((a - 288) / 8) ((8 * a + 7 - b) - 2304 - 64 * ((a - 288) / 8)) (by omega) (by omega)
    rw [hA _ (by omega), ← frame_bits mem hm _ _ (by omega)] at this
    rw [show 2304 + 64 * ((a - 288) / 8) + (8 * a + 7 - b - 2304 - 64 * ((a - 288) / 8)) = 8 * a + (7 - b) by omega] at this
    unfold bitM at this
    rw [show (8 * a + (7 - b)) / 8 = a by omega, show 7 - (8 * a + (7 - b)) % 8 = b by omega] at this
    exact this
  · rw [testBit_hi _ 8 _ (h.1 a) (by omega), testBit_hi _ 8 _ (hm a) (by omega)]

theorem wordsOK_append (ρ : Nat → Bool) : ∀ (xs ys : List Nat) (ws vs : List Word), WordsOK ρ xs ws → WordsOK ρ ys vs →
    WordsOK ρ (xs ++ ys) (ws ++ vs)
  | [], _, [], _, _, h => h
  | x :: xs, ys, w :: ws, vs, ⟨h1, h2⟩, h => ⟨h1, wordsOK_append ρ xs ys ws vs h2 h⟩
  | [], _, _ :: _, _, h, _ | _ :: _, _, [], _, h, _ => by simp [WordsOK] at h

theorem memLo_free : memLo.all (fun s => cst3 s.2) = true := by decide

theorem gOf_label (L : Nat) (mem : Nat → Nat) (A : Array UInt64) (i : Nat) (hi : i < 4) :
    extL A (gOf L mem) (57 + i) = L / 2 ^ (64 * (3 - i)) % 2 ^ 64 := by
  rw [extL_hi _ _ _ (by omega)]
  unfold gOf
  rw [if_neg (by omega), show 60 - (57 + i) = 3 - i by omega]

theorem gOf_frame (L : Nat) (mem : Nat → Nat) (A : Array UInt64) (c : Nat) (hc : c < 32) :
    extL A (gOf L mem) (25 + c) = wordAt mem (288 + 8 * c) / 2 ^ 192 := by
  rw [extL_hi _ _ _ (by omega)]
  unfold gOf
  rw [if_pos (by omega), show 25 + c - 25 = c by omega]

/-- **Before the rounds.** -/
theorem r0_entry (ρ : Nat → Bool) (σ : Nat → Option (Nat × Bool)) (S : Nat → Nat) (hS : ∀ i, i < 25 → S i < 2 ^ 64)
    (hσ : ∀ α p, σ α = some p → α < 1600 ∧ ρA S α = (par ρ p.1 ^^ p.2)) (L : Nat) (hL : L < 2 ^ 256)
    (st : List Nat) (mem : Nat → Nat) (s : SState) (hs : StOK ρ st mem s) (h : r0Check σ L s = true) :
    StOK (ρA (extL (a0Of S) (gOf L mem))) st mem (inStateS 0) := by
  obtain ⟨S', M⟩ := s
  obtain ⟨hst, hmem⟩ := hs
  simp only at hst hmem
  unfold r0Check at h
  simp only at h
  split at h
  · next _ w0 w1 w2 w3 w4 w5 w6 lbl cs =>
    simp only [Bool.and_eq_true, beq_iff_eq] at h
    obtain ⟨⟨⟨h1, h2⟩, h3⟩, h4⟩ := h
    obtain ⟨x0, s0, rfl, k0, g0⟩ := wordsOK_cons ρ st _ _ hst
    obtain ⟨x1, s1, rfl, k1, g1⟩ := wordsOK_cons ρ s0 _ _ g0
    obtain ⟨x2, s2, rfl, k2, g2⟩ := wordsOK_cons ρ s1 _ _ g1
    obtain ⟨x3, s3, rfl, k3, g3⟩ := wordsOK_cons ρ s2 _ _ g2
    obtain ⟨x4, s4, rfl, k4, g4⟩ := wordsOK_cons ρ s3 _ _ g3
    obtain ⟨x5, s5, rfl, k5, g5⟩ := wordsOK_cons ρ s4 _ _ g4
    obtain ⟨x6, s6, rfl, k6, g6⟩ := wordsOK_cons ρ s5 _ _ g5
    obtain ⟨xl, xs, rfl, kl, gl⟩ := wordsOK_cons ρ s6 _ _ g6
    have hσ' : ∀ α p, σ α = some p → ρA (extL (a0Of S) (gOf L mem)) α = (par ρ p.1 ^^ p.2) := by
      intro α p hp
      obtain ⟨hα, e⟩ := hσ α p hp
      rw [← e]
      unfold ρA
      rw [extL_lo _ _ _ (by omega)]
      exact congrArg (fun v => Nat.testBit v (α % 64)) (lanes_a0 S hS _ (by omega))
    have w7 := revalWs_ok ρ _ σ hσ' [x0, x1, x2, x3, x4, x5, x6] [w0, w1, w2, w3, w4, w5, w6] _
      ⟨k0, k1, k2, k3, k4, k5, k6, trivial⟩ h1
    have hxl : xl = L := val_eq ρ xl L lbl kl h2
    subst hxl
    have wl : WordOK (ρA (extL (a0Of S) (gOf xl mem))) xl labelW := label_ok _ xl hL (fun i hi => gOf_label xl mem _ i hi)
    have wc := words_free ρ (ρA (extL (a0Of S) (gOf xl mem))) xs _ (by decide) (wordsLe_ok ρ xs cs _ gl h3)
    refine ⟨wordsOK_append _ [x0, x1, x2, x3, x4, x5, x6] (xl :: xs) _ lowStackS w7 ⟨wl, wc⟩, hmem.1, ?_⟩
    refine (segsOK_append _ _ memLo frameS 0).2 ⟨segs_free ρ _ _ memLo 0 memLo_free (leS_ok ρ _ 8192 M memLo 0 h4 hmem.2), ?_⟩
    exact frame_ok _ mem hmem.1 (fun c hc => gOf_frame xl mem _ c hc)
  · cases h

/-- Bit b of byte j of I is atom 8 j + b. -/
def ρI (I : List Nat) (α : Nat) : Bool := (I.getD (α / 8) 0).testBit (α % 8)

/-- Byte a + k of the calldata (n bytes), at byte k of a word. -/
def cdRun (n a k : Nat) : Seg :=
  if a + k < n then (8, some (.lin (2 ^ (64 * ((a + k) / 8) + (8 * ((a + k) % 8) + 8 * k + 7) % 64)) false)) else (8, c0)

def cdWordN (n a : Nat) : Word := mergeS ((List.range 32).map (cdRun n a))

def cdCtx (n : Nat) : SCtx := ⟨fun a => some (cdWordN n a), some n⟩

/-- The padding bits: the suffix 0x1f at byte n, the bit 0x80 at byte 135. -/
def padB (n j b : Nat) : Bool := (decide (j = n) && (0x1f : Nat).testBit b) ^^ (decide (j = 135) && decide (b = 7))

/-- The lanes of the padded block of an input of n < 136 bytes. -/
def σF (n : Nat) (α : Nat) : Option (Nat × Bool) :=
  if α < 1600 then (if α / 8 < n then some (2 ^ α, false) else some (0, padB n (α / 8) (α % 8))) else none

/-- Fresh memory: 1024 zero bytes. -/
def memZ : List Seg := [(8192, c0)]

/-! Runs of 8 cells. -/

theorem cellAt_eight : ∀ (L : List Seg) (p : Nat), (∀ s ∈ L, s.1 = 8) → p < 8 * L.length →
    cellAt L p = (L.getD (p / 8) (0, none)).2
  | [], p, _, h => by simp at h
  | (n, c) :: L, p, hL, h => by
    have hn : n = 8 := hL (n, c) (by simp)
    subst hn
    simp only [cellAt]
    split
    · rw [show p / 8 = 0 by omega]; rfl
    · rw [cellAt_eight L (p - 8) (fun s hs => hL s (by simp [hs])) (by simp at h; omega)]
      rw [show p / 8 = (p - 8) / 8 + 1 by omega]; rfl

theorem wlen_eight : ∀ (L : List Seg), (∀ s ∈ L, s.1 = 8) → wlen L = 8 * L.length
  | [], _ => rfl
  | (n, c) :: L, hL => by
    have hn : n = 8 := hL (n, c) (by simp)
    rw [wlen_cons, wlen_eight L (fun s hs => hL s (by simp [hs])), hn]; simp; omega

theorem testBit_byteL (x e : Nat) : x.testBit e = (byteL x (e / 8)).testBit (e % 8) := by
  unfold byteL
  rw [show (256 : Nat) = 2 ^ 8 from rfl, ← Nat.pow_mul, Nat.testBit_mod_two_pow, Nat.testBit_div_two_pow]
  simp only [show e % 8 < 8 from Nat.mod_lt _ (by decide), decide_true, Bool.true_and]
  congr 1; omega

theorem wbit_cdw (cd : Nat → UInt8) (a p : Nat) (hp : p < 256) :
    wbit (cdword cd a) p = (cd (a + p / 8)).toNat.testBit (7 - p % 8) := by
  unfold cdword
  rw [wbit_wordAt _ (fun x => UInt8.toNat_lt _) a p hp]
  unfold bitM
  rw [show (8 * a + p) / 8 = a + p / 8 by omega, show (8 * a + p) % 8 = p % 8 by omega]

theorem getD_byte (I : List Nat) (hI : ∀ v ∈ I, v < 256) (j : Nat) : I.getD j 0 < 256 := by
  rw [List.getD_eq_getElem?_getD]
  cases h : I[j]? with
  | none => simp
  | some v => simpa using hI v (List.mem_of_getElem? h)

theorem cdOfL_byte (I : List Nat) (hI : ∀ v ∈ I, v < 256) (j : Nat) : (cdOfL I j).toNat = I.getD j 0 := by
  unfold cdOfL
  rw [UInt8.toNat_ofNat', Nat.mod_eq_of_lt (getD_byte I hI j)]

/-- The calldata of an input of fewer than 136 bytes, as words of `cdCtx`. -/
theorem cdCtx_ok (I : List Nat) (hI : ∀ v ∈ I, v < 256) (hn : I.length < 136) (E : Env3)
    (hcd : E.toEnv.cd = cdOfL I) (hsz : E.cdsize = I.length) : CtxOK (ρI I) E (cdCtx I.length) := by
  refine ⟨fun n h => by simp only [cdCtx, Option.some.injEq] at h; omega, fun a w h => ?_⟩
  simp only [cdCtx, Option.some.injEq] at h
  subst h
  have hL : ∀ s ∈ (List.range 32).map (cdRun I.length a), s.1 = 8 := by
    intro s hs
    obtain ⟨k, _, rfl⟩ := List.mem_map.1 hs
    unfold cdRun; split <;> rfl
  have hw : wlen ((List.range 32).map (cdRun I.length a)) = 256 := by rw [wlen_eight _ hL]; simp
  have hs : SegsOK (ρI I) (wbit (cdword E.toEnv.cd a)) 0 ((List.range 32).map (cdRun I.length a)) := by
    rw [segsOK_iff]
    intro p hp
    rw [hw] at hp
    rw [Nat.zero_add, cellAt_eight _ p hL (by simp; omega), List.getD_eq_getElem?_getD, List.getElem?_map,
      List.getElem?_range (by omega)]
    simp only [Option.map_some, Option.getD_some]
    rw [wbit_cdw _ _ _ hp, hcd, cdOfL_byte I hI]
    unfold cdRun
    split
    · next hlt =>
      simp only [cellOK]
      rw [atomAt_eval _ _ _ (by unfold NB; omega)]
      have e : atomAt p (64 * ((a + p / 8) / 8) + (8 * ((a + p / 8) % 8) + 8 * (p / 8) + 7) % 64) =
          8 * (a + p / 8) + (7 - p % 8) := by unfold atomAt; omega
      rw [e]
      unfold ρI
      rw [show (8 * (a + p / 8) + (7 - p % 8)) / 8 = a + p / 8 by omega,
        show (8 * (a + p / 8) + (7 - p % 8)) % 8 = 7 - p % 8 by omega]
    · next hge =>
      rw [cellOK_c0, List.getD_eq_getElem?_getD, List.getElem?_eq_none (by omega)]
      simp
  obtain ⟨m1, m2⟩ := mergeS_ok _ _ _ 0 hs
  exact ⟨Row.cdword_lt _ _, by unfold cdWordN; rw [m2, hw], m1⟩

theorem bits_1f_80 (b : Nat) (hb : b < 8) : (0x80 : Nat).testBit b = decide (b = 7) := by
  revert b; decide

/-- The lanes of the padded block in the atoms of the input, for n < 136. -/
theorem σF_ok (I : List Nat) (hI : ∀ v ∈ I, v < 256) (hn : I.length < 136) :
    ∀ α p, σF I.length α = some p → α < 1600 ∧ ρA (xorBlock (fun _ => 0) (padBlock I)) α = (par (ρI I) p.1 ^^ p.2) := by
  intro α p h
  unfold σF at h
  split at h
  · next hα =>
    refine ⟨hα, ?_⟩
    have hpad : ∀ x, (padBlock I).getD x 0 < 256 := fun x => getD_byte _ (padBlock_lt I hI) x
    -- the bit of the lanes
    have key : ρA (xorBlock (fun _ => 0) (padBlock I)) α =
        if α / 8 < 136 then ((padBlock I).getD (α / 8) 0).testBit (α % 8) else false := by
      unfold ρA xorBlock
      split
      · next h17 =>
        rw [if_pos (by omega), Nat.zero_xor]
        unfold laneOf
        rw [testBit_byteL, byteL_le64 _ hpad _ _ (by omega), show 8 * (α / 64) + α % 64 / 8 = α / 8 by omega,
          show α % 64 % 8 = α % 8 by omega]
      · next h17 => rw [if_neg (by omega)]; simp
    rw [key]
    split at h
    · next hj =>
      cases h
      simp only [Bool.xor_false]
      rw [par_pow _ _ (by unfold NB; omega), if_pos (by omega)]
      unfold padBlock
      rw [getD_range_map 136 _ _ (by omega), if_pos hj, if_neg (by omega), Nat.xor_zero]
      rfl
    · next hj =>
      cases h
      simp only [par_zero, Bool.false_xor]
      unfold padB
      split
      · next h136 =>
        unfold padBlock
        rw [getD_range_map 136 _ _ h136, if_neg hj, Nat.testBit_xor]
        have hb : α % 8 < 8 := Nat.mod_lt _ (by decide)
        generalize α / 8 = j at *
        generalize α % 8 = c at *
        by_cases e1 : j = I.length
        · subst e1
          by_cases e2 : I.length = 135
          · rw [if_pos rfl, if_pos e2, bits_1f_80 _ hb]; simp [e2]
          · rw [if_pos rfl, if_neg e2]; simp [e2]
        · rw [if_neg e1]
          by_cases e2 : j = 135
          · subst e2
            have e3 : ¬ (135 = I.length) := e1
            rw [if_pos rfl, bits_1f_80 _ hb]; simp [e3]
          · rw [if_neg e2]; simp [e1, e2]
      · next h136 =>
        have e1 : ¬ α / 8 = I.length := by omega
        have e2 : ¬ α / 8 = 135 := by omega
        simp [e1, e2]
  · cases h

theorem memZ_ok (ρ : Nat → Bool) : MemOK ρ (fun _ => 0) memZ := by
  refine ⟨fun _ => by simp, fun j _ => ?_, trivial⟩
  rw [cellOK_c0]; simp [bitM]

def C1S : SCtx := ⟨fun _ => none, none⟩

theorem wordsOK_replace (ρ : Nat → Bool) (v v' : Word) (hv : ∀ x, WordOK ρ x v → WordOK ρ x v') :
    ∀ (xs : List Nat) (ws vs : List Word), WordsOK ρ xs (ws ++ v :: vs) → WordsOK ρ xs (ws ++ v' :: vs)
  | x :: xs, [], vs, ⟨h1, h2⟩ => ⟨hv x h1, h2⟩
  | x :: xs, w :: ws, vs, ⟨h1, h2⟩ => ⟨h1, wordsOK_replace ρ v v' hv xs ws vs h2⟩
  | [], [], _, h | [], _ :: _, _, h => by simp [WordsOK] at h

theorem C1S_ok (ρ : Nat → Bool) (E : Env3) : CtxOK ρ E C1S := by
  refine ⟨fun n h => ?_, fun a w h => ?_⟩ <;> simp [C1S] at h

end Falcon512.H
