/- SPDX-License-Identifier: MIT
   The helpers of Falcon on 16 + L || hint || input, for an input shorter than 128 bytes.

   The input fills one block. The four states are the padded input and the three states of the hint; L permutations of the
   four give 4 L blocks of the output of SHAKE256, and the word `differ` is 0 if and only if the hint is right. -/
import Falcon4x.HWalk
import Falcon4x.Xof
import H4.H65
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim MLDSA.KS.Host

/-- One helper: its code, the places of its pieces and the checks of the kernel. -/
structure HOk (E : Env3) (I : Img) (B : List Blk) (J K : List Nat) (P : HP) (again again1 re1 sqc re2 : Nat) : Prop where
  has : Has E B J
  img : I.Ok (fun _ => 0) E
  nf : I.nf = 5
  w : HWalks I P again again1 re1 sqc re2
  e1 : E.toEnv.code re1 = 0xf3
  e2 : E.toEnv.code re2 = 0xf3
  jd1 : E.toEnv.code P.emit = 0x5b
  jd2 : E.toEnv.code P.state3 = 0x5b
  r1e : P.r1 + 1 = P.emit
  kK : segOK B J (sgK P K) = true
  kb : (⟨P.buf, 21, 0x5b, bufOps 601 416 ++ [.other 83]⟩ : Blk) ∈ B
  kA : segOK B J (sgA P K) = true
  kE2 : ((List.range 2).all fun j => segK B J (knP 2 j) (sgE0 P K 2 j) && segK B J (knP 2 j) (sgE1 P K 2 j)) = true
  kE4 : ((List.range 4).all fun j => segK B J (knP 4 j) (sgE0 P K 4 j) && segK B J (knP 4 j) (sgE1 P K 4 j)) = true
  kC : segOK B J (sgC P K) = true
  kS : segOK B J (sgS P K) = true
  kQ0 : segOK B J (sgQ0 P) = true
  kQ1 : segCl B J clA (sgQ1 P) = true
  p1 : PermCall E 1248 416 P.pe P.r1
  p2 : PermCall E 1248 416 P.pe P.r2

theorem pw_add (a b : Nat) (S : H4.State) : pw (a + b) S = pw a (pw b S) := by
  induction a with
  | zero => rw [Nat.zero_add]; rfl
  | succ a ih => rw [Nat.succ_add]; show keccakF _ = keccakF _; rw [ih]

theorem pw_lt (n : Nat) (S : H4.State) (hS : ∀ i, S i < 2^64) (i : Nat) : pw n S i < 2^64 := by
  cases n with
  | zero => exact hS i
  | succ n => exact keccakF_lt _ i

theorem pw_congr (n : Nat) (S S' : H4.State) (h : SEq S S') : SEq (pw n S) (pw n S') := by
  induction n with
  | zero => exact h
  | succ n ih => intro i _; exact congrFun (fnOf_congr keccakL _ _ ih) i

/-- The state that enters: the padded input, then the three states of the hint. -/
def Fin4 (T H : List Nat) (k : Nat) : H4.State := if k = 0 then blkS (padBlock T) else hintLane H k

theorem Fin4_lt (T H : List Nat) (hT : ∀ v ∈ T, v < 256) (k i : Nat) : Fin4 T H k i < 2^64 := by
  unfold Fin4; split
  · exact blkS_lt _ (H4.padBlock_lt T hT) i
  · exact hintLane_lt _ _ _

/-- Bytes of the blocks written up to pass j. -/
def Blocks (m : Nat → Nat) (L j : Nat) (F : Nat → H4.State) : Prop :=
  ∀ t, t < j → ∀ s, s < 4 → ∀ y, y < 136 → m (ptr L t s + (135 - Nat.xor y 1)) = (squeeze (pw (t + 1) (F s)) 136).getD y 0

/-- The loop at `emit`, before the blocks of pass j are written. -/
structure Loop (m : Nat → Nat) (L j : Nat) (H : List Nat) (F : Nat → H4.State) : Prop where
  lt : ∀ x, m x < 256
  kn : KnAt m (knP L j)
  kept : KeptAt m LF H
  st : St4 m 1248 fun k => pw (j + 1) (F k)
  bl : Blocks m L j F

theorem st4_frame (m m' : Nat → Nat) (A : Nat) (F : Nat → H4.State) (h : St4 m A F) (hf : ∀ x, A ≤ x → x < A + 800 → m' x = m x) : St4 m' A F := by
  intro i hi k hk
  have e : wordAt m' (A + 32 * i) = wordAt m (A + 32 * i) := by
    rw [wordAt_eq, wordAt_eq]
    exact wordN_congr _ _ _ _ fun t ht => hf _ (by omega) (by omega)
  rw [e]; exact h i hi k hk

theorem sq_lt (S : H4.State) (n j : Nat) : (squeeze S n).getD j 0 < 256 := by
  by_cases h : j < n
  · rw [H4.squeeze_getD S n j h]; exact Nat.mod_lt _ (by decide)
  · rw [List.getD_eq_getElem?_getD, List.getElem?_eq_none (by rw [H4.squeeze_length]; omega)]; decide

theorem blW_bit (cd : Nat → UInt8) (m : Nat → Nat) (hm : ∀ x, m x < 256) (F : Nat → H4.State) (hF : St4 m 1248 F) (s off q : Nat) (hs : s < 4)
    (y : Nat) (hy : y < 136) (hq : off + 31 - q / 8 = 135 - Nat.xor y 1) (hq2 : Nat.xor (135 - (135 - Nat.xor y 1)) 1 = y) :
    xorS cd m (blW s off q) = ((squeeze (F s) 136).getD y 0).testBit (q % 8) := by
  unfold blW
  rw [hq, hq2, H4.squeeze_bit _ _ _ _ hy (by omega)]
  exact sA_bit cd m hm LF F hF (y / 8) s (8 * (y % 8) + q % 8) (by omega) hs (by omega)

set_option maxRecDepth 4000 in
theorem yx (y : Nat) (hy : y < 136) : Nat.xor (135 - (135 - Nat.xor y 1)) 1 = y ∧ Nat.xor y 1 < 136 := by
  have : ∀ y, y < 136 → Nat.xor (135 - (135 - Nat.xor y 1)) 1 = y ∧ Nat.xor y 1 < 136 := by decide +kernel
  exact this y hy

section
variable {E : Env3} {I : Img} {B : List Blk} {J K : List Nat} {P : HP} {again again1 re1 sqc re2 : Nat} (V : HOk E I B J K P again again1 re1 sqc re2)
include V

theorem HOk.kE (L j : Nat) (hL : L = 2 ∨ L = 4) (hj : j < L) : segK B J (knP L j) (sgE0 P K L j) = true ∧ segK B J (knP L j) (sgE1 P K L j) = true := by
  rcases hL with rfl | rfl
  · have := List.all_eq_true.mp V.kE2 j (List.mem_range.mpr hj)
    rwa [Bool.and_eq_true] at this
  · have := List.all_eq_true.mp V.kE4 j (List.mem_range.mpr hj)
    rwa [Bool.and_eq_true] at this

/-- The four blocks of a pass. -/
theorem emit_run (L j : Nat) (hL : L = 2 ∨ L = 4) (hj : j < L) (H : List Nat) (F : Nat → H4.State) (m : Nat → Nat) (X : Loop m L j H F)
    (S : List Nat) (rds : Nat) (buf : List Nat) :
    ∃ m', Run E ⟨P.emit, K ++ S, m, rds⟩ buf ⟨P.emit2, K ++ S, m', rds⟩ buf ∧ (∀ x, m' x < 256) ∧ KnAt m' (knP L j) ∧ KeptAt m' LF H ∧
      St4 m' 1248 (fun k => pw (j + 1) (F k)) ∧ Blocks m' L (j + 1) F := by
  obtain ⟨m1, R1, l1, k1, g1, _, f1⟩ := segK_sound E B J V.has _ _ (V.kE L j hL hj).1 (by intro p hp; cases hp) m X.lt X.kn S rds buf
  have fr1 : ∀ x, (x < 256 ∨ 416 ≤ x) → (∀ s, s < 4 → x < ptr L j s ∨ ptr L j s + 32 ≤ x) → m1 x = m x := by
    intro x h1 h2
    apply f1
    intro r hr
    rcases List.mem_cons.mp hr with rfl | hr
    · exact h1
    · obtain ⟨s, hs, rfl⟩ := List.mem_map.mp hr
      exact h2 s (List.mem_range.mp hs)
  have pg : ∀ s, s < 4 → 2048 ≤ ptr L j s := by
    intro s hs; unfold ptr; rcases hL with rfl | rfl <;> omega
  have S1 : St4 m1 1248 fun k => pw (j + 1) (F k) := st4_frame m m1 _ _ X.st fun x a b => fr1 x (by omega) fun s hs => by have := pg s hs; omega
  obtain ⟨m2, R2, l2, k2, g2, _, f2⟩ := segK_sound E B J V.has _ _ (V.kE L j hL hj).2 (by intro p hp; cases hp) m1 l1 k1 S rds buf
  have fr2 : ∀ x, (x < 256 ∨ 416 ≤ x) → (∀ s, s < 4 → x < ptr L j s + 8 ∨ ptr L j s + 136 ≤ x) → m2 x = m1 x := by
    intro x h1 h2
    apply f2
    intro r hr
    rcases List.mem_cons.mp hr with rfl | hr
    · exact h1
    · obtain ⟨s, hs, rfl⟩ := List.mem_map.mp hr
      exact h2 s (List.mem_range.mp hs)
  refine ⟨m2, run_trans (run_jumpdest E P.emit _ rfl _ m rds buf V.jd1) (run_trans R1 R2), l2, k2, ?_, ?_, ?_⟩
  · refine kept_frame m1 m2 LF H (kept_frame m m1 LF H X.kept ?_) ?_
    · intro x a b; have b : x < 256 := by simpa [LF] using b
      exact fr1 x (Or.inl b) fun s hs => by have := pg s hs; omega
    · intro x a b; have b : x < 256 := by simpa [LF] using b
      exact fr2 x (Or.inl b) fun s hs => by have := pg s hs; omega
  · exact st4_frame m1 m2 _ _ S1 fun x a b => fr2 x (by omega) fun s hs => by have := pg s hs; omega
  · intro t ht s hs y hy
    obtain ⟨y1, y2⟩ := yx y hy
    by_cases e : t = j
    · subst e
      by_cases h8 : 135 - Nat.xor y 1 < 8
      · -- lane 16, from the first store
        rw [fr2 _ (by have := pg s hs; omega) (by
          intro s' hs'
          have : s' = s ∨ s' < s ∨ s < s' := by omega
          unfold ptr
          rcases hL with rfl | rfl <;> omega)]
        have g := g1 ⟨ptr L t s, blW0 s⟩ (List.mem_map.mpr ⟨s, List.mem_range.mpr hs, rfl⟩)
        refine byte_ext m1 l1 _ _ _ (by omega) (sq_lt _ _ _) fun q hq => ?_
        refine (g _ (by omega)).trans ?_
        have hw : blW0 s (8 * (31 - (135 - Nat.xor y 1)) + q) = blW s 0 (8 * (31 - (135 - Nat.xor y 1)) + q) := by
          have a1 : 192 ≤ 8 * (31 - (135 - Nat.xor y 1)) + q := by omega
          have a2 : 8 * (31 - (135 - Nat.xor y 1)) + q < 256 := by omega
          generalize 8 * (31 - (135 - Nat.xor y 1)) + q = u at a1 a2
          show (if u + 64 * Nat.xor s 2 < 192 then [] else blW (Nat.xor ((u + 64 * Nat.xor s 2 - 192) / 64) 2) 0 (192 + u % 64)) = _
          rw [if_neg (by omega), show (u + 64 * Nat.xor s 2 - 192) / 64 = Nat.xor s 2 by omega, show 192 + u % 64 = u by omega]
          have : ∀ s, s < 4 → Nat.xor (Nat.xor s 2) 2 = s := by decide
          rw [this s hs]
        show xorS _ _ (blW0 s _) = _
        rw [hw, blW_bit E.toEnv.cd m X.lt _ X.st s 0 _ hs y hy (by omega) y1]
        congr 1; omega
      · have hn : ∃ n, n < 16 ∧ n / 4 = s ∧ 104 - 32 * (n % 4) ≤ 135 - Nat.xor y 1 ∧ 135 - Nat.xor y 1 < 104 - 32 * (n % 4) + 32 :=
          ⟨4 * s + (3 - (135 - Nat.xor y 1 - 8) / 32), by omega, by omega, by omega, by omega⟩
        obtain ⟨n, n1, n2, n3, n4⟩ := hn
        have g := g2 ⟨ptr L t (n / 4) + (104 - 32 * (n % 4)), blW (n / 4) (104 - 32 * (n % 4))⟩ (List.mem_map.mpr ⟨n, List.mem_range.mpr n1, rfl⟩)
        rw [n2] at g
        generalize 104 - 32 * (n % 4) = o at *
        rw [show ptr L t s + (135 - Nat.xor y 1) = ptr L t s + o + (135 - Nat.xor y 1 - o) by omega]
        refine byte_ext m2 l2 _ _ _ (by omega) (sq_lt _ _ _) fun q hq => ?_
        refine (g _ (by omega)).trans ?_
        show xorS _ _ (blW s o _) = _
        rw [blW_bit E.toEnv.cd m1 l1 _ S1 s o _ hs y hy (by omega) y1]
        congr 1; omega
    · have ht : t < j := by omega
      rw [← X.bl t ht s hs y hy]
      have pt : 2048 ≤ ptr L t s := by unfold ptr; rcases hL with rfl | rfl <;> omega
      rw [fr2 _ (by omega) (by
          intro s' hs'
          have : s' = s ∨ s' < s ∨ s < s' := by omega
          unfold ptr
          rcases hL with rfl | rfl <;> omega), fr1 _ (by omega) (by
          intro s' hs'
          have : s' = s ∨ s' < s ∨ s < s' := by omega
          unfold ptr
          rcases hL with rfl | rfl <;> omega)]

/-- From `emit` to `cmp`: the passes that are left. -/
theorem loop_run (L : Nat) (hL : L = 2 ∨ L = 4) (H : List Nat) (F : Nat → H4.State) (S : List Nat) (rds : Nat) (buf : List Nat) :
    ∀ n j, j + n + 1 = L → ∀ m, Loop m L j H F →
    ∃ m', Run E ⟨P.emit, K ++ S, m, rds⟩ buf ⟨P.cmp, K ++ S, m', rds⟩ buf ∧ (∀ x, m' x < 256) ∧ KeptAt m' LF H ∧
      St4 m' 1248 (fun k => pw L (F k)) ∧ Blocks m' L L F := by
  have pg : ∀ t s, t < L → s < 4 → 2048 ≤ ptr L t s := by
    intro t s ht hs; unfold ptr; rcases hL with rfl | rfl <;> omega
  have blf : ∀ (m m' : Nat → Nat) (n : Nat), n ≤ L → (∀ x, 2048 ≤ x → m' x = m x) → Blocks m L n F → Blocks m' L n F := by
    intro m m' n hn h X t ht s hs y hy
    rw [h _ (by have := pg t s (by omega) hs; omega)]
    exact X t ht s hs y hy
  intro n
  induction n with
  | zero =>
    intro j hj m X
    have hj : j + 1 = L := by omega
    obtain ⟨m1, R1, l1, k1, p1, s1, b1⟩ := emit_run V L j hL (by omega) H F m X S rds buf
    obtain ⟨m2, R2, l2, o2⟩ := dec_last V.w V.img V.nf L j hj m1 l1 k1 (K ++ S) rds buf
    refine ⟨m2, run_trans R1 R2, l2, kept_frame m1 m2 LF H p1 (fun x _ b => o2 x (Or.inl (by simpa [LF] using b))), ?_, ?_⟩
    · rw [← hj]; exact st4_frame m1 m2 _ _ s1 fun x a _ => o2 x (by omega)
    · rw [hj] at b1; exact blf m1 m2 L (Nat.le_refl _) (fun x h => o2 x (by omega)) b1
  | succ n ih =>
    intro j hj m X
    obtain ⟨m1, R1, l1, k1, p1, s1, b1⟩ := emit_run V L j hL (by omega) H F m X S rds buf
    obtain ⟨m2, R2, ⟨l2, o2⟩, k2⟩ := dec_more V.w V.img V.nf L j hL (by omega) m1 l1 k1 (K ++ S) rds buf
    obtain ⟨m3, R3, l3, s3, o3⟩ := V.p2 (K ++ S) m2 rds buf _ l2 (st4_frame m1 m2 _ _ s1 fun x a _ => o2 x (by omega))
    have R4 := back_run V.w V.img V.nf m3 (K ++ S) rds buf
    obtain ⟨m', R', r⟩ := ih (j + 1) (by omega) m3
      { lt := l3
        kn := fun p hp => by
          rw [← k2 p hp]
          have : 256 ≤ p.1 ∧ p.1 + 32 ≤ 416 := by
            simp only [knP, List.mem_cons, List.not_mem_nil, or_false] at hp
            rcases hp with rfl | rfl | rfl | rfl | rfl <;> exact ⟨by simp only []; decide, by simp only []; decide⟩
          rw [wordAt_eq, wordAt_eq]
          exact wordN_congr _ _ _ _ fun t ht => o3 _ (by omega) (by omega)
        kept := kept_frame m2 m3 LF H (kept_frame m1 m2 LF H p1 fun x _ b => o2 x (Or.inl (by simpa [LF] using b)))
          fun x _ b => by have b : x < 256 := by simpa [LF] using b
                          exact o3 x (by omega) (by omega)
        st := s3
        bl := blf m2 m3 _ (by omega) (fun x h => o3 x (by omega) (by omega)) (blf m1 m2 _ (by omega) (fun x h => o2 x (by omega)) b1) }
    exact ⟨m', run_trans R1 (run_trans R2 (run_trans R3 (run_trans R4 R'))), r⟩

/-- What the helper leaves in memory: `differ` at 1216, then the bytes that are returned. -/
structure Left (m : Nat → Nat) (L : Nat) (T H : List Nat) : Prop where
  lt : ∀ x, m x < 256
  differ : wordAt m 1216 = 0 ↔ H = hintF L T
  st : St4 m 1248 fun k => pw L (Fin4 T H k)
  bl : Blocks m L L (Fin4 T H)

omit V in
theorem hint_chain (L : Nat) (T H : List Nat) (hH : H.length = 600) (hHb : ∀ v ∈ H, v < 256) (hTb : ∀ v ∈ T, v < 256) :
    (∀ k, k < 3 → SEq (hintLane H (k + 1)) (pw L (Fin4 T H k))) ↔ H = hintF L T := by
  have base := hint_iff H hH hHb (fun k => pw (L * k) (blkS (padBlock T))) (fun k i _ => pw_lt _ _ (fun i => blkS_lt _ (H4.padBlock_lt T hTb) i) i)
  refine Iff.trans ?_ base
  have st : ∀ k, SEq (hintLane H (k + 1)) (pw (L * (k + 1)) (blkS (padBlock T))) →
      SEq (pw L (hintLane H (k + 1))) (pw (L * (k + 2)) (blkS (padBlock T))) := by
    intro k h
    have := pw_congr L _ _ h
    rwa [← pw_add, show L + L * (k + 1) = L * (k + 2) by rw [Nat.mul_succ L (k + 1), Nat.add_comm]] at this
  have tr : ∀ {a b c : H4.State}, SEq a b → SEq b c → SEq a c := fun h g i hi => (h i hi).trans (g i hi)
  have sy : ∀ {a b : H4.State}, SEq a b → SEq b a := fun h i hi => (h i hi).symm
  have f0 : Fin4 T H 0 = blkS (padBlock T) := rfl
  constructor
  · intro h
    have h1 := h 0 (by decide)
    rw [f0] at h1
    have h1 : SEq (hintLane H 1) (pw (L * 1) (blkS (padBlock T))) := by rw [Nat.mul_one]; exact h1
    have h2 := tr (h 1 (by decide)) (st 0 h1)
    exact ⟨h1, h2, tr (h 2 (by decide)) (st 1 h2)⟩
  · rintro ⟨h1, h2, h3⟩ k hk
    have : k = 0 ∨ k = 1 ∨ k = 2 := by omega
    rcases this with rfl | rfl | rfl
    · rw [f0]; have := h1; rwa [Nat.mul_one] at this
    · exact tr h2 (sy (st 0 h1))
    · exact tr h3 (sy (st 1 h2))

/-- **The helper on 16 + L || hint || input.** -/
theorem hinted_run (L : Nat) (hL : L = 2 ∨ L = 4) (H T : List Nat) (hH : H.length = 600) (hHb : ∀ v ∈ H, v < 256) (hTb : ∀ v ∈ T, v < 256)
    (hT : T.length < 128) (hD : Cd E ((16 + L) :: H ++ T)) (m0 : Nat → Nat) (hm0 : ∀ x, m0 x < 256) (rds : Nat) (buf : List Nat) :
    ∃ m, RunEnd E ⟨0, [], m0, rds⟩ buf (.ret (readMem m 1216 (832 + 544 * L))) ∧ Left m L T H := by
  have hz : E.cdsize = 601 + T.length := by rw [hD.size, List.length_append, List.length_cons, hH]
  have cH : ∀ x, x < 600 → (E.toEnv.cd (1 + x)).toNat = H.getD x 0 := by
    intro x hx
    rw [hD.byte, Nat.add_comm 1 x, List.cons_append, List.getD_cons_succ, List.getD_eq_getElem?_getD, List.getElem?_append_left (by omega),
      List.getD_eq_getElem?_getD]
  have h0 : wshr 248 (cdword E.toEnv.cd 0) = 16 + L := by rw [cd0, hD.byte]; rfl
  obtain ⟨m1, R1, ⟨l1, _⟩, k1⟩ := set_run V.w V.img V.nf L hL h0 m0 hm0 [] rds buf
  -- the constants
  have asm : ∀ s : Sg, s.hyp = [(.lt 728, false)] → Assume E.cdsize s.hyp := by
    intro s hs p hp
    rw [hs, List.mem_singleton] at hp
    subst hp
    show decide (728 < E.cdsize) = false; rw [decide_eq_false]; omega
  obtain ⟨m2, R2, l2, _, _, f2⟩ := seg_sound E B J V.has _ V.kK (asm _ rfl) m1 l1 [] rds buf
  have e12 : m2 = m1 := funext fun x => f2 x (by intro r hr; cases hr)
  subst e12
  -- the input
  obtain ⟨m3, R3, l3, hB, f3⟩ := buf_run E B J V.has P.buf 601 416 V.kb ((16 + L) :: H) T hD (by simp [hH]) hT (by decide) (K ++ []) m2 l2 rds buf
  -- the first pass
  obtain ⟨m4, R4, l4, G4, _, f4⟩ := seg_sound E B J V.has _ V.kA (asm _ rfl) m3 l3 [] rds buf
  have f4 : ∀ x, 256 ≤ x → x < 1248 ∨ 2048 ≤ x → m4 x = m3 x := by
    intro x h1 h2
    apply f4
    intro r hr
    simp only [sgA, List.mem_cons, List.not_mem_nil, or_false] at hr
    rcases hr with rfl | rfl
    · exact Or.inr h1
    · exact h2
  have S4 : St4 m4 1248 (Fin4 T H) := by
    refine st4_of E.toEnv.cd m3 m4 LF gA (Fin4 T H) (fun g hg => G4 g (List.mem_append_left _ hg)) (fun i _ k _ => Fin4_lt T H hTb k i) ?_
    intro i hi k hk z hzz
    show xorS _ _ (if k = 0 then _ else _) = ((if k = 0 then _ else _ : H4.State) i).testBit z
    split
    · exact trB_bit _ _ LF T hTb hT hB i z hzz
    · exact hCd_bit _ _ LF H cH i k z hi (by omega) hzz
  have K4 : KeptAt m4 LF H := kept_of E.toEnv.cd m3 m4 LF H (fun g hg => G4 g (List.mem_append_right _ hg)) cH
  obtain ⟨m5, R5, l5, S5, f5⟩ := V.p1 (K ++ []) m4 rds buf _ l4 S4
  have kn5 : KnAt m5 (knP L 0) := fun p hp => by
    rw [← k1 p hp]
    have : 256 ≤ p.1 ∧ p.1 + 32 ≤ 416 := by
      simp only [knP, List.mem_cons, List.not_mem_nil, or_false] at hp
      rcases hp with rfl | rfl | rfl | rfl | rfl <;> exact ⟨by simp only []; decide, by simp only []; decide⟩
    rw [wordAt_eq, wordAt_eq]
    exact wordN_congr _ _ _ _ fun t ht => by
      rw [f5 _ (by omega) (by omega), f4 _ (by omega) (by omega), f3 _ (by omega)]
  -- the loop
  obtain ⟨m6, R6, l6, K6, S6, B6⟩ := loop_run V L hL H (Fin4 T H) [] rds buf (L - 1) 0 (by omega) m5
    { lt := l5, kn := kn5, st := S5
      kept := kept_frame m4 m5 LF H K4 fun x _ b => by have b : x < 256 := by simpa [LF] using b
                                                       exact f5 x (by omega) (by omega)
      bl := fun t ht => absurd ht (Nat.not_lt_zero _) }
  -- the comparison
  obtain ⟨m7, R7, l7, _, Q7, f7⟩ := seg_sound E B J V.has _ V.kC (by intro p hp; cases hp) m6 l6 [] rds buf
  have f7 : ∀ x, x < 1216 ∨ 1248 ≤ x → m7 x = m6 x := by
    intro x h
    apply f7
    intro r hr
    rw [List.mem_singleton.mp hr]; exact h
  have DD := Q7 _ List.mem_cons_self
  have pwl : ∀ k i, pw L (Fin4 T H k) i < 2^64 := fun k i => pw_lt _ _ (Fin4_lt T H hTb k) i
  refine ⟨m7, run_end R1 (run_end R2 (run_end R3 (run_end R4 (run_end R5 ?_)))), l7, ?_, st4_frame m6 m7 _ _ S6 fun x a _ => f7 x (Or.inr a), ?_⟩
  · rw [V.r1e]
    exact run_end R6 (run_end R7 (fin_run V.w V.img V.nf L hL h0 V.e1 m7 _ rds buf))
  · rw [← hint_chain L T H hH hHb hTb]
    refine Iff.trans DD ?_
    have bit : ∀ i, i < 25 → ∀ k, k < 3 → ∀ z, z < 64 → xorS E.toEnv.cd m6 (gD i k z) =
        Bool.xor ((hintLane H (k + 1) i).testBit z) ((pw L (Fin4 T H k) i).testBit z) := by
      intro i hi k hk z hzz
      unfold gD
      rw [if_neg (by omega), xorS_append, hKept_bit _ _ l6 LF H cH K6 i (k + 1) z hi (by omega) hzz, sA_bit _ _ l6 LF _ S6 i k z hi (by omega) hzz]
    constructor
    · intro h k hk
      rw [← seq_iff _ _ (fun i _ => hintLane_lt _ _ i) (fun i _ => pwl k i)]
      intro i hi z hzz
      rw [← bit i hi k hk z hzz]
      have := h i hi (4 * z + k) (by omega)
      simp only [wordE] at this
      rwa [show (4 * z + k) % 4 = k by omega, show (4 * z + k) / 4 = z by omega] at this
    · intro h i hi p hp
      show xorS _ _ (gD i (p % 4) (p / 4)) = false
      by_cases h3 : p % 4 = 3
      · unfold gD; rw [if_pos h3, xorS_nil]
      · rw [bit i hi (p % 4) (by omega) (p / 4) (by omega)]
        exact (seq_iff _ _ (fun i _ => hintLane_lt _ _ i) (fun i _ => pwl _ i)).mpr (h (p % 4) (by omega)) i hi _ (by omega)
  · intro t ht s hs y hy
    rw [← B6 t ht s hs y hy]
    apply f7
    have : 2048 ≤ ptr L t s := by unfold ptr; rcases hL with rfl | rfl <;> omega
    omega
end

end Falcon4x
