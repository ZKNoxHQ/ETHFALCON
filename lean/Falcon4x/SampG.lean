/- SPDX-License-Identifier: MIT
   The sampler: a run of the machine from the head of its loop to the exit with the norm, or to the REVERT when more than six
   refills would be needed. The candidates are a function `cand` on the numbers, given by the answers of the helper. -/
import Falcon4x.SampF
import H4.Seg
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- A lane of a word of the memory. -/
theorem lane_bytes (m : Nat → Nat) (hm : ∀ a, m a < 256) (p j : Nat) (hj : j < 16) :
    d16 (wordAt m p) j = m (p + 30 - 2 * j) * 256 + m (p + 31 - 2 * j) := by
  have b1 := hm (p + 30 - 2 * j); have b2 := hm (p + 31 - 2 * j)
  refine d16_ext _ _ _ (by omega) fun i hi => ?_
  rw [wordAt_testBit m hm _ _ (by omega), show m (p + 30 - 2 * j) * 256 = 2^8 * m (p + 30 - 2 * j) by omega,
    Nat.testBit_two_pow_mul_add _ (by omega : _ < 2^8)]
  split
  · rename_i h
    rw [show p + 31 - (16 * j + i) / 8 = p + 31 - 2 * j by omega, show (16 * j + i) % 8 = i by omega]
  · rename_i h
    rw [show p + 31 - (16 * j + i) / 8 = p + 30 - 2 * j by omega, show (16 * j + i) % 8 = i - 8 by omega]

/-- The accepted ones among the first 16 k candidates. -/
def accd (cand : Nat → Nat) (k : Nat) : List Nat := ((List.range (16 * k)).map cand).filter (· < Q5)

theorem accd_succ (cand : Nat → Nat) (k : Nat) :
    accd cand (k + 1) = accd cand k ++ ((List.range 16).map fun j => cand (16 * k + j)).filter (· < Q5) := by
  unfold accd
  rw [show 16 * (k + 1) = 16 * k + 16 by omega, List.range_add, List.map_append, List.filter_append, List.map_map]
  rfl

/-- What the sampler subtracts from n H^2: the terms of the n first accepted candidates. -/
def ssum (L : List Nat) (ci : Nat → Nat) (n : Nat) : Nat := rsum (fun i => cen (L.getD i 0) (ci i)) n

theorem rsum_add (f : Nat → Nat) (a : Nat) : ∀ b, rsum f (a + b) = rsum f a + rsum (fun j => f (a + j)) b
  | 0 => rfl
  | b + 1 => by show rsum f (a + b) + f (a + b) = rsum f a + (rsum (fun j => f (a + j)) b + f (a + b)); rw [rsum_add f a b]; omega

theorem cen_le (t g : Nat) : cen t g ≤ 37748736 := by
  unfold cen
  generalize (t + g + 6144) % 12289 = v
  rcases Nat.le_total v 6144 with h | h
  · obtain ⟨d, rfl⟩ : ∃ d, v = 6144 - d := ⟨6144 - v, by omega⟩
    rcases Nat.le_total d 6144 with h' | h'
    · rw [show 12288 - (6144 - d) = 6144 + d by omega]
      have : (6144 - d) * (6144 + d) = 6144 * 6144 - d * d := (Nat.mul_self_sub_mul_self_eq 6144 d ▸ Nat.mul_comm ..)
      omega
    · rw [show 6144 - d = 0 by omega]; simp
  · obtain ⟨d, rfl⟩ : ∃ d, v = 6144 + d := ⟨v - 6144, by omega⟩
    rcases Nat.le_total d 6144 with h' | h'
    · rw [show 12288 - (6144 + d) = 6144 - d by omega]
      have : (6144 + d) * (6144 - d) = 6144 * 6144 - d * d := (Nat.mul_self_sub_mul_self_eq 6144 d).symm
      omega
    · rw [show 12288 - (6144 + d) = 0 by omega]; simp

theorem rsum_le (f : Nat → Nat) (B : Nat) (h : ∀ j, f j ≤ B) : ∀ n, rsum f n ≤ n * B
  | 0 => Nat.zero_le _
  | n + 1 => by have := rsum_le f B h n; have := h n; rw [Nat.succ_mul]; unfold rsum; omega

theorem ssum_append (L M : List Nat) (ci : Nat → Nat) (c : Nat) :
    ssum (L ++ M) ci (L.length + c) = ssum L ci L.length + rsum (fun j => cen (M.getD j 0) (ci (L.length + j))) c := by
  unfold ssum
  rw [rsum_add, rsum_congr (g := fun i => cen (L.getD i 0) (ci i)) L.length fun j hj => by simp only [List.getD, List.getElem?_append_left hj],
    rsum_congr (g := fun j => cen (M.getD j 0) (ci (L.length + j))) c fun j hj => by
      simp only [List.getD, List.getElem?_append_right (Nat.le_add_right _ _), Nat.add_sub_cancel_left]]

theorem readMem_congr (m m' : Nat → Nat) (a b n : Nat) (h : ∀ i, i < n → m (a + i) = m' (b + i)) : readMem m a n = readMem m' b n := by
  unfold readMem
  exact List.map_congr_left fun i hi => h i (List.mem_range.mp hi)

theorem readMem_length (m : Nat → Nat) (a n : Nat) : (readMem m a n).length = n := by simp [readMem]

theorem readMem_take (m : Nat → Nat) (a n : Nat) (l : List Nat) (hl : n ≤ l.length) (h : ∀ i, i < n → m (a + i) = l.getD i 0) :
    readMem m a n = l.take n := by
  apply List.ext_getElem
  · rw [readMem_length, List.length_take]; omega
  · intro i i1 i2
    rw [readMem_length] at i1
    have q : (readMem m a n)[i]'(by rw [readMem_length]; exact i1) = m (a + i) := by simp [readMem]
    rw [q, h i i1]
    simp [List.getD, show i < l.length by omega]

theorem readMem_cons (m : Nat → Nat) (a n x : Nat) (l : List Nat) (hx : m a = x) (hl : n ≤ l.length)
    (h : ∀ i, i < n → m (a + 1 + i) = l.getD i 0) : readMem m a (n + 1) = x :: l.take n := by
  rw [← readMem_take m (a + 1) n l hl h, ← hx]
  unfold readMem
  rw [List.range_succ_eq_map, List.map_cons, List.map_map]
  congr 1
  exact List.map_congr_left fun i _ => by show m (a + (i + 1)) = _; congr 1; omega

theorem writeMem_byte {m : Nat → Nat} (hm : ∀ a, m a < 256) {l : List Nat} (hl : ∀ a ∈ l, a < 256) (p : Nat) (a : Nat) : writeMem m p l a < 256 := by
  unfold writeMem
  split
  · rename_i h
    rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by omega)]
    exact hl _ (List.getElem_mem _)
  · exact hm a

/-- The answers of the helper h to the refills, and the candidates that their blocks hold: field u of block R, from the end. -/
structure Strm (E : Env3) (h tot : Nat) (cand : Nat → Nat) (st : List Nat) (A : Nat → List Nat) : Prop where
  c0 : E.toEnv.call h (1 :: st) = some (A 0)
  cs : ∀ R, R < 5 → E.toEnv.call h (2 :: (A R).take 800) = some (A (R + 1))
  len : ∀ R, R < 6 → (A R).length = 936
  byt : ∀ R, R < 6 → ∀ a ∈ A R, a < 256
  blk : ∀ R, R < 6 → ∀ u, u < 68 → (A R).getD (934 - 2 * u) 0 * 256 + (A R).getD (935 - 2 * u) 0 = cand ((tot + 136 * R) / 2 + u)

/-- The memory at the head of the loop after k words and R refills. -/
structure Inv (E : Env3) (h tot n out s1r : Nat) (cand ci : Nat → Nat) (A : Nat → List Nat) (m : Nat → Nat) (nx k R : Nat) : Prop where
  byte : ∀ a, m a < 256
  hR : R ≤ 6
  hk : 32 * k ≤ tot + 136 * R
  seen : ∀ t, 2 * t + 2 ≤ tot + 136 * R → m (out + 832 + tot - 2 * t - 2) * 256 + m (out + 832 + tot - 2 * t - 1) = cand t
  nxt : R < 6 → E.toEnv.call h (readMem m nx 801) = some (A R)
  s1m : ∀ i, i < n → m (s1r + 2 * (n - 1 - i)) * 256 + m (s1r + 2 * (n - 1 - i) + 1) = ci i

section
variable {E : Env3} {h tot n out s1r : Nat} {cand ci : Nat → Nat} {st : List Nat} {A : Nat → List Nat} (Z : Strm E h tot cand st A)
include Z

/-- A refill. -/
theorem Inv.refill {m : Nat → Nat} {nx k R : Nat} (V : Inv E h tot n out s1r cand ci A m nx k R) (hs : s1r + 2 * n ≤ out) (hR : R < 6)
    (ht : 2 ∣ tot) {m1 m2 m3 : Nat → Nat}
    (e1 : m1 = writeMem m (out + (864 + tot)) (A R)) (e2 : m2 = writeMem m1 (out + (863 + tot)) [2])
    (e3 : m3 = writeMem m2 (out + 832 - 136 * R - 136) (readMem m2 (out + (1664 + tot)) 136)) :
    Inv E h tot n out s1r cand ci A m3 (out + (863 + tot)) k (R + 1) := by
  have len := Z.len R hR
  have b1 : ∀ a, m1 a < 256 := by rw [e1]; exact writeMem_byte V.byte (Z.byt R hR) _
  have b2 : ∀ a, m2 a < 256 := by rw [e2]; exact writeMem_byte b1 (by simp) _
  have b3 : ∀ a, m3 a < 256 := by
    rw [e3]; refine writeMem_byte b2 (fun a ha => ?_) _
    unfold readMem at ha
    obtain ⟨i, -, rfl⟩ := List.mem_map.mp ha
    exact b2 _
  have lr : (readMem m2 (out + (1664 + tot)) 136).length = 136 := by simp [readMem]
  -- the answer, then the block
  have a1 : ∀ i, i < 936 → m2 (out + (864 + tot) + i) = (A R).getD i 0 := by
    intro i hi
    rw [e2, Evm2.writeMem_out _ _ _ _ (Or.inr (by simp; omega)), e1, writeMem_in _ _ _ _ (by omega)]
  have lo : ∀ a, a < out + (863 + tot) → m2 a = m a := by
    intro a ha
    rw [e2, Evm2.writeMem_out _ _ _ _ (Or.inl ha), e1, Evm2.writeMem_out _ _ _ _ (Or.inl (by omega))]
  have hi3 : ∀ a, a < out + 832 - 136 * R - 136 ∨ out + 832 - 136 * R ≤ a → m3 a = m2 a := by
    intro a ha
    rw [e3, Evm2.writeMem_out _ _ _ _ (by rw [lr]; omega)]
  have bl : ∀ i, i < 136 → m3 (out + 832 - 136 * R - 136 + i) = (A R).getD (800 + i) 0 := by
    intro i hi
    rw [e3, writeMem_in _ _ _ _ (by rw [lr]; exact hi)]
    have : (readMem m2 (out + (1664 + tot)) 136).getD i 0 = m2 (out + (1664 + tot) + i) := by
      unfold readMem; simp [List.getD, hi]
    rw [this, ← a1 _ (by omega)]; congr 1; omega
  refine ⟨b3, by omega, by have := V.hk; omega, ?_, ?_, ?_⟩
  · intro t h2
    rcases Nat.lt_or_ge (tot + 136 * R) (2 * t + 2) with g | g
    · obtain ⟨u, hu⟩ : ∃ u, t = (tot + 136 * R) / 2 + u := ⟨t - (tot + 136 * R) / 2, by omega⟩
      have hu' : u < 68 := by omega
      have := Z.blk R hR u hu'
      rw [hu, ← this]
      have p1 := bl (134 - 2 * u) (by omega); have p2 := bl (135 - 2 * u) (by omega)
      rw [show 800 + (134 - 2 * u) = 934 - 2 * u by omega] at p1
      rw [show 800 + (135 - 2 * u) = 935 - 2 * u by omega] at p2
      rw [← p1, ← p2]
      rw [show out + 832 - 136 * R - 136 + (134 - 2 * u) = out + 832 + tot - 2 * ((tot + 136 * R) / 2 + u) - 2 by omega,
        show out + 832 - 136 * R - 136 + (135 - 2 * u) = out + 832 + tot - 2 * ((tot + 136 * R) / 2 + u) - 1 by omega]
    · rw [← V.seen t g, hi3 _ (Or.inr (by omega)), hi3 _ (Or.inr (by omega)), lo _ (by omega), lo _ (by omega)]
  · intro hR'
    have q : readMem m3 (out + (863 + tot)) 801 = 2 :: (A R).take 800 := by
      refine readMem_cons _ _ 800 _ _ ?_ (by omega) ?_
      · rw [hi3 _ (Or.inr (by omega)), e2]
        exact writeMem_in m1 (out + (863 + tot)) [2] 0 (by decide)
      · intro i hi
        rw [hi3 _ (Or.inr (by omega)), show out + (863 + tot) + 1 + i = out + (864 + tot) + i by omega]
        exact a1 i (by omega)
    rw [q]; exact Z.cs R (by omega)
  · intro i hi
    rw [hi3 _ (Or.inl (by omega)), hi3 _ (Or.inl (by omega)), lo _ (by omega), lo _ (by omega)]
    exact V.s1m i hi
end

section
variable {I : Img} {P : SP} (W : SWalk I P) {F : Nat → Nat} {E : Env3} (hI : I.Ok F E) (hf : I.nf = 1)
  {nx out base p r h s1 x acc : Nat} (hx : P.okx x) {T : List Nat} {m : Nat → Nat} {rds : Nat} {buf : List Nat}
include W hI hf hx

/-- The loop of the rejections. -/
theorem rej_run {r0 : Nat} : ∀ (c : Nat) (L : List Nat) (w b : Nat), L.length = c → Rej w b L → b < 2^256 →
    ∃ w', Rej w' 0 (L.filter (· < Q5)) ∧ Run E ⟨P.inn, [b, b, w, c, acc, nx, out, base, p, r, h, s1, x, r0] ++ T, m, rds⟩ buf
      ⟨P.inn, [0, 0, w', (L.filter (· < Q5)).length, acc, nx, out, base, p, r, h, s1, x, r0] ++ T, m, rds⟩ buf := by
  intro c
  induction c with
  | zero =>
    intro L w b hl R hb
    by_cases h0 : b = 0
    · subst h0
      have := R.done
      exact ⟨w, by rw [this]; exact R, by rw [this, hl]; exact run_refl _ _ _⟩
    · obtain ⟨L', l1, -, -⟩ := R.step hb h0; omega
  | succ c ih =>
    intro L w b hl R hb
    by_cases h0 : b = 0
    · subst h0
      have := R.done
      exact ⟨w, by rw [this]; exact R, by rw [this, hl]; exact run_refl _ _ _⟩
    · obtain ⟨L', l1, l2, R'⟩ := R.step hb h0
      have lt : wshr 16 (wxor b (wand b (wsub 0 b))) < 2^256 :=
        Nat.lt_of_le_of_lt (wshr_le _ _) (Nat.xor_lt_two_pow hb (wand_lt _ _ hb))
      obtain ⟨w', q1, q2⟩ := ih L' _ _ (by omega) R' lt
      rw [l2] at q1 q2
      exact ⟨w', q1, run_trans (segC W hI hf hx h0 (by omega) (by have := R.len; omega) rfl rfl) q2⟩

/-- The last piece, when candidates are still missing. -/
theorem segL {w c g : Nat} (hcr : c < r) (hr : r < 2^64) (ha : acc < 2^256) (hg : g = wordAt m (wadd (wadd s1 (wshl 1 r)) P.off))
    (hw : w < 2^256) (hc : c ≤ 16) (ht : ∀ j, j < c → d16 w j < Q5) (hg' : ∀ j, j < c → d16 g j ≤ 24578)
    (hs : rsum (fun j => cen (d16 w j) (d16 g j)) c ≤ acc) :
    Run E ⟨P.inn, [0, 0, w, c, acc, nx, out, base, p, r, h, s1, x, r] ++ T, m, rds⟩ buf
      ⟨P.lp, [nx, out, base, p, r - c, h, s1, x, acc - rsum (fun j => cen (d16 w j) (d16 g j)) c] ++ T, m, rds⟩ buf := by
  refine seg hI hf W.f (by decide) (in_bd P) [0, 0, w, c, acc, nx, out, base, p, r, h, s1, x, r] (in_vals hx _ _ _ _ _ _) ?_
  refine playD (bb := true) (z := true) (c0 := c) (c := c) (w := w) (r := r) (s1 := s1) (acc := acc) rfl rfl rfl rfl rfl rfl rfl (Or.inl ⟨rfl, rfl⟩) (Nat.le_of_lt hcr)
    (show r ≠ c by omega) (Nat.le_of_lt hcr) hr ha hg hw hc ht hg' hs ?_
  intro ρ' l h74 h75
  refine ⟨?_, rfl, rfl, rfl⟩
  have a := fun i hi => l i hi
  simp only [Sim.vals, List.map_cons, List.map_nil]
  rw [SP.X_val hx (x := x) (l 13 (by decide))]
  simp only [Sl.val, h74, h75, l 6 (by decide), l 7 (by decide), l 8 (by decide), l 9 (by decide), l 11 (by decide), l 12 (by decide)]
  rfl

/-- The last piece, when no candidate is missing. -/
theorem segX {w c g : Nat} (hcr : r ≤ c) (hr : r < 2^64) (ha : acc < 2^256) (hg : g = wordAt m (wadd (wadd s1 (wshl 1 r)) P.off))
    (hw : w < 2^256) (hc : c ≤ 16) (ht : ∀ j, j < c → d16 w j < Q5) (hg' : ∀ j, j < r → d16 g j ≤ 24578)
    (hs : rsum (fun j => cen (d16 w j) (d16 g j)) r ≤ acc) :
    Run E ⟨P.inn, [0, 0, w, c, acc, nx, out, base, p, r, h, s1, x, r] ++ T, m, rds⟩ buf
      ⟨P.out, P.exv x (acc - rsum (fun j => cen (d16 w j) (d16 g j)) r) ++ T, m, rds⟩ buf := by
  have fin : ∀ ρ' : Nat → Nat, (∀ i, i < 15 → ρ' i = rl (F 0) [0, 0, w, c, acc, nx, out, base, p, r, h, s1, x, r] i) →
      ρ' 74 = acc - rsum (fun j => cen (d16 w j) (d16 g j)) r →
      Sim.vals ρ' (P.ex (P.X 13) (.v 74)) = P.exv x (acc - rsum (fun j => cen (d16 w j) (d16 g j)) r) := by
    intro ρ' l h74
    rw [SP.ex_val, SP.X_val hx (x := x) (l 13 (by decide)), ← h74]; rfl
  rcases Nat.lt_or_ge r c with k | k
  · refine seg hI hf W.e (by decide) (in_bd P) [0, 0, w, c, acc, nx, out, base, p, r, h, s1, x, r] (in_vals hx _ _ _ _ _ _) ?_
    refine playD (bb := false) (z := false) (c0 := c) (c := r) (w := w) (r := r) (s1 := s1) (acc := acc) rfl rfl rfl rfl rfl rfl rfl (Or.inr ⟨rfl, rfl⟩) k
      (show r = r from rfl) (Nat.le_refl _) hr ha hg hw (by omega) (fun j hj => ht j (by omega)) hg' hs ?_
    exact fun ρ' l h74 _ => ⟨fin ρ' l h74, rfl, rfl, rfl⟩
  · have e : c = r := by omega
    subst e
    refine seg hI hf W.d (by decide) (in_bd P) [0, 0, w, c, acc, nx, out, base, p, c, h, s1, x, c] (in_vals hx _ _ _ _ _ _) ?_
    refine playD (bb := true) (z := false) (c0 := c) (c := c) (w := w) (r := c) (s1 := s1) (acc := acc) rfl rfl rfl rfl rfl rfl rfl (Or.inl ⟨rfl, rfl⟩) (Nat.le_refl _)
      (show c = c from rfl) (Nat.le_refl _) hr ha hg hw hc ht hg' hs ?_
    exact fun ρ' l h74 _ => ⟨fin ρ' l h74, rfl, rfl, rfl⟩
end

end Falcon4x
