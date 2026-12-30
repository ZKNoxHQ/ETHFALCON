/- SPDX-License-Identifier: MIT
   The pieces of the sampler as runs of the machine. -/
import Falcon4x.SampE
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- The variables of a piece: the helper, then the slots of the stack. -/
def rl (h : Nat) (l : List Nat) (i : Nat) : Nat := match i with | 0 => h | i + 1 => l.getD i 0

/-- The slot after s1 is what the code expects. -/
def SP.okx (P : SP) (x : Nat) : Prop := ∀ k, P.k = some k → x = k

theorem SP.X_val {P : SP} {x : Nat} (h : P.okx x) {i : Nat} {ρ : Nat → Nat} (e : ρ i = x) : (P.X i).val ρ = x := by
  unfold SP.X
  split
  · exact e
  · rename_i k hk; exact (h k hk).symm

theorem SP.X_bd (P : SP) (i nv : Nat) (h : i < nv) : (P.X i).bd nv := by
  unfold SP.X; split
  · exact h
  · trivial

/-- What is on the stack at the exit. -/
def SP.exv (P : SP) (x y : Nat) : List Nat := match P.k with | none => [x, y] | some _ => [y]

theorem SP.ex_val (P : SP) (a b : Sl) (ρ : Nat → Nat) : Sim.vals ρ (P.ex a b) = P.exv (a.val ρ) (b.val ρ) := by
  unfold SP.ex SP.exv; split <;> rename_i h <;> rw [h] <;> rfl

theorem wadd_neg {b k : Nat} (h : k ≤ b) (hb : b < 2^256) (hk : 0 < k) : wadd b (2^256 - k) = b - k := by
  show (b + (2^256 - k)) % 2^256 = _; omega

theorem pv_weq (E : Env3) (a b : Nat) (m : Nat → Nat) (r : Nat) : pv E 20 [a, b] m r = if a = b then 1 else 0 := rfl
theorem pv_wxor (E : Env3) (a b : Nat) (m : Nat → Nat) (r : Nat) : pv E 24 [a, b] m r = wxor a b := rfl

theorem upd_lo {ρ ρ1 : Nat → Nat} {n w : Nat} (h : ∀ i, i < 15 → ρ1 i = ρ i) (hn : 15 ≤ n) : ∀ i, i < 15 → upd ρ1 n w i = ρ i :=
  fun i hi => (ite_eq_right (by omega)).trans (h i hi)

/-- A walk whose events hold is a run between two given stacks. -/
theorem seg {I : Img} {F : Nat → Nat} {E : Env3} (hI : I.Ok F E) (hf : I.nf = 1) {stop k pc nv pc' : Nat} {st st' : List Sl} {bs : List Bool}
    {evs : List MLDSA.KS.H4.Sim.Ev} (hw : walk I stop k pc st nv bs = some (evs, pc', st')) (hn : 1 ≤ nv) (hb : ∀ a ∈ st, a.bd nv) (l : List Nat)
    {T a b : List Nat} {m m2 : Nat → Nat} {r r2 : Nat} {buf buf2 : List Nat} (e : Sim.vals (rl (F 0) l) st = a)
    (hP : Play E (fun ρ' m' r' buf' => Sim.vals ρ' st' = b ∧ m' = m2 ∧ r' = r2 ∧ buf' = buf2) evs nv (rl (F 0) l) m r buf) :
    Run E ⟨pc, a ++ T, m, r⟩ buf ⟨pc', b ++ T, m2, r2⟩ buf2 := by
  obtain ⟨ρ', m', r', buf', ⟨q, rfl, rfl, rfl⟩, w⟩ := walk_run (T := T) hI _ _ _ _ _ _ _ _ hw (by omega) hb _ m r buf
    (fun i hi => by rw [show i = 0 by omega]; rfl) hP
  rw [e, q] at w
  exact w

section
variable {I : Img} {P : SP} (W : SWalk I P) {F : Nat → Nat} {E : Env3} (hI : I.Ok F E) (hf : I.nf = 1)
  {nx out base p r h s1 x acc : Nat} (hx : P.okx x) {T : List Nat} {m : Nat → Nat} {rds : Nat} {buf : List Nat}

theorem lp_bd (P : SP) : ∀ a ∈ lpst P, a.bd 10 := by
  intro a ha
  simp only [lpst, List.mem_cons, List.not_mem_nil, or_false] at ha
  rcases ha with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> first | exact P.X_bd _ _ (by decide) | exact Nat.le_of_ble_eq_true rfl

theorem lp_vals (hx : P.okx x) (h0 : Nat) : Sim.vals (rl h0 [nx, out, base, p, r, h, s1, x, acc]) (lpst P) = [nx, out, base, p, r, h, s1, x, acc] := by
  simp only [lpst, Sim.vals, List.map_cons, List.map_nil, SP.X_val hx (show rl h0 [nx, out, base, p, r, h, s1, x, acc] 8 = x from rfl)]
  rfl

include W hI hf hx

theorem segA (hp : base ≤ p) : Run E ⟨P.lp, [nx, out, base, p, r, h, s1, x, acc] ++ T, m, rds⟩ buf
    ⟨P.lq, [acc, nx, out, base, p, r, h, s1, x, r] ++ T, m, rds⟩ buf := by
  refine seg hI hf W.a (by decide) (lp_bd P) [nx, out, base, p, r, h, s1, x, acc] (lp_vals hx _) ?_
  intro v10 h10
  refine ⟨?_, ?_, rfl, rfl, rfl⟩
  · show v10 = 0
    rw [h10]; show (if p < base then 1 else 0) = 0
    split <;> omega
  · simp only [Sim.vals, List.map_cons, List.map_nil]
    rw [SP.X_val hx (x := x) rfl]
    rfl

theorem segB (hp : p < base) (hb : out + 135 < base) (ho : out + P.tot + 4096 < 2^64) (hb' : base < 2^64) {ans : List Nat}
    (hc : E.toEnv.call h (readMem m nx 801) = some ans) (hl : ans.length = 936) {m1 m2 m3 : Nat → Nat}
    (e1 : m1 = writeMem m (out + (864 + P.tot)) ans) (e2 : m2 = writeMem m1 (out + (863 + P.tot)) [2])
    (e3 : m3 = writeMem m2 (base - 136) (readMem m2 (out + (1664 + P.tot)) 136)) :
    Run E ⟨P.lp, [nx, out, base, p, r, h, s1, x, acc] ++ T, m, rds⟩ buf
    ⟨P.lq, [acc, out + (863 + P.tot), out, base - 136, p, r, h, s1, x, r] ++ T, m3, 936⟩ ans := by
  refine seg hI hf W.b (by decide) (lp_bd P) [nx, out, base, p, r, h, s1, x, acc] (lp_vals hx _) ?_
  intro v10 h10
  refine ⟨?_, ?_⟩
  · show v10 ≠ 0
    rw [h10]; show (if p < base then 1 else 0) ≠ 0
    split <;> omega
  intro v11 h11
  have h11 : v11 = out + 135 := by rw [h11]; show (out + 135) % 2^256 = _; omega
  intro v12 h12
  have h12 : v12 = 1 := by rw [h12]; show (if v11 < base then 1 else 0) = 1; split <;> omega
  intro v13 h13
  refine ⟨show v13 = 0 by rw [h13]; show (if v12 = 0 then 1 else 0) = 0; rw [h12]; rfl, ?_⟩
  intro v14 h14
  have h14 : v14 = out + (864 + P.tot) := by rw [h14]; show (out + (864 + P.tot)) % 2^256 = _; omega
  intro v15 _
  refine ⟨ans, hc, ?_⟩
  intro w1 q1
  have q1 : w1 = m1 := by
    rw [q1, e1]
    show writeMem m v14 (ans.take 936) = _
    rw [h14, List.take_of_length_le (by omega)]
  subst q1
  intro v16 h16
  have h16 : v16 = 936 := h16.trans hl
  intro v17 h17
  have h17 : v17 = 1 := by rw [h17]; show (if v16 = 936 then 1 else 0) = 1; rw [h16]; rfl
  intro v18 h18
  have h18 : v18 = 1 := by rw [h18]; show wand v17 1 = 1; rw [h17]; rfl
  intro v19 h19
  refine ⟨show v19 = 0 by rw [h19]; show (if v18 = 0 then 1 else 0) = 0; rw [h18]; rfl, ?_⟩
  intro v20 h20
  have h20 : v20 = out + (863 + P.tot) := by rw [h20]; show (out + (863 + P.tot)) % 2^256 = _; omega
  refine ⟨trivial, ?_⟩
  intro w2 q2
  have q2 : w2 = m2 := by
    rw [q2, e2]; show writeMem w1 v20 [2 % 256] = _; rw [h20]
  subst q2
  intro v21 h21
  have h21 : v21 = base - 136 := by
    rw [h21.trans (pv_wadd E base 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff78 _ _),
      show 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff78 = 2^256 - 136 by decide]
    exact wadd_neg (by omega) (by omega) (by decide)
  intro v22 h22
  have h22 : v22 = out + (1664 + P.tot) := by rw [h22]; show (out + (1664 + P.tot)) % 2^256 = _; omega
  refine ⟨fun h => (by cases h), ?_⟩
  intro w3 q3
  have q3 : w3 = m3 := by
    rw [q3, e3]; show writeMem w2 v21 (readMem w2 v22 136) = _; rw [h21, h22]
  refine ⟨?_, q3, hl, rfl⟩
  simp only [Sim.vals, List.map_cons, List.map_nil]
  rw [SP.X_val hx (x := x) rfl, ← h20, ← h21]
  rfl

/-- The refusal of a seventh block. -/
theorem segR (hp : p < base) (hb : base ≤ out + 135) (ho : out + 135 < 2^64) : Run E ⟨P.lp, [nx, out, base, p, r, h, s1, x, acc] ++ T, m, rds⟩ buf
    ⟨P.rev, [nx, base, out, acc, p, r, h, s1, x, r] ++ T, m, rds⟩ buf := by
  refine seg hI hf W.r (by decide) (lp_bd P) [nx, out, base, p, r, h, s1, x, acc] (lp_vals hx _) ?_
  intro v10 h10
  refine ⟨?_, ?_⟩
  · show v10 ≠ 0
    rw [h10]; show (if p < base then 1 else 0) ≠ 0
    split <;> omega
  intro v11 h11
  have h11 : v11 = out + 135 := by rw [h11]; show (out + 135) % 2^256 = _; omega
  intro v12 h12
  have h12 : v12 = 0 := by rw [h12]; show (if v11 < base then 1 else 0) = 0; split <;> omega
  intro v13 h13
  refine ⟨show v13 ≠ 0 by rw [h13]; show (if v12 = 0 then 1 else 0) ≠ 0; rw [h12]; decide, ?_, rfl, rfl, rfl⟩
  simp only [Sim.vals, List.map_cons, List.map_nil]
  rw [SP.X_val hx (x := x) rfl]
  rfl

theorem segQ (hp : 32 ≤ p) (hp' : p < 2^64) {w b : Nat} (hw : w = wordAt m p)
    (hb : b = wand (wand (wadd (wand w (R16 0x7fff)) (R16 0xffb)) w) (R16 0x8000)) {r0 : Nat} :
    Run E ⟨P.lq, [acc, nx, out, base, p, r, h, s1, x, r0] ++ T, m, rds⟩ buf
    ⟨P.inn, [b, b, w, 16, acc, nx, out, base, p - 32, r, h, s1, x, r0] ++ T, m, rds⟩ buf := by
  refine seg hI hf W.q (by decide) ?_ [acc, nx, out, base, p, r, h, s1, x, r0] ?_ ?_
  · intro a ha
    simp only [lqst, List.mem_cons, List.not_mem_nil, or_false] at ha
    rcases ha with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> first | exact P.X_bd _ _ (by decide) | exact Nat.le_of_ble_eq_true rfl
  · simp only [lqst, Sim.vals, List.map_cons, List.map_nil]
    rw [SP.X_val hx (x := x) rfl]
    rfl
  intro v11 h11
  have h11 : v11 = w := h11.trans hw.symm
  subst h11
  intro v12 h12
  have h12 : v12 = p - 32 := by
    rw [h12.trans (pv_wadd E p 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0 _ _),
      show 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0 = 2^256 - 32 by decide]
    exact wadd_neg (by omega) (by omega) (by decide)
  intro v13 h13
  have h13 := h13.trans (pv_wand E v11 0x7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff _ _)
  intro v14 h14
  have h14 := h14.trans (pv_wadd E v13 0xffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb _ _)
  intro v15 h15
  have h15 := h15.trans (pv_wand E v14 v11 _ _)
  intro v16 h16
  have h16 := h16.trans (pv_wand E v15 0x8000800080008000800080008000800080008000800080008000800080008000 _ _)
  have h16 : v16 = b := by
    rw [hb, h16, h15, h14, h13, show 0x7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff = R16 0x7fff by decide,
      show 0xffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb0ffb = R16 0xffb by decide,
      show 0x8000800080008000800080008000800080008000800080008000800080008000 = R16 0x8000 by decide]
  refine ⟨?_, rfl, rfl, rfl⟩
  simp only [Sim.vals, List.map_cons, List.map_nil]
  rw [SP.X_val hx (x := x) rfl, ← h16, ← h12]
  rfl

omit W hI hf hx in
theorem in_bd (P : SP) : ∀ a ∈ inst P, a.bd 15 := by
  intro a ha
  simp only [inst, List.mem_cons, List.not_mem_nil, or_false] at ha
  rcases ha with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> first | exact P.X_bd _ _ (by decide) | exact Nat.le_of_ble_eq_true rfl

omit W hI hf hx in
theorem in_vals (hx : P.okx x) (h0 b b' w c r0 : Nat) : Sim.vals (rl h0 [b, b', w, c, acc, nx, out, base, p, r, h, s1, x, r0]) (inst P) =
    [b, b', w, c, acc, nx, out, base, p, r, h, s1, x, r0] := by
  simp only [inst, Sim.vals, List.map_cons, List.map_nil]
  rw [SP.X_val hx (x := x) rfl]
  rfl

/-- One turn of the loop of the rejections. -/
theorem segC {b w c r0 : Nat} (h0 : b ≠ 0) (hc : 0 < c) (hc' : c ≤ 16) {b' w' : Nat}
    (hw : w' = wxor (wand (wxor (wshr 16 w) w) (wadd (wshr 15 (wand b (wsub 0 b))) (2^256 - 1))) (wshr 16 w))
    (hb : b' = wshr 16 (wxor b (wand b (wsub 0 b)))) :
    Run E ⟨P.inn, [b, b, w, c, acc, nx, out, base, p, r, h, s1, x, r0] ++ T, m, rds⟩ buf
    ⟨P.inn, [b', b', w', c - 1, acc, nx, out, base, p, r, h, s1, x, r0] ++ T, m, rds⟩ buf := by
  refine seg hI hf W.c (by decide) (in_bd P) [b, b, w, c, acc, nx, out, base, p, r, h, s1, x, r0] (in_vals hx _ _ _ _ _ _) ?_
  refine ⟨h0, ?_⟩
  intro v15 h15
  have h15 := h15.trans (pv_wsub E 0 b _ _)
  intro v16 h16
  have h16 := h16.trans (pv_wand E b v15 _ _)
  intro v17 h17
  have h17 := h17.trans (pv_wshr E 16 w _ _)
  intro v18 h18
  have h18 := h18.trans (pv_wshr E 15 v16 _ _)
  intro v19 h19
  have h19 := h19.trans (pv_wadd E v18 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff _ _)
  intro v20 h20
  have h20 := h20.trans (pv_wxor E v17 w _ _)
  intro v21 h21
  have h21 := h21.trans (pv_wand E v20 v19 _ _)
  intro v22 h22
  have h22 := h22.trans (pv_wxor E v21 v17 _ _)
  intro v23 h23
  have h23 := h23.trans (pv_wxor E b v16 _ _)
  intro v24 h24
  have h24 := h24.trans (pv_wshr E 16 v23 _ _)
  intro v25 h25
  have h25 : v25 = c - 1 := by
    rw [h25.trans (pv_wadd E c 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff _ _),
      show 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff = 2^256 - 1 by decide]
    exact wadd_neg (by omega) (by omega) (by decide)
  have e1 : v22 = w' := by
    rw [hw, h22, h21, h20, h19, h18, h17, h16, h15, show 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff = 2^256 - 1 by decide]
  have e2 : v24 = b' := by rw [hb, h24, h23, h16, h15]
  refine ⟨?_, rfl, rfl, rfl⟩
  simp only [Sim.vals, List.map_cons, List.map_nil]
  rw [SP.X_val hx (x := x) rfl, ← e1, ← e2, ← h25]
  rfl

omit W hI hf hx in
/-- The events of the last piece, when the mask is 0. -/
theorem playD {cs : Sl} {bb z : Bool} {c0 c w g : Nat} {ρ : Nat → Nat} (e1 : ρ 1 = 0) (e3 : ρ 3 = w) (e4 : ρ 4 = c0) (e5 : ρ 5 = acc) (e10 : ρ 10 = r)
    (e12 : ρ 12 = s1) (e14 : ρ 14 = r) (ecs : cs = .v 4 ∧ c0 = c ∨ cs = .v 10 ∧ r = c)
    (hb : bif bb then c0 ≤ r else r < c0) (hz : bif z then r ≠ c else r = c) (hcr : c ≤ r) (hr : r < 2^64) (ha : acc < 2^256)
    (hg : g = wordAt m (wadd (wadd s1 (wshl 1 r)) P.off))
    (hw : w < 2^256) (hc : c ≤ 16) (ht : ∀ j, j < c → d16 w j < Q5) (hg' : ∀ j, j < c → d16 g j ≤ 24578)
    (hs : rsum (fun j => cen (d16 w j) (d16 g j)) c ≤ acc) {Q : (Nat → Nat) → (Nat → Nat) → Nat → List Nat → Prop}
    (hQ : ∀ ρ' : Nat → Nat, (∀ i, i < 15 → ρ' i = ρ i) → ρ' 74 = acc - rsum (fun j => cen (d16 w j) (d16 g j)) c → ρ' 75 = r - c → Q ρ' m rds buf) :
    Play E Q (evD P cs bb z) 15 ρ m rds buf := by
  have hcs : ∀ ρ' : Nat → Nat, (∀ i, i < 15 → ρ' i = ρ i) → cs.val ρ' = c := by
    intro ρ' hρ
    rcases ecs with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩
    · exact (hρ 4 (by decide)).trans e4
    · exact (hρ 10 (by decide)).trans e10
  have l14 : ∀ i, i < 15 → ρ i = ρ i := fun _ _ => rfl
  subst e3 e5 e10 e12
  refine ⟨e1, ?_⟩
  intro v15 h15
  have h15 : v15 = if ρ 10 < c0 then 1 else 0 := by rw [← e4]; exact h15
  have l15 := upd_lo (n := 15) (w := v15) l14 (by decide)
  refine ⟨?_, ?_⟩
  · cases bb with
    | true => show v15 = 0; have hb : c0 ≤ ρ 10 := hb; rw [h15]; exact ite_eq_right (by omega)
    | false => show v15 ≠ 0; have hb : ρ 10 < c0 := hb; rw [h15, ite_eq_left hb]; decide
  intro v16 h16
  have h16 := h16.trans (pv_wshl E 1 (ρ 10) _ _)
  have l16 := upd_lo (n := 16) (w := v16) l15 (by decide)
  intro v17 h17
  have h17 := h17.trans (pv_wadd E (ρ 12) v16 _ _)
  have l17 := upd_lo (n := 17) (w := v17) l16 (by decide)
  intro v18 h18
  have h18 := h18.trans (pv_wadd E v17 P.off _ _)
  have l18 := upd_lo (n := 18) (w := v18) l17 (by decide)
  intro v19 h19
  have h19 : v19 = g := by
    have h19 : v19 = wordAt m v18 := h19
    rw [h19, hg, h18, h17, h16]
  have l19 := upd_lo (n := 19) (w := v19) l18 (by decide)
  subst h19
  intro v20 h20
  have h20 := h20.trans (pv_wand E (ρ 3) 0x7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff _ _)
  have l20 := upd_lo (n := 20) (w := v20) l19 (by decide)
  intro v21 h21
  have h21 := h21.trans (pv_wadd E v20 0x6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd _ _)
  have l21 := upd_lo (n := 21) (w := v21) l20 (by decide)
  intro v22 h22
  have h22 := h22.trans (pv_wand E v21 (ρ 3) _ _)
  have l22 := upd_lo (n := 22) (w := v22) l21 (by decide)
  intro v23 h23
  have h23 := h23.trans (pv_wshr E 15 v22 _ _)
  have l23 := upd_lo (n := 23) (w := v23) l22 (by decide)
  intro v24 h24
  have h24 := h24.trans (pv_wand E v23 0x1000100010001000100010001000100010001000100010001000100010001 _ _)
  have l24 := upd_lo (n := 24) (w := v24) l23 (by decide)
  intro v25 h25
  have h25 := h25.trans (pv_wmul E v24 36867 _ _)
  have l25 := upd_lo (n := 25) (w := v25) l24 (by decide)
  intro v26 h26
  have h26 := h26.trans (pv_wsub E (ρ 3) v25 _ _)
  have l26 := upd_lo (n := 26) (w := v26) l25 (by decide)
  intro v27 h27
  have h27 := h27.trans (pv_wadd E v26 v19 _ _)
  have l27 := upd_lo (n := 27) (w := v27) l26 (by decide)
  intro v28 h28
  have h28 := h28.trans (pv_wshr E 12 v27 _ _)
  have l28 := upd_lo (n := 28) (w := v28) l27 (by decide)
  intro v29 h29
  have h29 := h29.trans (pv_wand E v28 0xf000f000f000f000f000f000f000f000f000f000f000f000f000f000f000f _ _)
  have l29 := upd_lo (n := 29) (w := v29) l28 (by decide)
  intro v30 h30
  have h30 := h30.trans (pv_wadd E v29 0x1000100010001000100010001000100010001000100010001000100010001 _ _)
  have l30 := upd_lo (n := 30) (w := v30) l29 (by decide)
  intro v31 h31
  have h31 := h31.trans (pv_wmul E v30 11 _ _)
  have l31 := upd_lo (n := 31) (w := v31) l30 (by decide)
  intro v32 h32
  have h32 := h32.trans (pv_wshr E 5 v31 _ _)
  have l32 := upd_lo (n := 32) (w := v32) l31 (by decide)
  intro v33 h33
  have h33 := h33.trans (pv_wand E v32 0xf000f000f000f000f000f000f000f000f000f000f000f000f000f000f000f _ _)
  have l33 := upd_lo (n := 33) (w := v33) l32 (by decide)
  intro v34 h34
  have h34 := h34.trans (pv_wmul E v33 12289 _ _)
  have l34 := upd_lo (n := 34) (w := v34) l33 (by decide)
  intro v35 h35
  have h35 := h35.trans (pv_wsub E v27 v34 _ _)
  have l35 := upd_lo (n := 35) (w := v35) l34 (by decide)
  intro v36 h36
  have h36 : v36 = wshl 4 c := by
    have := h36.trans (pv_wshl E 4 _ _ _)
    rw [hcs _ l35] at this; exact this
  have l36 := upd_lo (n := 36) (w := v36) l35 (by decide)
  intro v37 h37
  have h37 := h37.trans (pv_wshl E v36 1 _ _)
  have l37 := upd_lo (n := 37) (w := v37) l36 (by decide)
  intro v38 h38
  have h38 := h38.trans (pv_wadd E v37 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff _ _)
  have l38 := upd_lo (n := 38) (w := v38) l37 (by decide)
  intro v39 h39
  have h39 := h39.trans (pv_wadd E v35 0x67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff _ _)
  have l39 := upd_lo (n := 39) (w := v39) l38 (by decide)
  intro v40 h40
  have h40 := h40.trans (pv_wshr E 15 v39 _ _)
  have l40 := upd_lo (n := 40) (w := v40) l39 (by decide)
  intro v41 h41
  have h41 := h41.trans (pv_wand E v40 0x1000100010001000100010001000100010001000100010001000100010001 _ _)
  have l41 := upd_lo (n := 41) (w := v41) l40 (by decide)
  intro v42 h42
  have h42 := h42.trans (pv_wmul E v41 12289 _ _)
  have l42 := upd_lo (n := 42) (w := v42) l41 (by decide)
  intro v43 h43
  have h43 := h43.trans (pv_wsub E v35 v42 _ _)
  have l43 := upd_lo (n := 43) (w := v43) l42 (by decide)
  intro v44 h44
  have h44 := h44.trans (pv_wadd E v43 0x1800180018001800180018001800180018001800180018001800180018001800 _ _)
  have l44 := upd_lo (n := 44) (w := v44) l43 (by decide)
  intro v45 h45
  have h45 := h45.trans (pv_wand E v44 v38 _ _)
  have l45 := upd_lo (n := 45) (w := v45) l44 (by decide)
  intro v46 h46
  have h46 := h46.trans (pv_wsub E 0x3000300030003000300030003000300030003000300030003000300030003000 v45 _ _)
  have l46 := upd_lo (n := 46) (w := v46) l45 (by decide)
  intro v47 h47
  have h47 := h47.trans (pv_wshr E 128 v46 _ _)
  have l47 := upd_lo (n := 47) (w := v47) l46 (by decide)
  intro v48 h48
  have h48 := h48.trans (pv_wshl E 128 v46 _ _)
  have l48 := upd_lo (n := 48) (w := v48) l47 (by decide)
  intro v49 h49
  have h49 := h49.trans (pv_wor E v48 v47 _ _)
  have l49 := upd_lo (n := 49) (w := v49) l48 (by decide)
  intro v50 h50
  have h50 := h50.trans (pv_wshr E 64 v49 _ _)
  have l50 := upd_lo (n := 50) (w := v50) l49 (by decide)
  intro v51 h51
  have h51 := h51.trans (pv_wshl E 64 v49 _ _)
  have l51 := upd_lo (n := 51) (w := v51) l50 (by decide)
  intro v52 h52
  have h52 := h52.trans (pv_wand E v50 0xffffffffffffffff0000000000000000ffffffffffffffff _ _)
  have l52 := upd_lo (n := 52) (w := v52) l51 (by decide)
  intro v53 h53
  have h53 := h53.trans (pv_wand E v51 0xffffffffffffffff0000000000000000ffffffffffffffff0000000000000000 _ _)
  have l53 := upd_lo (n := 53) (w := v53) l52 (by decide)
  intro v54 h54
  have h54 := h54.trans (pv_wor E v53 v52 _ _)
  have l54 := upd_lo (n := 54) (w := v54) l53 (by decide)
  intro v55 h55
  have h55 := h55.trans (pv_wshr E 32 v54 _ _)
  have l55 := upd_lo (n := 55) (w := v55) l54 (by decide)
  intro v56 h56
  have h56 := h56.trans (pv_wand E v51 0xffffffff000000000000000000000000ffffffff0000000000000000 _ _)
  have l56 := upd_lo (n := 56) (w := v56) l55 (by decide)
  intro v57 h57
  have h57 := h57.trans (pv_wand E v50 0xffffffff000000000000000000000000ffffffff _ _)
  have l57 := upd_lo (n := 57) (w := v57) l56 (by decide)
  intro v58 h58
  have h58 := h58.trans (pv_wor E v57 v56 _ _)
  have l58 := upd_lo (n := 58) (w := v58) l57 (by decide)
  intro v59 h59
  have h59 := h59.trans (pv_wshl E 32 v58 _ _)
  have l59 := upd_lo (n := 59) (w := v59) l58 (by decide)
  intro v60 h60
  have h60 := h60.trans (pv_wand E v55 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff _ _)
  have l60 := upd_lo (n := 60) (w := v60) l59 (by decide)
  intro v61 h61
  have h61 := h61.trans (pv_wor E v59 v60 _ _)
  have l61 := upd_lo (n := 61) (w := v61) l60 (by decide)
  intro v62 h62
  have h62 := h62.trans (pv_wshr E 16 v61 _ _)
  have l62 := upd_lo (n := 62) (w := v62) l61 (by decide)
  intro v63 h63
  have h63 := h63.trans (pv_wand E v62 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff _ _)
  have l63 := upd_lo (n := 63) (w := v63) l62 (by decide)
  intro v64 h64
  have h64 := h64.trans (pv_wshr E 16 v45 _ _)
  have l64 := upd_lo (n := 64) (w := v64) l63 (by decide)
  intro v65 h65
  have h65 := h65.trans (pv_wand E v64 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff _ _)
  have l65 := upd_lo (n := 65) (w := v65) l64 (by decide)
  intro v66 h66
  have h66 := h66.trans (pv_wmul E v65 v63 _ _)
  have l66 := upd_lo (n := 66) (w := v66) l65 (by decide)
  intro v67 h67
  have h67 := h67.trans (pv_wand E v59 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff _ _)
  have l67 := upd_lo (n := 67) (w := v67) l66 (by decide)
  intro v68 h68
  have h68 := h68.trans (pv_wand E v55 0xffff000000000000ffff000000000000ffff000000000000ffff _ _)
  have l68 := upd_lo (n := 68) (w := v68) l67 (by decide)
  intro v69 h69
  have h69 := h69.trans (pv_wor E v68 v67 _ _)
  have l69 := upd_lo (n := 69) (w := v69) l68 (by decide)
  intro v70 h70
  have h70 := h70.trans (pv_wand E v45 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff _ _)
  have l70 := upd_lo (n := 70) (w := v70) l69 (by decide)
  intro v71 h71
  have h71 := h71.trans (pv_wmul E v70 v69 _ _)
  have l71 := upd_lo (n := 71) (w := v71) l70 (by decide)
  intro v72 h72
  have h72 := h72.trans (pv_wadd E v71 v66 _ _)
  have l72 := upd_lo (n := 72) (w := v72) l71 (by decide)
  intro v73 h73
  have h73 := h73.trans (pv_wshr E 224 v72 _ _)
  have l73 := upd_lo (n := 73) (w := v73) l72 (by decide)
  have K := word_ok E hw hc ht hg' h20 h21 h22 h23 h24 h25 h26 h27 h28 h29 h30 h31 h32 h33 h34 h35 h36 h37 h38 h39 h40 h41 h42 h43 h44 h45 h46 h47 h48 h49 h50 h51 h52 h53 h54 h55 h56 h57 h58 h59 h60 h61 h62 h63 h64 h65 h66 h67 h68 h69 h70 h71 h72 h73
  intro v74 h74
  have h74 := h74.trans (pv_wsub E (ρ 5) v73 _ _)
  have h74 : v74 = ρ 5 - rsum (fun j => cen (d16 (ρ 3) j) (d16 v19 j)) c := by
    rw [h74, K]
    generalize rsum _ c = S at hs
    show (ρ 5 + (2^256 - S % 2^256)) % 2^256 = _
    omega
  have l74 := upd_lo (n := 74) (w := v74) l73 (by decide)
  intro v75 h75
  have h75 : v75 = ρ 10 - c := by
    have a := h75.trans (pv_wsub E (ρ 10) _ _ _)
    rw [hcs _ l74] at a
    rw [a]
    show (ρ 10 + (2^256 - c % 2^256)) % 2^256 = _
    omega
  have l75 := upd_lo (n := 75) (w := v75) l74 (by decide)
  intro v76 h76
  have h76 : v76 = if ρ 10 = c then 1 else 0 := by
    have q : ∀ ρ1 : Nat → Nat, (∀ i, i < 15 → ρ1 i = ρ i) → (Sl.v 14).val ρ1 = ρ 10 := fun ρ1 h => (h 14 (by decide)).trans e14
    have a := h76.trans (pv_weq E _ _ _ _)
    rw [hcs _ l75, q _ l75] at a
    exact a
  have l76 := upd_lo (n := 76) (w := v76) l75 (by decide)
  refine ⟨?_, hQ _ l76 h74 h75⟩
  cases z with
  | true => show v76 = 0; have hz : ρ 10 ≠ c := hz; rw [h76]; exact ite_eq_right hz
  | false => show v76 ≠ 0; have hz : ρ 10 = c := hz; rw [h76, ite_eq_left hz]; decide

end
end Falcon4x
