/- SPDX-License-Identifier: MIT
   What the sampler does with a word of candidates once the rejected ones are gone: the first c lanes t are reduced,
   the fields of s1 are added, and the word gives the sum of the v (2H - v), v = (t + g + H) mod q, H = (q - 1) / 2. -/
import Falcon4x.SampC
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm3 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- v (2H - v) with v = (t + g + H) mod q. -/
def cen (t g : Nat) : Nat := (t + g + 6144) % 12289 * (12288 - (t + g + 6144) % 12289)

theorem rsum_congr {f g : Nat → Nat} : ∀ (n : Nat), (∀ j, j < n → f j = g j) → rsum f n = rsum g n
  | 0, _ => rfl
  | n + 1, h => by unfold rsum; rw [rsum_congr n fun j hj => h j (by omega), h n (by omega)]

theorem rsum_zero {f : Nat → Nat} (c : Nat) : ∀ (n : Nat), c ≤ n → (∀ j, c ≤ j → j < n → f j = 0) → rsum f n = rsum f c := by
  intro n
  induction n with
  | zero => intro h _; rw [show c = 0 by omega]
  | succ n ih =>
    intro h z
    rcases Nat.lt_or_ge n c with k | k
    · rw [show c = n + 1 by omega]
    · show rsum f n + f n = _; rw [ih k fun j a b => z j a (by omega), z n k (by omega)]; exact Nat.add_zero _

/-- The reduction of x < 5q shifted by H, as computed. -/
theorem red_ok (x : Nat) (hx : x < 61445) :
    let u := 11 * (x / 4096 + 1) / 32
    12289 * u ≤ x + 6144 ∧ x + 6144 - 12289 * u < 2 * 12289 ∧ 11 * (x / 4096 + 1) < 512 ∧
    x + 6144 - 12289 * u - 12289 * (if 12289 ≤ x + 6144 - 12289 * u then 1 else 0) = (x + 6144) % 12289 := by
  have h : x / 4096 < 16 := by omega
  generalize hy : x / 4096 = y at h ⊢
  have a : 4096 * y ≤ x := by omega
  have b : x < 4096 * y + 4096 := by omega
  rcases (by omega : y = 0 ∨ y = 1 ∨ y = 2 ∨ y = 3 ∨ y = 4 ∨ y = 5 ∨ y = 6 ∨ y = 7 ∨ y = 8 ∨ y = 9 ∨ y = 10 ∨ y = 11 ∨ y = 12 ∨ y = 13 ∨ y = 14 ∨ y = 15) with
    h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h <;> subst h <;> clear hy h <;> dsimp only <;> split <;> omega

theorem and1 (x : Nat) (h : x < 2) : x &&& 1 = x := by
  rcases (by omega : x = 0 ∨ x = 1) with h | h <;> subst h <;> rfl

theorem and15 (x : Nat) : x &&& 15 = x % 16 := Nat.and_two_pow_sub_one_eq_mod x 4

theorem low_mask (c : Nat) (hc : c ≤ 16) : wadd (wshl (wshl 4 c) 1) (2^256 - 1) = 2^(16 * c) - 1 := by
  have h : ∀ c, c < 17 → wadd (wshl (wshl 4 c) 1) (2^256 - 1) = 2^(16 * c) - 1 := by decide
  exact h c (by omega)

theorem pv_wand (E : Env3) (a b : Nat) (m : Nat → Nat) (r : Nat) : pv E 22 [a, b] m r = wand a b := rfl
theorem pv_wadd (E : Env3) (a b : Nat) (m : Nat → Nat) (r : Nat) : pv E 1 [a, b] m r = wadd a b := rfl
theorem pv_wshr (E : Env3) (a b : Nat) (m : Nat → Nat) (r : Nat) : pv E 28 [a, b] m r = wshr a b := rfl
theorem pv_wshl (E : Env3) (a b : Nat) (m : Nat → Nat) (r : Nat) : pv E 27 [a, b] m r = wshl a b := rfl
theorem pv_wmul (E : Env3) (a b : Nat) (m : Nat → Nat) (r : Nat) : pv E 2 [a, b] m r = wmul a b := rfl
theorem pv_wsub (E : Env3) (a b : Nat) (m : Nat → Nat) (r : Nat) : pv E 3 [a, b] m r = wsub a b := rfl
theorem pv_wor (E : Env3) (a b : Nat) (m : Nat → Nat) (r : Nat) : pv E 23 [a, b] m r = wor a b := rfl

theorem wand_comm (a b : Nat) : wand a b = wand b a := Nat.and_comm ..

theorem wand_lt (a b : Nat) (h : a < 2^256) : wand a b < 2^256 := Nat.lt_of_le_of_lt Nat.and_le_left h

theorem wor_lt (a b : Nat) (h : a < 2^256) (h' : b < 2^256) : wor a b < 2^256 := Nat.or_lt_two_pow h h'

theorem wshl_lt (s x : Nat) : wshl s x < 2^256 := by unfold wshl; split <;> first | exact Nat.mod_lt _ (by decide) | decide
theorem wshr_le (s x : Nat) : wshr s x ≤ x := by unfold wshr; split <;> first | exact Nat.div_le_self _ _ | exact Nat.zero_le _

theorem word_ok (E0 : Env3) {w g c v20 v21 v22 v23 v24 v25 v26 v27 v28 v29 v30 v31 v32 v33 v34 v35 v36 v37 v38 v39 v40 v41 v42 v43 v44 v45 v46 v47 v48 v49 v50 v51 v52 v53 v54 v55 v56 v57 v58 v59 v60 v61 v62 v63 v64 v65 v66 v67 v68 v69 v70 v71 v72 v73 : Nat}
    (hw : w < 2^256) (hc : c ≤ 16) (ht : ∀ j, j < c → d16 w j < Q5) (hg : ∀ j, j < c → d16 g j ≤ 24578)
    (h20 : v20 = wand w 0x7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff)
    (h21 : v21 = wadd v20 0x6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd)
    (h22 : v22 = wand v21 w)
    (h23 : v23 = wshr 15 v22)
    (h24 : v24 = wand v23 0x1000100010001000100010001000100010001000100010001000100010001)
    (h25 : v25 = wmul v24 36867)
    (h26 : v26 = wsub w v25)
    (h27 : v27 = wadd v26 g)
    (h28 : v28 = wshr 12 v27)
    (h29 : v29 = wand v28 0xf000f000f000f000f000f000f000f000f000f000f000f000f000f000f000f)
    (h30 : v30 = wadd v29 0x1000100010001000100010001000100010001000100010001000100010001)
    (h31 : v31 = wmul v30 11)
    (h32 : v32 = wshr 5 v31)
    (h33 : v33 = wand v32 0xf000f000f000f000f000f000f000f000f000f000f000f000f000f000f000f)
    (h34 : v34 = wmul v33 12289)
    (h35 : v35 = wsub v27 v34)
    (h36 : v36 = wshl 4 c)
    (h37 : v37 = wshl v36 1)
    (h38 : v38 = wadd v37 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
    (h39 : v39 = wadd v35 0x67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff)
    (h40 : v40 = wshr 15 v39)
    (h41 : v41 = wand v40 0x1000100010001000100010001000100010001000100010001000100010001)
    (h42 : v42 = wmul v41 12289)
    (h43 : v43 = wsub v35 v42)
    (h44 : v44 = wadd v43 0x1800180018001800180018001800180018001800180018001800180018001800)
    (h45 : v45 = wand v44 v38)
    (h46 : v46 = wsub 0x3000300030003000300030003000300030003000300030003000300030003000 v45)
    (h47 : v47 = wshr 128 v46)
    (h48 : v48 = wshl 128 v46)
    (h49 : v49 = wor v48 v47)
    (h50 : v50 = wshr 64 v49)
    (h51 : v51 = wshl 64 v49)
    (h52 : v52 = wand v50 0xffffffffffffffff0000000000000000ffffffffffffffff)
    (h53 : v53 = wand v51 0xffffffffffffffff0000000000000000ffffffffffffffff0000000000000000)
    (h54 : v54 = wor v53 v52)
    (h55 : v55 = wshr 32 v54)
    (h56 : v56 = wand v51 0xffffffff000000000000000000000000ffffffff0000000000000000)
    (h57 : v57 = wand v50 0xffffffff000000000000000000000000ffffffff)
    (h58 : v58 = wor v57 v56)
    (h59 : v59 = wshl 32 v58)
    (h60 : v60 = wand v55 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff)
    (h61 : v61 = wor v59 v60)
    (h62 : v62 = wshr 16 v61)
    (h63 : v63 = wand v62 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff)
    (h64 : v64 = wshr 16 v45)
    (h65 : v65 = wand v64 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff)
    (h66 : v66 = wmul v65 v63)
    (h67 : v67 = wand v59 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff)
    (h68 : v68 = wand v55 0xffff000000000000ffff000000000000ffff000000000000ffff)
    (h69 : v69 = wor v68 v67)
    (h70 : v70 = wand v45 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff)
    (h71 : v71 = wmul v70 v69)
    (h72 : v72 = wadd v71 v66)
    (h73 : v73 = wshr 224 v72) :
    v73 = rsum (fun j => cen (d16 w j) (d16 g j)) c := by
  rw [show 0x7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff = R16 0x7fff by decide] at h20
  rw [show 0x6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd = R16 0x6ffd by decide] at h21
  rw [show 0x1000100010001000100010001000100010001000100010001000100010001 = R16 1 by decide] at h24 h30 h41
  rw [show 0xf000f000f000f000f000f000f000f000f000f000f000f000f000f000f000f = R16 15 by decide] at h29 h33
  rw [show 0x67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff = R16 0x67ff by decide] at h39
  rw [show 0x1800180018001800180018001800180018001800180018001800180018001800 = R16 0x1800 by decide] at h44
  rw [show 0x3000300030003000300030003000300030003000300030003000300030003000 = R16 0x3000 by decide] at h46
  rw [show 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff = 2^256 - 1 by decide] at h38
  -- t minus 3q if it can
  let e : Nat → Nat := fun j => if 36867 ≤ d16 w j then 1 else 0
  have l24 : ∀ j, j < c → d16 v24 j = e j := by
    intro j hj
    have a := ge_lane w 0x6ffd j hw (by decide) (by omega)
    rw [h24, h23, d16_shr _ _ _ _ (by decide) (by decide) (by omega), h22, h21, h20, a]
    show (if _ then 1 else 0) &&& 1 = if _ then 1 else 0
    split <;> split <;> first | rfl | omega
  let x : Nat → Nat := fun j => d16 w j - 36867 * e j + d16 g j
  have x5 : ∀ j, j < c → x j < 61445 ∧ x j % 12289 = (d16 w j + d16 g j) % 12289 ∧ (x j : Int) = d16 w j - 36867 * e j + d16 g j := by
    intro j hj
    have a := ht j hj; have b := hg j hj
    unfold Q5 at a
    show d16 w j - 36867 * (if _ then 1 else 0) + d16 g j < _ ∧ (d16 w j - 36867 * (if _ then 1 else 0) + d16 g j) % _ = _ ∧
      ((d16 w j - 36867 * (if _ then 1 else 0) + d16 g j : Nat) : Int) = d16 w j - 36867 * ((if _ then 1 else 0 : Nat) : Int) + d16 g j
    split <;> omega
  have r24 : RI c v24 fun j => (e j : Int) := (RI.lanes v24 c).congr fun j hj => by rw [l24 j hj]
  have r27 : RI c v27 fun j => (x j : Int) := by
    rw [h27, h26, h25]
    refine (RI.add hc (RI.sub hc (RI.lanes w c) (RI.mul 36867 hc r24)) (RI.lanes g c)).congr fun j hj => ?_
    rw [(x5 j hj).2.2]; rfl
  have l27 : ∀ j, j < c → d16 v27 j = x j := by
    intro j hj
    have := r27.ext (fun j hj => by have := (x5 j hj).1; omega) j hj
    omega
  -- the quotient
  have l29 : ∀ j, j < c → d16 v29 j = x j / 4096 := by
    intro j hj
    have := (x5 j hj).1
    rw [h29, h28, d16_shr _ _ _ _ (by decide) (by decide) (by omega), l27 j hj, and15]; omega
  have r31 : RI c v31 fun j => ((11 * (x j / 4096 + 1) : Nat) : Int) := by
    rw [h31, h30]
    refine (RI.mul 11 hc (RI.add hc (RI.lanes v29 c) (RI.r16 (m := 1) (by decide) hc))).congr fun j hj => ?_
    rw [l29 j hj]; omega
  have l31 : ∀ j, j < c → d16 v31 j = 11 * (x j / 4096 + 1) := by
    intro j hj
    have := r31.ext (fun j hj => by have := (x5 j hj).1; omega) j hj
    omega
  let u : Nat → Nat := fun j => 11 * (x j / 4096 + 1) / 32
  have R := fun j hj => red_ok (x j) (x5 j hj).1
  have r33 : RI c v33 fun j => (u j : Int) := (RI.lanes v33 c).congr fun j hj => by
    have := (R j hj).2.2.1
    rw [h33, h32, d16_shr _ _ _ _ (by decide) (by decide) (by omega), l31 j hj, and15, Nat.mod_eq_of_lt (by omega)]
  have r35 : RI c v35 fun j => (x j : Int) - 12289 * u j := by
    rw [h35, h34]
    exact (RI.sub hc r27 (RI.mul 12289 hc r33)).congr fun j hj => rfl
  let f : Nat → Nat := fun j => if 12289 ≤ x j + 6144 - 12289 * u j then 1 else 0
  have l41 : ∀ j, j < c → d16 v41 j = f j := by
    intro j hj
    have r39 : RI c v39 fun j => (x j : Int) - 12289 * u j + 0x67ff := by
      rw [h39]; exact RI.add hc r35 (RI.r16 (m := 0x67ff) (by decide) hc)
    have q := r39.ext (fun j hj => by have := (R j hj).1; have := (R j hj).2.1; dsimp only [u] at *; omega) j hj
    have a := (R j hj).1; have b := (R j hj).2.1
    rw [h41, h40, d16_shr _ _ _ _ (by decide) (by decide) (by omega), and1 _ (by have := d16_lt v39 j; omega)]
    show _ = if _ then 1 else 0
    dsimp only [u] at q a b ⊢
    split <;> omega
  let v : Nat → Nat := fun j => (d16 w j + d16 g j + 6144) % 12289
  have r44 : RI c v44 fun j => (v j : Int) := by
    have r41 : RI c v41 fun j => (f j : Int) := (RI.lanes v41 c).congr fun j hj => by rw [l41 j hj]
    rw [h44, h43, h42]
    refine (RI.add hc (RI.sub hc r35 (RI.mul 12289 hc r41)) (RI.r16 (m := 0x1800) (by decide) hc)).congr fun j hj => ?_
    have a := (R j hj).1; have b := (R j hj).2.2.2; have d := (x5 j hj).2.1
    dsimp only [v, u, f] at a b ⊢
    split at b <;> rename_i s <;> simp only [s, ite_true, ite_false] <;> omega
  have l44 : ∀ j, j < c → d16 v44 j = v j := by
    intro j hj
    have := r44.ext (fun j hj => by dsimp only [v]; omega) j hj
    omega
  -- the word that is kept
  have m38 : v38 = 2^(16 * c) - 1 := by rw [h38, h37, h36]; exact low_mask c hc
  have l45 : ∀ j, d16 v45 j = if j < c then v j else 0 := by
    intro j
    have e : v45 = v44 % 2^(16 * c) := by rw [h45, m38]; exact Nat.and_two_pow_sub_one_eq_mod _ _
    split
    · rename_i hj; rw [e, d16_mod _ _ _ hj, l44 j hj]
    · rw [e]
      unfold d16
      rw [Nat.div_eq_of_lt]
      exact Nat.lt_of_lt_of_le (Nat.mod_lt _ (Nat.pow_pos (by decide))) (Nat.pow_le_pow_right (by decide) (by omega))
  have b45 : ∀ j, d16 v45 j ≤ 12288 := by intro j; rw [l45]; dsimp only [v]; split <;> omega
  have l46 : ∀ j, j < 16 → d16 v46 j = 12288 - d16 v45 j := by
    intro j hj
    have r : RI 16 v46 fun j => (12288 : Int) - d16 v45 j := by
      rw [h46]; exact RI.sub (Nat.le_refl _) (RI.r16 (m := 0x3000) (by decide) (Nat.le_refl _)) (RI.lanes v45 16)
    have := r.ext (fun j _ => by have := b45 j; omega) j hj
    have := b45 j; omega
  have lt46 : v46 < 2^256 := by rw [h46]; exact Nat.mod_lt _ (by decide)
  have lt45 : v45 < 2^256 := by rw [h45, h44]; exact wand_lt _ _ (Nat.mod_lt _ (by decide))
  have lt47 : v47 < 2^256 := by rw [h47]; exact Nat.lt_of_le_of_lt (wshr_le _ _) (by assumption)
  have lt48 : v48 < 2^256 := by rw [h48]; exact wshl_lt _ _
  have lt49 : v49 < 2^256 := by rw [h49]; exact wor_lt _ _ (by assumption) (by assumption)
  have lt50 : v50 < 2^256 := by rw [h50]; exact Nat.lt_of_le_of_lt (wshr_le _ _) (by assumption)
  have lt51 : v51 < 2^256 := by rw [h51]; exact wshl_lt _ _
  have lt52 : v52 < 2^256 := by rw [h52]; exact wand_lt _ _ (by assumption)
  have lt53 : v53 < 2^256 := by rw [h53]; exact wand_lt _ _ (by assumption)
  have lt54 : v54 < 2^256 := by rw [h54]; exact wor_lt _ _ (by assumption) (by assumption)
  have lt55 : v55 < 2^256 := by rw [h55]; exact Nat.lt_of_le_of_lt (wshr_le _ _) (by assumption)
  have lt56 : v56 < 2^256 := by rw [h56]; exact wand_lt _ _ (by assumption)
  have lt57 : v57 < 2^256 := by rw [h57]; exact wand_lt _ _ (by assumption)
  have lt58 : v58 < 2^256 := by rw [h58]; exact wor_lt _ _ (by assumption) (by assumption)
  have lt59 : v59 < 2^256 := by rw [h59]; exact wshl_lt _ _
  have lt60 : v60 < 2^256 := by rw [h60]; exact wand_lt _ _ (by assumption)
  have lt61 : v61 < 2^256 := by rw [h61]; exact wor_lt _ _ (by assumption) (by assumption)
  have lt62 : v62 < 2^256 := by rw [h62]; exact Nat.lt_of_le_of_lt (wshr_le _ _) (by assumption)
  have lt63 : v63 < 2^256 := by rw [h63]; exact wand_lt _ _ (by assumption)
  have lt64 : v64 < 2^256 := by rw [h64]; exact Nat.lt_of_le_of_lt (wshr_le _ _) (by assumption)
  have lt65 : v65 < 2^256 := by rw [h65]; exact wand_lt _ _ (by assumption)
  have lt67 : v67 < 2^256 := by rw [h67]; exact wand_lt _ _ (by assumption)
  have lt68 : v68 < 2^256 := by rw [h68]; exact wand_lt _ _ (by assumption)
  have lt69 : v69 < 2^256 := by rw [h69]; exact wor_lt _ _ (by assumption) (by assumption)
  have lt70 : v70 < 2^256 := by rw [h70]; exact wand_lt _ _ (by assumption)
  let ρ : Va := ⟨fun i => if i < 45 then 0 else [v45, v46, v47, v48, v49, v50, v51, v52, v53, v54, v55, v56, v57, v58, v59, v60, v61, v62, v63, v64, v65, 0, v67, v68, v69, v70].getD (i - 45) 0, fun _ => 0⟩
  have hv : ∀ i, ρ.n i < 2^256 := by
    intro i
    show (if i < 45 then 0 else _) < _
    split
    · decide
    · rw [List.getD_eq_getElem?_getD]
      rcases h : _[i - 45]? with _ | y
      · decide
      · have := List.mem_of_getElem? h
        simp only [List.mem_cons, List.not_mem_nil, or_false] at this
        show y < _
        rcases this with h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h <;> rw [h] <;> first | assumption | decide
  have H : ∀ x ∈ opsR, ρ.n x.1 = pv E0 x.2.1 (vals ρ x.2.2) (fun _ => 0) 0 ∧ ∀ v ∈ x.2.2, v.val ρ < 2^256 := by
    refine List.forall_mem_cons.mpr ⟨⟨show v47 = pv E0 28 [128, v46] (fun _ => 0) 0 from h47.trans (pv_wshr ..).symm, List.forall_mem_cons.mpr ⟨(show 128 < 2^256 by decide), List.forall_mem_cons.mpr ⟨lt46, nofun⟩⟩⟩, ?_⟩
    refine List.forall_mem_cons.mpr ⟨⟨show v48 = pv E0 27 [128, v46] (fun _ => 0) 0 from h48.trans (pv_wshl ..).symm, List.forall_mem_cons.mpr ⟨(show 128 < 2^256 by decide), List.forall_mem_cons.mpr ⟨lt46, nofun⟩⟩⟩, ?_⟩
    refine List.forall_mem_cons.mpr ⟨⟨show v49 = pv E0 23 [v48, v47] (fun _ => 0) 0 from h49.trans (pv_wor ..).symm, List.forall_mem_cons.mpr ⟨lt48, List.forall_mem_cons.mpr ⟨lt47, nofun⟩⟩⟩, ?_⟩
    refine List.forall_mem_cons.mpr ⟨⟨show v50 = pv E0 28 [64, v49] (fun _ => 0) 0 from h50.trans (pv_wshr ..).symm, List.forall_mem_cons.mpr ⟨(show 64 < 2^256 by decide), List.forall_mem_cons.mpr ⟨lt49, nofun⟩⟩⟩, ?_⟩
    refine List.forall_mem_cons.mpr ⟨⟨show v51 = pv E0 27 [64, v49] (fun _ => 0) 0 from h51.trans (pv_wshl ..).symm, List.forall_mem_cons.mpr ⟨(show 64 < 2^256 by decide), List.forall_mem_cons.mpr ⟨lt49, nofun⟩⟩⟩, ?_⟩
    refine List.forall_mem_cons.mpr ⟨⟨show v52 = pv E0 22 [0xffffffffffffffff0000000000000000ffffffffffffffff, v50] (fun _ => 0) 0 from (h52.trans (wand_comm ..)).trans (pv_wand ..).symm, List.forall_mem_cons.mpr ⟨(show 0xffffffffffffffff0000000000000000ffffffffffffffff < 2^256 by decide), List.forall_mem_cons.mpr ⟨lt50, nofun⟩⟩⟩, ?_⟩
    refine List.forall_mem_cons.mpr ⟨⟨show v53 = pv E0 22 [0xffffffffffffffff0000000000000000ffffffffffffffff0000000000000000, v51] (fun _ => 0) 0 from (h53.trans (wand_comm ..)).trans (pv_wand ..).symm, List.forall_mem_cons.mpr ⟨(show 0xffffffffffffffff0000000000000000ffffffffffffffff0000000000000000 < 2^256 by decide), List.forall_mem_cons.mpr ⟨lt51, nofun⟩⟩⟩, ?_⟩
    refine List.forall_mem_cons.mpr ⟨⟨show v54 = pv E0 23 [v53, v52] (fun _ => 0) 0 from h54.trans (pv_wor ..).symm, List.forall_mem_cons.mpr ⟨lt53, List.forall_mem_cons.mpr ⟨lt52, nofun⟩⟩⟩, ?_⟩
    refine List.forall_mem_cons.mpr ⟨⟨show v55 = pv E0 28 [32, v54] (fun _ => 0) 0 from h55.trans (pv_wshr ..).symm, List.forall_mem_cons.mpr ⟨(show 32 < 2^256 by decide), List.forall_mem_cons.mpr ⟨lt54, nofun⟩⟩⟩, ?_⟩
    refine List.forall_mem_cons.mpr ⟨⟨show v56 = pv E0 22 [0xffffffff000000000000000000000000ffffffff0000000000000000, v51] (fun _ => 0) 0 from (h56.trans (wand_comm ..)).trans (pv_wand ..).symm, List.forall_mem_cons.mpr ⟨(show 0xffffffff000000000000000000000000ffffffff0000000000000000 < 2^256 by decide), List.forall_mem_cons.mpr ⟨lt51, nofun⟩⟩⟩, ?_⟩
    refine List.forall_mem_cons.mpr ⟨⟨show v57 = pv E0 22 [0xffffffff000000000000000000000000ffffffff, v50] (fun _ => 0) 0 from (h57.trans (wand_comm ..)).trans (pv_wand ..).symm, List.forall_mem_cons.mpr ⟨(show 0xffffffff000000000000000000000000ffffffff < 2^256 by decide), List.forall_mem_cons.mpr ⟨lt50, nofun⟩⟩⟩, ?_⟩
    refine List.forall_mem_cons.mpr ⟨⟨show v58 = pv E0 23 [v57, v56] (fun _ => 0) 0 from h58.trans (pv_wor ..).symm, List.forall_mem_cons.mpr ⟨lt57, List.forall_mem_cons.mpr ⟨lt56, nofun⟩⟩⟩, ?_⟩
    refine List.forall_mem_cons.mpr ⟨⟨show v59 = pv E0 27 [32, v58] (fun _ => 0) 0 from h59.trans (pv_wshl ..).symm, List.forall_mem_cons.mpr ⟨(show 32 < 2^256 by decide), List.forall_mem_cons.mpr ⟨lt58, nofun⟩⟩⟩, ?_⟩
    refine List.forall_mem_cons.mpr ⟨⟨show v60 = pv E0 22 [0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff, v55] (fun _ => 0) 0 from (h60.trans (wand_comm ..)).trans (pv_wand ..).symm, List.forall_mem_cons.mpr ⟨(show 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff < 2^256 by decide), List.forall_mem_cons.mpr ⟨lt55, nofun⟩⟩⟩, ?_⟩
    refine List.forall_mem_cons.mpr ⟨⟨show v61 = pv E0 23 [v59, v60] (fun _ => 0) 0 from h61.trans (pv_wor ..).symm, List.forall_mem_cons.mpr ⟨lt59, List.forall_mem_cons.mpr ⟨lt60, nofun⟩⟩⟩, ?_⟩
    refine List.forall_mem_cons.mpr ⟨⟨show v62 = pv E0 28 [16, v61] (fun _ => 0) 0 from h62.trans (pv_wshr ..).symm, List.forall_mem_cons.mpr ⟨(show 16 < 2^256 by decide), List.forall_mem_cons.mpr ⟨lt61, nofun⟩⟩⟩, ?_⟩
    refine List.forall_mem_cons.mpr ⟨⟨show v63 = pv E0 22 [0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff, v62] (fun _ => 0) 0 from (h63.trans (wand_comm ..)).trans (pv_wand ..).symm, List.forall_mem_cons.mpr ⟨(show 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff < 2^256 by decide), List.forall_mem_cons.mpr ⟨lt62, nofun⟩⟩⟩, ?_⟩
    refine List.forall_mem_cons.mpr ⟨⟨show v64 = pv E0 28 [16, v45] (fun _ => 0) 0 from h64.trans (pv_wshr ..).symm, List.forall_mem_cons.mpr ⟨(show 16 < 2^256 by decide), List.forall_mem_cons.mpr ⟨lt45, nofun⟩⟩⟩, ?_⟩
    refine List.forall_mem_cons.mpr ⟨⟨show v65 = pv E0 22 [0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff, v64] (fun _ => 0) 0 from (h65.trans (wand_comm ..)).trans (pv_wand ..).symm, List.forall_mem_cons.mpr ⟨(show 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff < 2^256 by decide), List.forall_mem_cons.mpr ⟨lt64, nofun⟩⟩⟩, ?_⟩
    refine List.forall_mem_cons.mpr ⟨⟨show v67 = pv E0 22 [0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff, v59] (fun _ => 0) 0 from (h67.trans (wand_comm ..)).trans (pv_wand ..).symm, List.forall_mem_cons.mpr ⟨(show 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff < 2^256 by decide), List.forall_mem_cons.mpr ⟨lt59, nofun⟩⟩⟩, ?_⟩
    refine List.forall_mem_cons.mpr ⟨⟨show v68 = pv E0 22 [0xffff000000000000ffff000000000000ffff000000000000ffff, v55] (fun _ => 0) 0 from (h68.trans (wand_comm ..)).trans (pv_wand ..).symm, List.forall_mem_cons.mpr ⟨(show 0xffff000000000000ffff000000000000ffff000000000000ffff < 2^256 by decide), List.forall_mem_cons.mpr ⟨lt55, nofun⟩⟩⟩, ?_⟩
    refine List.forall_mem_cons.mpr ⟨⟨show v69 = pv E0 23 [v68, v67] (fun _ => 0) 0 from h69.trans (pv_wor ..).symm, List.forall_mem_cons.mpr ⟨lt68, List.forall_mem_cons.mpr ⟨lt67, nofun⟩⟩⟩, ?_⟩
    refine List.forall_mem_cons.mpr ⟨⟨show v70 = pv E0 22 [0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff, v45] (fun _ => 0) 0 from (h70.trans (wand_comm ..)).trans (pv_wand ..).symm, List.forall_mem_cons.mpr ⟨(show 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff < 2^256 by decide), List.forall_mem_cons.mpr ⟨lt45, nofun⟩⟩⟩, ?_⟩
    exact nofun
  have p := prodR hv H (fun j _ => b45 j) (fun j hj => by show d16 v46 j ≤ _; rw [l46 j hj]; omega)
  have p : wshr 224 (wadd (wmul v70 v69) (wmul v65 v63)) = rsum (fun j => d16 v45 j * d16 v46 j) 16 := p
  rw [h73, h72, h71, h66, p, rsum_zero c 16 hc (fun j a b => by rw [l45, ite_eq_right (by omega), Nat.zero_mul])]
  exact rsum_congr c fun j hj => by rw [l46 j (by omega), l45, ite_eq_left hj]; rfl

end Falcon4x
