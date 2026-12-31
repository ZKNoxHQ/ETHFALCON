/- SPDX-License-Identifier: MIT
   _absorbState: the zero state, the padded message, then all the blocks: the state is the one of SHAKE256(salt || message). -/
import Falcon1024.Abs
import Falcon4x.Xof
set_option autoImplicit false

namespace Falcon1024
open MLDSA.KS.Q (rm_getD rm_length rm_ext wm_in wm_out)
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim MLDSA.KS.Host

def evA : List Evt :=
  [.pu 81 [.v 1],
   .pu 3 [.v 3, .c 64],
   .jz (.v 4) true,
   .pu 81 [.c 64],
   .pu 22 [.c 927, .c 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0],
   .pu 1 [.v 5, .v 6],
   .pu 16 [.v 7, .v 5],
   .pu 17 [.v 7, .c 18446744073709551615],
   .pu 23 [.v 9, .v 8],
   .jz (.v 10) true,
   .wr 82 [.c 64, .v 7],
   .pu 54 [],
   .wr 55 [.v 5, .v 11, .c 896],
   .pu 1 [.v 5, .c 96],
   .pu 81 [.c 4288],
   .pu 81 [.c 4384],
   .pu 1 [.v 13, .v 14],
   .pu 17 [.v 13, .v 15],
   .jz (.v 16) true,
   .pu 4 [.v 15, .c 136],
   .pu 1 [.v 17, .c 1],
   .pu 17 [.v 17, .v 18],
   .jz (.v 19) true,
   .pu 2 [.v 18, .c 136],
   .pu 4 [.v 20, .v 18],
   .pu 20 [.c 136, .v 21],
   .pu 21 [.v 18],
   .pu 23 [.v 23, .v 22],
   .pu 21 [.v 24],
   .jz (.v 25) true,
   .pu 17 [.v 20, .c 18446744073709551615],
   .jz (.v 26) true,
   .pu 1 [.c 31, .v 20],
   .pu 22 [.c 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0, .v 27],
   .pu 1 [.c 32, .v 28],
   .pu 81 [.c 64],
   .pu 1 [.v 29, .c 31],
   .pu 22 [.v 31, .c 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0],
   .pu 1 [.v 30, .v 32],
   .pu 16 [.v 33, .v 30],
   .pu 17 [.v 33, .c 18446744073709551615],
   .pu 23 [.v 35, .v 34],
   .jz (.v 36) true,
   .wr 82 [.c 64, .v 33],
   .wr 82 [.v 30, .v 20],
   .pu 17 [.v 20, .c 18446744073709551615],
   .jz (.v 37) true,
   .pu 1 [.c 31, .v 20],
   .pu 22 [.c 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0, .v 38],
   .pu 1 [.c 32, .v 39],
   .pu 1 [.v 30, .c 32],
   .pu 1 [.v 40, .c 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0],
   .pu 54 [],
   .wr 55 [.v 41, .v 43, .v 42],
   .pu 81 [.c 4288],
   .wr 94 [.v 41, .c 4320, .v 44],
   .pu 81 [.c 4384],
   .pu 81 [.c 4288],
   .pu 1 [.v 30, .v 46],
   .pu 1 [.v 47, .c 32],
   .wr 94 [.v 48, .c 4416, .v 45],
   .pu 1 [.v 30, .v 15],
   .pu 1 [.v 49, .c 32],
   .wr 83 [.v 50, .c 31],
   .pu 1 [.v 30, .v 20],
   .pu 1 [.v 51, .c 31],
   .pu 81 [.v 52],
   .pu 26 [.c 0, .v 53],
   .pu 23 [.v 54, .c 128],
   .wr 83 [.v 52, .v 55],
   .pu 1 [.v 5, .c 608]]
def stA : List Sl := [.v 1, .v 2, .c 4288, .c 1344, .c 4384, .v 0]
theorem wA : walk img 7416 900 7222 stA 3 [true, true, true, true, true, true, true, true] = some (evA, 7416, [.v 41, .v 56, .v 18, .c 0, .v 1, .v 2, .v 5, .c 1344, .v 12, .v 0]) := by decide +kernel
theorem bA : ∀ a ∈ stA, a.bd 3 := bdS_all (by decide +kernel)

section
variable (E : Env3) (a b : Nat) (m : Nat → Nat) (r : Nat)
theorem pw_div : pv E 4 [a, b] m r = if b = 0 then 0 else a / b := Eq.trans rfl rfl
theorem pw_byte : pv E 26 [a, b] m r = if a < 32 then b / 256 ^ (31 - a) % 256 else 0 := Eq.trans rfl rfl
end
theorem mul_eq (a b : Nat) : wmul a b = a * b % 2^256 := rfl

theorem mask32 (a : Nat) (h : a < 2^256) : wand 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0 a = a / 32 * 32 := by
  apply Nat.eq_of_testBit_eq
  intro i
  show (_ &&& a).testBit i = _
  rw [Nat.testBit_and, show 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0 = (2^251 - 1) * 2^5 by decide, show a / 32 * 32 = a / 2^5 * 2^5 from rfl,
    Nat.testBit_mul_two_pow, Nat.testBit_mul_two_pow, Nat.testBit_two_pow_sub_one, Nat.testBit_div_two_pow]
  by_cases h5 : 5 ≤ i
  · rw [show i - 5 + 5 = i by omega]
    by_cases c : i - 5 < 251
    · simp [h5, c]
    · rw [Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le h (Nat.pow_le_pow_right (by decide) (by omega)))]; simp
  · simp [h5]
theorem mask32' (a : Nat) (h : a < 2^256) : wand a 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0 = a / 32 * 32 := by
  rw [← mask32 a h]; exact Nat.and_comm _ _

/-! The specification. -/

theorem absorbM_snoc (P : (Nat → Nat) → Nat → Nat) : ∀ (n : Nat) (S M : Nat → Nat) (ptr : Nat),
    absorbM P (n + 1) S M ptr = P (xorBlock (absorbM P n S M ptr) (readMem M (ptr + 136 * n) 136))
  | 0, S, M, ptr => rfl
  | n + 1, S, M, ptr => by
    show absorbM P (n + 1) (P (xorBlock S (readMem M ptr 136))) M (ptr + 136) = _
    rw [absorbM_snoc P n]
    show _ = P (xorBlock (absorbM P n (P (xorBlock S (readMem M ptr 136))) M (ptr + 136)) _)
    rw [show ptr + 136 + 136 * n = ptr + 136 * (n + 1) by omega]

/-- The blocks of the padded message in memory. -/
theorem absorb_mem {M : Nat → Nat} {ptr : Nat} {I : List Nat} (h1 : ∀ j, j < I.length → M (ptr + j) = I.getD j 0)
    (h2 : ∀ j, I.length ≤ j → j < 136 * (I.length / 136 + 1) → M (ptr + j) = (if j = I.length then 0x1f else 0) ^^^ (if j = 136 * (I.length / 136 + 1) - 1 then 0x80 else 0)) :
    absorbM keccakF (I.length / 136 + 1) (fun _ => 0) M ptr = absorb keccakF I := by
  have e : I = readMem M ptr (136 * (I.length / 136) + I.length % 136) := by
    refine (rm_of_getD M ptr _ I (by omega) ?_).symm
    intro j hj
    exact h1 j (by omega)
  rw [absorbM_snoc]
  unfold absorb
  conv => rhs; rw [e]
  rw [rm_length, show (136 * (I.length / 136) + I.length % 136) / 136 = I.length / 136 by omega, absorbN_mem]
  congr 2
  refine rm_of_getD _ _ _ _ (by unfold padBlock; simp) fun j hj => ?_
  unfold padBlock
  rw [getD_range_map 136 _ _ hj, rm_length]
  by_cases c : j < I.length % 136
  · rw [if_pos c, rm_getD _ _ _ _ c, if_neg (by omega), Nat.xor_zero]
  · rw [if_neg c, Nat.add_assoc, h2 _ (by omega) (by omega)]
    congr 1
    · by_cases d : j = I.length % 136
      · rw [if_pos d, if_pos (by omega)]
      · rw [if_neg d, if_neg (by omega)]
    · by_cases d : j = 135
      · rw [if_pos d, if_pos (by omega)]
      · rw [if_neg d, if_neg (by omega)]


/-- The message in memory before the hash: salt of 40 bytes at 4320, message at 4416. -/
structure MsgM (m : Nat → Nat) (salt msg : List Nat) : Prop where
  l1 : wordAt m 4288 = 40
  l2 : wordAt m 4384 = msg.length
  sl : salt.length = 40
  b1 : ∀ j, j < 40 → m (4320 + j) = salt.getD j 0
  b2 : ∀ j, j < msg.length → m (4416 + j) = msg.getD j 0

/-- The memory with the padded message. -/
structure GP (m m' : Nat → Nat) (X ml L : Nat) (salt msg : List Nat) : Prop where
  b : ∀ a, m' a < 256
  z : StAt m' (X + 96) (fun _ => 0)
  f : ∀ x, 96 ≤ x → x < X → m' x = m x
  t : ∀ j, j < 40 + ml → m' (X + 928 + j) = (salt ++ msg).getD j 0
  p : ∀ j, 40 + ml ≤ j → j < L → m' (X + 928 + j) = (if j = 40 + ml then 0x1f else 0) ^^^ (if j = L - 1 then 0x80 else 0)

theorem gp_mem {X : Nat} {salt msg : List Nat} {m m5 m6 m7 m8 m9 : Nat → Nat} (hX : X < 2^41) {ml L w55 : Nat} (hml : ml < 2^33) (hL : 40 + ml < L)
    (sl : salt.length = 40) (b1 : ∀ j, j < 40 → m (4320 + j) = salt.getD j 0) (b2 : ∀ j, j < ml → m (4416 + j) = msg.getD j 0) (hlo : 4416 + ml ≤ X)
    (b5 : ∀ x, m5 x < 256) (f5 : ∀ x, 96 ≤ x → x < X → m5 x = m x) (z5' : ∀ x, X + 96 ≤ x → x < X + 896 → m5 x = 0) (z5 : ∀ j, j < L → m5 (X + 928 + j) = 0)
    (k6 : m6 = writeMem m5 (X + 928) (readMem m5 4320 40)) (k7 : m7 = writeMem m6 (X + 968) (readMem m6 4416 ml)) (k8 : m8 = writeMem m7 (X + 968 + ml) [31])
    (k9 : m9 = writeMem m8 (X + 927 + L) [w55 % 256]) (k55 : w55 = m8 (X + 927 + L) ||| 0x80) : GP m m9 X ml L salt msg := by
    have f6 : ∀ x, 96 ≤ x → x < X → m6 x = m x := fun x h1 h2 => by rw [k6, wm_out _ _ _ _ (by omega), f5 _ h1 h2]
    have hb : ∀ j, j < 40 + ml → m9 (X + 928 + j) = (salt ++ msg).getD j 0 := by
      intro j hj
      rw [k9, wm_out _ _ _ _ (by simp only [List.length_singleton]; omega), k8, wm_out _ _ _ _ (by simp only [List.length_singleton]; omega), k7]
      by_cases c : j < 40
      · rw [wm_out _ _ _ _ (by omega), k6, wm_in _ _ _ _ (by omega) (by rw [rm_length]; omega), rm_getD _ _ _ _ (by omega), f5 _ (by omega) (by omega),
          show 4320 + (X + 928 + j - (X + 928)) = 4320 + j by omega, b1 j c, List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD, List.getElem?_append_left (by omega)]
      · rw [wm_in _ _ _ _ (by omega) (by rw [rm_length]; omega), rm_getD _ _ _ _ (by omega), f6 _ (by omega) (by omega),
          show 4416 + (X + 928 + j - (X + 968)) = 4416 + (j - 40) by omega, b2 _ (by omega), List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD, List.getElem?_append_right (by omega), sl]
    have h8' : ∀ j, 40 + ml ≤ j → j < L → m8 (X + 928 + j) = if j = 40 + ml then 0x1f else 0 := by
      intro j h1 h2
      rw [k8]
      by_cases c : j = 40 + ml
      · rw [if_pos c, wm_in _ _ _ _ (by omega) (by simp only [List.length_singleton]; omega), show X + 928 + j - (X + 968 + ml) = 0 by omega]; rfl
      · rw [if_neg c, wm_out _ _ _ _ (by simp only [List.length_singleton]; omega), k7, wm_out _ _ _ _ (by rw [rm_length]; omega), k6, wm_out _ _ _ _ (by rw [rm_length]; omega), z5 j h2]
    have c55 : w55 = (if L - 1 = 40 + ml then 0x1f else 0) ||| 0x80 := by
      rw [k55, ← h8' (L - 1) (by omega) (by omega)]; congr 2; omega
    have f9 : ∀ x, 96 ≤ x → x < X + 896 → m9 x = m5 x := by
      intro x h1 h2
      rw [k9, wm_out _ _ _ _ (by omega), k8, wm_out _ _ _ _ (by omega), k7, wm_out _ _ _ _ (by omega), k6, wm_out _ _ _ _ (by omega)]
    refine ⟨?_, ?_, fun x h1 h2 => by rw [f9 x h1 (by omega), f5 x h1 h2], hb, ?_⟩
    · rw [k9, k8, k7, k6]
      exact Rec.wm_lt _ _ _ (Rec.wm_lt _ _ _ (Rec.wm_lt _ _ _ (Rec.wm_lt _ _ _ b5 (Rec.rm_lt _ _ _ b5)) (Rec.rm_lt _ _ _ (Rec.wm_lt _ _ _ b5 (Rec.rm_lt _ _ _ b5)))) (by simp))
        (by simp only [List.mem_singleton]; rintro v rfl; exact Nat.mod_lt _ (by decide))
    · intro i hi
      apply Rec.wordAt_bytes _ _ _ (Nat.two_pow_pos _)
      intro j hj
      rw [bt_zero, f9 _ (by omega) (by omega), z5' _ (by omega) (by omega)]
    · intro j h1 h2
      by_cases c : j = L - 1
      · rw [k9, wm_in _ _ _ _ (by omega) (by simp only [List.length_singleton]; omega), show X + 928 + j - (X + 927 + L) = 0 by omega, c55, if_pos c, c]
        split <;> rfl
      · rw [k9, wm_out _ _ _ _ (by simp only [List.length_singleton]; omega), h8' j h1 h2, if_neg c, Nat.xor_zero]

section
variable {F : Nat → Nat} {E : Env3} (hI : img.Ok F E) (hs : E.cdsize < 2^64) (hz : ∀ x, E.cdsize ≤ x → (E.toEnv.cd x).toNat = 0) {T : List Nat} (hF : F 0 < 2^256)
include hI hs hF hz

theorem prel_play {p n2 X : Nat} {salt msg : List Nat} {m : Nat → Nat} {r : Nat} {b : List Nat} (hm : ∀ a, m a < 256) (hX : X < 2^41) {ml nb L : Nat} (hml : ml < 2^33)
    (h64 : wordAt m 64 = X) (hp : wordAt m p = 64) (l1 : wordAt m 4288 = 40) (l2 : wordAt m 4384 = ml) (sl : salt.length = 40) (lm : msg.length = ml)
    (b1 : ∀ j, j < 40 → m (4320 + j) = salt.getD j 0) (b2 : ∀ j, j < ml → m (4416 + j) = msg.getD j 0) (hlo : 4416 + ml ≤ X)
    (hnb : (40 + ml) / 136 + 1 = nb) (hL : 136 * nb = L) {Q : (Nat → Nat) → (Nat → Nat) → Nat → List Nat → Prop}
    (hQ : ∀ ρ m', (∀ i, i < 3 → ρ i = rl (F 0) [p, n2] i) → ρ 5 = X → ρ 12 = X + 96 → ρ 18 = nb → ρ 41 = X + 928 → ρ 56 = X + 608 → GP m m' X ml L salt msg → Q ρ m' r b) :
    Play E Q evA 3 (rl (F 0) [p, n2]) m r b := by
    intro w3 h3 w4 h4
    have c3 : w3 = 64 := (h3.trans (pw_mload E p _ _)).trans hp
    have c4 : w4 = 0 := by rw [h4.trans (pw_sub E w3 64 _ _), c3]; decide
    refine ⟨c4, ?_⟩
    intro w5 h5 w6 h6 w7 h7 w8 h8 w9 h9 w10 h10
    have c5 : w5 = X := (h5.trans (pw_mload E 64 _ _)).trans h64
    have c6 : w6 = 896 := by rw [h6.trans (pw_and E 927 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0 _ _)]; decide
    have c7 : w7 = X + 896 := by rw [h7.trans (pw_add E w5 w6 _ _), c5, c6, add_eq]; omega
    have c8 : w8 = 0 := by rw [h8.trans (pw_lt E w7 w5 _ _), if_neg (by omega)]
    have c9 : w9 = 0 := by rw [h9.trans (pw_gt E w7 18446744073709551615 _ _), if_neg (by omega)]
    have c10 : w10 = 0 := by rw [h10.trans (pw_or E w9 w8 _ _), c8, c9]; decide
    refine ⟨c10, trivial, ?_⟩
    intro m1 k1 w11 h11
    have k1 : m1 = mstore m 64 (X + 896) := by rw [← c7]; exact k1
    refine ⟨fun h => (by cases h), ?_⟩
    intro m2 k2 w12 h12 w13 h13 w14 h14 w15 h15 w16 h16
    have k2 : m2 = writeMem m1 X ((List.range 896).map fun i => (E.toEnv.cd (E.cdsize + i)).toNat) := by
      have x : m2 = writeMem m1 w5 ((List.range 896).map fun i => (E.toEnv.cd (w11 + i)).toNat) := k2
      rw [c5, show w11 = E.cdsize from h11] at x; exact x
    have f2 : ∀ x, 96 ≤ x → x < X → m2 x = m x := fun x h1 h2 => by rw [k2, wm_out _ _ _ _ (by omega), k1, Rec.mstore_out _ _ _ _ (by omega)]
    have z2 : ∀ x, X ≤ x → x < X + 896 → m2 x = 0 := fun x h1 h2 => by rw [k2, wm_in _ _ _ _ h1 (by simp; omega), getD_range_map 896 _ _ (by omega), hz _ (by omega)]
    have l2' : ∀ a, 96 ≤ a → a + 32 ≤ X → wordAt m2 a = wordAt m a := fun a h1 h2 => Rec.wordAt_congr _ _ _ fun j hj => f2 _ (by omega) (by omega)
    have c12 : w12 = X + 96 := by rw [h12.trans (pw_add E w5 96 _ _), c5, add_eq]; omega
    have c13 : w13 = 40 := by rw [h13.trans (pw_mload E 4288 _ _), l2' _ (by omega) (by omega), l1]
    have c14 : w14 = ml := by rw [h14.trans (pw_mload E 4384 _ _), l2' _ (by omega) (by omega), l2]
    have c15 : w15 = 40 + ml := by rw [h15.trans (pw_add E w13 w14 _ _), c13, c14, add_eq]; omega
    have c16 : w16 = 0 := by rw [h16.trans (pw_gt E w13 w15 _ _), if_neg (by omega)]
    refine ⟨c16, ?_⟩
    intro w17 h17 w18 h18 w19 h19
    have c17 : w17 = (40 + ml) / 136 := by rw [h17.trans (pw_div E w15 136 _ _), if_neg (by decide), c15]
    have c18 : w18 = nb := by rw [h18.trans (pw_add E w17 1 _ _), c17, add_eq]; omega
    have c19 : w19 = 0 := by rw [h19.trans (pw_gt E w17 w18 _ _), if_neg (by omega)]
    refine ⟨c19, ?_⟩
    intro w20 h20 w21 h21 w22 h22 w23 h23 w24 h24 w25 h25
    have c20 : w20 = L := by rw [h20.trans (pw_mul E w18 136 _ _), c18, mul_eq]; omega
    have c21 : w21 = 136 := by rw [h21.trans (pw_div E w20 w18 _ _), if_neg (by omega), c20, c18, ← hL]; exact Nat.mul_div_cancel _ (by omega)
    have c22 : w22 = 1 := by rw [h22.trans (pw_eq E 136 w21 _ _), if_pos c21.symm]
    have c23 : w23 = 0 := by rw [h23.trans (pw_iszero E w18 _ _), if_neg (by omega)]
    have c24 : w24 = 1 := by rw [h24.trans (pw_or E w23 w22 _ _), c22, c23]; decide
    have c25 : w25 = 0 := by rw [h25.trans (pw_iszero E w24 _ _), c24]; decide
    refine ⟨c25, ?_⟩
    intro w26 h26
    have c26 : w26 = 0 := by rw [h26.trans (pw_gt E w20 18446744073709551615 _ _), if_neg (by omega)]
    refine ⟨c26, ?_⟩
    intro w27 h27 w28 h28 w29 h29 w30 h30 w31 h31 w32 h32 w33 h33 w34 h34 w35 h35 w36 h36
    have c27 : w27 = 31 + L := by rw [h27.trans (pw_add E 31 w20 _ _), c20, add_eq]; omega
    have c28 : w28 = (31 + L) / 32 * 32 := by rw [h28.trans (pw_and E 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0 w27 _ _), mask32 _ (by omega), c27]
    have c29 : w29 = 32 + (31 + L) / 32 * 32 := by rw [h29.trans (pw_add E 32 w28 _ _), c28, add_eq]; omega
    have w64 : wordAt m2 64 = X + 896 := by
      rw [← Rec.wordAt_mstore m 64 (X + 896) (by omega), ← k1, k2]
      exact Rec.wordAt_congr _ _ _ fun j hj => wm_out _ _ _ _ (by omega)
    have c30 : w30 = X + 896 := (h30.trans (pw_mload E 64 _ _)).trans w64
    have c31 : w31 = 63 + (31 + L) / 32 * 32 := by rw [h31.trans (pw_add E w29 31 _ _), c29, add_eq]; omega
    have c32 : w32 = (63 + (31 + L) / 32 * 32) / 32 * 32 := by rw [h32.trans (pw_and E w31 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0 _ _), mask32' _ (by omega), c31]
    have c33 : w33 = X + 896 + (63 + (31 + L) / 32 * 32) / 32 * 32 := by rw [h33.trans (pw_add E w30 w32 _ _), c30, c32, add_eq]; omega
    have c34 : w34 = 0 := by rw [h34.trans (pw_lt E w33 w30 _ _), if_neg (by omega)]
    have c35 : w35 = 0 := by rw [h35.trans (pw_gt E w33 18446744073709551615 _ _), if_neg (by omega)]
    have c36 : w36 = 0 := by rw [h36.trans (pw_or E w35 w34 _ _), c34, c35]; decide
    refine ⟨c36, trivial, ?_⟩
    intro m3 k3
    refine ⟨trivial, ?_⟩
    intro m4 k4 w37 h37
    have k3 : m3 = mstore m2 64 w33 := k3
    have k4 : m4 = mstore m3 (X + 896) w20 := by rw [← c30]; exact k4
    have f4 : ∀ x, 96 ≤ x → x < X + 896 → m4 x = m2 x := fun x h1 h2 => by rw [k4, Rec.mstore_out _ _ _ _ (by omega), k3, Rec.mstore_out _ _ _ _ (by omega)]
    have c37 : w37 = 0 := by rw [h37.trans (pw_gt E w20 18446744073709551615 _ _), if_neg (by omega)]
    refine ⟨c37, ?_⟩
    intro w38 h38 w39 h39 w40 h40 w41 h41 w42 h42 w43 h43
    have c38 : w38 = 31 + L := by rw [h38.trans (pw_add E 31 w20 _ _), c20, add_eq]; omega
    have c39 : w39 = (31 + L) / 32 * 32 := by rw [h39.trans (pw_and E 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0 w38 _ _), mask32 _ (by omega), c38]
    have c40 : w40 = 32 + (31 + L) / 32 * 32 := by rw [h40.trans (pw_add E 32 w39 _ _), c39, add_eq]; omega
    have c41 : w41 = X + 928 := by rw [h41.trans (pw_add E w30 32 _ _), c30, add_eq]; omega
    have c42 : w42 = (31 + L) / 32 * 32 := by rw [h42.trans (pw_add E w40 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0 _ _), c40, add_eq]; omega
    refine ⟨fun h => (by cases h), ?_⟩
    intro m5 k5 w44 h44
    have k5 : m5 = writeMem m4 (X + 928) ((List.range ((31 + L) / 32 * 32)).map fun i => (E.toEnv.cd (E.cdsize + i)).toNat) := by
      have x : m5 = writeMem m4 w41 ((List.range w42).map fun i => (E.toEnv.cd (w43 + i)).toNat) := k5
      rw [c41, c42, show w43 = E.cdsize from h43] at x; exact x
    have f5 : ∀ x, 96 ≤ x → x < X → m5 x = m x := fun x h1 h2 => by rw [k5, wm_out _ _ _ _ (by omega), f4 _ h1 (by omega), f2 _ h1 h2]
    have z5 : ∀ j, j < L → m5 (X + 928 + j) = 0 := fun j h => by rw [k5, wm_in _ _ _ _ (by omega) (by simp; omega), getD_range_map _ _ _ (by omega), hz _ (by omega)]
    have l5 : ∀ a, 96 ≤ a → a + 32 ≤ X → wordAt m5 a = wordAt m a := fun a h1 h2 => Rec.wordAt_congr _ _ _ fun j hj => f5 _ (by omega) (by omega)
    clear h3 h4 h5 h6 h7 h8 h9 h10 h11 h12 h13 h14 h15 h16 h17 h18 h19 h20 h21 h22 h23 h24 h25 h26 h27 h28 h29 h30 h31 h32 h33 h34 h35 h36 h37 h38 h39 h40 h41 h42 h43 c3 c4 c6 c7 c8 c9 c10 c13 c14 c16 c17 c19 c21 c22 c23 c24 c25 c26 c27 c28 c29 c31 c32 c33 c34 c35 c36 c37 c38 c39 c40 c42 f2 l2' w64
    have c44 : w44 = 40 := by rw [h44.trans (pw_mload E 4288 _ _), l5 _ (by omega) (by omega), l1]
    refine ⟨fun h => (by cases h), ?_⟩
    intro m6 k6 w45 h45 w46 h46 w47 h47 w48 h48
    have k6 : m6 = writeMem m5 (X + 928) (readMem m5 4320 40) := by
      have x : m6 = writeMem m5 w41 (readMem m5 4320 w44) := k6
      rw [c41, c44] at x; exact x
    have f6 : ∀ x, 96 ≤ x → x < X → m6 x = m x := fun x h1 h2 => by rw [k6, wm_out _ _ _ _ (by omega), f5 _ h1 h2]
    have l6 : ∀ a, 96 ≤ a → a + 32 ≤ X → wordAt m6 a = wordAt m a := fun a h1 h2 => Rec.wordAt_congr _ _ _ fun j hj => f6 _ (by omega) (by omega)
    have c45 : w45 = ml := by rw [h45.trans (pw_mload E 4384 _ _), l6 _ (by omega) (by omega), l2]
    have c46 : w46 = 40 := by rw [h46.trans (pw_mload E 4288 _ _), l6 _ (by omega) (by omega), l1]
    have c47 : w47 = X + 936 := by rw [h47.trans (pw_add E w30 w46 _ _), c30, c46, add_eq]; omega
    have c48 : w48 = X + 968 := by rw [h48.trans (pw_add E w47 32 _ _), c47, add_eq]; omega
    refine ⟨fun h => (by cases h), ?_⟩
    intro m7 k7 w49 h49 w50 h50
    have k7 : m7 = writeMem m6 (X + 968) (readMem m6 4416 ml) := by
      have x : m7 = writeMem m6 w48 (readMem m6 4416 w45) := k7
      rw [c48, c45] at x; exact x
    have c49 : w49 = X + 936 + ml := by rw [h49.trans (pw_add E w30 w15 _ _), c30, c15, add_eq]; omega
    have c50 : w50 = X + 968 + ml := by rw [h50.trans (pw_add E w49 32 _ _), c49, add_eq]; omega
    clear h44 h45 h46 h47 h48 h49 h50 c44 c45 c46 c47 l5 l6
    refine ⟨trivial, ?_⟩
    intro m8 k8 w51 h51 w52 h52 w53 h53 w54 h54 w55 h55
    have k8 : m8 = writeMem m7 (X + 968 + ml) [31] := by rw [← c50]; exact k8
    have c51 : w51 = X + 896 + L := by rw [h51.trans (pw_add E w30 w20 _ _), c30, c20, add_eq]; omega
    have c52 : w52 = X + 927 + L := by rw [h52.trans (pw_add E w51 31 _ _), c51, add_eq]; omega
    refine ⟨trivial, ?_⟩
    intro m9 k9 w56 h56
    have k9 : m9 = writeMem m8 (X + 927 + L) [w55 % 256] := by
      have x : m9 = writeMem m8 w52 [w55 % 256] := k9
      rw [c52] at x; exact x
    have c56 : w56 = X + 608 := by rw [h56.trans (pw_add E w5 608 _ _), c5, add_eq]; omega
    refine hQ _ m9 ?_ c5 c12 c18 c41 c56 ?_
    · intro i hi
      rcases (by omega : i = 0 ∨ i = 1 ∨ i = 2) with rfl | rfl | rfl <;> rfl
    have b5 : ∀ x, m5 x < 256 := by
      have Z : ∀ (n : Nat), ∀ v ∈ (List.range n).map (fun i => (E.toEnv.cd (E.cdsize + i)).toNat), v < 256 := by
        intro n v hv; obtain ⟨i, _, rfl⟩ := List.mem_map.mp hv; exact UInt8.toNat_lt _
      rw [k5, k4, k3, k2, k1]
      exact Rec.wm_lt _ _ _ (Rec.mstore_lt _ _ _ (Rec.mstore_lt _ _ _ (Rec.wm_lt _ _ _ (Rec.mstore_lt _ _ _ hm) (Z _)))) (Z _)
    have z5' : ∀ x, X + 96 ≤ x → x < X + 896 → m5 x = 0 := fun x h1 h2 => by rw [k5, wm_out _ _ _ _ (.inl (by omega)), f4 x (by omega) h2, z2 x (by omega) h2]
    have k55 : w55 = m8 (X + 927 + L) ||| 0x80 := by
      have b8 : ∀ x, m8 x < 256 := by
        rw [k8, k7, k6]
        exact Rec.wm_lt _ _ _ (Rec.wm_lt _ _ _ (Rec.wm_lt _ _ _ b5 (Rec.rm_lt _ _ _ b5)) (Rec.rm_lt _ _ _ (Rec.wm_lt _ _ _ b5 (Rec.rm_lt _ _ _ b5)))) (by simp)
      have x := Rec.bt_wordAt m8 (X + 927 + L) 0 b8 (by decide)
      rw [h55.trans (pw_or E w54 128 _ _), h54.trans (pw_byte E 0 w53 _ _), h53.trans (pw_mload E w52 _ _), c52, or_eq]
      exact congrArg (· ||| 0x80) x
    exact gp_mem hX hml (by omega) sl b1 b2 hlo b5 f5 z5' z5 k6 k7 k8 k9 k55
end

end Falcon1024
