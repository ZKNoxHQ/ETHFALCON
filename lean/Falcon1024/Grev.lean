/- SPDX-License-Identifier: MIT
   The byte reversal of _xorBlockState (function grev, as compiled) is the byte reversal of the host of ETHDILITHIUM. -/
import MLDSA.KS.Host.Sponge
set_option autoImplicit false

namespace Falcon1024
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Bits MLDSA.KS.Host
open MLDSA.KS.Inv (varW varW_ag xorMask xorMask_sound xorPar xorPar_pow)

def GA : Nat := 0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00
def GB : Nat := 0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff
def GC : Nat := 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000
def GD : Nat := 0xff000000ff000000ff000000ff000000ff000000ff000000ff000000ff0000
def GE : Nat := 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff
def GF : Nat := 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff00000000
def GG : Nat := 0xffff000000000000ffff000000000000ffff000000000000ffff00000000
def GH : Nat := 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff

abbrev aA := zipW mkAnd
abbrev aX := zipW mkXor
abbrev aO := zipW mkOr
def g1A (w : AW) : AW := shlW 8 (aX w (aA w (ofNatW GA)))
def g2A (w : AW) : AW := aO (aA (shrW 8 w) (ofNatW GB)) (g1A w)
def g3A (w : AW) : AW := shlW 16 (aX (g2A w) (aO (aA (shrW 8 w) (ofNatW GD)) (aA (g1A w) (ofNatW GC))))
def g4A (w : AW) : AW := aO (aA (shrW 16 (g2A w)) (ofNatW GE)) (g3A w)
def g5A (w : AW) : AW := shlW 32 (aX (g4A w) (aO (aA (shrW 16 (g2A w)) (ofNatW GG)) (aA (g3A w) (ofNatW GF))))
def g6A (w : AW) : AW := aO (aA (shrW 32 (g4A w)) (ofNatW GH)) (g5A w)

/-- The same on words. -/
structure Grev (w v14 v15 v16 v17 v18 v19 v20 v21 v22 v23 v24 v25 v26 v27 v28 v29 v30 v31 v32 v33 v34 v35 : Nat) : Prop where
  h14 : v14 = wand w GA
  h15 : v15 = wxor w v14
  h16 : v16 = wshl 8 v15
  h17 : v17 = wshr 8 w
  h18 : v18 = wand v17 GB
  h19 : v19 = wor v18 v16
  h20 : v20 = wand v16 GC
  h21 : v21 = wand v17 GD
  h22 : v22 = wor v21 v20
  h23 : v23 = wxor v19 v22
  h24 : v24 = wshl 16 v23
  h25 : v25 = wshr 16 v19
  h26 : v26 = wand v25 GE
  h27 : v27 = wor v26 v24
  h28 : v28 = wand v24 GF
  h29 : v29 = wand v25 GG
  h30 : v30 = wor v29 v28
  h31 : v31 = wxor v27 v30
  h32 : v32 = wshl 32 v31
  h33 : v33 = wshr 32 v27
  h34 : v34 = wand v33 GH
  h35 : v35 = wor v34 v32

theorem grevA_ok : (List.range 256).all (fun i => xorMask ((g6A (varW 64)).getD i ff) == some (2 ^ rho i)) = true := by
  decide +kernel

theorem grev_eq {w v14 v15 v16 v17 v18 v19 v20 v21 v22 v23 v24 v25 v26 v27 v28 v29 v30 v31 v32 v33 v34 v35 : Nat} (hw : w < 2^256)
    (H : Grev w v14 v15 v16 v17 v18 v19 v20 v21 v22 v23 v24 v25 v26 v27 v28 v29 v30 v31 v32 v33 v34 v35) : v35 = swar w := by
  let σ : Nat → Bool := fun n => w.testBit (n - 16384)
  have hσ : ∀ i, σ (16384 + i) = w.testBit i := fun i => by show w.testBit (16384 + i - 16384) = _; rw [Nat.add_sub_cancel_left]
  have a0 : WAg σ (varW 64) w := varW_ag σ 64 w hw fun i _ => hσ i
  have K : ∀ M, M < 2^256 → WAg σ (ofNatW M) M := fun M h => ⟨ofNatW_length M, (bv_ofNatW σ M h).symm⟩
  have SR : ∀ s a x, WAg σ a x → WAg σ (shrW s a) (wshr s x) := fun s a x ha => ⟨shrW_length s a ha.1, by rw [bv_shrW σ s a ha.1, ← ha.2]⟩
  have SL : ∀ s a x, WAg σ a x → WAg σ (shlW s a) (wshl s x) := fun s a x ha => ⟨shlW_length s a ha.1, by rw [bv_shlW σ s a, ← ha.2]⟩
  have a14 : WAg σ _ v14 := H.h14 ▸ wag_and σ _ _ _ _ a0 (K GA (by decide))
  have a15 : WAg σ _ v15 := H.h15 ▸ wag_xor σ _ _ _ _ a0 a14
  have a16 : WAg σ (g1A (varW 64)) v16 := H.h16 ▸ SL 8 _ _ a15
  have a17 : WAg σ _ v17 := H.h17 ▸ SR 8 _ _ a0
  have a18 : WAg σ _ v18 := H.h18 ▸ wag_and σ _ _ _ _ a17 (K GB (by decide))
  have a19 : WAg σ (g2A (varW 64)) v19 := H.h19 ▸ wag_or σ _ _ _ _ a18 a16
  have a20 : WAg σ _ v20 := H.h20 ▸ wag_and σ _ _ _ _ a16 (K GC (by decide))
  have a21 : WAg σ _ v21 := H.h21 ▸ wag_and σ _ _ _ _ a17 (K GD (by decide))
  have a22 : WAg σ _ v22 := H.h22 ▸ wag_or σ _ _ _ _ a21 a20
  have a23 : WAg σ _ v23 := H.h23 ▸ wag_xor σ _ _ _ _ a19 a22
  have a24 : WAg σ (g3A (varW 64)) v24 := H.h24 ▸ SL 16 _ _ a23
  have a25 : WAg σ _ v25 := H.h25 ▸ SR 16 _ _ a19
  have a26 : WAg σ _ v26 := H.h26 ▸ wag_and σ _ _ _ _ a25 (K GE (by decide))
  have a27 : WAg σ (g4A (varW 64)) v27 := H.h27 ▸ wag_or σ _ _ _ _ a26 a24
  have a28 : WAg σ _ v28 := H.h28 ▸ wag_and σ _ _ _ _ a24 (K GF (by decide))
  have a29 : WAg σ _ v29 := H.h29 ▸ wag_and σ _ _ _ _ a25 (K GG (by decide))
  have a30 : WAg σ _ v30 := H.h30 ▸ wag_or σ _ _ _ _ a29 a28
  have a31 : WAg σ _ v31 := H.h31 ▸ wag_xor σ _ _ _ _ a27 a30
  have a32 : WAg σ (g5A (varW 64)) v32 := H.h32 ▸ SL 32 _ _ a31
  have a33 : WAg σ _ v33 := H.h33 ▸ SR 32 _ _ a27
  have a34 : WAg σ _ v34 := H.h34 ▸ wag_and σ _ _ _ _ a33 (K GH (by decide))
  have a35 : WAg σ (g6A (varW 64)) v35 := H.h35 ▸ wag_or σ _ _ _ _ a34 a32
  have l : v35 < 2^256 := by
    rw [a35.2]
    have := bv_lt σ (g6A (varW 64))
    rwa [a35.1] at this
  apply Nat.eq_of_testBit_eq
  intro i
  by_cases hi : i < 256
  · rw [swar_bit w hw i hi, a35.2, bv_testBit]
    have hk := List.all_eq_true.mp grevA_ok i (List.mem_range.mpr hi)
    have hx : xorMask ((g6A (varW 64)).getD i ff) = some (2 ^ rho i) := by simpa using hk
    rw [xorMask_sound _ _ _ hx, xorPar_pow _ (rho i) (rho_lt i hi)]
    exact hσ _
  · rw [Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le l (Nat.pow_le_pow_right (by decide) (by omega))),
      Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le (swar_lt w hw) (Nat.pow_le_pow_right (by decide) (by omega)))]

end Falcon1024
