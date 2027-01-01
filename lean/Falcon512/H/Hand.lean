/- SPDX-License-Identifier: MIT
   From the proof of the SHAKE helper V20 of ETHDILITHIUM (lean/L23a/H), whose 24 rounds are those of this kernel.
   The runs that read the calldata size, or copy at an offset held in memory, written by hand: the tests of the length,
   CONTINUE (a full block, or the last one), the test of the length mod 136. -/
import Falcon512.H.R0
set_option autoImplicit false

namespace Falcon512.H
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.Host MLDSA.KS.Q MLDSA.KS.Helper

theorem wand_eq (a b : Nat) : wand a b = a &&& b := rfl
theorem wmod_eq (a b : Nat) (hb : b ≠ 0) : wmod a b = a % b := by unfold wmod; rw [if_neg hb]

attribute [local irreducible] wadd wsub wand wmod wordAt cdword writeMem mstore

/-- A straight segment of the image. -/
theorem run_segH (E : Env3) (jds : List Nat) (hE : HCode E jds) (pc : Nat) (P : List Op)
    (hc : codeOK pc ((assemble P).map UInt8.toNat) = true ∧ seg3OK P = true)
    (st : List Nat) (mem : Nat → Nat) (rds : Nat) (buf : List Nat) (st' : List Nat) (mem' : Nat → Nat)
    (pc' : Nat) (hpc : pc + (assemble P).length = pc')
    (h : ∀ m, ∃ m', run1 E P (.running ⟨st, mem⟩, m) = (.running ⟨st', mem'⟩, m')) :
    Run E ⟨pc, st, mem, rds⟩ buf ⟨pc', st', mem', rds⟩ buf := by
  intro m
  obtain ⟨m', e⟩ := h m
  subst hpc
  exact ⟨m', P.length, seg4_run E P (seg3OK_sound _ hc.2) pc st mem rds m st' mem' m' buf
    (codeOK_at _ hE.code _ pc hc.1) e⟩

/-! The tests of the length. -/

def dLt (v t : Nat) : List Op := [.push 1 v, .other 54, .other 16, .push 2 t]

theorem k261 : codeOK 261 ((assemble (dLt 104 13504)).map UInt8.toNat) = true ∧ seg3OK (dLt 104 13504) = true := by decide +kernel
theorem k269 : codeOK 269 ((assemble (dLt 136 290)).map UInt8.toNat) = true ∧ seg3OK (dLt 136 290) = true := by decide +kernel
theorem b57 : ∀ p ∈ ([268, 276, 343, 13499] : List Nat), codeOK p [0x57] = true := by decide +kernel
theorem b5b : ∀ p ∈ ([319, 13271] : List Nat), codeOK p [0x5b] = true := by decide +kernel
theorem b56 : codeOK 11993 [0x56] = true := by decide +kernel

set_option maxRecDepth 100000 in
theorem rLt (E : Env3) (v t : Nat) (st : List Nat) (mem : Nat → Nat) (m : Nat) : ∃ m',
    run1 E (dLt v t) (.running ⟨st, mem⟩, m) = (.running ⟨t :: (if E.cdsize < v then 1 else 0) :: st, mem⟩, m') :=
  ⟨_, rfl⟩

theorem jd_of (E : Env3) (hE : HCode E sJds) (d : Nat) (h : d ∈ sJds := by decide) : E.toEnv.jd d = true :=
  hE.jd d h

/-- The two tests, for 136 bytes or more. -/
theorem dispatch_long (E : Env3) (hE : HCode E sJds) (hn : 136 ≤ E.cdsize) (st : List Nat) (mem : Nat → Nat) (rds : Nat) (buf : List Nat) :
    Run E ⟨261, st, mem, rds⟩ buf ⟨277, st, mem, rds⟩ buf := by
  have j57 := fun p hp => codeOK_byte E sJds hE p 0x57 (b57 p hp)
  have s := run_segH E sJds hE 261 _ k261 st mem rds buf _ _ 268 rfl (rLt E 104 13504 st mem)
  replace s := run_trans s (run_jumpi_no E 268 269 rfl _ _ _ _ _ _ (j57 268 (by decide)) (if_neg (by omega)))
  replace s := run_trans s (run_segH E sJds hE 269 _ k269 st mem rds buf _ _ 276 rfl (rLt E 136 290 st mem))
  exact run_trans s (run_jumpi_no E 276 277 rfl _ _ _ _ _ _ (j57 276 (by decide)) (if_neg (by omega)))

/-! CONTINUE. -/

def cE : List Op := [.swap 7]
def cC : List Op := [.push 2 319, .swap 7, .push 2 288, .mload, .push 1 136, .dup 2, .push 1 80, .other 55, .dup 1,
  .push 1 136, .add, .other 54, .other 16, .push 2 13271]
def cO : List Op := [.push 1 136, .add, .push 2 288, .mstore]
def cS : List Op := [.other 54, .sub]
def cM : List Op := [.other 54, .mod, .other 16, .push 2 622]

theorem kE : codeOK 11992 ((assemble cE).map UInt8.toNat) = true ∧ seg3OK cE = true := by decide +kernel
theorem kC : codeOK 320 ((assemble cC).map UInt8.toNat) = true ∧ seg3OK cC = true ∧
    (assemble cC).length = 23 := by decide +kernel
theorem kO : codeOK 344 ((assemble cO).map UInt8.toNat) = true ∧ seg3OK cO = true ∧
    (assemble cO).length = 7 := by decide +kernel
theorem kS : codeOK 13272 ((assemble cS).map UInt8.toNat) = true ∧ seg3OK cS = true := by decide +kernel
theorem kM : codeOK 13493 ((assemble cM).map UInt8.toNat) = true ∧ seg3OK cM = true ∧
    (assemble cM).length = 6 := by decide +kernel

set_option maxRecDepth 100000 in
theorem rE (E : Env3) (w0 w1 w2 w3 w4 w5 w6 l : Nat) (cs : List Nat) (mem : Nat → Nat) (m : Nat) : ∃ m',
    run1 E cE (.running ⟨w0 :: w1 :: w2 :: w3 :: w4 :: w5 :: w6 :: l :: cs, mem⟩, m) =
      (.running ⟨l :: w1 :: w2 :: w3 :: w4 :: w5 :: w6 :: w0 :: cs, mem⟩, m') := ⟨_, rfl⟩

/-- The block at the offset read at 288. -/
def blkAt (E : Env3) (off : Nat) : List Nat := (List.range 136).map fun i => (E.toEnv.cd (off + i)).toNat

set_option maxRecDepth 100000 in
theorem rC (E : Env3) (w0 w1 w2 w3 w4 w5 w6 : Nat) (cs : List Nat) (mem : Nat → Nat) (m : Nat) : ∃ m',
    run1 E cC (.running ⟨w1 :: w2 :: w3 :: w4 :: w5 :: w6 :: w0 :: cs, mem⟩, m) =
      (.running ⟨13271 :: (if E.cdsize < wadd 136 (wordAt mem 288) then 1 else 0) :: wordAt mem 288 ::
        w0 :: w1 :: w2 :: w3 :: w4 :: w5 :: w6 :: 319 :: cs, writeMem mem 80 (blkAt E (wordAt mem 288))⟩, m') :=
  ⟨_, rfl⟩

set_option maxRecDepth 100000 in
theorem rO (E : Env3) (off : Nat) (st : List Nat) (mem : Nat → Nat) (m : Nat) : ∃ m',
    run1 E cO (.running ⟨off :: st, mem⟩, m) = (.running ⟨st, mstore mem 288 (wadd 136 off)⟩, m') := ⟨_, rfl⟩

set_option maxRecDepth 100000 in
theorem rS (E : Env3) (off : Nat) (st : List Nat) (mem : Nat → Nat) (m : Nat) : ∃ m',
    run1 E cS (.running ⟨off :: st, mem⟩, m) = (.running ⟨wsub E.cdsize off :: st, mem⟩, m') := ⟨_, rfl⟩

set_option maxRecDepth 100000 in
theorem rM (E : Env3) (a b : Nat) (st : List Nat) (mem : Nat → Nat) (m : Nat) : ∃ m',
    run1 E cM (.running ⟨a :: b :: st, mem⟩, m) =
      (.running ⟨622 :: (if wmod E.cdsize a < b then 1 else 0) :: st, mem⟩, m') := ⟨_, rfl⟩

/-- From the end of the rounds with the label 319 to pc 319, then the copy of the block and the test. -/
theorem cont_pre (E : Env3) (hE : HCode E sJds) (w0 w1 w2 w3 w4 w5 w6 : Nat) (cs : List Nat) (mem : Nat → Nat)
    (rds : Nat) (buf : List Nat) :
    Run E ⟨11992, w0 :: w1 :: w2 :: w3 :: w4 :: w5 :: w6 :: 319 :: cs, mem, rds⟩ buf
      ⟨343, 13271 :: (if E.cdsize < wadd 136 (wordAt mem 288) then 1 else 0) :: wordAt mem 288 ::
        w0 :: w1 :: w2 :: w3 :: w4 :: w5 :: w6 :: 319 :: cs, writeMem mem 80 (blkAt E (wordAt mem 288)), rds⟩ buf := by
  have s := run_segH E sJds hE 11992 _ kE _ mem rds buf _ _ 11993 rfl (rE E w0 w1 w2 w3 w4 w5 w6 319 cs mem)
  replace s := run_trans s (run_jump E 11993 319 _ _ _ _ (codeOK_byte E sJds hE 11993 0x56 b56) (jd_of E hE 319))
  replace s := run_trans s (run_jumpdest E 319 320 rfl _ _ _ _ (codeOK_byte E sJds hE 319 0x5b (b5b 319 (by decide))))
  exact run_trans s (run_segH E sJds hE 320 _ ⟨kC.1, kC.2.1⟩ _ mem rds buf _ _ 343 (by rw [kC.2.2])
    (rC E w0 w1 w2 w3 w4 w5 w6 cs mem))

/-- **CONTINUE, full block.** -/
theorem cont_full (E : Env3) (hE : HCode E sJds) (w0 w1 w2 w3 w4 w5 w6 : Nat) (cs : List Nat) (mem : Nat → Nat)
    (rds : Nat) (buf : List Nat) (h : ¬ E.cdsize < wadd 136 (wordAt mem 288)) :
    Run E ⟨11992, w0 :: w1 :: w2 :: w3 :: w4 :: w5 :: w6 :: 319 :: cs, mem, rds⟩ buf
      ⟨351, w0 :: w1 :: w2 :: w3 :: w4 :: w5 :: w6 :: 319 :: cs,
        mstore (writeMem mem 80 (blkAt E (wordAt mem 288))) 288 (wadd 136 (wordAt mem 288)), rds⟩ buf := by
  have s := cont_pre E hE w0 w1 w2 w3 w4 w5 w6 cs mem rds buf
  replace s := run_trans s (run_jumpi_no E 343 344 rfl _ _ _ _ _ _
    (codeOK_byte E sJds hE 343 0x57 (b57 343 (by decide))) (if_neg h))
  exact run_trans s (run_segH E sJds hE 344 _ ⟨kO.1, kO.2.1⟩ _ _ rds buf _ _ 351 (by rw [kO.2.2])
    (rO E _ _ _))

/-- **CONTINUE, last block.** -/
theorem cont_short (E : Env3) (hE : HCode E sJds) (w0 w1 w2 w3 w4 w5 w6 : Nat) (cs : List Nat) (mem : Nat → Nat)
    (rds : Nat) (buf : List Nat) (h : E.cdsize < wadd 136 (wordAt mem 288)) :
    Run E ⟨11992, w0 :: w1 :: w2 :: w3 :: w4 :: w5 :: w6 :: 319 :: cs, mem, rds⟩ buf
      ⟨13274, wsub E.cdsize (wordAt mem 288) :: w0 :: w1 :: w2 :: w3 :: w4 :: w5 :: w6 :: 319 :: cs,
        writeMem mem 80 (blkAt E (wordAt mem 288)), rds⟩ buf := by
  have s := cont_pre E hE w0 w1 w2 w3 w4 w5 w6 cs mem rds buf
  replace s := run_trans s (run_jumpi_yes E 343 13271 _ _ _ _ _
    (codeOK_byte E sJds hE 343 0x57 (b57 343 (by decide))) (by rw [if_pos h]; decide) (jd_of E hE 13271))
  replace s := run_trans s (run_jumpdest E 13271 13272 rfl _ _ _ _
    (codeOK_byte E sJds hE 13271 0x5b (b5b 13271 (by decide))))
  exact run_trans s (run_segH E sJds hE 13272 _ kS _ _ rds buf _ _ 13274 rfl (rS E _ _ _))

/-- The test `n mod 136 < 56` at 13493, taken. -/
theorem bridge_lo (E : Env3) (hE : HCode E sJds) (st : List Nat) (mem : Nat → Nat) (rds : Nat) (buf : List Nat)
    (h : E.cdsize % 136 < 56) :
    Run E ⟨13493, 136 :: 56 :: st, mem, rds⟩ buf ⟨622, st, mem, rds⟩ buf := by
  have s := run_segH E sJds hE 13493 _ ⟨kM.1, kM.2.1⟩ _ mem rds buf _ _ 13499 (by rw [kM.2.2])
    (rM E 136 56 st mem)
  have e : wmod E.cdsize 136 = E.cdsize % 136 := wmod_eq _ _ (by decide)
  exact run_trans s (run_jumpi_yes E 13499 622 _ _ _ _ _ (codeOK_byte E sJds hE 13499 0x57 (b57 13499 (by decide)))
    (by rw [e, if_pos h]; decide) (jd_of E hE 622))

/-- The test `n mod 136 < 56` at 13493, not taken. -/
theorem bridge_hi (E : Env3) (hE : HCode E sJds) (st : List Nat) (mem : Nat → Nat) (rds : Nat) (buf : List Nat)
    (h : ¬ E.cdsize % 136 < 56) :
    Run E ⟨13493, 136 :: 56 :: st, mem, rds⟩ buf ⟨13500, st, mem, rds⟩ buf := by
  have s := run_segH E sJds hE 13493 _ ⟨kM.1, kM.2.1⟩ _ mem rds buf _ _ 13499 (by rw [kM.2.2])
    (rM E 136 56 st mem)
  have e : wmod E.cdsize 136 = E.cdsize % 136 := wmod_eq _ _ (by decide)
  exact run_trans s (run_jumpi_no E 13499 13500 rfl _ _ _ _ _ _ (codeOK_byte E sJds hE 13499 0x57 (b57 13499 (by decide)))
    (by rw [e, if_neg h]))

end Falcon512.H
