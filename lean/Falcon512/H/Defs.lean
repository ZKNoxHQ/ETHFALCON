/- SPDX-License-Identifier: MIT
   From the proof of the SHAKE helper V20 of ETHDILITHIUM (lean/L23a/H), whose 24 rounds are those of this kernel.
   The checks of the absorption. The block copied to memory [80, 216) is described by atoms of a virtual tape (`ctxL`); the
   instructions that read the calldata size or copy at an offset held in memory are run by hand (Hand.lean). -/
import Falcon512.H.Legs
import Falcon512.H.Rel
set_option autoImplicit false

namespace Falcon512.H
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.Host MLDSA.KS.Q MLDSA.KS.Helper

/-- The label of the squeeze. -/
def SQ : Nat := 11994
/-- The first store address of the stream. -/
def WP0 : Nat := 1504

/-- The check at the start of the rounds: the lanes, the label, the constants, and the store address still there. -/
def endOK (σ : Nat → Option (Nat × Bool)) (L : Nat) (s : SState) : Bool :=
  r0Check σ L s && leS 8192 s.mem ((2560, none) :: constW WP0)

/-- The stack between two permutations: the seven words of the lanes, the label L, the constants. -/
def stackK (L : Nat) : List Word := finW ++ constW L :: cvals.reverse.map constW

/-- Memory [288, 544) during the absorption: the offset (unknown here), the store address of the stream, then unknown. -/
def inS : List Seg := (256, none) :: (constW WP0 ++ [(1536, none)])

/-- Memory [0, 544) after the rounds. -/
def memIn : List Seg := memLo ++ inS

/-- Byte a + k of the virtual tape at byte k of a word: zero inside [lo, hi), else an atom of the window. -/
def relRunZ (o w lo hi base a k : Nat) : Seg :=
  if lo ≤ a + k ∧ a + k < hi then (8, c0) else relAtom o w base a k

def relWZ (o w lo hi base a : Nat) : Word := mergeS ((List.range 32).map (relRunZ o w lo hi base a))

/-- The words of a virtual tape whose bytes [lo, hi) are zero. -/
def relCtxZ (o w lo hi base : Nat) : SCtx := ⟨fun a => some (relWZ o w lo hi base a), none⟩

/-- The tape of the loop (248 bytes): the block (136 bytes, zero from byte lo on), the new offset (32 bytes),
    memory [216, 288) (72 bytes) and memory [72, 80) (8 bytes) as they are at the end of the rounds. -/
def ctxL (lo : Nat) : SCtx := relCtxZ 1600 248 lo 136 0

/-- The memory after CALLDATACOPY(80, off, 136) and MSTORE(288, off + 136), with memory [216, 288) and
    [72, 80) as atoms. -/
def memFull : Option (List Seg) :=
  (storeCD (ctxL 136) memIn 80 0 136).bind fun m => (storeCD (ctxL 136) m 288 136 32).bind fun m =>
    (storeCD (ctxL 136) m 216 168 72).bind fun m => storeCD (ctxL 136) m 72 240 8

/-- The memory after CALLDATACOPY(80, off, 136) on the last block of r bytes. -/
def memTail (r : Nat) : Option (List Seg) :=
  (storeCD (ctxL r) memIn 80 0 136).bind fun m =>
    (storeCD (ctxL r) m 216 168 72).bind fun m => storeCD (ctxL r) m 72 240 8

/-- The cells of the word at 288. -/
def ctrCells (M : List Seg) : List Seg := takeS 256 (dropS 2304 M)

def known (w : List Seg) : Bool := w.all fun (_, c) => c.isSome

def ctx0 : SCtx := relCtx 1600 136 none 0


/-- An input of n < 136 bytes: from the start to the rounds. -/
def chkShort (n : Nat) : Bool :=
  match pRunS (cdCtx n) sJds (legShort n) 0 ⟨[], memZ⟩ with
  | some (pc, s) => pc == 622 && endOK (σF n) SQ s
  | none => false

/-- The first block of a longer input: pc 0 to 261, then pc 277 to 622. -/
def chkG0 : Bool :=
  match pRunS ctx0 sJds legG0a 0 ⟨[], memZ⟩ with
  | some (pc, s) => pc == 261 &&
    match pRunS ctx0 sJds legG0b 277 s with
    | some (pc', s') => pc' == 622 && endOK (σB false 1600 136 false) 319 s' && leS 8192 s'.mem ((2304, none) :: constW 136)
    | none => false
  | none => false

/-- A full block: pc 351 to 622. -/
def chkFull : Bool :=
  match memFull with
  | some M =>
    known (ctrCells M) && wlen (ctrCells M) == 256 && decide (2304 ≤ wlen M) &&
    match pRunS C0 sJds legFull 351 ⟨stackK 319, M⟩ with
    | some (pc, s) => pc == 622 && endOK (σB true 1600 136 false) 319 s && leS 8192 s.mem ((2304, none) :: ctrCells M)
    | none => false
  | none => false

/-- The end of a tail leg at pc 13493: the test of the size mod 136 against 56, then 622. -/
def tailEnd (r : Nat) (s : SState) : Bool :=
  match s.stack with
  | a :: b :: st => a.val? == some 136 && b.val? == some 56 &&
    if r < 56 then endOK (σB true 1600 r true) SQ ⟨st, s.mem⟩
    else match pRunS C0 sJds legTailB 13500 ⟨st, s.mem⟩ with
      | some (pc, s') => pc == 622 && endOK (σB true 1600 r true) SQ s'
      | none => false
  | _ => false

/-- The last block, of r bytes: pc 13274 to 622. -/
def chkTail (r : Nat) : Bool :=
  match memTail r with
  | some M =>
    match pRunS C0 sJds (legTail r) 13274 ⟨constW r :: stackK 319, M⟩ with
    | some (pc, s) =>
      if pc = 622 then endOK (σB true 1600 r true) SQ s
      else pc == 13493 && tailEnd r s
    | none => false
  | none => false

end Falcon512.H
