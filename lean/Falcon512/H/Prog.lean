/- SPDX-License-Identifier: MIT
   From the proof of the SHAKE helper V20 of ETHDILITHIUM (lean/L23a/H), whose 24 rounds are those of this kernel.
   Symbolic execution of the kernel by pieces, checked against its code, and its soundness; a run leaves the memory above its template as it is. -/
import Falcon512.H.Keep
import MLDSA.KS.Helper.Equiv
import Falcon512.H.Img
set_option autoImplicit false

namespace Falcon512.H
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.Helper

/-- The bytes `bs` stand at `pc` in the image. -/
def codeOK (pc : Nat) : List Nat → Bool
  | [] => true
  | b :: bs => decide (pc < helperLen) && helperByte pc == b && codeOK (pc + 1) bs

/-- A frame that runs the helper: its code is the image, and the listed jump destinations are valid. -/
structure HCode (E : Env3) (jds : List Nat) : Prop where
  code : ∀ p, p < helperLen → E.toEnv.code p = helperByte p
  jd : ∀ d ∈ jds, E.toEnv.jd d = true

theorem codeOK_at (code : Nat → Nat) (hc : ∀ p, p < helperLen → code p = helperByte p) :
    ∀ (bs : List Nat) (pc : Nat), codeOK pc bs = true → CodeAt code pc bs
  | [], _, _ => fun i hi => absurd hi (by simp)
  | b :: bs, pc, h => by
    simp only [codeOK, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
    obtain ⟨⟨h1, h2⟩, h3⟩ := h
    have ih := codeOK_at code hc bs (pc + 1) h3
    intro i hi
    cases i with
    | zero => simp [hc pc h1, h2]
    | succ i =>
      have := ih i (by simp at hi; omega)
      rw [show pc + (i + 1) = pc + 1 + i by omega, this]; rfl

theorem codeOK_byte (E : Env3) (jds : List Nat) (hE : HCode E jds) (pc b : Nat) (h : codeOK pc [b] = true) :
    E.toEnv.code pc = b := by
  have := codeOK_at _ hE.code [b] pc h 0 (by simp)
  simpa using this

/-! MSTORE8 of a constant. -/

theorem constRuns_ok (ρ : Nat → Bool) (f bit : Nat → Bool) :
    ∀ (L : List Nat) (q : Nat), (∀ i (hi : i < L.length), bit (q + i) = f L[i]) →
      SegsOK ρ bit q (L.map fun j => (1, if f j then c1 else c0))
  | [], _, _ => trivial
  | j :: L, q, h => by
    refine ⟨fun i hi => ?_, constRuns_ok ρ f bit L (q + 1) (fun i hi => ?_)⟩
    · have hi0 : i = 0 := by omega
      subst hi0
      have := h 0 (by simp)
      simp only [List.getElem_cons_zero, Nat.add_zero] at this
      split
      · exact (cellOK_c1 _ _).2 (by rw [Nat.add_zero, this]; assumption)
      · exact (cellOK_c0 _ _).2 (by rw [Nat.add_zero, this]; simpa using (by assumption : ¬ f j = true))
    · have := h (i + 1) (by simp; omega)
      rw [show q + (i + 1) = q + 1 + i by omega] at this
      simpa using this

def storeB (ms : List Seg) (a v : Nat) : List Seg :=
  takeS (8 * a) ms ++ bitRuns (fun j => v.testBit (7 - j)) 8 ++ dropS (8 * a + 8) ms

theorem bitM_write8 (mem : Nat → Nat) (a v P : Nat) :
    bitM (writeMem mem a [v]) P = if 8 * a ≤ P ∧ P < 8 * a + 8 then v.testBit (7 - (P - 8 * a)) else bitM mem P := by
  unfold bitM writeMem
  by_cases h : 8 * a ≤ P ∧ P < 8 * a + 8
  · rw [if_pos (by simp; omega), if_pos h, show P / 8 - a = 0 by omega]
    simp only [List.getD_cons_zero]
    congr 1; omega
  · rw [if_neg (by simp; omega), if_neg h]

theorem storeB_ok (ρ : Nat → Bool) (mem : Nat → Nat) (ms : List Seg) (hm : MemOK ρ mem ms) (a v : Nat)
    (hv : v < 256) (ha : 8 * a + 8 ≤ wlen ms) :
    MemOK ρ (writeMem mem a [v]) (storeB ms a v) ∧ wlen (storeB ms a v) = wlen ms := by
  have hb := fun P => bitM_write8 mem a v P
  obtain ⟨t1, t2⟩ := takeS_ok ρ _ ms (8 * a) 0 hm.2
  rw [Nat.min_eq_left (by omega)] at t2
  obtain ⟨d1, d2⟩ := dropS_ok ρ _ ms (8 * a + 8) 0 hm.2 ha
  obtain ⟨u1, u2⟩ := unit_runs ρ (fun j => v.testBit (7 - j)) 8
  have g1 : SegsOK ρ (bitM (writeMem mem a [v])) 0 (takeS (8 * a) ms) :=
    segsOK_congr ρ _ _ _ 0 (fun i hi => by rw [t2] at hi; rw [hb, if_neg (by omega)]) t1
  have g2 : SegsOK ρ (bitM (writeMem mem a [v])) (0 + wlen (takeS (8 * a) ms)) (bitRuns (fun j => v.testBit (7 - j)) 8) := by
    rw [t2, Nat.zero_add]
    unfold bitRuns
    refine constRuns_ok ρ _ _ (List.range 8) (8 * a) (fun i hi => ?_)
    simp only [List.length_range] at hi
    rw [hb, if_pos (by omega), List.getElem_range]; congr 1; omega
  have g3 : SegsOK ρ (bitM (writeMem mem a [v])) (0 + wlen (takeS (8 * a) ms ++ bitRuns (fun j => v.testBit (7 - j)) 8))
      (dropS (8 * a + 8) ms) := by
    rw [wlen_append, t2, u2, show 0 + (8 * a + 8) = 0 + (8 * a + 8) from rfl]
    exact segsOK_congr ρ _ _ _ _ (fun i hi => by rw [hb, if_neg (by omega)]) d1
  refine ⟨⟨fun x => ?_, (segsOK_append ρ _ _ _ 0).mpr ⟨(segsOK_append ρ _ _ _ 0).mpr ⟨g1, g2⟩, g3⟩⟩, ?_⟩
  rotate_left 1
  · unfold storeB; rw [wlen_append, wlen_append, t2, u2, d2]; omega
  unfold writeMem
  split
  · next h => simp only [List.length_cons, List.length_nil] at h; rw [show x - a = 0 by omega]; simpa using hv
  · exact hm.1 x

/-! Pieces. -/

inductive Piece where
  | seg (P : List Op)
  | jdest
  | jump
  | jumpiNo
  | mstore8

def pStep (C : SCtx) (jds : List Nat) (pc : Nat) (s : SState) : Piece → Option (Nat × SState)
  | .seg P =>
    if codeOK pc ((assemble P).map UInt8.toNat) && seg3OK P then
      (sRun C P s).map fun s' => (pc + (assemble P).length, s')
    else none
  | .jdest => if codeOK pc [0x5b] then some (pc + 1, s) else none
  | .jump =>
    match s.stack with
    | d :: st =>
      if codeOK pc [0x56] then
        match d.val? with
        | some x => if x ∈ jds then some (x, ⟨st, s.mem⟩) else none
        | none => none
      else none
    | [] => none
  | .jumpiNo =>
    match s.stack with
    | _ :: c :: st => if codeOK pc [0x57] && c.val? == some 0 then some (pc + 1, ⟨st, s.mem⟩) else none
    | _ => none
  | .mstore8 =>
    match s.stack with
    | a :: v :: st =>
      if codeOK pc [0x53] then
        match a.val?, v.val? with
        | some x, some y => if 8 * x + 8 ≤ wlen s.mem then some (pc + 1, ⟨st, storeB s.mem x (y % 256)⟩) else none
        | _, _ => none
      else none
    | _ => none

def pRun (C : SCtx) (jds : List Nat) : List Piece → Nat → SState → Option (Nat × SState)
  | [], pc, s => some (pc, s)
  | p :: ps, pc, s => (pStep C jds pc s p).bind fun (pc', s') => pRun C jds ps pc' s'

theorem pStep_ok (ρ : Nat → Bool) (E : Env3) (C : SCtx) (jds : List Nat) (hE : HCode E jds) (hC : CtxOK ρ E C)
    (p : Piece) (pc pc' : Nat) (s s' : SState) (st : List Nat) (mem : Nat → Nat) (rds : Nat) (buf : List Nat)
    (hs : StOK ρ st mem s) (h : pStep C jds pc s p = some (pc', s')) :
    ∃ st' mem', StOK ρ st' mem' s' ∧ (wlen s'.mem = wlen s.mem ∧ Keeps (wlen s.mem) mem mem') ∧
      Run E ⟨pc, st, mem, rds⟩ buf ⟨pc', st', mem', rds⟩ buf := by
  obtain ⟨hst, hmem⟩ := hs
  obtain ⟨S, M⟩ := s
  simp only at hst hmem
  cases p with
  | seg P =>
    simp only [pStep] at h
    split at h
    · next hc =>
      simp only [Bool.and_eq_true] at hc
      obtain ⟨s1, h1, h2⟩ := Option.map_eq_some_iff.1 h
      cases h2
      obtain ⟨st', mem', hs', kp, hr⟩ := sRun_ok' ρ E C hC P _ _ st mem ⟨hst, hmem⟩ h1
      refine ⟨st', mem', hs', kp, fun m => ?_⟩
      obtain ⟨m', e⟩ := hr m
      exact ⟨m', P.length, seg4_run E P (seg3OK_sound _ hc.2) pc st mem rds m st' mem' m' buf
        (codeOK_at _ hE.code _ pc hc.1) e⟩
    · cases h
  | jdest =>
    simp only [pStep] at h
    split at h
    · next hc =>
      cases h
      exact ⟨st, mem, ⟨hst, hmem⟩, ⟨rfl, .refl _ _⟩, run_jumpdest E pc _ rfl st mem rds buf (codeOK_byte E jds hE pc _ hc)⟩
    · cases h
  | jump =>
    rcases S with _ | ⟨d, S0⟩
    · simp [pStep] at h
    simp only [pStep] at h
    cases hx : d.val? with
    | none => simp [hx] at h
    | some x =>
      simp only [hx] at h
      by_cases hc : codeOK pc [0x56] = true
      · by_cases hj : x ∈ jds
        · simp only [hc, hj, if_true, Option.some.injEq, Prod.mk.injEq] at h
          obtain ⟨rfl, rfl⟩ := h
          obtain ⟨y, ys, rfl, hyd, hys⟩ := wordsOK_cons ρ st d S0 hst
          rw [val_eq ρ y x d hyd hx]
          exact ⟨ys, mem, ⟨hys, hmem⟩, ⟨rfl, .refl _ _⟩, run_jump E pc x ys mem rds buf (codeOK_byte E jds hE pc _ hc) (hE.jd x hj)⟩
        · simp [hc, hj] at h
      · simp [hc] at h
  | jumpiNo =>
    rcases S with _ | ⟨d, _ | ⟨c, S0⟩⟩
    · simp [pStep] at h
    · simp [pStep] at h
    simp only [pStep] at h
    split at h
    · next hc =>
      cases h
      simp only [Bool.and_eq_true, beq_iff_eq] at hc
      obtain ⟨y, ys, rfl, _, hys⟩ := wordsOK_cons ρ st d _ hst
      obtain ⟨z, zs, rfl, hzc, hzs⟩ := wordsOK_cons ρ ys c S0 hys
      exact ⟨zs, mem, ⟨hzs, hmem⟩, ⟨rfl, .refl _ _⟩, run_jumpi_no E pc _ rfl y z zs mem rds buf (codeOK_byte E jds hE pc _ hc.1)
        (val_eq ρ z 0 c hzc hc.2)⟩
    · cases h
  | mstore8 =>
    rcases S with _ | ⟨a, _ | ⟨v, S0⟩⟩
    · simp [pStep] at h
    · simp [pStep] at h
    simp only [pStep] at h
    split at h
    · next hc =>
      split at h
      · next x y hx hy =>
        split at h
        · next hl =>
          cases h
          obtain ⟨u, us, rfl, hua, hus⟩ := wordsOK_cons ρ st a _ hst
          obtain ⟨w, ws, rfl, hwv, hws⟩ := wordsOK_cons ρ us v S0 hus
          rw [val_eq ρ u x a hua hx, val_eq ρ w y v hwv hy]
          have sb := storeB_ok ρ mem M hmem x (y % 256) (Nat.mod_lt _ (by decide)) hl
          exact ⟨ws, writeMem mem x [y % 256], ⟨hws, sb.1⟩, ⟨sb.2, keeps_write _ _ _ _ (by simpa using hl)⟩,
            run_mstore8 E pc _ rfl x y ws mem rds buf (codeOK_byte E jds hE pc _ hc)⟩
        · cases h
      · cases h
    · cases h

theorem pRun_ok (ρ : Nat → Bool) (E : Env3) (C : SCtx) (jds : List Nat) (hE : HCode E jds) (hC : CtxOK ρ E C) :
    ∀ (ps : List Piece) (pc pc' : Nat) (s s' : SState) (st : List Nat) (mem : Nat → Nat) (rds : Nat) (buf : List Nat),
    StOK ρ st mem s → pRun C jds ps pc s = some (pc', s') →
    ∃ st' mem', StOK ρ st' mem' s' ∧ (wlen s'.mem = wlen s.mem ∧ Keeps (wlen s.mem) mem mem') ∧
      Run E ⟨pc, st, mem, rds⟩ buf ⟨pc', st', mem', rds⟩ buf
  | [], pc, pc', s, s', st, mem, rds, buf, hs, h => by
    cases h; exact ⟨st, mem, hs, ⟨rfl, .refl _ _⟩, fun m => ⟨m, reach4_refl E _⟩⟩
  | p :: ps, pc, pc', s, s', st, mem, rds, buf, hs, h => by
    obtain ⟨⟨pc1, s1⟩, h1, h2⟩ := Option.bind_eq_some_iff.1 h
    obtain ⟨st1, mem1, hs1, k1, r1⟩ := pStep_ok ρ E C jds hE hC p pc pc1 s s1 st mem rds buf hs h1
    obtain ⟨st2, mem2, hs2, k2, r2⟩ := pRun_ok ρ E C jds hE hC ps pc1 pc' s1 s' st1 mem1 rds buf hs1 h2
    exact ⟨st2, mem2, hs2, ⟨k2.1.trans k1.1, k1.2.trans k1.1 k2.2⟩, run_trans r1 r2⟩

/-- The cells of n bytes of calldata from `off`, placed at memory byte d. -/
def copyR (C : SCtx) : Nat → Nat → Nat → Option (List Seg)
  | _, _, 0 => some []
  | d, off, k + 1 => (C.cdW off).bind fun w => (copyR C (d + 1) (off + 1) k).map fun r => rotW ((8 * d) % 64) (takeS 8 w) ++ r

theorem wbit_cd (cd : Nat → UInt8) (a t : Nat) (ht : t < 8) : wbit (cdword cd a) t = (cd a).toNat.testBit (7 - t) := by
  unfold cdword
  rw [wbit_wordAt _ (fun x => UInt8.toNat_lt _) a t (by omega)]
  unfold bitM
  rw [show (8 * a + t) / 8 = a by omega, show (8 * a + t) % 8 = t by omega]

theorem copyR_ok (ρ : Nat → Bool) (E : Env3) (C : SCtx) (hC : CtxOK ρ E C) (bit : Nat → Bool) :
    ∀ (n d off : Nat) (R : List Seg), copyR C d off n = some R →
      (∀ i t, i < n → t < 8 → bit (8 * (d + i) + t) = (E.toEnv.cd (off + i)).toNat.testBit (7 - t)) →
      SegsOK ρ bit (8 * d) R ∧ wlen R = 8 * n
  | 0, d, off, R, h, _ => by cases h; exact ⟨trivial, rfl⟩
  | k + 1, d, off, R, h, hb => by
    simp only [copyR] at h
    obtain ⟨w, hw, h2⟩ := Option.bind_eq_some_iff.1 h
    obtain ⟨r, hr, rfl⟩ := Option.map_eq_some_iff.1 h2
    have hW := hC.2 off w hw
    obtain ⟨t1, t2⟩ := takeS_ok ρ _ w 8 0 hW.2.2
    rw [hW.2.1] at t2
    obtain ⟨r1, r2⟩ := rotW_ok ρ (wbit (cdword E.toEnv.cd off)) bit ((8 * d) % 64) (takeS 8 w) 0 (8 * d) (by omega)
      (fun i hi => by
        rw [t2] at hi
        have := hb 0 i (by omega) (by simp at hi; omega)
        rw [Nat.add_zero, Nat.add_zero] at this
        rw [this, Nat.zero_add, wbit_cd _ _ _ (by simp at hi; omega)]) t1
    obtain ⟨i1, i2⟩ := copyR_ok ρ E C hC bit k (d + 1) (off + 1) r hr (fun i t hi ht => by
      have := hb (i + 1) t (by omega) ht
      rw [show d + (i + 1) = d + 1 + i by omega, show off + (i + 1) = off + 1 + i by omega] at this
      exact this)
    refine ⟨(segsOK_append ρ bit _ _ _).2 ⟨r1, ?_⟩, ?_⟩
    · rw [r2, t2]; simp only [Nat.min_def, if_pos (show 8 ≤ 256 by decide)]
      rw [show 8 * d + 8 = 8 * (d + 1) by omega]; exact i1
    · rw [wlen_append, r2, t2, i2]; simp; omega

def storeCD (C : SCtx) (ms : List Seg) (d off n : Nat) : Option (List Seg) :=
  if 8 * d + 8 * n ≤ wlen ms then
    (copyR C d off n).map fun R => mergeS (takeS (8 * d) ms ++ R ++ dropS (8 * d + 8 * n) ms)
  else none

theorem bitM_writeMem (mem : Nat → Nat) (d : Nat) (L : List Nat) (P : Nat) :
    bitM (writeMem mem d L) P = if 8 * d ≤ P ∧ P < 8 * d + 8 * L.length then (L.getD (P / 8 - d) 0).testBit (7 - P % 8)
      else bitM mem P := by
  unfold bitM writeMem
  by_cases h : 8 * d ≤ P ∧ P < 8 * d + 8 * L.length
  · rw [if_pos (by omega), if_pos h]
  · rw [if_neg (by omega), if_neg h]

theorem writeMem_lt (mem : Nat → Nat) (hm : ∀ a, mem a < 256) (d : Nat) (L : List Nat) (hL : ∀ v ∈ L, v < 256)
    (x : Nat) : writeMem mem d L x < 256 := by
  unfold writeMem
  split
  · rw [List.getD_eq_getElem?_getD]
    cases h : L[x - d]? with
    | none => simp
    | some v => simpa using hL v (List.mem_of_getElem? h)
  · exact hm x

theorem storeCD_ok (ρ : Nat → Bool) (E : Env3) (C : SCtx) (hC : CtxOK ρ E C) (mem : Nat → Nat) (ms : List Seg)
    (hm : MemOK ρ mem ms) (d off n : Nat) (ms' : List Seg) (h : storeCD C ms d off n = some ms') :
    MemOK ρ (writeMem mem d ((List.range n).map fun i => (E.toEnv.cd (off + i)).toNat)) ms' ∧
      wlen ms' = wlen ms ∧ 8 * d + 8 * n ≤ wlen ms := by
  unfold storeCD at h
  split at h
  · next hl =>
    obtain ⟨R, hR, rfl⟩ := Option.map_eq_some_iff.1 h
    generalize hLd : (List.range n).map (fun i => (E.toEnv.cd (off + i)).toNat) = L
    have hL : L.length = n := by rw [← hLd]; simp
    have hLv : ∀ v ∈ L, v < 256 := by
      rw [← hLd]; intro v hv
      obtain ⟨i, _, rfl⟩ := List.mem_map.1 hv
      exact UInt8.toNat_lt _
    have hb := fun P => bitM_writeMem mem d L P
    rw [hL] at hb
    obtain ⟨t1, t2⟩ := takeS_ok ρ _ ms (8 * d) 0 hm.2
    rw [Nat.min_eq_left (by omega)] at t2
    obtain ⟨d1, d2⟩ := dropS_ok ρ _ ms (8 * d + 8 * n) 0 hm.2 hl
    obtain ⟨c1, c2⟩ := copyR_ok ρ E C hC (bitM (writeMem mem d L)) n d off R hR (fun i t hi ht => by
      rw [hb, if_pos (by omega), show (8 * (d + i) + t) / 8 - d = i by omega, show (8 * (d + i) + t) % 8 = t by omega,
        ← hLd]
      simp [hi])
    have g1 : SegsOK ρ (bitM (writeMem mem d L)) 0 (takeS (8 * d) ms) :=
      segsOK_congr ρ _ _ _ 0 (fun i hi => by rw [t2] at hi; rw [hb, if_neg (by omega)]) t1
    have g3 : SegsOK ρ (bitM (writeMem mem d L)) (0 + wlen (takeS (8 * d) ms ++ R)) (dropS (8 * d + 8 * n) ms) := by
      rw [wlen_append, t2, c2, show 0 + (8 * d + 8 * n) = 0 + (8 * d + 8 * n) from rfl]
      exact segsOK_congr ρ _ _ _ _ (fun i hi => by rw [hb, if_neg (by omega)]) d1
    have g2 : SegsOK ρ (bitM (writeMem mem d L)) (0 + wlen (takeS (8 * d) ms)) R := by rw [t2, Nat.zero_add]; exact c1
    have ha := (segsOK_append ρ _ _ _ 0).mpr ⟨(segsOK_append ρ _ _ _ 0).mpr ⟨g1, g2⟩, g3⟩
    refine ⟨⟨writeMem_lt mem hm.1 d L hLv, (mergeS_ok ρ _ _ 0 ha).1⟩, ?_, hl⟩
    rw [(mergeS_ok ρ _ _ 0 ha).2, wlen_append, wlen_append, t2, c2, d2]; omega
  · cases h

/-- CALLDATACOPY with constant arguments. -/
def cdcopyS (C : SCtx) (s : SState) : Option SState :=
  match s.stack with
  | a :: b :: c :: st =>
    match a.val?, b.val?, c.val? with
    | some d, some off, some n => (storeCD C s.mem d off n).map fun m => ⟨st, m⟩
    | _, _, _ => none
  | _ => none

/-- One instruction, with CALLDATACOPY. -/
def sStepS (C : SCtx) (s : SState) (op : Op) : Option SState :=
  if op = .other 0x37 then cdcopyS C s else sStep C s op

def sRunS (C : SCtx) : List Op → SState → Option SState
  | [], s => some s
  | op :: P, s => (sStepS C s op).bind (sRunS C P)

theorem sStepS_ok (ρ : Nat → Bool) (E : Env3) (C : SCtx) (hC : CtxOK ρ E C) (op : Op) (s s' : SState)
    (st : List Nat) (mem : Nat → Nat) (hs : StOK ρ st mem s) (h : sStepS C s op = some s') :
    ∃ st' mem', StOK ρ st' mem' s' ∧ (wlen s'.mem = wlen s.mem ∧ Keeps (wlen s.mem) mem mem') ∧
      ∀ m, ∃ m', step1 E (.running ⟨st, mem⟩, m) op = (.running ⟨st', mem'⟩, m') := by
  unfold sStepS at h
  split at h
  · next hop =>
    subst hop
    obtain ⟨hst, hmem⟩ := hs
    obtain ⟨S, M⟩ := s
    simp only at hst hmem
    rcases S with _ | ⟨a, _ | ⟨b, _ | ⟨c, S0⟩⟩⟩
    · simp [cdcopyS] at h
    · simp [cdcopyS] at h
    · simp [cdcopyS] at h
    simp only [cdcopyS] at h
    cases hd : a.val? with
    | none => simp [hd] at h
    | some d =>
      cases hoff : b.val? with
      | none => simp [hd, hoff] at h
      | some off =>
        cases hn : c.val? with
        | none => simp [hd, hoff, hn] at h
        | some n =>
          simp only [hd, hoff, hn] at h
          obtain ⟨ms', hms, rfl⟩ := Option.map_eq_some_iff.1 h
          obtain ⟨x, xs, rfl, hxa, hxs⟩ := wordsOK_cons ρ st a _ hst
          obtain ⟨y, ys, rfl, hyb, hys⟩ := wordsOK_cons ρ xs b _ hxs
          obtain ⟨z, zs, rfl, hzc, hzs⟩ := wordsOK_cons ρ ys c _ hys
          rw [val_eq ρ x d a hxa hd, val_eq ρ y off b hyb hoff, val_eq ρ z n c hzc hn]
          have sc := storeCD_ok ρ E C hC mem _ hmem d off n ms' hms
          exact ⟨zs, _, ⟨hzs, sc.1⟩, ⟨sc.2.1, keeps_write _ _ _ _ (by simpa using sc.2.2)⟩, fun m => ⟨_, rfl⟩⟩
  · exact sStep_ok' ρ E C hC op s s' st mem hs h

theorem sRunS_ok (ρ : Nat → Bool) (E : Env3) (C : SCtx) (hC : CtxOK ρ E C) :
    ∀ (P : List Op) (s s' : SState) (st : List Nat) (mem : Nat → Nat), StOK ρ st mem s → sRunS C P s = some s' →
    ∃ st' mem', StOK ρ st' mem' s' ∧ (wlen s'.mem = wlen s.mem ∧ Keeps (wlen s.mem) mem mem') ∧
      ∀ m, ∃ m', run1 E P (.running ⟨st, mem⟩, m) = (.running ⟨st', mem'⟩, m')
  | [], s, s', st, mem, hs, h => by
    cases h; exact ⟨st, mem, hs, ⟨rfl, .refl _ _⟩, fun m => ⟨m, rfl⟩⟩
  | op :: P, s, s', st, mem, hs, h => by
    obtain ⟨s1, h1, h2⟩ := Option.bind_eq_some_iff.1 h
    obtain ⟨st1, mem1, hs1, k1, hr1⟩ := sStepS_ok ρ E C hC op s s1 st mem hs h1
    obtain ⟨st2, mem2, hs2, k2, hr2⟩ := sRunS_ok ρ E C hC P s1 s' st1 mem1 hs1 h2
    refine ⟨st2, mem2, hs2, ⟨k2.1.trans k1.1, k1.2.trans k1.1 k2.2⟩, fun m => ?_⟩
    obtain ⟨m1, e1⟩ := hr1 m
    obtain ⟨m2, e2⟩ := hr2 m1
    exact ⟨m2, by simp only [run1, List.foldl_cons]; rw [e1]; exact e2⟩

/-! Pieces. -/

inductive PieceS where
  | old (p : Piece)
  | seg (P : List Op)
  | jumpiYes

def pStepS (C : SCtx) (jds : List Nat) (pc : Nat) (s : SState) : PieceS → Option (Nat × SState)
  | .old p => pStep C jds pc s p
  | .seg P =>
    if codeOK pc ((assemble P).map UInt8.toNat) && seg3OK P then
      (sRunS C P s).map fun s' => (pc + (assemble P).length, s')
    else none
  | .jumpiYes =>
    match s.stack with
    | d :: c :: st =>
      if codeOK pc [0x57] then
        match d.val?, c.val? with
        | some x, some v => if x ∈ jds ∧ v ≠ 0 then some (x, ⟨st, s.mem⟩) else none
        | _, _ => none
      else none
    | _ => none

def pRunS (C : SCtx) (jds : List Nat) : List PieceS → Nat → SState → Option (Nat × SState)
  | [], pc, s => some (pc, s)
  | p :: ps, pc, s => (pStepS C jds pc s p).bind fun (pc', s') => pRunS C jds ps pc' s'

theorem pStepS_ok (ρ : Nat → Bool) (E : Env3) (C : SCtx) (jds : List Nat) (hE : HCode E jds) (hC : CtxOK ρ E C)
    (p : PieceS) (pc pc' : Nat) (s s' : SState) (st : List Nat) (mem : Nat → Nat) (rds : Nat) (buf : List Nat)
    (hs : StOK ρ st mem s) (h : pStepS C jds pc s p = some (pc', s')) :
    ∃ st' mem', StOK ρ st' mem' s' ∧ (wlen s'.mem = wlen s.mem ∧ Keeps (wlen s.mem) mem mem') ∧
      Run E ⟨pc, st, mem, rds⟩ buf ⟨pc', st', mem', rds⟩ buf := by
  cases p with
  | old p => exact pStep_ok ρ E C jds hE hC p pc pc' s s' st mem rds buf hs h
  | seg P =>
    simp only [pStepS] at h
    split at h
    · next hc =>
      simp only [Bool.and_eq_true] at hc
      obtain ⟨s1, h1, h2⟩ := Option.map_eq_some_iff.1 h
      cases h2
      obtain ⟨st', mem', hs', kp, hr⟩ := sRunS_ok ρ E C hC P _ _ st mem hs h1
      refine ⟨st', mem', hs', kp, fun m => ?_⟩
      obtain ⟨m', e⟩ := hr m
      exact ⟨m', P.length, seg4_run E P (seg3OK_sound _ hc.2) pc st mem rds m st' mem' m' buf
        (codeOK_at _ hE.code _ pc hc.1) e⟩
    · cases h
  | jumpiYes =>
    obtain ⟨hst, hmem⟩ := hs
    obtain ⟨S, M⟩ := s
    simp only at hst hmem
    rcases S with _ | ⟨d, _ | ⟨c, S0⟩⟩
    · simp [pStepS] at h
    · simp [pStepS] at h
    simp only [pStepS] at h
    by_cases hc : codeOK pc [0x57] = true
    · rw [if_pos hc] at h
      cases hx : d.val? with
      | none => simp [hx] at h
      | some x =>
        cases hv : c.val? with
        | none => simp [hx, hv] at h
        | some v =>
          simp only [hx, hv] at h
          by_cases hj : x ∈ jds ∧ v ≠ 0
          · rw [if_pos hj] at h
            simp only [Option.some.injEq, Prod.mk.injEq] at h
            obtain ⟨h1, h2⟩ := h
            subst h1 h2
            obtain ⟨y, ys, rfl, hyd, hys⟩ := wordsOK_cons ρ st d _ hst
            obtain ⟨z, zs, rfl, hzc, hzs⟩ := wordsOK_cons ρ ys c S0 hys
            rw [val_eq ρ y x d hyd hx, val_eq ρ z v c hzc hv]
            exact ⟨zs, mem, ⟨hzs, hmem⟩, ⟨rfl, .refl _ _⟩, run_jumpi_yes E pc x v zs mem rds buf (codeOK_byte E jds hE pc _ hc) hj.2
              (hE.jd x hj.1)⟩
          · rw [if_neg hj] at h; cases h
    · rw [if_neg hc] at h; cases h

theorem pRunS_ok (ρ : Nat → Bool) (E : Env3) (C : SCtx) (jds : List Nat) (hE : HCode E jds) (hC : CtxOK ρ E C) :
    ∀ (ps : List PieceS) (pc pc' : Nat) (s s' : SState) (st : List Nat) (mem : Nat → Nat) (rds : Nat) (buf : List Nat),
    StOK ρ st mem s → pRunS C jds ps pc s = some (pc', s') →
    ∃ st' mem', StOK ρ st' mem' s' ∧ (wlen s'.mem = wlen s.mem ∧ Keeps (wlen s.mem) mem mem') ∧
      Run E ⟨pc, st, mem, rds⟩ buf ⟨pc', st', mem', rds⟩ buf
  | [], pc, pc', s, s', st, mem, rds, buf, hs, h => by
    cases h; exact ⟨st, mem, hs, ⟨rfl, .refl _ _⟩, fun m => ⟨m, reach4_refl E _⟩⟩
  | p :: ps, pc, pc', s, s', st, mem, rds, buf, hs, h => by
    obtain ⟨⟨pc1, s1⟩, h1, h2⟩ := Option.bind_eq_some_iff.1 h
    obtain ⟨st1, mem1, hs1, k1, r1⟩ := pStepS_ok ρ E C jds hE hC p pc pc1 s s1 st mem rds buf hs h1
    obtain ⟨st2, mem2, hs2, k2, r2⟩ := pRunS_ok ρ E C jds hE hC ps pc1 pc' s1 s' st1 mem1 rds buf hs1 h2
    exact ⟨st2, mem2, hs2, ⟨k2.1.trans k1.1, k1.2.trans k1.1 k2.2⟩, run_trans r1 r2⟩

end Falcon512.H
