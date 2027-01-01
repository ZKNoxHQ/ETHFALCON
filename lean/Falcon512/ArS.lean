/- SPDX-License-Identifier: MIT
   From the pieces checked by the kernel to one run of the arithmetic kernel and its verdict. -/
import Falcon512.PrdS
import Falcon512.RunK
import Falcon4x.Arith
import Falcon4x.SpecA
set_option autoImplicit false

namespace Falcon512
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4
open MLDSA.KS.H4 (fN fN_eq)
open MLDSA.KS.H4.Sim (pv Img)

/-! The Boolean comparisons. -/

theorem geq_ok : ∀ {f g : G}, geq f g = true → f = g
  | .no, .no, _ | .key, .key, _ => rfl
  | .lo a b, .lo c d, h | .hi a b, .hi c d, h => by
    simp only [geq, Bool.and_eq_true] at h
    rw [Nat.eq_of_beq_eq_true h.1, Nat.eq_of_beq_eq_true h.2]
  | .lin ⟨f, lp, ln, hp, hn, c, n⟩, .lin ⟨f', lp', ln', hp', hn', c', n'⟩, h => by
    simp only [geq, Bool.and_eq_true] at h
    obtain ⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩, h7⟩ := h
    rw [Fm.eq_sound h1, Nat.eq_of_beq_eq_true h2, Nat.eq_of_beq_eq_true h3, Nat.eq_of_beq_eq_true h4, Nat.eq_of_beq_eq_true h5, leq_ok h6, Nat.eq_of_beq_eq_true h7]
  | .ph ⟨f, ap, an, lp, ln, hp, hn, c, n⟩, .ph ⟨f', ap', an', lp', ln', hp', hn', c', n'⟩, h => by
    simp only [geq, Bool.and_eq_true] at h
    obtain ⟨⟨⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩, h7⟩, h8⟩, h9⟩ := h
    rw [Fm.eq_sound h1, Nat.eq_of_beq_eq_true h2, Nat.eq_of_beq_eq_true h3, Nat.eq_of_beq_eq_true h4, Nat.eq_of_beq_eq_true h5,
      Nat.eq_of_beq_eq_true h6, Nat.eq_of_beq_eq_true h7, leq_ok h8, Nat.eq_of_beq_eq_true h9]
  | .no, .key, h | .no, .lo _ _, h | .no, .hi _ _, h | .no, .lin _, h | .no, .ph _, h
  | .key, .no, h | .key, .lo _ _, h | .key, .hi _ _, h | .key, .lin _, h | .key, .ph _, h
  | .lo _ _, .no, h | .lo _ _, .key, h | .lo _ _, .hi _ _, h | .lo _ _, .lin _, h | .lo _ _, .ph _, h
  | .hi _ _, .no, h | .hi _ _, .key, h | .hi _ _, .lo _ _, h | .hi _ _, .lin _, h | .hi _ _, .ph _, h
  | .lin _, .no, h | .lin _, .key, h | .lin _, .lo _ _, h | .lin _, .hi _ _, h | .lin _, .ph _, h
  | .ph _, .no, h | .ph _, .key, h | .ph _, .lo _ _, h | .ph _, .hi _ _, h | .ph _, .lin _, h => by cases h

theorem subG_ok : ∀ {s t : Tg}, subG s t = true → ∀ i e, s.get i = some e → ∃ e', t.get i = some e' ∧ e.f = e'.f
  | .l, _, _ => fun _ _ h => by cases h
  | .n _ _ _, .l, h => by cases h
  | .n v a b, .n w c d, h => by
    simp only [subG, Bool.and_eq_true] at h
    intro i e hi
    simp only [Tb.get, bif_beq] at hi ⊢
    split
    · rename_i i0; rw [if_pos i0] at hi
      subst hi
      have := h.1.1
      cases w with
      | none => cases this
      | some e' => exact ⟨e', rfl, geq_ok this⟩
    · rename_i i0; rw [if_neg i0] at hi
      split
      · rename_i i1; rw [if_pos i1] at hi; exact subG_ok h.1.2 _ _ hi
      · rename_i i1; rw [if_neg i1] at hi; exact subG_ok h.2 _ _ hi

theorem leqH_ok : ∀ {l m : List (Nat × Eh)}, leqH l m = true → l = m
  | [], [], _ => rfl
  | (i, e) :: l, (j, e') :: m, h => by
    simp only [leqH, Bool.and_eq_true] at h
    rw [Nat.eq_of_beq_eq_true h.1.1, leqH_ok h.2]
    have := h.1.2
    cases e <;> cases e' <;> first | rfl | (cases this; done) | rw [Nat.eq_of_beq_eq_true this]
  | [], _ :: _, h | _ :: _, [], h => by cases h

theorem leqO_ok : ∀ {l m : List (Nat × Nat × Lp)}, leqO l m = true → l = m
  | [], [], _ => rfl
  | (i, j, L) :: l, (i', j', L') :: m, h => by
    simp only [leqO, Bool.and_eq_true] at h
    have := geq_ok h.1.2
    cases this
    rw [Nat.eq_of_beq_eq_true h.1.1.1, Nat.eq_of_beq_eq_true h.1.1.2, leqO_ok h.2]
  | [], _ :: _, h | _ :: _, [], h => by cases h

/-! Pieces. -/

/-- A piece: the state after it, its operations, the state of the pass after it. -/
abbrev Pk := S × List Nd × Qs

def ChainK (I : Img) (stop f : Nat) (t0 : Tt) : S → Qs → List Pk → Prop
  | _, _, [] => True
  | s, p, (s', l, p') :: r => stepIK I stop f { s with ns := [] } s' = true ∧ (leqN s'.ns.reverse l && wf l s.n && tabOK t0 l s.n && Nat.beq s'.n (s.n + l.length)) = true ∧
      stepQ t0 l p p' = true ∧ ChainK I stop f t0 s' p' r

def lastK : S → List Pk → S
  | s, [] => s
  | _, (s', _, _) :: r => lastK s' r

def lastQ : Qs → List Pk → Qs
  | p, [] => p
  | _, (_, _, p') :: r => lastQ p' r

/-- The operations of the pieces hold. -/
def AllK (E : Env3) (ρ : Va) : S → List Pk → Prop
  | _, [] => True
  | s, (s', l, _) :: r => SatF E ρ s.n l ∧ (∀ d ∈ l, ∀ v ∈ d.a, v.val ρ < 2^256) ∧ AllK E ρ s' r

section
variable {E : Env3} {I : Img} {stop f : Nat} {t0 : Tt}

theorem chain_inv {s s' : S} {p p' : Qs} {l : List Nd} {r : List Pk} (h : ChainK I stop f t0 s p ((s', l, p') :: r)) :
    stepIK I stop f { s with ns := [] } s' = true ∧ s'.ns.reverse = l ∧ wf l s.n = true ∧ tabOK t0 l s.n = true ∧ s'.n = s.n + l.length ∧
    stepQ t0 l p p' = true ∧ ChainK I stop f t0 s' p' r := by
  obtain ⟨h1, h2, h3, h4⟩ := h
  simp only [Bool.and_eq_true] at h2
  exact ⟨h1, leqN_ok h2.1.1.1, h2.1.1.2, h2.1.2, Nat.eq_of_beq_eq_true h2.2, h3, h4⟩

theorem chain_ex : ∀ (r : List Pk) (s : S) (p : Qs) (ρ : Va), ChainK I stop f t0 s p r → Bas E ρ →
    ∃ ρ' : Va, ρ'.b = ρ.b ∧ (∀ j, j < s.n → ρ'.n j = ρ.n j) ∧ Bas E ρ' ∧ AllK E ρ' s r
  | [], _, _, ρ, _, hB => ⟨ρ, rfl, fun _ _ => rfl, hB, trivial⟩
  | (s', l, p') :: r, s, p, ρ, h, hB => by
    obtain ⟨_, _, h2, _, h4, _, h5⟩ := chain_inv h
    obtain ⟨ρ1, a1, a2, a3, a4, a5⟩ := wf_ex l s.n ρ hB h2
    obtain ⟨ρ2, b1, b2, b3, b4⟩ := chain_ex r s' p' ρ1 h5 a3
    exact ⟨ρ2, b1.trans a1, fun j hj => (b2 j (by omega)).trans (a2 j hj), b3, SatF.congr b1 l s.n s'.n h2 (by omega) b2 a4,
      args_congr b1 l s.n s'.n h2 (by omega) b2 a5, b4⟩

theorem chain_run {ρ : Va} {T : List Nat} {rds : Nat} {buf : List Nat} (hB : Bas E ρ) (hI : I.Ok ρ.n E) (hr : rds < 2^256) :
    ∀ (r : List Pk) (s : S) (p : Qs) (mem : Nat → Nat), ChainK I stop f t0 s p r → AllK E ρ s r → RelK ρ s mem →
    ∃ mem', Run E ⟨s.pc, vals ρ s.st ++ T, mem, rds⟩ buf ⟨(lastK s r).pc, vals ρ (lastK s r).st ++ T, mem', rds⟩ buf ∧ RelK ρ (lastK s r) mem'
  | [], s, _, mem, _, _, R => ⟨mem, run_refl _ _ _, R⟩
  | (s', l, p') :: r, s, p, mem, h, hS, R => by
    obtain ⟨h1, h2, _, _, _, _, h5⟩ := chain_inv h
    obtain ⟨m1, r1, R1⟩ := stepIK_ok (T := T) (buf := buf) hB hI hr h1 (by rw [h2]; exact hS.1) R
    obtain ⟨m2, r2, R2⟩ := chain_run hB hI hr r s' p' m1 h5 hS.2.2 R1
    exact ⟨m2, run_trans r1 r2, R2⟩

theorem chain_tab {ρ : Va} : ∀ (r : List Pk) (s : S) (p : Qs), ChainK I stop f t0 s p r → AllK E ρ s r → s.n ≤ (lastK s r).n ∧
    ∀ i e, s.n ≤ i → i < (lastK s r).n → t0.get i = some e → e.f = .no ∧ ρ.n i = pv E e.o (vals ρ e.a) (fun _ => 0) 0 ∧ ∀ v ∈ e.a, v.val ρ < 2^256
  | [], s, _, _, _ => ⟨Nat.le_refl _, fun i e h1 h2 => by simp only [lastK] at h2; omega⟩
  | (s', l, p') :: r, s, p, h, hS => by
    obtain ⟨_, _, _, h3, h4, _, h5⟩ := chain_inv h
    obtain ⟨i1, i2⟩ := chain_tab r s' p' h5 hS.2.2
    refine ⟨by simp only [lastK]; omega, fun i e a1 a2 he => ?_⟩
    by_cases c : i < s'.n
    · have q := tabOK_ok t0 l s.n h3 (i - s.n) (l[i - s.n]'(by omega)) (List.getElem?_eq_getElem _)
      rw [show s.n + (i - s.n) = i by omega, he] at q
      cases q
      have sat : ∀ (l : List Nd) (n k : Nat) (hk : k < l.length), SatF E ρ n l → ρ.n (n + k) = l[k].val E ρ := by
        intro l
        induction l with
        | nil => intro n k hk; simp at hk
        | cons d l ih =>
          intro n k hk h
          cases k with
          | zero => exact h.1
          | succ k =>
            rw [show n + (k + 1) = n + 1 + k by omega]
            exact ih (n + 1) k (by simpa using hk) h.2
      have := sat l s.n (i - s.n) (by omega) hS.1
      rw [show s.n + (i - s.n) = i by omega] at this
      exact ⟨rfl, this, hS.2.1 _ (List.getElem_mem _)⟩
    · exact i2 i e (by omega) a2 he

theorem chain_pass {ρ : Va} {xs xp : Nat → Nat → Nat} (H0 : TOK E (fun _ _ => 0) (fun _ _ => 0) ρ t0) (hv : ∀ i, ρ.n i < 2^256) :
    ∀ (r : List Pk) (s : S) (p : Qs), ChainK I stop f t0 s p r → AllK E ρ s r → p.i = s.n → QsOK E xs xp ρ p → QsOK E xs xp ρ (lastQ p r)
  | [], _, _, _, _, _, P => P
  | (s', l, p') :: r, s, p, h, hS, hi, P => by
    obtain ⟨_, _, _, _, h4, h6, h5⟩ := chain_inv h
    unfold stepQ at h6
    split at h6
    · rename_i q hq
      simp only [Bool.and_eq_true] at h6
      obtain ⟨⟨⟨g1, g2⟩, g3⟩, g4⟩ := h6
      obtain ⟨Q, ln⟩ := passG_ok H0 hv l p q P (by rw [hi]; exact hS.1) hS.2.1 hq
      have P' : QsOK E xs xp ρ p' := ⟨fun i e he => by obtain ⟨e', h1, h2⟩ := subG_ok g2 i e he; rw [h2]; exact Q.t i e' h1, by rw [leqH_ok g3]; exact Q.ev, by rw [leqO_ok g4]; exact Q.po⟩
      exact chain_pass H0 hv r s' p' h5 hS.2.2 (by rw [← Nat.eq_of_beq_eq_true g1, ln]; omega) P'
    · cases h6

end

/-! The squared norm as a sum over the coefficients. -/

theorem ss_split (n : Nat) (f : Nat → Int) : ∀ m, ss (n + m) f = ss n f + ss m fun i => f (n + i)
  | 0 => by simp [ss]
  | m + 1 => by rw [← Nat.add_assoc]; simp only [ss]; rw [ss_split n f m]; omega

theorem ss_blk (f : Nat → Int) : ∀ n, ss (8 * n) f = ss n fun w => ss 8 fun j => f (8 * w + j)
  | 0 => rfl
  | n + 1 => by rw [show 8 * (n + 1) = 8 * n + 8 by omega, ss_split, ss_blk f n]; rfl

theorem rsum_ss (f : Nat → Nat) : ∀ n, ((rsum f n : Nat) : Int) = ss n fun i => (f i : Int)
  | 0 => rfl
  | n + 1 => by simp only [rsum, ss, Int.natCast_add]; rw [rsum_ss f n]

theorem sum_ss (B : Nat) (o : Nat → Nat) : ((rsum (fun w => qs B (o w) + qs B (o (w + 32))) 32 : Nat) : Int) =
    ss 512 fun i => ((dg (o (i / 8)) (i % 8) * (B - dg (o (i / 8)) (i % 8)) : Nat) : Int) := by
  have e : ∀ w, ((qs B (o w) : Nat) : Int) = ss 8 fun j => ((dg (o ((8 * w + j) / 8)) ((8 * w + j) % 8) * (B - dg (o ((8 * w + j) / 8)) ((8 * w + j) % 8)) : Nat) : Int) := by
    intro w; unfold qs; rw [rsum_ss]
    apply ss_eq; intro j hj
    rw [show (8 * w + j) / 8 = w by omega, show (8 * w + j) % 8 = j by omega]
  rw [show 512 = 8 * 64 by rfl, ss_blk, show 64 = 32 + 32 by rfl, ss_split, rsum_ss, ← ss_add]
  apply ss_eq; intro w _
  rw [Int.natCast_add, e w, e (w + 32), show 32 + w = w + 32 by omega]

theorem norm_ok {os sv : Nat → Nat} {nrm : Nat} {c h s : Nat → Int}
    (e : nrm + rsum (fun w => qs 12288 (os w) + qs 12288 (os (w + 32))) 32 + rsum (fun w => qs 4096 (sv w) + qs 4096 (sv (w + 32))) 32 = 512 * 37748736 + 512 * 4194304)
    (ho : ∀ u, u < 64 → ∀ j, j < 8 → dg (os u) j ≤ 12288 ∧ Mq (dg (os u) j : Nat) (6144 + c (8 * u + j) - negc 512 s h (8 * u + j)))
    (hs : ∀ u, u < 64 → ∀ j, j < 8 → dg (sv u) j ≤ 4096 ∧ s (8 * u + j) = (dg (sv u) j : Int) - 2048) :
    (nrm : Int) = Spec.norm2 512 c h s := by
  have e' : (nrm : Int) + ((rsum (fun w => qs 12288 (os w) + qs 12288 (os (w + 32))) 32 : Nat) : Int) + ((rsum (fun w => qs 4096 (sv w) + qs 4096 (sv (w + 32))) 32 : Nat) : Int) = 512 * 37748736 + 512 * 4194304 := by omega
  rw [sum_ss, sum_ss] at e'
  have a1 : (ss 512 fun i => ((dg (os (i / 8)) (i % 8) * (12288 - dg (os (i / 8)) (i % 8)) : Nat) : Int)) + ss 512 (fun i => Spec.s1 512 c h s i * Spec.s1 512 c h s i) = ss 512 fun _ => 37748736 := by
    rw [← ss_add]; apply ss_eq; intro i hi
    obtain ⟨h1, k, h2⟩ := ho (i / 8) (by omega) (i % 8) (by omega)
    rw [show 8 * (i / 8) + i % 8 = i by omega] at h2
    have h3 : Spec.s1 512 c h s i = (dg (os (i / 8)) (i % 8) : Int) - 6144 := by
      unfold Spec.s1 Spec.centred
      generalize negc 512 s h i = n at *
      omega
    rw [h3, Int.natCast_mul, Int.natCast_sub h1]; grind
  have a2 : (ss 512 fun i => ((dg (sv (i / 8)) (i % 8) * (4096 - dg (sv (i / 8)) (i % 8)) : Nat) : Int)) + ss 512 (fun i => s i * s i) = ss 512 fun _ => 4194304 := by
    rw [← ss_add]; apply ss_eq; intro i hi
    obtain ⟨h1, h2⟩ := hs (i / 8) (by omega) (i % 8) (by omega)
    rw [show 8 * (i / 8) + i % 8 = i by omega] at h2
    rw [h2, Int.natCast_mul, Int.natCast_sub h1]; grind
  have k : ∀ (x : Int) (n : Nat), (ss n fun _ => x) = n * x := by
    intro x n
    induction n with
    | zero => simp [ss]
    | succ n ih => simp only [ss]; rw [ih, Int.natCast_add]; grind
  rw [k] at a1 a2
  unfold Spec.norm2
  omega

/-- What the kernel has checked. -/
structure Cert (C : Cg) (I : Img) (stop f : Nat) (s0 : S) (t0 : Tt) (r : List Pk) (st : List V) : Prop where
  ch : ChainK I stop f t0 s0 ⟨0, .l, C.ev, []⟩ r
  n0 : s0.n = 0
  rng : rng 0 (lastK s0 r).n t0 1 0 = true
  st : (leqV (lastK s0 r).st st && Nat.beq (lastK s0 r).pc stop) = true
  out : (match (lastK s0 r).m.get 0 with | some v => veq v (.v C.res) | none => false) = true
  norm : chkN C t0 (frm t0 64) = true
  dec : chkR C t0 = true
  bad : chkB C t0 (frm t0 64) = true
  evs : C.ev.all (evG t0 (frm t0 64) C.ks C.ps) = true
  evr : (C.ev.all fun e => match e.2 with | .p k | .h k => Nat.blt k 64 | _ => true) = true
  prd : chkP C (lastQ ⟨0, .l, C.ev, []⟩ r).t t0 (frm t0 64) (lastQ ⟨0, .l, C.ev, []⟩ r).po = true
  pow : chkE C = true
  res : chkD C (lastQ ⟨0, .l, C.ev, []⟩ r).t = true
  zs : C.zs.length = 64

/-- The fields of s2 and of the key are in range: no coefficient of s2 is -2048, every one of the key is below q. -/
def Fld (cd : Nat → UInt8) : Prop := (∀ i, i < 512 → sC cd i ≠ 0) ∧ ∀ i, i < 512 → kC cd i ≤ 12288

theorem Cert.run {C : Cg} {I : Img} {stop f : Nat} {s0 : S} {t0 : Tt} {r : List Pk} {st : List V}
    (K : Cert C I stop f s0 t0 r st) {E : Env3} {ρ0 : Va} (hB : Bas E ρ0) (hI : ∀ ρ : Va, I.Ok ρ.n E)
    {T : List Nat} {mem : Nat → Nat} {rds : Nat} {buf : List Nat} (hr : rds < 2^256) (R : ∀ ρ : Va, RelK ρ s0 mem ∧ vals ρ s0.st = []) :
    ∃ (ρ : Va) (mem' : Nat → Nat), Run E ⟨s0.pc, T, mem, rds⟩ buf ⟨stop, vals ρ st ++ T, mem', rds⟩ buf ∧ (∀ x, mem' x < 256) ∧
      (¬ Fld E.toEnv.cd → wordAt mem' 0 = 0) ∧
      (Fld E.toEnv.cd → (∀ i, i < 512 → cF E.toEnv.cd i ≤ 61444) → ∀ h : Nat → Int,
        (∀ w v, w < 64 → v < 8 → Mq (kC E.toEnv.cd (kix w v)) (ss 64 fun l => (C.zs.getD w 0 : Int) ^ l * h (8 * l + v))) →
        (Spec.norm2 512 (fun i => cF E.toEnv.cd i) h (sS E.toEnv.cd) ≤ 34034726 → wordAt mem' 0 = 1) ∧
        (¬ Spec.norm2 512 (fun i => cF E.toEnv.cd i) h (sS E.toEnv.cd) ≤ 34034726 → wordAt mem' 0 = 0)) := by
  obtain ⟨ρ, b1, b2, b3, b4⟩ := chain_ex (E := E) r s0 _ ρ0 K.ch hB
  obtain ⟨R0, v0⟩ := R ρ
  obtain ⟨mem', r1, R1⟩ := chain_run (T := T) (buf := buf) b3 (hI ρ) hr r s0 _ mem K.ch b4 R0
  have hst := K.st
  rw [Bool.and_eq_true] at hst
  have H : OpT E ρ t0 := by
    intro i e he
    have q := rng_ok _ _ _ _ _ K.rng i e he
    exact (chain_tab r s0 _ K.ch b4).2 i e (by rw [K.n0]; omega) (by omega) he
  have hv := b3.v
  have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
  have B : FoOK ρ (frm t0 64) := frm_ok H hv 64
  have hw : wordAt mem' 0 = ρ.n C.res := by
    have h := K.out
    split at h
    · rename_i v hm
      have h := veq_sound h
      subst h
      exact (R1.cell 0 _ hm).1
    · cases h
  have hd := chkR_ok H C K.dec
  have hs : ∀ w, w < 64 → ∀ j, j < 8 → dg (ρ.n (C.sv.getD w 0)) j = sC E.toEnv.cd (8 * w + j) := by
    have h := K.norm
    unfold chkN at h
    rw [Bool.and_eq_true] at h
    exact fun w hw => lan8_ok (v := .v _) (F := sC E.toEnv.cd) (fun _ _ _ h => sIdC_ok H B h) (List.all_eq_true.mp h.2 w (List.mem_range.mpr hw))
  have hb := chkB_ok H B hv C K.bad hs
  refine ⟨ρ, mem', ?_, R1.byte, ?_, ?_⟩
  · rw [v0, List.nil_append, ← Nat.eq_of_beq_eq_true hst.2, ← leqV_ok hst.1] at *; exact r1
  · intro hf
    rw [hw, hd, if_neg (fun x => hf (hb.mp x.1))]
  · intro hf hc h hK
    have e := evG_ok H B C (key_lanes H B C K.prd hf.2) hc (by
      intro e he k hk
      have q := List.all_eq_true.mp K.evr e he
      rcases hk with hk | hk <;> rw [hk] at q <;> exact Nat.blt_eq.mp q) K.evs
    have P := chain_pass tk hv r s0 _ K.ch b4 K.n0.symm ⟨(fun _ _ h => by cases h), e, (fun _ h => by cases h)⟩
    have o := res_ok H C hv B P K.prd K.res K.pow K.zs h hK
    have n := (chkN_ok H B hv C K.norm (fun w hw j hj => (o w hw j hj).1)).2
    have n' := norm_ok (os := fun w => ρ.n (C.os.getD w 0)) (sv := fun w => ρ.n (C.sv.getD w 0)) (c := fun i => cF E.toEnv.cd i) (h := h) (s := sS E.toEnv.cd) n o
      (fun u hu j hj => by
        have := sF_lt E.toEnv.cd 1880 (8 * u + j)
        have q := hs u hu j hj
        refine ⟨by show dg (ρ.n _) j ≤ _; rw [q]; show sF _ _ _ ≤ _; omega, ?_⟩
        show (sC E.toEnv.cd (8 * u + j) : Int) - 2048 = (dg (ρ.n _) j : Int) - 2048
        rw [q])
    rw [hw, hd, ← n']
    constructor
    · intro g; rw [if_pos ⟨hb.mpr hf, by omega⟩]
    · intro g; rw [if_neg (by omega)]

end Falcon512
