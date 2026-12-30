/- SPDX-License-Identifier: MIT
   The two verifiers with a stored key, from the first instruction to the answer. -/
import Falcon4x.World
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

theorem cells_get : ∀ (k i : Nat) (v : Falcon4x.V), (cells k).get i = some v → i < k ∧ v = .v (i + 2)
  | 0, i, v, h => by cases h
  | k + 1, i, v, h => by
    rcases Tr.get_put 24 _ _ _ _ _ h with ⟨rfl, rfl⟩ | ⟨_, h⟩
    · exact ⟨by omega, rfl⟩
    · have := cells_get k i v h; exact ⟨by omega, this.2⟩

/-- Word i of the key that the account a holds (its first byte is the 0x00 of the data contract). -/
def kW (E : Env3) (a i : Nat) : Nat := wordAt (fun x => E.extcode a (1 + x)) (32 * i)

/-- The start of the arithmetic, stored key of k words. -/
structure StS (C : Cf) (k : Nat) (s0 : S) (s1 s2 v1 v2 : List Sl) : Prop where
  n0 : C.n0 = 2 + k
  hk : k ≤ 128
  m : s0.m = cells k
  lo : s0.lo = .p 0 (32 * k)
  r1 : ∀ (ρ : Nat → Nat) (r : Va), ρ 51 = r.b 0 → ρ 33 = r.b 1 → ρ 47 = 160 → ρ 46 = r.n 1 → Sim.vals ρ s1 = Falcon4x.vals r s0.st ++ Sim.vals ρ v1
  r2 : ∀ (ρ : Nat → Nat) (r : Va), ρ 68 = r.b 0 → ρ 49 = r.b 1 → ρ 64 = 160 → ρ 63 = r.n 1 → Sim.vals ρ s2 = Falcon4x.vals r s0.st ++ Sim.vals ρ v2
  bd : ∀ r : Va, (∀ j, r.b j < 2^64) → r.n 1 < 2^256 → ∀ v ∈ s0.st, v.val r < 2^256
  cg : ∀ r r' : Va, r.b = r'.b → r.n 1 = r'.n 1 → Falcon4x.vals r s0.st = Falcon4x.vals r' s0.st

theorem rm_congr (m m' : Nat → Nat) (a n : Nat) (h : ∀ i, i < n → m (a + i) = m' (a + i)) : readMem m a n = readMem m' a n :=
  Host.rm_of_getD _ _ _ _ (Q.rm_length _ _ _) fun i hi => by rw [Q.rm_getD _ _ _ _ hi, h i hi]

section stored
variable {C : Cf} {I : Img} {P : SP} {B L KL SL o k q e : Nat} {s0 : S} {s1 s2 v1 v2 : List Sl}
  (V : Ver C I P B L KL SL o (32 * k) s0 v1 v2) (W : FWalk I KL SL (16 + L) o (32 * k) q e s1 s2) (Z : StS C k s0 s1 s2 v1 v2) (hk0 : k ≠ 0) (hq : s0.pc = q)
  {E : Env3} {F : Nat → Nat} (hI : ∀ G : Nat → Nat, G 0 = F 0 → I.Ok G E) (hf : I.nf = 1) (hF : F 0 < 2^256) (HE : HAll E (F 0))
  (he : ∀ a i, E.extcode a i < 256)
include V W Z hk0 hq hI hf hF HE he

theorem st_core {fp sd a : Nat} {msg : List Nat} {sel : Nat} (X : Frm E sel) (h1 : 801 + msg.length ≤ fp) (h2 : fp < 2^33) (hs : sd < 2^33) (hml : msg.length ≤ 87)
    {m m1 : Nat → Nat} (io : Io E m fp (16 + L) sd o msg) (ky : Key E m m1 fp (32 * k) a) :
    Bas E (va fp sd 0 (F 0) (641 + msg.length) (kW E a)) ∧
    (∀ ρ : Va, ρ.b = (va fp sd 0 (F 0) (641 + msg.length) (kW E a)).b → (∀ i, i < C.n0 → ρ.n i = (va fp sd 0 (F 0) (641 + msg.length) (kW E a)).n i) →
      Rel ρ m1 s0 m1 ∧ Falcon4x.vals ρ s0.st = Falcon4x.vals (va fp sd 0 (F 0) (641 + msg.length) (kW E a)) s0.st) := by
  have hk := Z.hk
  have hb : ∀ j, (va fp sd 0 (F 0) (641 + msg.length) (kW E a)).b j < 2^33 := by
    intro j; match j with | 0 => exact h2 | 1 => exact hs | j + 2 => exact Nat.two_pow_pos _
  have hw : ∀ i, kW E a i < 2^256 := fun i => Rec.wordAt_lt _ _ (fun _ => he _ _)
  refine ⟨⟨fun j => by have := hb j; unfold B20; omega, by show 96 ≤ fp; omega, ?_, by have := X.hi; omega, X.z⟩, ?_⟩
  · intro i; match i with | 0 => exact hF | 1 => show 641 + msg.length < _; omega | i + 2 => exact hw i
  · intro ρ b1 b2
    have e1 := b2 1 (by have := Z.n0; omega)
    have b0 : ρ.b 0 = fp := by rw [b1]; rfl
    refine ⟨⟨?_, ?_, ky.lt, fun _ _ _ => rfl, ?_⟩, Z.cg _ _ b1 e1⟩
    · intro i v h
      rw [Z.m] at h
      obtain ⟨hi, rfl⟩ := cells_get _ _ _ h
      have e2 : (Falcon4x.V.v (i + 2)).val ρ = kW E a i := b2 (i + 2) (by rw [Z.n0]; omega)
      rw [e2, b0]
      refine ⟨?_, hw i⟩
      unfold kW
      have e3 : wordAt m1 (fp + 32 * i) = wordAt (fun x => m1 (fp + x)) (32 * i) := by unfold wordAt; simp only [Nat.add_assoc]
      rw [e3]
      exact Rec.wordAt_congr _ _ _ fun j hj => ky.key _ (by omega)
    · rw [Z.lo]
      show _ = ρ.b 0 + 32 * k ∧ ρ.b 0 + 32 * k < _
      rw [b0, ky.w64]
      exact ⟨rfl, by omega⟩
    · exact Z.bd ρ (fun j => by rw [b1]; have := hb j; omega) (by rw [e1]; show 641 + msg.length < _; omega)

/-- verify(bytes,bytes32,bytes). a: the account of the key. -/
theorem st1 (X : Frm E 0x24ad318) {kp sp : Nat} (A : Arg E 4 kp KL) (D : Arg E 68 sp SL) {h : Nat → Int}
    (hK : Fields C E.toEnv.cd (4 + sp + 32) 0 →
      KeyOf C E (va 864 (4 + sp + 32) 0 (F 0) 673 (kW E (wshr 96 (cdword E.toEnv.cd (4 + kp + 32))))) h) :
    Answers E P.n L o (4 + sp + 32) (cdL E 36 32) (0x24ad318 * 2^224) (Fields C E.toEnv.cd (4 + sp + 32) 0) h := by
  obtain ⟨f, t0, r, ks, ps, st, lok, s1o, stH, kpp, kpv, x, K, ⟨rpc, kq, R, Rv, Y, ev⟩, _⟩ := V.ex
  have hSL := V.SL
  have ho := V.o
  have hhi := X.hi
  have fa := A.fit
  have fd := D.fit
  have hk := Z.hk
  have hLt : 16 + L < 256 := by have := V.hL; omega
  have w := W.w1
  rw [if_neg (by omega)] at w
  obtain ⟨ρ, m1, r', b', ⟨⟨a5, a51, a33, a46, a47⟩, ⟨m, io, ky⟩, rfl, rfl⟩, R1⟩ := walk_run (T := [])
    (Q := fun ρ' m' r b => (ρ' 5 = 0x24ad318 ∧ ρ' 51 = 864 ∧ ρ' 33 = 4 + sp + 32 ∧ ρ' 46 = 673 ∧ ρ' 47 = 160) ∧
      (∃ m, Io E m 864 (16 + L) (4 + sp + 32) o (cdL E 36 32) ∧ Key E m m' 864 (32 * k) (wshr 96 (cdword E.toEnv.cd (4 + kp + 32)))) ∧ r = 0 ∧ b = [])
    (hI F rfl) _ _ _ _ _ _ _ _ w (Nat.le_of_eq hf) nofun F (fun _ => 0) 0 [] (fun _ _ => rfl) (by
      apply play_app
      apply play_hd1 X A D
      intro ρ1 c0 c5 c18 c20 c31 c33 c37 c38 c39
      apply play_app
      refine play_tl1 (E := E) SL (16 + L) o hLt (4 + sp + 32) (by omega) _ ρ1 (fun _ => 0) (fun _ => by decide) 0 [] c31 c33 c37 (by rw [c38, if_pos rfl]) ?_
      intro ρ2 m2 d0 d5 d20 d33 d46 d47 io
      refine play_tp1 (32 * k) 864 (by decide) (by omega) _ ρ2 m2 io.lt (fun _ => he _ _) 0 [] io.w64 ?_
      intro ρ3 m3 g1 g51 ky
      rw [d20, c20] at ky
      exact ⟨⟨by rw [g1 5 (by decide), d5, c5], g51, by rw [g1 33 (by decide), d33], by rw [g1 46 (by decide), d46], by rw [g1 47 (by decide), d47]⟩,
        ⟨m2, io, ky⟩, rfl, rfl⟩)
  have hl32 := cdL_len E 36 32
  obtain ⟨hB, hR⟩ := st_core V W Z hk0 hq hI hf hF HE he X (fp := 864) (sd := 4 + sp + 32) (msg := cdL E 36 32) (by rw [hl32]; decide) (by decide) (by omega)
    (by rw [hl32]; decide) io ky
  rw [hl32] at hB hR
  have hst := Z.r1 ρ (va 864 (4 + sp + 32) 0 (F 0) 673 (kW E (wshr 96 (cdword E.toEnv.cd (4 + kp + 32))))) a51 a33 a47 a46
  rw [ev, a5] at hst
  have H := end_run K Y (ρ0 := va 864 (4 + sp + 32) 0 (F 0) 673 (kW E (wshr 96 (cdword E.toEnv.cd (4 + kp + 32))))) hB hI (Tl := [0x24ad318]) (buf := []) (rds := 0)
    (Nat.two_pow_pos _) hR (by show 160 + 673 ≤ 864; decide) HE V.hL V.tot V.bd
    (H := cdL E (4 + sp + 32 + o) 600) (T := cdL E (4 + sp + 32) 40 ++ cdL E 36 32) (cdL_len E _ _) (cdL_lt E _ _)
    (by intro v hv; rcases List.mem_append.mp hv with h | h <;> exact cdL_lt E _ _ v h) (by rw [List.length_append, cdL_len, cdL_len]; decide)
    (by
      have i1 := io.io
      rw [hl32] at i1
      exact (rm_congr m1 m 160 673 fun i hi => ky.low _ (by omega) (by omega)).trans i1) hK
  rw [okW_1] at H
  rw [← hq, hst, List.append_nil, List.append_nil] at R1
  exact ⟨fun h => run_end R1 (H.1 h), fun a b c => run_end R1 (H.2 a b c)⟩

/-- verify(bytes,bytes,bytes), for a message of at most 87 bytes. -/
theorem st2 (X : Frm E 0xde8f50a1) {kp mp ml sp : Nat} (A : Arg E 4 kp KL) (M : Arg E 36 mp ml) (D : Arg E 68 sp SL) (hml : ml ≤ 87) {h : Nat → Int}
    (hK : Fields C E.toEnv.cd (4 + sp + 32) 0 →
      KeyOf C E (va (fpm ml) (4 + sp + 32) 0 (F 0) (641 + ml) (kW E (wshr 96 (cdword E.toEnv.cd (4 + kp + 32))))) h) :
    Answers E P.n L o (4 + sp + 32) (cdL E (4 + mp + 32) ml) (0xde8f50a1 * 2^224) (Fields C E.toEnv.cd (4 + sp + 32) 0) h := by
  obtain ⟨f, t0, r, ks, ps, st, lok, s1o, stH, kpp, kpv, x, K, _, ⟨rpc, kq, R, Rv, Y, ev⟩⟩ := V.ex
  have hSL := V.SL
  have ho := V.o
  have hhi := X.hi
  have fa := A.fit
  have fd := D.fit
  have hk := Z.hk
  have hLt : 16 + L < 256 := by have := V.hL; omega
  have f1 : 801 + ml ≤ fpm ml ∧ fpm ml < 2^33 := by unfold fpm; omega
  have w := W.w2
  rw [if_neg (by omega)] at w
  obtain ⟨ρ, m1, r', b', ⟨⟨a51, a33, a46, a47⟩, ⟨m, io, ky⟩, rfl, rfl⟩, R1⟩ := walk_run (T := [])
    (Q := fun ρ' m' r b => (ρ' 68 = fpm ml ∧ ρ' 49 = 4 + sp + 32 ∧ ρ' 63 = 641 + ml ∧ ρ' 64 = 160) ∧
      (∃ m, Io E m (fpm ml) (16 + L) (4 + sp + 32) o (cdL E (4 + mp + 32) ml) ∧ Key E m m' (fpm ml) (32 * k) (wshr 96 (cdword E.toEnv.cd (4 + kp + 32)))) ∧ r = 0 ∧ b = [])
    (hI F rfl) _ _ _ _ _ _ _ _ w (Nat.le_of_eq hf) nofun F (fun _ => 0) 0 [] (fun _ _ => rfl) (by
      apply play_app
      apply play_hd2 X A M D
      intro ρ1 c0 c21 c23 c34 c36 c47 c49 c53 c54
      apply play_app
      refine play_tl2 (E := E) SL (16 + L) o hLt (4 + sp + 32) (4 + mp + 32) ml (by omega) (by omega) _ ρ1 (fun _ => 0) (fun _ => by decide) 0 [] c47 c49 c34 c36 (by rw [c53, if_pos rfl]) ?_
      intro ρ2 m2 d0 d23 d49 d63 d64 io
      refine play_tp2 (32 * k) (fpm ml) (by omega) (by omega) _ ρ2 m2 io.lt (fun _ => he _ _) 0 [] io.w64 ?_
      intro ρ3 m3 g1 g51 ky
      rw [d23, c23] at ky
      exact ⟨⟨g51, by rw [g1 49 (by decide), d49], by rw [g1 63 (by decide), d63], by rw [g1 64 (by decide), d64]⟩, ⟨m2, io, ky⟩, rfl, rfl⟩)
  have hlm := cdL_len E (4 + mp + 32) ml
  obtain ⟨hB, hR⟩ := st_core V W Z hk0 hq hI hf hF HE he X (fp := fpm ml) (sd := 4 + sp + 32) (msg := cdL E (4 + mp + 32) ml) (by rw [hlm]; exact f1.1) f1.2 (by omega)
    (by rw [hlm]; exact hml) io ky
  rw [hlm] at hB hR
  have hst := Z.r2 ρ (va (fpm ml) (4 + sp + 32) 0 (F 0) (641 + ml) (kW E (wshr 96 (cdword E.toEnv.cd (4 + kp + 32))))) a51 a33 a47 a46
  rw [ev] at hst
  have H := end_run K Y (ρ0 := va (fpm ml) (4 + sp + 32) 0 (F 0) (641 + ml) (kW E (wshr 96 (cdword E.toEnv.cd (4 + kp + 32))))) hB hI (Tl := []) (buf := []) (rds := 0)
    (Nat.two_pow_pos _) hR (by show 160 + (641 + ml) ≤ fpm ml; omega) HE V.hL V.tot V.bd
    (H := cdL E (4 + sp + 32 + o) 600) (T := cdL E (4 + sp + 32) 40 ++ cdL E (4 + mp + 32) ml) (cdL_len E _ _) (cdL_lt E _ _)
    (by intro v hv; rcases List.mem_append.mp hv with h | h <;> exact cdL_lt E _ _ v h) (by rw [List.length_append, cdL_len, cdL_len]; omega)
    (by
      have i1 := io.io
      rw [hlm] at i1
      exact (rm_congr m1 m 160 (641 + ml) fun i hi => ky.low _ (by omega) (by omega)).trans i1) hK
  rw [okW_2 X, List.append_nil] at H
  rw [← hq, hst, List.append_nil, List.append_nil] at R1
  exact ⟨fun h => run_end R1 (H.1 h), fun a b c => run_end R1 (H.2 a b c)⟩
end stored
end Falcon4x
