/- SPDX-License-Identifier: MIT
   The other half: every signature that Falcon accepts has a call that the verifier accepts. -/
import Falcon4x.Wit
import Falcon4x.Enc
set_option autoImplicit false
set_option maxRecDepth 8000

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

theorem verify_s2 (n : Nat) (s : Nat → Nat) (h a b : Nat → Int) (e : ∀ i, i < n → a i = b i) : Spec.Verify n s h a ↔ Spec.Verify n s h b := by
  have g : ∀ i, negc n a h i = negc n b h i := fun i => ss_eq fun p hp => by rw [e p hp]
  have k : ∀ c, Spec.norm2 n c h a = Spec.norm2 n c h b := by
    intro c
    unfold Spec.norm2
    have e1 : ss n (fun i => a i * a i) = ss n fun i => b i * b i := ss_eq fun i hi => by rw [e i hi]
    have e2 : ss n (fun i => Spec.s1 n c h a i * Spec.s1 n c h a i) = ss n fun i => Spec.s1 n c h b i * Spec.s1 n c h b i :=
      ss_eq fun i _ => by unfold Spec.s1; rw [g i]
    rw [e1, e2]
  unfold Spec.Verify
  simp only [k]

/-- The residues of h as numbers, in the order of the key. -/
def kNat (M : Nat) (zs : List Nat) (h : Nat → Int) (i : Nat) : Nat := (resid M zs h (2 * (i / 16) + i % 2) (i % 16 / 2) % 12289).toNat

theorem kNat_lt (M : Nat) (zs : List Nat) (h : Nat → Int) (i : Nat) : kNat M zs h i < 12289 := by unfold kNat; omega

theorem kNat_kix (M : Nat) (zs : List Nat) (h : Nat → Int) (w v : Nat) (hv : v < 8) : Mq (kNat M zs h (kix w v)) (resid M zs h w v) := by
  unfold kNat
  rw [show 2 * (kix w v / 16) + kix w v % 2 = w by unfold kix; omega, show kix w v % 16 / 2 = v by unfold kix; omega]
  generalize resid M zs h w v = r
  exact ⟨-(r / 12289), by omega⟩

/-- The fields of s2. -/
def tNat (s2 : Nat → Int) (i : Nat) : Nat := (s2 i + 2048).toNat

/-- The bytes of the signature: the salt, the fields, the hint. -/
def sigB (n L : Nat) (salt msg : List Nat) (s2 : Nat → Int) : List Nat :=
  salt ++ (((List.range (12 * (n / 8))).map (fByte (tNat s2))) ++ hintF L (salt ++ msg))

/-- The bytes of the key of the calldata. -/
def keyB (M W : Nat) (zs : List Nat) (h : Nat → Int) : List Nat := (List.range (32 * (7 * W))).map (dByte (wD (kNat M zs h)))

theorem map_get {n : Nat} {f : Nat → Nat} (i : Nat) (h : i < n) : ((List.range n).map f).getD i 0 = f i := Host.getD_range_map n f i h

/-- A list read at s. -/
theorem cdL_of {E : Env3} {s : Nat} {l : List Nat} (h : ∀ i, i < l.length → (E.toEnv.cd (s + i)).toNat = l.getD i 0) : cdL E s l.length = l := by
  apply List.ext_getElem?
  intro i
  by_cases c : i < l.length
  · rw [cdL, List.getElem?_map, List.getElem?_range c, Option.map_some, h i c, List.getD_eq_getElem?_getD, List.getElem?_eq_getElem c, Option.getD_some]
  · rw [List.getElem?_eq_none (by rw [cdL_len]; omega), List.getElem?_eq_none (by omega)]

theorem encHint_len (S : Nat → H4.State) : (H4.encHint S).length = 600 := by simp [H4.encHint]

/-- What a call with the signature sigB shows to the verifier. -/
theorem sig_read {E : Env3} {sd n L : Nat} {salt msg : List Nat} {s2 : Nat → Int} (hn : n % 8 = 0) (hl : salt.length = 40) (hr : ∀ i, i < n → -2047 ≤ s2 i ∧ s2 i ≤ 2047)
    (h : cdL E sd (sigB n L salt msg s2).length = sigB n L salt msg s2) :
    cdL E sd 40 = salt ∧ cdL E (sd + (40 + 12 * (n / 8))) 600 = hintF L (salt ++ msg) ∧ (∀ i, i < n → sF E.toEnv.cd sd i ≠ 0) ∧
      ∀ i, i < n → Falcon4x.s2 E.toEnv.cd sd i = s2 i := by
  have hh : (hintF L (salt ++ msg)).length = 600 := encHint_len _
  have hsl : (sigB n L salt msg s2).length = 40 + 12 * (n / 8) + 600 := by
    simp only [sigB, List.length_append, List.length_map, List.length_range, hh, hl]; omega
  have g : ∀ x, x < 40 + 12 * (n / 8) + 600 → (E.toEnv.cd (sd + x)).toNat = (sigB n L salt msg s2).getD x 0 := by
    intro x hx
    rw [← cdL_get E sd (sigB n L salt msg s2).length x (by omega), h]
  have f : ∀ i, i < n → sF E.toEnv.cd sd i = tNat s2 i % 4096 := by
    refine sF_enc _ _ n hn _ fun x hx => ?_
    rw [g _ (by omega), sigB, ← hl, L12.getD_app_r, L12.getD_app_l _ _ _ (by simpa using hx), map_get x hx]
  have f2 : ∀ i, i < n → sF E.toEnv.cd sd i = (s2 i + 2048).toNat := by
    intro i hi
    have := hr i hi
    rw [f i hi, tNat]; omega
  refine ⟨?_, ?_, ?_, ?_⟩
  · have := cdL_of (E := E) (s := sd) (l := salt) fun i hi => by rw [g i (by omega), sigB, L12.getD_app_l _ _ _ hi]
    rwa [hl] at this
  · have := cdL_of (E := E) (s := sd + (40 + 12 * (n / 8))) (l := hintF L (salt ++ msg)) fun i hi => by
      rw [Nat.add_assoc, g _ (by omega), sigB, ← List.append_assoc]
      have e : (salt ++ (List.range (12 * (n / 8))).map (fByte (tNat s2))).length = 40 + 12 * (n / 8) := by
        simp only [List.length_append, List.length_map, List.length_range, hl]
      rw [← e, L12.getD_app_r]
    rwa [hh] at this
  · intro i hi
    have := hr i hi
    rw [f2 i hi]; omega
  · intro i hi
    have := hr i hi
    show ((sF E.toEnv.cd sd i : Nat) : Int) - 2048 = _
    rw [f2 i hi]; omega

/-- What a call with the key keyB shows to the verifier. -/
theorem key_read {E : Env3} {kd M g W : Nat} {zs : List Nat} {h : Nat → Int} (hW : 8 * M = 128 * W) (hz : zs.length = M)
    (hE : eOK M zs (3 * M) 0 (zs.map fun _ => 12289 - g) = true) (hg : g ≤ 12289) (hk : cdL E kd (32 * (7 * W)) = keyB M W zs h) :
    (∀ i, i < 8 * M → kF E.toEnv.cd kd i ≤ 12288) ∧ ∀ i, i < 8 * M → Mq (wireH M g zs E.toEnv.cd kd i) (h i) := by
  have f : ∀ i, i < 8 * M → kF E.toEnv.cd kd i = kNat M zs h i := by
    intro i hi
    refine kF_enc _ _ (kNat M zs h) (fun i => Nat.lt_trans (kNat_lt _ _ _ i) (by decide)) W (fun x hx => ?_) i (by omega)
    rw [← cdL_get E kd _ x hx, hk, keyB, map_get x hx]
  refine ⟨fun i hi => by rw [f i hi]; have := kNat_lt M zs h i; omega, fun i hi => ?_⟩
  refine (keyPoly_mq M g zs (fun w v hw hv => ?_) i).trans (keyPoly_resid hz hE hg h i hi)
  rw [f _ (kix_lt (by omega) hw hv)]
  exact kNat_kix M zs h w v hv

/-- What an account with the key of h shows. -/
theorem stored_read {E : Env3} {a M g : Nat} {zs : List Nat} {h : Nat → Int} (hz : zs.length = M)
    (hE : eOK M zs (3 * M) 0 (zs.map fun _ => 12289 - g) = true) (hg : g ≤ 12289) (hx : ∀ x, E.extcode a x = sExt zs (kNat M zs h) x) :
    ∀ i, i < 8 * M → Mq (storedH M g zs E a i) (h i) := by
  intro i hi
  refine (keyPoly_mq M g zs (fun w v hw hv => ?_) i).trans (keyPoly_resid hz hE hg h i hi)
  rw [sK0 hx]
  exact (Mq.mod _).trans (kNat_kix M zs h w v hv)

theorem accept_wire {E : Env3} {C : Cf} {n L o sd kd g W : Nat} {salt msg : List Nat} {h s2 : Nat → Int} (hC : 8 * C.M = n) (ho : o = 40 + 12 * (n / 8)) (hW : 8 * C.M = 128 * W)
    (hz : C.zs.length = C.M) (hE : eOK C.M C.zs (3 * C.M) 0 (C.zs.map fun _ => 12289 - g) = true) (hg : g ≤ 12289) (hl : salt.length = 40)
    (hr : ∀ i, i < n → -2047 ≤ s2 i ∧ s2 i ≤ 2047) (hs : cdL E sd (sigB n L salt msg s2).length = sigB n L salt msg s2)
    (hk : cdL E kd (32 * (7 * W)) = keyB C.M W C.zs h) (V : Spec.Verify n (Spec.xof (salt ++ msg)) h s2) :
    cdL E sd 40 = salt ∧ Accept n L (cdL E sd 40 ++ msg) (cdL E (sd + o) 600) (Fields C E.toEnv.cd sd kd) (wireH C.M g C.zs E.toEnv.cd kd) (Falcon4x.s2 E.toEnv.cd sd) := by
  obtain ⟨a, b, c, d⟩ := sig_read (by omega) hl hr hs
  obtain ⟨k1, k2⟩ := key_read hW hz hE hg hk
  rw [← ho] at b
  refine ⟨a, ⟨fun i hi => c i (by omega), fun _ => k1⟩, by rw [a]; exact b, ?_⟩
  rw [a, verify_mq n _ _ h _ fun i hi => k2 i (by omega), verify_s2 n _ _ _ s2 d]
  exact V

theorem accept_stored {E : Env3} {C : Cf} {n L o sd kd g b : Nat} {salt msg : List Nat} {h s2 : Nat → Int} (hst : C.st = true) (hC : 8 * C.M = n) (ho : o = 40 + 12 * (n / 8)) (hM : n % 8 = 0)
    (hz : C.zs.length = C.M) (hE : eOK C.M C.zs (3 * C.M) 0 (C.zs.map fun _ => 12289 - g) = true) (hg : g ≤ 12289) (hl : salt.length = 40)
    (hr : ∀ i, i < n → -2047 ≤ s2 i ∧ s2 i ≤ 2047) (hs : cdL E sd (sigB n L salt msg s2).length = sigB n L salt msg s2)
    (hx : ∀ x, E.extcode b x = sExt C.zs (kNat C.M C.zs h) x) (V : Spec.Verify n (Spec.xof (salt ++ msg)) h s2) :
    cdL E sd 40 = salt ∧ Accept n L (cdL E sd 40 ++ msg) (cdL E (sd + o) 600) (Fields C E.toEnv.cd sd kd) (storedH C.M g C.zs E b) (Falcon4x.s2 E.toEnv.cd sd) := by
  obtain ⟨a, b, c, d⟩ := sig_read hM hl hr hs
  have k2 := stored_read hz hE hg hx
  rw [← ho] at b
  refine ⟨a, ⟨fun i hi => c i (by omega), fun h => by rw [hst] at h; cases h⟩, by rw [a]; exact b, ?_⟩
  rw [a, verify_mq n _ _ h _ fun i hi => k2 i (by omega), verify_s2 n _ _ _ s2 d]
  exact V

/-- The calldata of a call, with the helper of Bogota (G true) or of Osaka. -/
noncomputable def callE (I : Img) (G : Bool) (ext : Nat → Nat) (C : List Nat) : Env3 :=
  match G with | false => Wit.vE I HX.N HX.size HX.dests ext C | true => Wit.vE I HG.N HG.size HG.dests ext C

theorem callW (I : Img) (hI : immOK I = true) (G : Bool) (ext : Nat → Nat) (he : ∀ i, ext i < 256) (C : List Nat) : World I (callE I G ext C) 101 := by
  cases G
  · exact Wit.worldx I hI ext he C
  · exact Wit.worldg I hI ext he C

theorem fByte_all (t : Nat → Nat) (m : Nat) : ∀ v ∈ (List.range m).map (fByte t), v < 256 := by
  intro v hv; obtain ⟨i, _, rfl⟩ := List.mem_map.mp hv; exact fByte_lt _ _

theorem sigB_lt {n L : Nat} {salt msg : List Nat} {s2 : Nat → Int} (h : ∀ v ∈ salt, v < 256) : ∀ v ∈ sigB n L salt msg s2, v < 256 := by
  intro v hv
  rcases List.mem_append.mp hv with a | a
  · exact h v a
  rcases List.mem_append.mp a with a | a
  · exact fByte_all _ _ v a
  · exact H4.encHint_lt _ v a

theorem sigB_len {n L : Nat} {salt msg : List Nat} {s2 : Nat → Int} (hl : salt.length = 40) : (sigB n L salt msg s2).length = 40 + 12 * (n / 8) + 600 := by
  have hh : (hintF L (salt ++ msg)).length = 600 := encHint_len _
  simp only [sigB, List.length_append, List.length_map, List.length_range, hh, hl]; omega

theorem keyB_lt (M W : Nat) (zs : List Nat) (h : Nat → Int) : ∀ v ∈ keyB M W zs h, v < 256 := by
  intro v hv; obtain ⟨i, _, rfl⟩ := List.mem_map.mp hv; exact dByte_lt (wD_lt _) _

theorem keyB_len (M W : Nat) (zs : List Nat) (h : Nat → Int) : (keyB M W zs h).length = 32 * (7 * W) := by simp [keyB]

/-- What is known of a call with the key k, the message m and the signature s. -/
structure CallOf (E : Env3) (kd sd : Nat) (k m s : List Nat) (kp sp : Nat) : Prop where
  frm : Frm E 0x24ad318
  ak : Arg E 4 kp k.length
  as : Arg E 68 sp s.length
  ekd : kd = 4 + kp + 32
  esd : sd = 4 + sp + 32
  key : cdL E kd k.length = k
  msg : cdL E 36 32 = m
  sig : cdL E sd s.length = s

theorem callOf (I : Img) (G : Bool) (ext : Nat → Nat) (k m s : List Nat) (hm : m.length = 32) (hk : k.length < 2^16) (hs : s.length < 2^16)
    (bk : ∀ v ∈ k, v < 256) (bm : ∀ v ∈ m, v < 256) (bs : ∀ v ∈ s, v < 256) :
    CallOf (callE I G ext (Wit.cdV k m s)) 132 (4 + (128 + k.length) + 32) k m s 96 (128 + k.length) := by
  cases G <;>
  exact ⟨Wit.frm I _ _ _ ext k m s hm hk hs, Wit.argK I _ _ _ ext k m s hm hk hs, Wit.argS I _ _ _ ext k m s hm hk hs, rfl, rfl,
    Wit.key_at I _ _ _ ext k m s hm bk, Wit.msg_at I _ _ _ ext k m s hm bm, Wit.sig_at I _ _ _ ext k m s hm bs⟩

namespace F512
/-- **Every signature that Falcon-512 accepts, in range and drawn, is accepted**: the key of h, the fields of s2 and the hint are encoded as the
    verifier reads them, and the call (with either helper) returns the success word. -/
theorem complete (G : Bool) (h s2 : Nat → Int) (salt msg : List Nat) (hl : salt.length = 40) (hm : msg.length = 32) (bs : ∀ v ∈ salt, v < 256) (bm : ∀ v ∈ msg, v < 256)
    (hr : ∀ i, i < 512 → -2047 ≤ s2 i ∧ s2 i ≤ 2047) (V : Spec.Verify 512 (Spec.xof (salt ++ msg)) h s2) (hd : Drawn 512 2 (salt ++ msg)) :
    ∃ E, World img E 101 ∧ CallOf E 132 1060 (keyB 64 4 zeta512 h) msg (sigB 512 2 salt msg s2) 96 1024 ∧ Ends E (.ret (w32 (0x24ad318 * 2^224))) := by
  have hs := sigB_len (n := 512) (L := 2) (msg := msg) (s2 := s2) hl
  have hk : ((keyB 64 4 zeta512 h)).length = 896 := keyB_len _ _ _ _
  have c := callOf img G (fun _ => 0) (keyB 64 4 zeta512 h) msg (sigB 512 2 salt msg s2) hm (by rw [hk]; decide) (by rw [hs]; decide) (keyB_lt _ _ _ _) bm (sigB_lt bs)
  have w := callW img (by decide +kernel) G (fun _ => 0) (fun _ => by decide) (Wit.cdV (keyB 64 4 zeta512 h) msg (sigB 512 2 salt msg s2))
  rw [hk] at c
  generalize hE : callE img G _ _ = E at c w
  have ck := c.key
  rw [hk] at ck
  obtain ⟨a1, a2⟩ := accept_wire (C := cf) (g := 192) (W := 4) (o := 808) (kd := 132) rfl rfl rfl rfl e512 (by decide) hl hr c.sig ck V
  have ak := c.ak
  have as := c.as
  rw [hk] at ak
  rw [hs] at as
  exact ⟨E, w, c, (digest_iff w c.frm ak as (by rw [c.msg]; rw [a1]; exact hd)).mpr (by rw [c.msg]; exact a2)⟩
end F512

namespace F1024
/-- **Every signature that Falcon-1024 accepts, in range and drawn, is accepted**: the key of h, the fields of s2 and the hint are encoded as the
    verifier reads them, and the call (with either helper) returns the success word. -/
theorem complete (G : Bool) (h s2 : Nat → Int) (salt msg : List Nat) (hl : salt.length = 40) (hm : msg.length = 32) (bs : ∀ v ∈ salt, v < 256) (bm : ∀ v ∈ msg, v < 256)
    (hr : ∀ i, i < 1024 → -2047 ≤ s2 i ∧ s2 i ≤ 2047) (V : Spec.Verify 1024 (Spec.xof (salt ++ msg)) h s2) (hd : Drawn 1024 4 (salt ++ msg)) :
    ∃ E, World img E 101 ∧ CallOf E 132 1956 (keyB 128 8 zeta1024 h) msg (sigB 1024 4 salt msg s2) 96 1920 ∧ Ends E (.ret (w32 (0x24ad318 * 2^224))) := by
  have hs := sigB_len (n := 1024) (L := 4) (msg := msg) (s2 := s2) hl
  have hk : ((keyB 128 8 zeta1024 h)).length = 1792 := keyB_len _ _ _ _
  have c := callOf img G (fun _ => 0) (keyB 128 8 zeta1024 h) msg (sigB 1024 4 salt msg s2) hm (by rw [hk]; decide) (by rw [hs]; decide) (keyB_lt _ _ _ _) bm (sigB_lt bs)
  have w := callW img (by decide +kernel) G (fun _ => 0) (fun _ => by decide) (Wit.cdV (keyB 128 8 zeta1024 h) msg (sigB 1024 4 salt msg s2))
  rw [hk] at c
  generalize hE : callE img G _ _ = E at c w
  have ck := c.key
  rw [hk] at ck
  obtain ⟨a1, a2⟩ := accept_wire (C := cf) (g := 96) (W := 8) (o := 1576) (kd := 132) rfl rfl rfl rfl e1024 (by decide) hl hr c.sig ck V
  have ak := c.ak
  have as := c.as
  rw [hk] at ak
  rw [hs] at as
  exact ⟨E, w, c, (digest_iff w c.frm ak as (by rw [c.msg]; rw [a1]; exact hd)).mpr (by rw [c.msg]; exact a2)⟩
end F1024

namespace F512p
/-- **Every signature that Falcon-512 accepts, in range and drawn, is accepted**: the key of h, the fields of s2 and the hint are encoded as the
    verifier reads them, and the call (with either helper) returns the success word. -/
theorem complete (G : Bool) (h s2 : Nat → Int) (salt msg : List Nat) (hl : salt.length = 40) (hm : msg.length = 32) (bs : ∀ v ∈ salt, v < 256) (bm : ∀ v ∈ msg, v < 256)
    (hr : ∀ i, i < 512 → -2047 ≤ s2 i ∧ s2 i ≤ 2047) (V : Spec.Verify 512 (Spec.xof (salt ++ msg)) h s2) (hd : Drawn 512 2 (salt ++ msg)) :
    ∃ E, World img E 101 ∧ CallOf E 132 184 (List.replicate 20 7) msg (sigB 512 2 salt msg s2) 96 148 ∧ Prepared 64 zeta512 E (wshr 96 (cdword E.toEnv.cd (4 + 96 + 32))) ∧ Ends E (.ret (w32 (0x24ad318 * 2^224))) := by
  have hs := sigB_len (n := 512) (L := 2) (msg := msg) (s2 := s2) hl
  have hk : ((List.replicate 20 7)).length = 20 := rfl
  have c := callOf img G (sExt zeta512 (kNat 64 zeta512 h)) (List.replicate 20 7) msg (sigB 512 2 salt msg s2) hm (by rw [hk]; decide) (by rw [hs]; decide) (by decide) bm (sigB_lt bs)
  have w := callW img (by decide +kernel) G (sExt zeta512 (kNat 64 zeta512 h)) (sExt_lt _ _) (Wit.cdV (List.replicate 20 7) msg (sigB 512 2 salt msg s2))
  rw [hk] at c
  generalize hE : callE img G _ _ = E at c w
  have hx : ∀ b x, E.extcode b x = sExt zeta512 (kNat 64 zeta512 h) x := by rw [← hE]; intro b x; cases G <;> rfl
  have P : Prepared 64 zeta512 E (wshr 96 (cdword E.toEnv.cd (4 + 96 + 32))) := prepared (hx _) 64
  obtain ⟨a1, a2⟩ := accept_stored (C := cf) (g := 192) (o := 808) (kd := 0) rfl rfl rfl rfl rfl e512 (by decide) hl hr c.sig (hx (wshr 96 (cdword E.toEnv.cd (4 + 96 + 32)))) V
  have ak := c.ak
  have as := c.as
  rw [hk] at ak
  rw [hs] at as
  exact ⟨E, w, c, P, (digest_iff w P c.frm ak as (by rw [c.msg]; rw [a1]; exact hd)).mpr (by rw [c.msg]; exact a2)⟩
end F512p

namespace F1024p
/-- **Every signature that Falcon-1024 accepts, in range and drawn, is accepted**: the key of h, the fields of s2 and the hint are encoded as the
    verifier reads them, and the call (with either helper) returns the success word. -/
theorem complete (G : Bool) (h s2 : Nat → Int) (salt msg : List Nat) (hl : salt.length = 40) (hm : msg.length = 32) (bs : ∀ v ∈ salt, v < 256) (bm : ∀ v ∈ msg, v < 256)
    (hr : ∀ i, i < 1024 → -2047 ≤ s2 i ∧ s2 i ≤ 2047) (V : Spec.Verify 1024 (Spec.xof (salt ++ msg)) h s2) (hd : Drawn 1024 4 (salt ++ msg)) :
    ∃ E, World img E 101 ∧ CallOf E 132 184 (List.replicate 20 7) msg (sigB 1024 4 salt msg s2) 96 148 ∧ Prepared 128 zeta1024 E (wshr 96 (cdword E.toEnv.cd (4 + 96 + 32))) ∧ Ends E (.ret (w32 (0x24ad318 * 2^224))) := by
  have hs := sigB_len (n := 1024) (L := 4) (msg := msg) (s2 := s2) hl
  have hk : ((List.replicate 20 7)).length = 20 := rfl
  have c := callOf img G (sExt zeta1024 (kNat 128 zeta1024 h)) (List.replicate 20 7) msg (sigB 1024 4 salt msg s2) hm (by rw [hk]; decide) (by rw [hs]; decide) (by decide) bm (sigB_lt bs)
  have w := callW img (by decide +kernel) G (sExt zeta1024 (kNat 128 zeta1024 h)) (sExt_lt _ _) (Wit.cdV (List.replicate 20 7) msg (sigB 1024 4 salt msg s2))
  rw [hk] at c
  generalize hE : callE img G _ _ = E at c w
  have hx : ∀ b x, E.extcode b x = sExt zeta1024 (kNat 128 zeta1024 h) x := by rw [← hE]; intro b x; cases G <;> rfl
  have P : Prepared 128 zeta1024 E (wshr 96 (cdword E.toEnv.cd (4 + 96 + 32))) := prepared (hx _) 128
  obtain ⟨a1, a2⟩ := accept_stored (C := cf) (g := 96) (o := 1576) (kd := 0) rfl rfl rfl rfl rfl e1024 (by decide) hl hr c.sig (hx (wshr 96 (cdword E.toEnv.cd (4 + 96 + 32)))) V
  have ak := c.ak
  have as := c.as
  rw [hk] at ak
  rw [hs] at as
  exact ⟨E, w, c, P, (digest_iff w P c.frm ak as (by rw [c.msg]; rw [a1]; exact hd)).mpr (by rw [c.msg]; exact a2)⟩
end F1024p

end Falcon4x
