/- SPDX-License-Identifier: MIT
   The encodings that the verifiers read, written: the key of the calldata, the stored key, the fields of a signature. What the
   verifiers read back is what was written, so every public key and every s2 has its encoding. -/
import Falcon4x.Key
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

theorem byte_of (f : Nat → Nat) (hf : ∀ x, f x < 256) (a t : Nat) (ht : t < 32) : wordAt f a / 256 ^ t % 256 = f (a + (31 - t)) := by
  have h := Rec.bt_wordAt f a (31 - t) hf (by omega)
  unfold Dec.bt at h
  rw [if_pos (by omega), show 31 - (31 - t) = t by omega] at h
  exact h

/-- Byte x of the words whose digit e, in base 2^16, is D w e. -/
def dByte (D : Nat → Nat → Nat) (x : Nat) : Nat :=
  if x % 2 = 0 then D (x / 32) (15 - x % 32 / 2) / 256 else D (x / 32) (15 - x % 32 / 2) % 256

theorem dByte_lt {D : Nat → Nat → Nat} (hD : ∀ w e, D w e < 65536) (x : Nat) : dByte D x < 256 := by
  unfold dByte
  have := hD (x / 32) (15 - x % 32 / 2)
  split <;> omega

theorem digit_of (f : Nat → Nat) (hf : ∀ x, f x < 256) (D : Nat → Nat → Nat) (hD : ∀ w e, D w e < 65536) (a w e : Nat) (he : e < 16)
    (h : ∀ j, j < 32 → f (a + (32 * w + j)) = dByte D (32 * w + j)) : wordAt f (a + 32 * w) / 2 ^ (16 * e) % 2 ^ 16 = D w e := by
  have h0 := byte_of f hf (a + 32 * w) (2 * e) (by omega)
  have h1 := byte_of f hf (a + 32 * w) (2 * e + 1) (by omega)
  have e1 : 2 ^ (16 * e) = 256 ^ (2 * e) := by rw [show (256 : Nat) = 2 ^ 8 from rfl, ← Nat.pow_mul]; congr 1; omega
  rw [Nat.pow_succ, ← Nat.div_div_eq_div_mul] at h1
  rw [Nat.add_assoc, h _ (by omega)] at h0 h1
  rw [e1]
  generalize wordAt f (a + 32 * w) / 256 ^ (2 * e) = Y at *
  have hd := hD w e
  unfold dByte at h0 h1
  rw [if_neg (by omega), show (32 * w + (31 - 2 * e)) / 32 = w by omega, show 15 - (32 * w + (31 - 2 * e)) % 32 / 2 = e by omega] at h0
  rw [if_pos (by omega), show (32 * w + (31 - (2 * e + 1))) / 32 = w by omega, show 15 - (32 * w + (31 - (2 * e + 1))) % 32 / 2 = e by omega] at h1
  omega

/-! The key in the calldata: seven words for eight, the eighth one in the bits 14 and 15 of the others. -/

def wD (k : Nat → Nat) (w e : Nat) : Nat := k (16 * (8 * (w / 7) + w % 7) + e) % 2^14 + 2^14 * (k (16 * (8 * (w / 7) + 7) + e) / 4 ^ (w % 7) % 4)

theorem wD_lt (k : Nat → Nat) (w e : Nat) : wD k w e < 65536 := by unfold wD; omega

theorem kF_enc (cd : Nat → UInt8) (kp : Nat) (k : Nat → Nat) (hk : ∀ i, k i < 2^14) (W : Nat) (h : ∀ x, x < 32 * (7 * W) → (cd (kp + x)).toNat = dByte (wD k) x)
    (i : Nat) (hi : i < 128 * W) : kF cd kp i = k i := by
  have g : ∀ w e, w < 7 * W → e < 16 → cdword cd (kp + 32 * w) / 2 ^ (16 * e) % 2 ^ 16 = wD k w e := fun w e hw he =>
    digit_of (fun a => (cd a).toNat) (fun _ => UInt8.toNat_lt _) _ (wD_lt k) kp w e he fun j hj => h _ (by omega)
  have g2 : ∀ w e, w < 7 * W → e < 16 → cdword cd (kp + 32 * w) / 2 ^ (16 * e + 14) % 4 = wD k w e / 2^14 := by
    intro w e hw he
    have := g w e hw he
    rw [Nat.pow_add, ← Nat.div_div_eq_div_mul]
    omega
  unfold kF
  split
  · rename_i c
    have := g (7 * (i / 16 / 8) + i / 16 % 8) (i % 16) (by omega) (by omega)
    unfold wD at this
    rw [show (7 * (i / 16 / 8) + i / 16 % 8) / 7 = i / 16 / 8 by omega, show (7 * (i / 16 / 8) + i / 16 % 8) % 7 = i / 16 % 8 by omega,
      show 16 * (8 * (i / 16 / 8) + i / 16 % 8) + i % 16 = i by omega] at this
    have := hk i
    omega
  · rename_i c
    have r : ∀ e, e < 7 → cdword cd (kp + 32 * (7 * (i / 16 / 8) + e)) / 2 ^ (16 * (i % 16) + 14) % 4 = k i / 4 ^ e % 4 := by
      intro e he
      rw [g2 (7 * (i / 16 / 8) + e) (i % 16) (by omega) (by omega)]
      unfold wD
      rw [show (7 * (i / 16 / 8) + e) / 7 = i / 16 / 8 by omega, show (7 * (i / 16 / 8) + e) % 7 = e by omega,
        show 16 * (8 * (i / 16 / 8) + 7) + i % 16 = i by omega]
      omega
    have hi' := hk i
    show cdword cd (kp + 32 * (7 * (i / 16 / 8) + 0)) / 2 ^ (16 * (i % 16) + 14) % 4 + 4 * (cdword cd (kp + 32 * (7 * (i / 16 / 8) + 1)) / 2 ^ (16 * (i % 16) + 14) % 4 +
      4 * (cdword cd (kp + 32 * (7 * (i / 16 / 8) + 2)) / 2 ^ (16 * (i % 16) + 14) % 4 + 4 * (cdword cd (kp + 32 * (7 * (i / 16 / 8) + 3)) / 2 ^ (16 * (i % 16) + 14) % 4 +
      4 * (cdword cd (kp + 32 * (7 * (i / 16 / 8) + 4)) / 2 ^ (16 * (i % 16) + 14) % 4 + 4 * (cdword cd (kp + 32 * (7 * (i / 16 / 8) + 5)) / 2 ^ (16 * (i % 16) + 14) % 4 +
      4 * (cdword cd (kp + 32 * (7 * (i / 16 / 8) + 6)) / 2 ^ (16 * (i % 16) + 14) % 4 + 4 * 0)))))) = k i
    rw [r 0 (by decide), r 1 (by decide), r 2 (by decide), r 3 (by decide), r 4 (by decide), r 5 (by decide), r 6 (by decide)]
    rw [show (4 : Nat) ^ 0 = 1 from rfl, show (4 : Nat) ^ 1 = 4 from rfl, show (4 : Nat) ^ 2 = 16 from rfl, show (4 : Nat) ^ 3 = 64 from rfl, show (4 : Nat) ^ 4 = 256 from rfl,
      show (4 : Nat) ^ 5 = 1024 from rfl, show (4 : Nat) ^ 6 = 4096 from rfl]
    omega

/-! The stored key: a word of residues, a word of their products by the roots. -/

def sD (zs : List Nat) (k : Nat → Nat) (w e : Nat) : Nat :=
  if w % 2 = 0 then k (16 * (w / 2) + e) % 12289 else zs.getD (2 * (w / 2) + e % 2) 0 * k (16 * (w / 2) + e) % 12289

theorem sD_lt (zs : List Nat) (k : Nat → Nat) (w e : Nat) : sD zs k w e < 65536 := by unfold sD; split <;> omega

/-- The code of the account of the key: a STOP, then the words. -/
def sExt (zs : List Nat) (k : Nat → Nat) (x : Nat) : Nat := if x = 0 then 0 else dByte (sD zs k) (x - 1)

theorem sExt_lt (zs : List Nat) (k : Nat → Nat) (x : Nat) : sExt zs k x < 256 := by
  unfold sExt; split
  · decide
  · exact dByte_lt (sD_lt zs k) _

section
variable {E : Env3} {a : Nat} {zs : List Nat} {k : Nat → Nat} (h : ∀ x, E.extcode a x = sExt zs k x)
include h

theorem sK_enc (d i : Nat) : sK E a d i = sD zs k (2 * (i / 16) + d) (i % 16) := by
  unfold sK kW
  have := digit_of (fun x => E.extcode a (1 + x)) (fun x => by rw [h]; exact sExt_lt _ _ _) _ (sD_lt zs k) 0 (2 * (i / 16) + d) (i % 16) (by omega) fun j _ => by
    show E.extcode a (1 + (0 + _)) = _
    rw [h, sExt, if_neg (by omega)]
    congr 1; omega
  rw [Nat.zero_add] at this
  exact this

theorem sK0 (i : Nat) : sK E a 0 i = k i % 12289 := by
  rw [sK_enc h, sD, if_pos (by omega), show 16 * ((2 * (i / 16) + 0) / 2) + i % 16 = i by omega]

theorem prepared (M : Nat) : Prepared M zs E a where
  le i _ := by
    rw [sK0 h, sK_enc h, sD, if_neg (by omega)]
    omega
  mul w v _ hv := by
    rw [sK_enc h, sD, if_neg (by omega), sK0 h, show 16 * ((2 * (kix w v / 16) + 1) / 2) + kix w v % 16 = kix w v by omega,
      show 2 * ((2 * (kix w v / 16) + 1) / 2) + kix w v % 16 % 2 = w by unfold kix; omega]
    exact (Mq.mod _).trans ((Mq.of_eq (Int.natCast_mul _ _)).trans ((Mq.rfl' _).mul (Mq.mod _).symm))
end

/-! The fields of a signature: groups of 8 fields of 12 bits, the first one in the low bits. -/

def fByte (t : Nat → Nat) (x : Nat) : Nat :=
  let hi := t (8 * (x / 12) + (7 - 2 * (x % 12 / 3))) % 4096
  let lo := t (8 * (x / 12) + (6 - 2 * (x % 12 / 3))) % 4096
  if x % 3 = 0 then hi / 16 else if x % 3 = 1 then hi % 16 * 16 + lo / 256 else lo % 256

theorem fByte_lt (t : Nat → Nat) (x : Nat) : fByte t x < 256 := by
  unfold fByte
  simp only
  (repeat' split) <;> omega

theorem sF_enc (cd : Nat → UInt8) (sp n : Nat) (hn : n % 8 = 0) (t : Nat → Nat) (h : ∀ x, x < 12 * (n / 8) → (cd (sp + (40 + x))).toNat = fByte t x) (i : Nat) (hi : i < n) :
    sF cd sp i = t i % 4096 := by
  have B : ∀ y, y < 12 → cdword cd (sp + (40 + 12 * (i / 8))) / 256 ^ (31 - y) % 256 = fByte t (12 * (i / 8) + y) := by
    intro y hy
    rw [← h (12 * (i / 8) + y) (by omega)]
    have := byte_of (fun a => (cd a).toNat) (fun _ => UInt8.toNat_lt _) (sp + (40 + 12 * (i / 8))) (31 - y) (by omega)
    rw [show 31 - (31 - y) = y by omega] at this
    rw [show sp + (40 + (12 * (i / 8) + y)) = sp + (40 + 12 * (i / 8)) + y by omega]
    exact this
  unfold sF
  generalize cdword cd (sp + (40 + 12 * (i / 8))) = X at *
  have key : ∀ c, c < 4 → X / 2 ^ (8 * (29 - 3 * c)) % 2 ^ 24 =
      65536 * fByte t (12 * (i / 8) + 3 * c) + 256 * fByte t (12 * (i / 8) + (3 * c + 1)) + fByte t (12 * (i / 8) + (3 * c + 2)) := by
    intro c hc
    have b0 := B (3 * c + 2) (by omega)
    have b1 := B (3 * c + 1) (by omega)
    have b2 := B (3 * c) (by omega)
    rw [show 31 - (3 * c + 2) = 29 - 3 * c by omega] at b0
    rw [show 31 - (3 * c + 1) = 29 - 3 * c + 1 by omega, Nat.pow_succ, ← Nat.div_div_eq_div_mul] at b1
    rw [show 31 - 3 * c = 29 - 3 * c + 1 + 1 by omega, Nat.pow_succ, Nat.pow_succ, ← Nat.div_div_eq_div_mul, ← Nat.div_div_eq_div_mul] at b2
    rw [show 2 ^ (8 * (29 - 3 * c)) = 256 ^ (29 - 3 * c) by rw [show (256 : Nat) = 2 ^ 8 from rfl, ← Nat.pow_mul]]
    generalize X / 256 ^ (29 - 3 * c) = Y at *
    omega
  have v : ∀ c, c < 4 → 65536 * fByte t (12 * (i / 8) + 3 * c) + 256 * fByte t (12 * (i / 8) + (3 * c + 1)) + fByte t (12 * (i / 8) + (3 * c + 2)) =
      4096 * (t (8 * (i / 8) + (7 - 2 * c)) % 4096) + t (8 * (i / 8) + (6 - 2 * c)) % 4096 := by
    intro c hc
    unfold fByte
    simp only
    rw [if_pos (by omega), if_neg (by omega), if_pos (by omega), if_neg (by omega), if_neg (by omega)]
    rw [show (12 * (i / 8) + 3 * c) / 12 = i / 8 by omega, show (12 * (i / 8) + (3 * c + 1)) / 12 = i / 8 by omega, show (12 * (i / 8) + (3 * c + 2)) / 12 = i / 8 by omega,
      show (12 * (i / 8) + 3 * c) % 12 / 3 = c by omega, show (12 * (i / 8) + (3 * c + 1)) % 12 / 3 = c by omega, show (12 * (i / 8) + (3 * c + 2)) % 12 / 3 = c by omega]
    omega
  have k := (key (3 - i % 8 / 2) (by omega)).trans (v (3 - i % 8 / 2) (by omega))
  by_cases c : i % 2 = 0
  · rw [show 8 * (i / 8) + (6 - 2 * (3 - i % 8 / 2)) = i by omega] at k
    rw [show 160 + 12 * (i % 8) = 8 * (29 - 3 * (3 - i % 8 / 2)) by omega]
    omega
  · rw [show 8 * (i / 8) + (7 - 2 * (3 - i % 8 / 2)) = i by omega] at k
    rw [show 160 + 12 * (i % 8) = 8 * (29 - 3 * (3 - i % 8 / 2)) + 12 by omega, Nat.pow_add, ← Nat.div_div_eq_div_mul]
    omega

end Falcon4x
