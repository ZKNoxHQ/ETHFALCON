-- SPDX-License-Identifier: MIT
-- Copyright (C) 2026 - ZKNOX
import Std

/-! Symbolic execution of EVM code whose control flow does not depend on its
    input, on words modulo 2^256.

    A value is a linear form: a constant plus a sum of coefficients times
    opaque terms. ADD, SUB, NOT, SHL by a literal and MUL by a literal stay
    inside linear forms; every other operation on a non-literal operand makes
    a term, shared by structure (one id per distinct term). AND, OR and XOR
    are flattened and sorted, MUL and the two factors of MULMOD are sorted.
    Two programs that compute the same word by these rules get the same value,
    whatever their DUP, SWAP and memory traffic. Nothing else is rewritten, so
    equal values are equal words for every input. -/
namespace Symbolic

def W : Nat := 2^256

/-- constant + sum of coefficient * term, modulo 2^256: term ids increasing,
    coefficients nonzero. -/
structure Val where
  const : Nat
  terms : List (Nat × Nat)
  deriving BEq, Hashable, Repr, Inhabited

structure Node where
  op : String
  kids : List Val
  deriving BEq, Hashable, Repr, Inhabited

structure Pool where
  ids : Std.HashMap Node Nat := {}
  nodes : Array Node := #[]

abbrev SymM := StateT Pool (Except String)

def num (n : Nat) : Val := ⟨n % W, []⟩

def Val.num? (v : Val) : Option Nat := if v.terms.isEmpty then some v.const else none

/-- The term (op kids), created once. -/
def atom (op : String) (kids : List Val) : SymM Val := do
  let n : Node := ⟨op, kids⟩
  let p ← get
  match p.ids[n]? with
  | some i => return ⟨0, [(i, 1)]⟩
  | none =>
    let i := p.nodes.size
    set ({ ids := p.ids.insert n i, nodes := p.nodes.push n } : Pool)
    return ⟨0, [(i, 1)]⟩

partial def mergeTerms : List (Nat × Nat) → List (Nat × Nat) → List (Nat × Nat)
  | [], ys => ys
  | xs, [] => xs
  | (i, a) :: xs, (j, b) :: ys =>
    if i < j then (i, a) :: mergeTerms xs ((j, b) :: ys)
    else if j < i then (j, b) :: mergeTerms ((i, a) :: xs) ys
    else
      let c := (a + b) % W
      if c == 0 then mergeTerms xs ys else (i, c) :: mergeTerms xs ys

def Val.add (a b : Val) : Val := ⟨(a.const + b.const) % W, mergeTerms a.terms b.terms⟩

def Val.scale (k : Nat) (a : Val) : Val :=
  let k := k % W
  ⟨a.const * k % W, (a.terms.map fun (i, c) => (i, c * k % W)).filter (·.2 != 0)⟩

def Val.sub (a b : Val) : Val := a.add (b.scale (W - 1))

def Val.key (v : Val) : List Nat := v.const :: v.terms.flatMap fun (i, c) => [i, c]

partial def ltList : List Nat → List Nat → Bool
  | [], [] => false
  | [], _ => true
  | _, [] => false
  | a :: as, b :: bs => a < b || (a == b && ltList as bs)

def ordered (a b : Val) : List Val := if ltList b.key a.key then [b, a] else [a, b]

/-- AND, OR, XOR: literals are folded, operands of the same operation are
    flattened and sorted. `zero` is the absorbing literal, if any. -/
def bitwise (op : String) (fold : Nat → Nat → Nat) (unit : Nat) (zero : Option Nat)
    (a b : Val) : SymM Val := do
  let p ← get
  let flat := fun (v : Val) =>
    match v.const, v.terms with
    | 0, [(i, 1)] => if p.nodes[i]!.op == op then p.nodes[i]!.kids else [v]
    | _, _ => [v]
  let all := flat a ++ flat b
  let c := (all.filterMap Val.num?).foldl fold unit
  if zero == some c then return num c
  let rest := ((all.filter (·.num?.isNone)).toArray.qsort fun x y => ltList x.key y.key).toList
  match (if c == unit then rest else num c :: rest) with
  | [] => return num c
  | [k] => return k
  | kids => atom op kids

def boolean (b : Bool) : Val := num (if b then 1 else 0)

/-- An operation by its Yul name, arguments in Yul order (the first one is the
    top of the EVM stack). -/
def apply (op : String) (args : List Val) : SymM Val :=
  match op, args with
  | "add", [a, b] => pure (a.add b)
  | "sub", [a, b] => pure (a.sub b)
  | "not", [a] => pure ((num (W - 1)).sub a)
  | "mul", [a, b] =>
    match a.num?, b.num? with
    | some x, _ => pure (b.scale x)
    | _, some y => pure (a.scale y)
    | _, _ => atom "mul" (ordered a b)
  | "shl", [k, x] =>
    match k.num? with
    | some s => pure (if s ≥ 256 then num 0 else x.scale (2^s))
    | none => atom "shl" [k, x]
  | "shr", [k, x] =>
    match k.num?, x.num? with
    | some s, some v => pure (num (if s ≥ 256 then 0 else v >>> s))
    | some 0, _ => pure x
    | _, _ => atom "shr" [k, x]
  | "and", [a, b] => bitwise "and" (· &&& ·) (W - 1) (some 0) a b
  | "or", [a, b] => bitwise "or" (· ||| ·) 0 (some (W - 1)) a b
  | "xor", [a, b] => bitwise "xor" (· ^^^ ·) 0 none a b
  | "mulmod", [a, b, n] =>
    match a.num?, b.num?, n.num? with
    | some x, some y, some m => pure (num (if m == 0 then 0 else x * y % m))
    | _, _, _ => atom "mulmod" (ordered a b ++ [n])
  | "lt", [a, b] =>
    match a.num?, b.num? with
    | some x, some y => pure (boolean (x < y))
    | _, _ => atom "lt" [a, b]
  | "gt", [a, b] =>
    match a.num?, b.num? with
    | some x, some y => pure (boolean (x > y))
    | _, _ => atom "gt" [a, b]
  | "iszero", [a] =>
    match a.num? with
    | some x => pure (boolean (x == 0))
    | none => atom "iszero" [a]
  | "calldataload", [a] => atom "calldataload" [a]
  | _, _ => throw s!"unsupported operation {op}/{args.length}"

/-! The machine. Memory is a map of words at multiples of 32, the only
    addresses these kernels use. A load of a word never written is refused. -/

structure Machine where
  stack : List Val := []
  memory : Std.HashMap Nat Val := {}

def opName (byte : Nat) : Option (String × Nat) :=
  [(0x01, "add", 2), (0x02, "mul", 2), (0x03, "sub", 2), (0x09, "mulmod", 3), (0x10, "lt", 2),
   (0x11, "gt", 2), (0x15, "iszero", 1), (0x16, "and", 2), (0x17, "or", 2), (0x18, "xor", 2),
   (0x19, "not", 1), (0x1b, "shl", 2), (0x1c, "shr", 2), (0x35, "calldataload", 1)].lookup byte

def literal (v : Val) (what : String) (pc : Nat) : SymM Nat :=
  match v.num? with
  | some n => pure n
  | none => throw s!"pc {pc}: {what} depends on the input"

/-- Positions of the JUMPDEST bytes that are not PUSH data. -/
def jumpDests (code : Array Nat) : Std.HashSet Nat := Id.run do
  let mut out : Std.HashSet Nat := {}
  let mut pc := 0
  while pc < code.size do
    let b := code[pc]!
    if b == 0x5b then out := out.insert pc
    pc := pc + (if 0x60 ≤ b && b ≤ 0x7f then b - 0x5e else 1)
  return out

/-- Runs the code to its RETURN: the returned words and the number of steps. -/
def run (code : Array Nat) (maxSteps : Nat := 10000000) : SymM (List Val × Nat) := do
  let dests := jumpDests code
  let mut m : Machine := {}
  let mut pc := 0
  for step in [0:maxSteps] do
    if pc ≥ code.size then throw s!"pc {pc}: ran past the code"
    let b := code[pc]!
    let need := fun (n : Nat) (stack : List Val) =>
      if stack.length < n then (throw s!"pc {pc}: stack underflow" : SymM Unit) else pure ()
    if 0x5f ≤ b && b ≤ 0x7f then
      let n := b - 0x5f
      let v := (List.range n).foldl (fun acc i => acc * 256 + code[pc + 1 + i]!) 0
      m := { m with stack := num v :: m.stack }
      pc := pc + 1 + n
    else if 0x80 ≤ b && b ≤ 0x8f then
      let k := b - 0x7f
      need k m.stack
      m := { m with stack := m.stack[k - 1]! :: m.stack }
      pc := pc + 1
    else if 0x90 ≤ b && b ≤ 0x9f then
      let k := b - 0x8f
      need (k + 1) m.stack
      let top := m.stack[0]!
      let other := m.stack[k]!
      m := { m with stack := (m.stack.set 0 other).set k top }
      pc := pc + 1
    else if b == 0x5b then
      pc := pc + 1
    else if b == 0x50 then
      need 1 m.stack
      m := { m with stack := m.stack.drop 1 }
      pc := pc + 1
    else if b == 0x51 then
      need 1 m.stack
      let a ← literal m.stack[0]! "a memory address" pc
      if a % 32 != 0 then throw s!"pc {pc}: load at {a}, not a multiple of 32"
      match m.memory[a]? with
      | some v => m := { m with stack := v :: m.stack.drop 1 }
      | none => throw s!"pc {pc}: load of memory never written at {a}"
      pc := pc + 1
    else if b == 0x52 then
      need 2 m.stack
      let a ← literal m.stack[0]! "a memory address" pc
      if a % 32 != 0 then throw s!"pc {pc}: store at {a}, not a multiple of 32"
      m := { stack := m.stack.drop 2, memory := m.memory.insert a m.stack[1]! }
      pc := pc + 1
    else if b == 0x56 || b == 0x57 then
      need (if b == 0x57 then 2 else 1) m.stack
      let d ← literal m.stack[0]! "a jump destination" pc
      let taken ← if b == 0x57 then (do pure ((← literal m.stack[1]! "a jump condition" pc) != 0))
                  else pure true
      m := { m with stack := m.stack.drop (if b == 0x57 then 2 else 1) }
      if taken then
        if !dests.contains d then throw s!"pc {pc}: jump to {d}, not a JUMPDEST"
        pc := d
      else
        pc := pc + 1
    else if b == 0xf3 then
      need 2 m.stack
      let off ← literal m.stack[0]! "a return offset" pc
      let len ← literal m.stack[1]! "a return length" pc
      if off % 32 != 0 || len % 32 != 0 then throw s!"pc {pc}: return of [{off}, {off + len})"
      let mut out := []
      for i in [0:len / 32] do
        match m.memory[off + 32 * i]? with
        | some v => out := v :: out
        | none => throw s!"pc {pc}: return of memory never written at {off + 32 * i}"
      return (out.reverse, step + 1)
    else
      match opName b with
      | some (name, n) =>
        need n m.stack
        let v ← apply name (m.stack.take n)
        m := { m with stack := v :: m.stack.drop n }
        pc := pc + 1
      | none => throw s!"pc {pc}: opcode {b} is outside the subset of the kernels"
  throw s!"no RETURN after {maxSteps} steps"

end Symbolic
