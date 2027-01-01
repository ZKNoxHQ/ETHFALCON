-- SPDX-License-Identifier: MIT
-- Copyright (C) 2026 - ZKNOX
import Std

/-! A small assembler for the straight-line Falcon-1024 kernels.
    Every instruction goes through `emit`, which keeps a symbolic copy of the
    EVM stack (one name per word, the empty name for a temporary) and refuses
    a DUP or SWAP out of reach, a stack underflow or a register used under the
    wrong name. Labels are resolved in a second pass. -/
namespace Asm

structure OpInfo where
  name : String
  byte : Nat
  pops : Nat
  pushes : Nat
  gas : Nat

def opTable : List OpInfo := [
  ⟨"add", 0x01, 2, 1, 3⟩, ⟨"mul", 0x02, 2, 1, 5⟩, ⟨"sub", 0x03, 2, 1, 3⟩,
  ⟨"mulmod", 0x09, 3, 1, 8⟩, ⟨"lt", 0x10, 2, 1, 3⟩, ⟨"gt", 0x11, 2, 1, 3⟩,
  ⟨"iszero", 0x15, 1, 1, 3⟩, ⟨"and", 0x16, 2, 1, 3⟩, ⟨"or", 0x17, 2, 1, 3⟩,
  ⟨"xor", 0x18, 2, 1, 3⟩, ⟨"not", 0x19, 1, 1, 3⟩, ⟨"shl", 0x1b, 2, 1, 3⟩,
  ⟨"shr", 0x1c, 2, 1, 3⟩, ⟨"calldataload", 0x35, 1, 1, 3⟩, ⟨"pop", 0x50, 1, 0, 2⟩,
  ⟨"mload", 0x51, 1, 1, 3⟩, ⟨"mstore", 0x52, 2, 0, 3⟩, ⟨"jumpi", 0x57, 2, 0, 10⟩,
  ⟨"return", 0xf3, 2, 0, 0⟩]

def opInfo (name : String) : Except String OpInfo :=
  match opTable.find? (·.name == name) with
  | some o => .ok o
  | none => .error s!"unknown opcode {name}"

inductive Insn where
  | push (n : Nat)
  | dup (k : Nat)
  | swap (k : Nat)
  | op (name : String)
  | dest (label : String)
  | ref (label : String)
  deriving Repr, BEq, Inhabited

def pushWidth (n : Nat) : Nat := if n == 0 then 0 else n.log2 / 8 + 1

def Insn.size : Insn → Nat
  | .push n => 1 + pushWidth n
  | .ref _ => 3
  | _ => 1

structure State where
  code : Array Insn := #[]
  stack : List String := []
  gas : Nat := 0
  peak : Nat := 0
  /-- (tag, low, high): the error range of each recovery, for the report. -/
  bounds : Array (String × Int × Int) := #[]
  /-- (section, static gas, bytes) reached at the end of each section. -/
  marks : Array (String × Nat × Nat) := #[]
  deriving Inhabited

abbrev Gen := StateT State (Except String)

def fail {α} (why : String) : Gen α := do
  let s ← get
  throw s!"insn {s.code.size}: {why} (stack {s.stack})"

def require (ok : Bool) (why : String) : Gen Unit := do
  unless ok do fail why

private def record (i : Insn) (stack : List String) (gas : Nat) : Gen Unit :=
  modify fun s => { s with code := s.code.push i, stack := stack, gas := s.gas + gas,
                           peak := max s.peak stack.length }

/-- Push a literal. -/
def push (n : Nat) (name : String := "") : Gen Unit := do
  require (n < 2^256) "literal exceeds one word"
  let s ← get
  record (.push n) (name :: s.stack) (if n == 0 then 2 else 3)

/-- DUP by depth, 1 for the top. The copy is a temporary. -/
def dup (k : Nat) : Gen Unit := do
  let s ← get
  require (1 ≤ k && k ≤ 16 && k ≤ s.stack.length) s!"DUP{k} out of reach"
  record (.dup k) ("" :: s.stack) 3

/-- SWAP by depth: exchanges the top with the word `k` below it. -/
def swap (k : Nat) : Gen Unit := do
  let s ← get
  require (1 ≤ k && k ≤ 16 && k < s.stack.length) s!"SWAP{k} out of reach"
  let top := s.stack.head!
  let other := s.stack[k]!
  record (.swap k) ((s.stack.set 0 other).set k top) 3

def op (name : String) : Gen Unit := do
  let info ← (opInfo name : Except String OpInfo)
  let s ← get
  require (info.pops ≤ s.stack.length) s!"stack underflow on {name}"
  -- Operands are temporaries: a named register must be duplicated or released first.
  require ((s.stack.take info.pops).all (· == "")) s!"{name} would consume a named register"
  record (.op name) (List.replicate info.pushes "" ++ s.stack.drop info.pops) info.gas

/-- Depth of a named register, 1 for the top. -/
def depthOf (name : String) : Gen Nat := do
  let s ← get
  match s.stack.findIdx? (· == name) with
  | some i => pure (i + 1)
  | none => fail s!"no register {name}"

/-- Copy a named register to the top. -/
def fetch (name : String) : Gen Unit := do dup (← depthOf name)

/-- Give a name to the temporary on top. -/
def bind (name : String) : Gen Unit := do
  let s ← get
  require (s.stack.head? == some "") "top is not a temporary"
  require (!s.stack.contains name) s!"register {name} already live"
  set { s with stack := name :: s.stack.tail }

/-- Turn the register on top back into a temporary, to be consumed. -/
def release (name : String) : Gen Unit := do
  let s ← get
  require (s.stack.head? == some name) s!"{name} is not on top"
  set { s with stack := "" :: s.stack.tail }

/-- Forget the name of a register wherever it is: the caller consumes that word next. -/
def unname (name : String) : Gen Unit := do
  let s ← get
  match s.stack.findIdx? (· == name) with
  | some i => set { s with stack := s.stack.set i "" }
  | none => fail s!"no register {name}"

/-- Bring a named register to the top by one SWAP and release it. The temporary
    that was on top takes its slot and keeps no name. -/
def take (name : String) : Gen Unit := do
  let d ← depthOf name
  if d > 1 then swap (d - 1)
  release name

/-- Name the temporaries on top, top first. -/
def bindAll (names : List String) : Gen Unit := do
  let s ← get
  require ((s.stack.take names.length).all (· == "") && names.length ≤ s.stack.length)
    s!"cannot name {names}"
  require (names.all fun n => !s.stack.contains n) s!"a register of {names} is already live"
  set { s with stack := names ++ s.stack.drop names.length }

def noteBound (tag : String) (lo hi : Int) : Gen Unit :=
  modify fun s => { s with bounds := s.bounds.push (tag, lo, hi) }

/-- Record the static gas and the code size reached, to report each section. -/
def mark (name : String) : Gen Unit :=
  modify fun s => { s with marks := s.marks.push (name, s.gas, s.code.foldl (fun a i => a + i.size) 0) }

def label (name : String) : Gen Unit := do
  let s ← get
  record (.dest name) s.stack 1

def pushLabel (name : String) : Gen Unit := do
  let s ← get
  record (.ref name) ("" :: s.stack) 3

def height : Gen Nat := do return (← get).stack.length

/-- Check the names of the top of the stack, top first. -/
def expect (names : List String) : Gen Unit := do
  let s ← get
  require (s.stack.take names.length == names) s!"expected {names} on top"

def byteHex (b : Nat) : String :=
  let d := "0123456789abcdef".toList
  String.ofList [d[b / 16 % 16]!, d[b % 16]!]

def natBytes (n width : Nat) : List Nat :=
  (List.range width).map fun i => (n >>> (8 * (width - 1 - i))) % 256

/-- Second pass: sizes are fixed (labels are PUSH2), so offsets are known. -/
def assemble (code : Array Insn) : Except String (List Nat) := do
  let mut offsets : List (String × Nat) := []
  let mut pc := 0
  for i in code do
    if let .dest l := i then
      if (offsets.lookup l).isSome then throw s!"duplicate label {l}"
      offsets := (l, pc) :: offsets
    pc := pc + i.size
  let mut out : List (List Nat) := []
  for i in code do
    match i with
    | .push n => out := ((0x5f + pushWidth n) :: natBytes n (pushWidth n)) :: out
    | .dup k => out := [(0x7f + k)] :: out
    | .swap k => out := [(0x8f + k)] :: out
    | .op name => out := [(← opInfo name).byte] :: out
    | .dest _ => out := [0x5b] :: out
    | .ref l =>
      match offsets.lookup l with
      | some o => out := (0x61 :: natBytes o 2) :: out
      | none => throw s!"undefined label {l}"
  return out.reverse.flatten

def hex (bytes : List Nat) : String := String.join (bytes.map byteHex)

end Asm
