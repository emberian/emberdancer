# Agave at the edges

67 instruction fixtures for places where a program's units, calls or text
end: exact exhaustion, a syscall without the units for it, the deepest
call, `callx` out of the text, calls and entries into the second slot of
an `lddw`, texts without `exit`.  The effects are Agave 4.5.1's, computed
with its own conformance harness.  The generator is in trjitt,
`tests/fixtures/agave-edges/generator`; the files here are copies of
those there.  `run_test_vectors.sh` runs them with the test vectors.
