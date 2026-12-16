# Bindings Go and javascript

This repository provides binding in Go and javascript of the NIST source files.


## Javascript bindings

### Install Emscripten (emsdk)
Emscripten is a complete compiler toolchain to WebAssembly, using LLVM. It is required to execute the make ```js target```.

 ```bash
git clone https://github.com/emscripten-core/emsdk.git
cd emsdk
./emsdk install 5.0.1   # pinned: must match EMSDK_VERSION in falcon/makefile
./emsdk activate 5.0.1
source ./emsdk_env.sh
 ```


### Compile and test

 ```bash
 make js
 node test_falcon.js
 ```
An example of use (key generation, sign and verify) is provided in test_falcon.js

## Go bindings

`falcon.go` is a library package (`package falcon`), so it cannot be run with
`go run`. Build the static library it links, then run its tests:

 ```bash
 make go
 go test -v .
 ```
An example of use (key generation, sign and verify) is provided in falcon_test.go