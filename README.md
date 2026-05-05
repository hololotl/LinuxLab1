# bldd (Lab 1)

`bldd` is a backward `ldd` tool.
It scans a directory for ELF executables and builds a report of shared libraries used by them, grouped by architecture (`x86`, `x86_64`, `armv7`, `aarch64`) and sorted by usage count.

## Build

go build ./...

## Run

go run main.go -dir /path/to/scan -out report.txt

or

go run main.go -dir /path/to/scan -out report.pdf

Optional: filter by library names:

go run main.go -dir /path/to/scan -out report.txt libc.so.6 libstdc++.so.6

## Help

go run main.go -h
