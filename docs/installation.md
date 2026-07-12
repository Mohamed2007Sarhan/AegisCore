# Installation Guide

Follow these steps to compile and install the Security Core.

## Prerequisites
* Go version 1.20 or later.
* Docker (for sandbox container tests).
* Kubernetes / kubectl (for cluster deployment).

## Installation
1. Clone the repository to your host.
2. Compile the project binary:
   ```bash
   go build ./cmd/main.go
   ```
3. Run test suites to verify integration:
   ```bash
   go test -v ./tests/...
   ```
