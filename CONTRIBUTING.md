# Contributing to HealTest Chaos Agent

Thank you for contributing to `HealTest/chaos-agent`. This repository is licensed under the [Apache License 2.0](./LICENSE).

## Development Environment

- **Go:** 1.26.5 or newer (`go version`)
- **C Compiler (for `-race`):** `gcc` or `clang` with `CGO_ENABLED=1`
- **OS:** Linux (unit tests and dry-run protocol checks run without root privileges)

## Local Verification Workflow

Format all Go code with `gofmt` and run the full verification suite before opening a pull request:

```bash
gofmt -w .
go vet ./...
go build ./...
CGO_ENABLED=1 go test -race ./...
bash tests/protocol_test.sh
```

## Coding & Safety Standards

- **Rootless Unit Tests:** Keep `CGO_ENABLED=1 go test -race ./...` runnable without root privileges or external network dependencies by using loopback listeners, `httptest`, and runner mocks (such as `network.VtyshRunner`).
- **Protocol Compatibility:** Keep `pkg/protocol` JSON tags backward-compatible with existing wire consumers, update contract tests in `pkg/protocol/protocol_test.go`, and version protocol changes cleanly.
- **Input Sanitization:** Validate every IP, hostname, port, and command parameter before invoking OS utilities (`tc`, `iptables`, `ping`, `traceroute`, `vtysh`).
- **FRRouting GPL-2.0 Boundary:** Interact with FRRouting strictly via CLI subprocess (`vtysh`). Never link FRR libraries or copy GPL-2.0 code into this repository.
- **No Secrets or Artifacts:** Never commit `.env` files, real API keys, private certificates, or compiled binaries.

## License & Developer Certificate of Origin (DCO)

All contributions are submitted under the terms of the [Apache License 2.0](./LICENSE) (Section 5).

Please sign off your commits using the Developer Certificate of Origin (`git commit -s`) to certify that you have the right to submit the code under this project's license:

```text
Signed-off-by: Your Name <your.name@example.com>
```
