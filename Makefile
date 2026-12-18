.PHONY: fmt fmt-check vet test test-race build check

fmt:
	gofmt -w .

fmt-check:
	test -z "$$(gofmt -l .)"

vet:
	go vet ./...

test:
	go test ./...

test-race:
	go test -race ./...

build:
	go build ./cmd/aegis

check: fmt-check vet test-race build
