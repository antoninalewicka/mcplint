BINARY := mcplint

.PHONY: build test lint fmt clean

build:
	go build -o $(BINARY) ./cmd/mcplint

test:
	go test -race -v ./...

lint:
	go vet ./...
	golangci-lint run

fmt:
	gofmt -s -w .

clean:
	rm -f $(BINARY) coverage.out coverage.html
