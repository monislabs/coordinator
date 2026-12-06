BINARY   := monis-server
ALIAS    := monis-coordinator
BINDIR   := bin
IMAGE    ?= ghcr.io/monislabs/coordinator:latest
VERSION  ?= 1.0.0
COMMIT   ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "dev")
LDFLAGS  := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT)

.PHONY: all build test vet docker clean

all: vet test build

build:
	@mkdir -p $(BINDIR)
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINDIR)/$(BINARY) ./cmd/monis-server
	ln -sf $(BINARY) $(BINDIR)/$(ALIAS)

test:
	go test -race -count=1 ./...

vet:
	go vet ./...

docker:
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) -t $(IMAGE) .

clean:
	rm -rf $(BINDIR) dist
