BUILD_CGO_ENABLED  := 1
SERVICE_NAME       := lmd-ng
REBASE_URL         := "github.com/dimaskiddo/lmd-ng"
COMMIT_MSG         := "update improvement"

# A dependency that needs a newer Go must fail the build, not download a toolchain.
export GOTOOLCHAIN := local

ZIG_ENV            := CC="\"$(PWD)/hack/zcc.sh\"" CXX="\"$(PWD)/hack/zcxx.sh\"" CGO_ENABLED=$(BUILD_CGO_ENABLED)

VERSION_GIT 			 := $(shell git describe --tags --always 2>/dev/null | sed -e 's|^v||g')
VERSION     			 := $(if $(VERSION_GIT),$(VERSION_GIT),dev)

COMMIT_GIT  			 := $(shell git rev-parse --short HEAD 2>/dev/null)
COMMIT      			 := $(if $(COMMIT_GIT),$(COMMIT_GIT),none)

.PHONY: init init-dist deps deps-download deps-verify tidy release publish build docker-build run fmt fmt-check vet vet-cross lint test test-race test-386 vuln check clean-dist clean-build clean-vendor clean-cache clean commit rebase push pull

.SILENT:

init:
	make clean
	GO111MODULE=on go mod init

init-dist:
	mkdir -p dist

deps:
	make clean-vendor
	make tidy
	make deps-download
	make deps-verify

deps-download:
	GO111MODULE=on go mod download

deps-verify:
	GO111MODULE=on go mod verify

tidy:
	GO111MODULE=on go mod tidy

release:
	make deps
	make clean-dist
	goreleaser release --parallelism 1 --rm-dist --snapshot --skip-publish
	rm -f ./*.o
	echo "Release '$(SERVICE_NAME)' complete, please check dist directory."

publish:
	make deps
	make clean-dist
	GITHUB_TOKEN=$(GITHUB_TOKEN) goreleaser release --parallelism 1 --rm-dist
	rm -f ./*.o
	echo "Publish '$(SERVICE_NAME)' complete, please check your repository releases."

build:
	make deps
	make init-dist
	CC="\"$(PWD)/hack/zcc.sh\"" CXX="\"$(PWD)/hack/zcxx.sh\"" CGO_ENABLED=$(BUILD_CGO_ENABLED) go build -ldflags="-s -w -linkmode external -X main.version=$(VERSION) -X main.commit=$(COMMIT)" -trimpath -a -o dist/$(SERVICE_NAME) ./cmd/lmd-ng
	rm -f ./*.o
	echo "Build '$(SERVICE_NAME)' complete."

docker-build:
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) -t dimaskiddo/lmd-ng:v$(VERSION) .
	echo "Docker Build '$(SERVICE_NAME)' complete."

run:
	go run ./cmd/lmd-ng

fmt:
	gofmt -s -w ./cmd ./internal ./pkg

fmt-check:
	test -z "$$(gofmt -s -l ./cmd ./internal ./pkg)" || { gofmt -s -l ./cmd ./internal ./pkg; exit 1; }

vet:
	go vet ./...

vet-cross:
	GOOS=windows go vet ./...
	GOOS=darwin go vet $$(GOOS=darwin go list -f '{{.ImportPath}} {{join .Deps " "}}' ./... | grep -v fsnotify/fsevents | cut -d' ' -f1)

lint:
	staticcheck ./...

test:
	$(ZIG_ENV) go test -cover -count=1 ./...

test-race:
	$(ZIG_ENV) go test -race -count=1 ./...

test-386:
	GOARCH=386 CGO_ENABLED=0 go test -count=1 ./...

vuln:
	govulncheck ./...

check:
	make fmt-check
	make vet
	make vet-cross
	make lint
	make test-race
	make test-386
	make vuln

clean-dist:
	rm -rf dist

clean-build:
	rm -rf logs
	rm -rf certs
	rm -rf quarantine
	rm -rf clamav
	rm -rf sigs
	rm -f config.yaml
	rm -f $(SERVICE_NAME).sock
	rm -f $(SERVICE_NAME)
	rm -f ./*.o

clean-vendor:
	rm -rf vendor

clean-cache:
	go clean -cache -testcache

clean:
	make clean-dist
	make clean-build
	make clean-vendor
	make clean-cache
	rm -f ./*.o

commit:
	make tidy
	make clean
	git add .
	git commit -am $(COMMIT_MSG)

rebase:
	rm -rf .git
	find . -type f -iname "*.go*" -exec sed -i '' -e "s%github.com/dimaskiddo/lmd-ng%$(REBASE_URL)%g" {} \;
	git init
	git remote add origin https://$(REBASE_URL).git

push:
	git push origin master

pull:
	git pull origin master
