COVERAGE_DIR ?= .coverage
TEST_TIMEOUT ?= 10m

.PHONY: test test-unit test-e2e test-tools test-release version version-check ci-check initial-release release minor-release release-git-check release-push release-verify

test: test-unit

test-tools:
	@go tool tested version
	@go tool versioned -version

version version-check:
	@test -f VERSION && test ! -L VERSION && \
		version=$$(go tool versioned) && \
		printf '%s\n' "$$version" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$$' && \
		printf '%s\n' "$$version" | cmp -s VERSION - && printf '%s\n' "$$version"

test-unit:
	@packages=$$(go list -mod=readonly ./...) && \
		production=$$(printf '%s\n' "$$packages" | awk '!/\/internal\/(testdynamo|testunit)$$/' | paste -sd ',' -) && \
		test -n "$$production" && \
		env -u DYNAMODB_TEST_ENDPOINT go tool tested run --output-dir "$(COVERAGE_DIR)/unit" \
			--title "go-authcrunch-aws-dyndb unit tests" --minimum-coverage 95.000001 \
			-- -mod=readonly -race -count=1 -timeout "$(TEST_TIMEOUT)" -coverpkg "$$production" ./...

test-e2e:
	@test -n "$$DYNAMODB_TEST_ENDPOINT" || { printf '%s\n' 'DYNAMODB_TEST_ENDPOINT is required' >&2; exit 1; }
	@packages=$$(go list -mod=readonly ./...) && \
		production=$$(printf '%s\n' "$$packages" | awk '!/\/internal\/(testdynamo|testunit)$$/' | paste -sd ',' -) && \
		test -n "$$production" && \
		go tool tested run --output-dir "$(COVERAGE_DIR)/e2e" --title "go-authcrunch-aws-dyndb with DynamoDB Local" \
			-- -mod=readonly -race -count=1 -timeout "$(TEST_TIMEOUT)" -coverpkg "$$production" ./...

test-release:
	python3 scripts/test_release.py

ci-check: version-check
	$(MAKE) test-release
	go vet -mod=readonly ./...
	$(MAKE) test-unit
	$(MAKE) test-e2e

# Publication targets create and atomically push only the selected release.
release-git-check:
	@bash scripts/release.sh check

initial-release:
	@bash scripts/release.sh initial

release:
	@bash scripts/release.sh patch

minor-release:
	@bash scripts/release.sh minor

release-push:
	@bash scripts/release.sh push

release-verify:
	@bash scripts/release.sh verify
