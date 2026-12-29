UNCOVERED := crates.tunnelrow-lab.src.|crates.tunnelrow-app.src.|crates.tunnelrow-system.src.(cage|device|handed|linux|macos|socket)\.rs|crates.tunnelrow-openconnect.src.(driver|process)\.rs|crates.tunnelrow-client.src.(bring|service)\.rs|crates.tunnelrow.src.(answer|install|main|print|threads|service.*)\.rs

.PHONY: check-interface bundle bundle-linux bundle-macos

check: check-interface

check-interface: ui/node_modules
	$(MAKE) -C ui check

ui/node_modules: ui/package-lock.json
	cd ui && npm ci
	touch $@

ui/dist/index.html: ui/node_modules ui/index.html ui/package.json $(shell find ui/src -type f)
	cd ui && npx --no -- vite build
	touch $@

lint test build notices: ui/dist/index.html

VERSION ?= $(shell sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)
MACHINE := $(shell uname -m | sed 's/arm64/aarch64/')

ifeq ($(shell uname -s),Darwin)
bundle: bundle-macos
else ifeq ($(shell uname -s),Linux)
bundle: bundle-linux
else
bundle:
endif

bundle-linux: notices
	cargo build --release --locked --package tunnelrow --package tunnelrow-app
	openconnect/pack $(MACHINE)-unknown-linux-musl target/release
	cd crates/tunnelrow-app && ../../ui/node_modules/.bin/tauri bundle --bundles deb,appimage --config ../../packaging/bundle.json
	mkdir -p dist
	cp target/release/bundle/deb/*.deb dist/tunnelrow-v$(VERSION)-linux-$(MACHINE).deb
	cp target/release/bundle/appimage/*.AppImage dist/tunnelrow-v$(VERSION)-linux-$(MACHINE).AppImage

MAC_TARGETS ?= aarch64-apple-darwin x86_64-apple-darwin

bundle-macos: contents := target/bundle/tunnelrow.app/Contents
bundle-macos: notices
	for target in $(MAC_TARGETS); do rustup target add $$target && cargo build --release --locked --package tunnelrow --package tunnelrow-app --target $$target && openconnect/pack $$target target/$$target/release || exit 1; done
	rm -rf target/bundle
	mkdir -p "$(contents)/MacOS" "$(contents)/Resources" dist
	for program in tunnelrow tunnelrow-app tunnelrow-openconnect; do lipo -create -output "$(contents)/MacOS/$$program" $$(for target in $(MAC_TARGETS); do echo target/$$target/release/$$program; done) || exit 1; done
	cp packaging/Info.plist "$(contents)/Info.plist"
	cp crates/tunnelrow-app/icons/icon.icns LICENSE NOTICES ui/dist/licenses.md "$(contents)/Resources/"
	cp target/$(firstword $(MAC_TARGETS))/release/NOTICES-openconnect "$(contents)/Resources/"
	plutil -replace CFBundleShortVersionString -string "$(VERSION)" "$(contents)/Info.plist"
	plutil -replace CFBundleVersion -string "$(VERSION)" "$(contents)/Info.plist"
	plutil -lint "$(contents)/Info.plist"
	codesign --force --options runtime --sign - "$(contents)/MacOS/tunnelrow-openconnect"
	codesign --force --options runtime --sign - "$(contents)/MacOS/tunnelrow"
	codesign --force --options runtime --sign - target/bundle/tunnelrow.app
	codesign --verify --strict target/bundle/tunnelrow.app
	ln -s /Applications target/bundle/Applications
	hdiutil create -quiet -ov -volname tunnelrow -srcfolder target/bundle -format ULFO "dist/tunnelrow-v$(VERSION)-macos-universal.dmg"

.PHONY: openconnect fortigate

openconnect:
	openconnect/build target/openconnect

fortigate: openconnect
	TUNNELROW_OPENCONNECT=$$(openconnect/build $(CURDIR)/target/openconnect) cargo test --locked --package tunnelrow-openconnect -- --include-ignored --test-threads 1
